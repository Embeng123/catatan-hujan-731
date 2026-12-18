# EmbengDNS VayDNS

Client dan server C gaya VayDNS. Repo lama `Embeng123/kucing-oren-123` adalah backup ENet+PSK, branch `backup-enet-psk-57ccf8a`, jangan dihapus.

## Keputusan desain

- Satu QTYPE saja: **NAPTR (35)**. Tanpa TXT, tanpa NULL. Respons NAPTR **TTL 0**.
- ARQ memakai **KCP matang `ikcp.c`/`ikcp.h`** dari skywind3000/kcp cabang `v1`, diambil `scripts/fetch-kcp.sh`.
- Enkripsi **PSK ChaCha20-Poly1305 di atas stream KCP**, bukan per-datagram di bawah KCP, bukan Noise pubkey. PSK 32 byte ditulis 64 hex.
- ClientID **2 byte** bawaan VayDNS, sekaligus conv KCP.
- Base32 lowercase, tanpa padding `=`, label QNAME **<=63**, server menggabung semua label sebelum domain tunnel lalu decode.
- Query ID unik berurutan dari nilai awal acak.

## Wire format v3

Datagram DNS hanya membawa segmen KCP plaintext:

```
client_id u16be | segmen KCP (MTU 80)
```

Poll kosong = client_id saja. Wire maksimum 82 byte, Base32 maksimum 132 char, label `63+63+6`. Upstream QNAME label Base32 + domain, QTYPE NAPTR. Downstream satu record NAPTR regexp `!^.*$!<base32>!`, TTL 0.

Di dalam stream andal KCP:

1. Handshake salt sesi: client kirim `'V' '1' salt_c[8] client_id`, server balas `'V' '1' salt_s[8] client_id`. Salt acak unik tiap sesi.
2. Subkunci **HKDF-SHA256**: salt `salt_c||salt_s`, IKM PSK, info terpisah `c2s` dan `s2c`.
3. Record AEAD: `len u16be | ciphertext(frame) | tag16`, len adalah panjang ciphertext+tag. Counter **64-bit implisit** mulai 0 naik 1 per record per arah, nonce dari arah, counter64, ClientID. Salt sesi unik + subkunci arah + counter membuat nonce tidak dipakai ulang.
4. Frame plaintext: `stream_id u32be | type u8 | len u16be | payload`, type OPEN/DATA/CLOSE/OPEN_OK/OPEN_FAIL, payload data maksimum 1024.
5. Partial read stream KCP ditangani buffer: handshake dan record hanya diproses sesudah byte lengkap terkumpul.

KCP tuning: MTU 80, nodelay, interval 20 ms, resend 2, congestion control mati, window 128/128, min RTO 200 ms. Pacer client maksimum 16 query terbang, poll 40 ms aktif, 500 ms idle.

Catatan keamanan: segmen KCP di datagram tidak terautentikasi, jadi pihak yang tahu domain dan ClientID dapat mencoba mengganggu state KCP, tetapi tidak dapat membuat frame valid tanpa PSK karena record AEAD di atas stream. ClientID acak 2 byte bukan rahasia.

## Server port C

```sh
./embengdns-vaydns-server --domain d.example.com --psk <64hex> --port 5353 --bind 0.0.0.0
```

- Default contoh port **5353** agar tidak perlu root.
- DNS publik harus sampai ke port **53** VPS: jalankan `--port 53` sebagai root atau beri `CAP_NET_BIND_SERVICE`, atau redirect UDP 53 ke 5353 di firewall VPS.
- Delegasikan domain tunnel dengan NS ke hostname VPS, misalnya `d.example.com NS ns.example.com` dan `ns.example.com A <IP VPS>`.
- Server hanya menjawab QTYPE NAPTR domain tunnel, menggabung label, demux ClientID, `ikcp_input`, handshake salt, buka record AEAD, lalu TCP keluar per stream.
- Tidak ada deploy otomatis dari repo ini.

## Client dan Android

```sh
./embengdns-vaydns-client --domain d.example.com --resolver 8.8.8.8:53 --psk <64hex> --socks 1080
```

SOCKS5 di `127.0.0.1:1080`. Android menjalankan client native dulu, lalu **verifikasi TLS ClientHello penuh** lewat tunnel ke `example.com:443`: handshake, sertifikat peer, hostname, HTTP 200. Hanya sesudah TLS lolos, izin dan `VpnService` dimulai. TUN meneruskan TCP lewat SOCKS, DNS UDP 53 diubah ke DNS-over-TCP lewat tunnel, UDP lain belum diteruskan. Aplikasi sendiri dikecualikan dari VPN agar query DNS client tidak loop.

## Build dan tes

```sh
make selftest
make all
make integration
```

Selftest: Base32 label <=63 tanpa padding, QNAME gabung, HKDF subkunci beda arah/salt, record len2+ciphertext+tag16, counter64 besar, tag rusak dan kunci arah lain ditolak, query/respons NAPTR.
Integrasi loopback: unduh 200000 byte acak lewat SOCKS5-NAPTR-KCP-AEAD dan bandingkan isi.
GitHub Actions satu workflow: fetch KCP, selftest, build server/client, integrasi, upload artifact server, build APK, upload artifact APK.
