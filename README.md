# EmbengDNS VayDNS

Client dan server C gaya VayDNS. Repo lama `Embeng123/kucing-oren-123` adalah backup ENet+PSK, branch `backup-enet-psk-57ccf8a`, jangan dihapus.

## Keputusan desain

- Satu QTYPE saja: **NAPTR (35)**. Tanpa TXT, tanpa NULL.
- ARQ memakai **KCP matang `ikcp.c`/`ikcp.h`** dari skywind3000/kcp cabang `v1`, diambil `scripts/fetch-kcp.sh`. Bukan ARQ tulis sendiri.
- Enkripsi **PSK ChaCha20-Poly1305**, bukan Noise pubkey. PSK 32 byte ditulis 64 hex, sama di client dan server.
- ClientID **2 byte** bawaan VayDNS, sekaligus conv KCP.
- Encoder Base32 bersih: lowercase, tanpa padding `=`, label QNAME maksimal 63, server menggabung semua label sebelum domain tunnel lalu decode.

## Wire format

Plaintext sebelum Base32:

```
client_id u16be | counter u32be | ChaCha20-Poly1305(segmen KCP)
```

- Tag Poly1305 16 byte. Nonce dari arah, counter, ClientID. AAD header 6 byte. Replay window 64 per arah.
- Paket kosong terautentikasi dipakai poll/keepalive.
- Upstream: QNAME label Base32 + domain tunnel, QTYPE NAPTR.
- Downstream: satu record NAPTR, regexp `!^.*$!<base32>!`.
- KCP MTU **80** dua sisi. Wire maksimum `2+4+80+16=102` byte, Base32 maksimum 164 char, label `63+63+38`. MTU kecil disengaja agar muat QNAME dan respons NAPTR mode kecil.
- Di dalam stream andal KCP, frame `stream_id u32be | type u8 | len u16be | payload`, type OPEN/DATA/CLOSE/OPEN_OK/OPEN_FAIL, payload data maksimum 1024.
- KCP tuning: nodelay, interval 20 ms, resend 2, congestion control mati, window 128/128, min RTO 200 ms. Pacer client maksimum 16 query terbang, poll 40 ms aktif, 500 ms idle.

## Server port C

Server adalah program C UDP DNS biasa:

```sh
./embengdns-vaydns-server --domain d.example.com --psk <64hex> --port 5353 --bind 0.0.0.0
```

- Default contoh port **5353** agar tidak perlu root.
- DNS publik harus sampai ke port **53** VPS. Pilih salah satu: jalankan `--port 53` sebagai root atau beri capability `CAP_NET_BIND_SERVICE`, atau redirect UDP 53 ke 5353 di firewall VPS.
- Delegasikan domain tunnel dengan NS ke hostname VPS, misalnya `d.example.com NS ns.example.com` dan `ns.example.com A <IP VPS>`. Resolver rekursif lalu meneruskan query NAPTR `*.d.example.com` ke server ini.
- Server hanya menjawab QTYPE NAPTR untuk domain tunnel, menggabung label, cek PSK AEAD dan replay, demux ClientID, `ikcp_input`, lalu membuka TCP keluar per stream.
- Jangan deploy otomatis dari repo ini; artifact hanya build.

## Client

```sh
./embengdns-vaydns-client --domain d.example.com --resolver 8.8.8.8:53 --psk <64hex> --socks 1080
```

Client membuka SOCKS5 `127.0.0.1:1080`.

Android: isi domain, resolver, PSK. Aplikasi menjalankan client native SOCKS dulu, lalu **verifikasi TLS ClientHello penuh** lewat tunnel ke `example.com:443`: handshake, cek sertifikat peer dan hostname, HTTP 200. Hanya sesudah TLS lolos, izin dan `VpnService` dimulai. Bila TLS gagal, VpnService tidak dimulai.

VpnService TUN meneruskan TCP lewat SOCKS tunnel, DNS UDP port 53 diubah ke DNS-over-TCP lewat tunnel. UDP selain DNS belum diteruskan, QUIC akan fallback TCP. Aplikasi sendiri dikecualikan dari VPN agar query DNS client tidak loop ke TUN.

## Build dan tes

```sh
make selftest
make all
make integration
```

Selftest: Base32, label, QNAME gabung, AEAD PSK, tag rusak, arah salah, replay, query/respons NAPTR.
Integrasi loopback: server lokal, client SOCKS, unduh 200000 byte acak lewat SOCKS5-NAPTR-KCP-PSK dan bandingkan isi.

GitHub Actions satu workflow: fetch KCP, selftest, build server/client, integrasi, upload artifact server, build APK, upload artifact APK. Tidak ada deploy.
