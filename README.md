# Catatan Hujan catatan hujan

Client dan server C gaya catatan hujan. Repo lama `kucing-oren-123` adalah backup ENet+PSK, branch `backup-enet-psk-57ccf8a`, jangan dihapus.

## Keputusan desain

- QTYPE utama **NAPTR (35) ringan EDNS, satu RR, respons <=512** (128: lapangan by.U/8.8.8.8 handshake/OPEN lolos tetapi DATA macet waitsnd 112 karena respons EDNS1232 multi-RR hilang di jalan; budget downstream kini maks chunk 189 byte dan paket DNS selalu <=512, OPT respons 512). Tiap RR: ORDER=index chunk, PREFERENCE=0, FLAGS="u", SERVICES kosong, REGEXP="!!<base64>!", REPLACEMENT=root, **TTL 0**. Tanpa EDNS: fallback NAPTR legacy Base32 satu RR respons <=512. Respons TC, downstream rusak berulang, atau downstream macet >3 dtk saat antrean aktif mematikan EDNS di client untuk sesi itu.
- Evaluasi QTYPE terbuka by.U (respons <=512, poll pendek): PTR paling ringan untuk satu record nama (wire sekitar155, payload KCP128, overhead rdata0), MX +2 byte, SRV +6 byte, NAPTR regexp sekitar +10 byte dan Base32; semuanya mentok satu nama 255 byte. AAAA satu record hanya 16 byte, tetapi multi-record raw tanpa Base32 membawa wire239/payload188 per RTT (+47% dari128) dengan efisiensi byte/payload mirip NAPTR. AAAA dipilih untuk kecepatan per RTT; PTR hanya menghemat sekitar12 byte/respons tanpa menambah payload.
- ARQ TCP memakai **KCP matang `ikcp.c`/`ikcp.h`** dari skywind3000/kcp cabang `v1`, diambil `scripts/fetch-kcp.sh`.
- Enkripsi **PSK ChaCha20-Poly1305**, bukan Noise pubkey. PSK 32 byte ditulis 64 hex.
- TCP: AEAD **di atas stream KCP**, bukan per-datagram di bawah KCP.
- UDP aplikasi: **UDP murni** datagram langsung, bukan digabung stream TCP. DNS port 53 di Android memakai fallback relay DNS-over-TCP lewat KCP.
- ClientID **2 byte** bawaan catatan hujan, sekaligus conv KCP.
- Base32 lowercase, tanpa padding `=`, label QNAME **<=63**, server menggabung semua label sebelum domain tunnel lalu decode.
- Query ID unik berurutan dari nilai awal acak.
- **Shared pacer ringan** client: semua query KCP+UDP+poll dibatasi **900 PPS**, burst 32, maksimum 32 query terbang. Polling hot hanya bila flag MORE, upstream antre, atau KCP waitsnd>0: refill 12 interval 2 ms; stream aktif tanpa data refill 3 interval 8 ms; idle 1000 ms. Prioritas stream kecil/DNS dipertahankan: pengemasan downstream mendahulukan segmen kecil/ACK dan stream kecil tetap dibaca saat antrean KCP penuh.
- **Nonce query**: tiap query client (poll, KCP, UDP) ditambah seq32 awal-acak (flag tipe 0x40), jadi QNAME selalu unik. Tanpa ini resolver rekursif (mis. 8.8.8.8 di by.U) bisa menyajikan poll identik dari cache/coalesce: downstream (mis. flight TLS 4 KB) berhenti di server walau OPEN/DATA upstream lolos, client timeout. Server membuang nonce; downstream flag 0x80 = masih ada antrean/unacked. APK dan binary server harus sama-sama diperbarui.

## Wire format v3

```
client_id u16be | flag tipe u8 | payload
tipe 0 = KCP (TCP), segmen upstream MTU 79 / downstream MTU 212 plaintext
tipe 1 = UDP murni terautentikasi
poll = client_id | 0, semua query client + flag 0x40 + nonce seq32 di ekor wire
```

Wire upstream maksimum 82 byte (query client 86 byte dengan nonce), Base32 maksimum 138 char, label `63+63+12`. Wire downstream maksimum 239 byte dalam AAAA multi-record (maks 16 record, paket DNS <=512, TTL 0): record pertama byte0 0x20+indeks, byte1 panjang wire, 14 byte data; record lain 15 byte data, tanpa Base32. Indeks membuat urutan acak/dedup resolver aman. Payload KCP downstream 188 byte (sebelumnya 128), sisa budget memak segmen ACK/kecil berikutnya dalam respons yang sama. Budget dihitung dari panjang question: poll pendek muat 239, query upstream panjang muat sekitar 179 dan segmen bulk yang tidak muat dilewati segmen kecil/ACK di belakang antrean. Downstream diambil lewat polling: setiap query client boleh dibalas segmen KCP (boleh beberapa segmen kecil terpak) atau satu segmen UDP dari antrean server.

### TCP di dalam stream KCP

1. Handshake salt sesi: client kirim `'V' '1' salt_c[8] client_id`, server balas `'V' '1' salt_s[8] client_id`. Salt acak unik tiap sesi.
2. Subkunci **HKDF-SHA256**: salt `salt_c||salt_s`, IKM PSK, info terpisah `info HKDF v3 c2s` dan `info HKDF v3 s2c`.
3. Record AEAD: `len u16be | ciphertext(frame) | tag16`, len adalah panjang ciphertext+tag. Counter **64-bit implisit** mulai 0 naik 1 per record per arah, nonce dari arah, counter64, ClientID. Salt sesi unik + subkunci arah + counter membuat nonce tidak dipakai ulang.
4. Frame plaintext: `stream_id u32be | type u8 | len u16be | payload`, type OPEN/DATA/CLOSE/OPEN_OK/OPEN_FAIL, payload data maksimum 2048.
5. Partial read stream KCP ditangani buffer: handshake dan record hanya diproses sesudah byte lengkap terkumpul.

KCP tuning: MTU upstream 79 / downstream 212, nodelay, interval 10 ms, resend 2, congestion control mati, window 192/192, min RTO 200 ms. Poll aktif 5 ms, idle 500 ms, tetap kena shared pacer 2000 PPS. Prioritas paket kecil: chunk frame baca stream 1024 byte, gate antre KCP client 128 segmen/server 96 segmen (sebelumnya 512/384) agar bulk tidak menahan Telegram, paket pending <=512 byte tetap dibaca melewati gate, dan segmen KCP kecil/ACK dipak dalam satu query/respons bila muat.

### UDP murni

Subkunci HKDF terpisah info `info HKDF v3 udp-c2s` dan `info HKDF v3 udp-s2c`, salt sesi yang sama. Per datagram:

```
client_id u16be | tipe 1 | client_id u16be | counter u32be | ciphertext | tag16
plain: flow_id u16be | frag_id u16be | frag_idx u8 | frag_cnt u8 | ip4 | port u16be | payload <=45
```

Counter UDP **4 byte eksplisit** per arah, jendela replay 64 di penerima. Fragmentasi ringan maksimum 32 fragmen, datagram maksimum 1440 byte, reassembly kedaluwarsa 5 detik, fragmen boleh datang acak urutan. `flow_id` 2 byte memetakan flow aplikasi ke socket UDP server per tujuan. Antrean wire bersama KCP dan UDP; KCP berhenti mengantre di atas 192 agar ruang UDP tersisa, segmen KCP yang tertahan dikirim ulang ARQ.

Relay lokal client di `127.0.0.1:1081` (port SOCKS+1): header `src_ip4 | src_port | dst_ip4 | dst_port` + payload UDP aplikasi; balasan header dibalik. Android `VayVpnService` meneruskan UDP selain DNS ke relay ini dan menulis balasan ke TUN. UDP sebelum handshake selesai dibuang, aplikasi mengirim ulang; DNS tetap jalan lewat fallback relay.

## Catatan lapangan by.U 8.8.8.8 (#114)

Browser aman tetapi agak lemot, Telegram/Telegraph tidak kebuka. Perbaikan: TUN Android kini juga menangkap IPv6 (`fd00:7::2/128`, route `::/0`) dan menolaknya cepat (RST TCP, ICMPv6 unreachable UDP non-DNS) agar aplikasi fallback ke IPv4 lewat tunnel, bukan menunggu timeout di jaringan by.U. DNS aplikasi: query AAAA/SVCB/HTTPS dijawab NODATA lokal, query A di-cache sesuai TTL (maksimum 300 detik), query identik yang sedang berjalan digabung ke satu stream upstream, kegagalan upstream dijawab SERVFAIL cepat. TCP downstream disegmentasi maksimum 1200 byte dan menghormati receive window aplikasi, menggantikan penulisan paket sampai 8192 byte ke TUN MTU 1500. QTYPE tunnel kembali NAPTR ringan EDNS1232 (bukan AAAA), polling diringankan, prioritas stream kecil/DNS dipertahankan. Verifikasi lapangan tetap perlu dilakukan dengan APK dan server build baru di by.U; tidak ada deploy otomatis.

Catatan keamanan: segmen KCP di datagram tidak terautentikasi, jadi pihak yang tahu domain dan ClientID dapat mencoba mengganggu state KCP, tetapi tidak dapat membuat frame valid tanpa PSK karena record AEAD di atas stream. Datagram UDP murni terautentikasi AEAD dan anti-replay. ClientID acak 2 byte bukan rahasia.

## Server port C

```sh
./catatan-hujan-server --domain d.example.com --psk <64hex> --port 5353 --bind 0.0.0.0
```

- Default contoh port **5353** agar tidak perlu root.
- DNS publik harus sampai ke port **53** VPS: jalankan `--port 53` sebagai root atau beri `CAP_NET_BIND_SERVICE`, atau redirect UDP 53 ke 5353.
- Delegasikan domain tunnel dengan NS ke hostname VPS, misalnya `d.example.com NS ns.example.com` dan `ns.example.com A <ip-vps>`.
- Server hanya menjawab QTYPE NAPTR domain tunnel, menggabung label, demux ClientID dan flag tipe, `ikcp_input` untuk TCP, socket UDP per flow untuk UDP murni, handshake salt, record AEAD, frame OPEN/DATA/CLOSE ke TCP keluar, antrean downstream per sesi dibalas ke query berikutnya.
- Sesi kedaluwarsa 180 detik tanpa query, flow UDP 120 detik. Restart server saat client jalan perlu restart client.
- Tidak ada deploy otomatis dari repo ini.

## Client dan Android

```sh
./Catatan Hujan-catatan hujan-client --domain d.example.com --resolver 8.8.8.8:53 --psk <64hex> --socks 1080
```

SOCKS5 TCP di `127.0.0.1:1080`, relay UDP murni di `127.0.0.1:1081`. Android menjalankan client native dulu, lalu **verifikasi TLS ClientHello penuh** lewat SOCKS ke `example.com:443` (handshake, sertifikat peer, hostname, HTTP 200); `VpnService` hanya dimulai sesudah TLS lolos. TUN `10.7.0.2/32`, route `0.0.0.0/0`, DNS `8.8.8.8`, aplikasi sendiri dikecualikan agar query client tidak loop. TCP aplikasi lewat TCP-lite ke SOCKS-KCP, UDP aplikasi lewat UDP murni, DNS port 53 fallback relay DNS-over-TCP. TCP-lite belum punya retransmisi downstream sendiri dan belum teruji lapangan.

## Build dan tes

```sh
make selftest
make all
make integration
```

Selftest: Base32 label <=63 tanpa padding, QNAME gabung label dan flag tipe, HKDF subkunci TCP/UDP beda arah, record len2+ciphertext+tag16 counter64, tag rusak dan kunci arah lain ditolak, UDP counter4, replay window, fragmentasi acak urutan, query/respons NAPTR TTL0.

Integrasi loopback: TLS HTTPS lewat SOCKS-KCP lebih dulu, blob acak 200000 byte utuh lewat TCP, lalu STUN binding request/response lewat UDP murni, lalu echo UDP 500 byte untuk fragmentasi dua arah.
