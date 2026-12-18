#ifndef VAYDNS_H
#define VAYDNS_H
#include <stddef.h>
#include <stdint.h>

/* Wire format EmbengDNS-VayDNS v1 (sinkron client/server):
 * - Satu QTYPE saja: NAPTR (35). Tanpa TXT/NULL.
 * - Upstream: QNAME = label Base32(lowercase, tanpa padding =, tiap
 *   label <=63) + domain tunnel. Server menggabung semua label
 *   sebelum domain, lalu Base32-decode.
 * - Downstream: satu record NAPTR, regexp "!^.*$!<base32>!".
 * - Plaintext wire sebelum Base32:
 *     client_id u16be | counter u32be | ChaCha20-Poly1305(KCP segmen)
 *   ClientID 2 byte bawaan VayDNS, juga conv KCP.
 *   Tag Poly1305 16 byte di akhir ciphertext. Counter acak mulai,
 *   naik 1 per paket, nonce = arah(1B) || counter || client_id || 0..
 *   Paket kosong (poll/keepalive) = ciphertext kosong + tag.
 * - KCP MTU 80 kedua sisi: wire maks 2+4+80+16=102 byte,
 *   Base32 maks 164 char = label 63+63+38.
 * - Di dalam KCP (stream andal): frame
 *     stream_id u32be | type u8 | len u16be | payload
 *   type: 1=OPEN("host:port") 2=DATA 3=CLOSE 4=OPEN_OK 5=OPEN_FAIL
 */
#define VAY_QTYPE_NAPTR 35
#define VAY_KCP_MTU 80
#define VAY_WIRE_MAX 102
#define VAY_B32_MAX 164
#define VAY_FRAME_HDR 7
#define VAY_FRAME_DATA_MAX 1024

enum { VAY_F_OPEN=1, VAY_F_DATA=2, VAY_F_CLOSE=3, VAY_F_OPEN_OK=4, VAY_F_OPEN_FAIL=5 };

int vay_b32_encode(const uint8_t *in, size_t len, char *out, size_t cap);
int vay_b32_decode(const char *in, size_t len, uint8_t *out, size_t cap);
int vay_hex32(const char *hex, uint8_t out[32]);
uint64_t vay_now_ms(void);
void vay_random(void *buf, size_t len);

/* AEAD ChaCha20-Poly1305 (RFC 8439), aad = header 6 byte. */
int vay_seal(const uint8_t key[32], int dir, uint16_t client_id, uint32_t counter,
             const uint8_t *plain, size_t plen, uint8_t *out, size_t cap);
int vay_open(const uint8_t key[32], int dir, const uint8_t *wire, size_t wlen,
             uint16_t *client_id, uint32_t *counter, uint8_t *plain, size_t cap);

/* Jendela replay 64 paket per arah/sesi. */
typedef struct { uint32_t hi; uint64_t bits; int init; } vay_replay;
int vay_replay_check(vay_replay *r, uint32_t counter);

/* DNS. */
int vay_dns_query(uint16_t id, const char *qname, uint8_t *out, size_t cap);
int vay_dns_parse_question(const uint8_t *pkt, size_t len, char *qname, size_t cap,
                           uint16_t *qtype, size_t *qend);
int vay_dns_naptr_response(const uint8_t *query, size_t qlen, size_t qend,
                           const char *b32, uint8_t *out, size_t cap);
int vay_dns_parse_naptr(const uint8_t *pkt, size_t len, char *b32, size_t cap);
int vay_qname_from_wire(const uint8_t *wire, size_t wlen, const char *domain,
                        char *out, size_t cap);
int vay_wire_from_qname(const char *qname, const char *domain,
                        uint8_t *out, size_t cap);
#endif
