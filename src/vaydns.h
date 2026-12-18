#ifndef VAYDNS_H
#define VAYDNS_H
#include <stddef.h>
#include <stdint.h>

/* Wire EmbengDNS-VayDNS v2, enkripsi DI ATAS stream KCP:
 * - Satu QTYPE NAPTR (35). Tanpa TXT/NULL.
 * - Datagram DNS hanya membawa segmen KCP plaintext:
 *     client_id u16be | segmen KCP (maks MTU 80)
 *   Poll kosong = client_id saja. Wire maks 82 byte, Base32 maks
 *   132 char lowercase tanpa padding =, label 63+63+6, tiap <63+1.
 * - Upstream QNAME label Base32 + domain, server gabung semua label.
 * - Downstream satu NAPTR regexp !^.*$!<base32>!.
 * - Di dalam stream andal KCP, pertama handshake salt sesi:
 *     client: 'V' '1' salt_c[8] client_id u16be
 *     server: 'V' '1' salt_s[8] client_id u16be
 *   Salt acak unik tiap sesi. Kunci sesi per arah diturunkan dari
 *   PSK + salt_c + salt_s + arah, counter record mulai 0 naik 1,
 *   jadi nonce tidak pernah dipakai ulang antar sesi/arah.
 * - Sesudah handshake, stream berisi record AEAD ChaCha20-Poly1305:
 *     len u16be | client_id u16be | counter u32be | ct(frame)+tag16
 *   frame: stream_id u32be | type u8 | len u16be | payload
 *   type 1=OPEN 2=DATA 3=CLOSE 4=OPEN_OK 5=OPEN_FAIL
 */
#define VAY_QTYPE_NAPTR 35
#define VAY_KCP_MTU 80
#define VAY_WIRE_MAX 82
#define VAY_B32_MAX 132
#define VAY_FRAME_HDR 7
#define VAY_FRAME_DATA_MAX 1024
#define VAY_SALT_LEN 8
#define VAY_HELLO_LEN 12
enum { VAY_F_OPEN=1, VAY_F_DATA=2, VAY_F_CLOSE=3, VAY_F_OPEN_OK=4, VAY_F_OPEN_FAIL=5 };
int vay_b32_encode(const uint8_t *in, size_t len, char *out, size_t cap);
int vay_b32_decode(const char *in, size_t len, uint8_t *out, size_t cap);
int vay_hex32(const char *hex, uint8_t out[32]);
uint64_t vay_now_ms(void);
void vay_random(void *buf, size_t len);
/* AEAD record di atas KCP, aad = header 6 byte. */
int vay_seal(const uint8_t key[32], int dir, uint16_t client_id, uint32_t counter,
             const uint8_t *plain, size_t plen, uint8_t *out, size_t cap);
int vay_open(const uint8_t key[32], int dir, const uint8_t *wire, size_t wlen,
             uint16_t *client_id, uint32_t *counter, uint8_t *plain, size_t cap);
/* Kunci sesi unik dari PSK dan salt dua sisi. */
void vay_derive_session_key(const uint8_t psk[32], const uint8_t salt_c[8],
                            const uint8_t salt_s[8], int dir, uint8_t out[32]);
typedef struct { uint32_t hi; uint64_t bits; int init; } vay_replay;
int vay_replay_check(vay_replay *r, uint32_t counter);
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
