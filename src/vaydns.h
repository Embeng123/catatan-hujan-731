#ifndef VAYDNS_H
#define VAYDNS_H
#include <stddef.h>
#include <stdint.h>
/* Wire v3: AEAD ChaCha20-Poly1305 DI ATAS stream KCP.
 * Datagram DNS: client_id u16be | segmen KCP plaintext MTU80.
 * Poll kosong client_id saja. Wire maks 82, Base32 maks 132 char
 * lowercase tanpa padding =, label <=63 (63+63+6), server gabung label.
 * Downstream satu NAPTR regexp, TTL 0. Query ID unik berurutan.
 * Handshake dalam stream KCP: 'V''1' salt[8] client_id u16be dua sisi.
 * Subkunci HKDF-SHA256: salt=salt_c||salt_s, IKM=PSK,
 * info c2s/s2c terpisah. Counter record 64-bit implisit mulai 0,
 * naik 1 per record, nonce dir|counter64|client_id|'V'.
 * Record stream: len u16be | ciphertext(frame) | tag16.
 * len = panjang ciphertext+tag. Partial read ditangani buffer stream.
 * Frame: stream_id u32be | type u8 | len u16be | payload.
 */
#define VAY_QTYPE_NAPTR 35
#define VAY_KCP_MTU 80
#define VAY_WIRE_MAX 82
#define VAY_B32_MAX 132
#define VAY_FRAME_HDR 7
#define VAY_FRAME_DATA_MAX 2048
#define VAY_SALT_LEN 8
#define VAY_HELLO_LEN 12
enum { VAY_F_OPEN=1, VAY_F_DATA=2, VAY_F_CLOSE=3, VAY_F_OPEN_OK=4, VAY_F_OPEN_FAIL=5, VAY_F_UDP=6 }; typedef struct { uint32_t hi; uint64_t bits; int init; } vay_replay; int vay_replay_check(vay_replay *r, uint32_t counter);
int vay_b32_encode(const uint8_t *in, size_t len, char *out, size_t cap);
int vay_b32_decode(const char *in, size_t len, uint8_t *out, size_t cap);
int vay_hex32(const char *hex, uint8_t out[32]);
uint64_t vay_now_ms(void);
void vay_random(void *buf, size_t len);
void vay_derive_session_key(const uint8_t psk[32], const uint8_t salt_c[8],
                            const uint8_t salt_s[8], int dir, uint8_t out[32]);
int vay_record_seal(const uint8_t key[32], int dir, uint16_t client_id,
                    uint64_t counter, const uint8_t *plain, size_t plen,
                    uint8_t *out, size_t cap);
int vay_record_open(const uint8_t key[32], int dir, uint16_t client_id,
                    uint64_t counter, const uint8_t *record, size_t rlen,
                    uint8_t *plain, size_t cap);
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
