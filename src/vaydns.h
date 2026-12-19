#ifndef VAYDNS_H
#define VAYDNS_H
#include <stddef.h>
#include <stdint.h>
/* Wire v3: client_id u16be | flag tipe u8 | payload. Tipe 0=KCP (TCP),
 * 1=UDP murni. Poll client_id|0. Wire maks 82, query maks 86, Base32 maks 138
 * lowercase tanpa padding =, label <=63 (63+63+12), server gabung label.
 * QTYPE utama NAPTR ringan multi-RR EDNS1232: ORDER index, FLAGS u, SERVICES kosong, REGEXP !!base64!, REPLACEMENT root, TTL 0, tanpa raw binary/Fat RR. Tanpa EDNS fallback NAPTR Base32 lama <=512. AAAA hanya diterima server untuk client lama.
 * Tiap query client ditambah nonce seq32 (flag 0x40): qname selalu unik,
 * jadi resolver rekursif tidak menyajikan poll/segmen dari cache/coalesce.
 * Downstream flag 0x80 = server masih punya antrean/unacked.
 * TCP: segmen KCP MTU79 plaintext di datagram; AEAD ChaCha20-Poly1305
 * DI ATAS stream KCP, subkunci HKDF c2s/s2c, salt client+server,
 * counter record 64-bit, frame len2|ciphertext|tag16, partial read.
 * UDP murni: subkunci HKDF udp-c2s/udp-s2c terpisah, counter 4 byte
 * eksplisit per datagram: client_id|counter32|ciphertext|tag16.
 * Plain UDP: flow_id u16be | frag_id u16be | frag_idx u8 | frag_cnt u8 |
 * ip4 | port u16be | payload maks 45. Fragmentasi ringan maks 32 frag.
 * Shared pacer client membatasi semua query (KCP+UDP+poll) per detik.
 */
#define VAY_QTYPE_NAPTR 35
#define VAY_QTYPE_AAAA 28
#define VAY_KCP_MTU 79
#define VAY_WIRE_MAX 82
#define VAY_B32_MAX 138
#define VAY_QUERY_WIRE_MAX (VAY_WIRE_MAX + 4)
#define VAY_FRAME_HDR 7
#define VAY_FRAME_DATA_MAX 2048
#define VAY_SALT_LEN 8
#define VAY_HELLO_LEN 12
#define VAY_WIRE_KCP 0
#define VAY_WIRE_UDP 1
#define VAY_WIRE_NONCE 0x40
#define VAY_WIRE_MORE 0x80
#define VAY_WIRE_TYPE_MASK 0x3f
#define VAY_UDP_HDR 12
#define VAY_UDP_FRAG_DATA 45
#define VAY_UDP_FRAG_MAX 32
#define VAY_UDP_DATA_MAX (VAY_UDP_FRAG_DATA * VAY_UDP_FRAG_MAX)
#define VAY_PACER_PPS 900
#define VAY_PACER_BURST 32
enum { VAY_F_OPEN=1, VAY_F_DATA=2, VAY_F_CLOSE=3, VAY_F_OPEN_OK=4, VAY_F_OPEN_FAIL=5, VAY_F_UDP=6 };
typedef struct { uint32_t hi; uint64_t bits; int init; } vay_replay;
int vay_replay_check(vay_replay *r, uint32_t counter);
typedef struct {
  int used; uint16_t flow, frag_id; uint8_t cnt; uint32_t got;
  uint8_t ip[4]; uint16_t port; uint16_t frag_len[VAY_UDP_FRAG_MAX];
  uint8_t buf[VAY_UDP_DATA_MAX]; uint64_t expires_ms;
} vay_frag;
/* Kembalikan panjang datagram utuh, 0 belum lengkap, -1 tidak valid. */
int vay_frag_feed(vay_frag *slots, int nslots, const uint8_t *plain, size_t plen,
                  uint64_t now_ms, uint16_t *flow_out, uint8_t ip_out[4],
                  uint16_t *port_out, uint8_t *out, size_t cap);
int vay_b32_encode(const uint8_t *in, size_t len, char *out, size_t cap);
int vay_b32_decode(const char *in, size_t len, uint8_t *out, size_t cap);
int vay_hex32(const char *hex, uint8_t out[32]);
uint64_t vay_now_ms(void);
void vay_random(void *buf, size_t len);
void vay_derive_session_key(const uint8_t psk[32], const uint8_t salt_c[8],
                            const uint8_t salt_s[8], int dir, uint8_t out[32]);
void vay_derive_udp_key(const uint8_t psk[32], const uint8_t salt_c[8],
                        const uint8_t salt_s[8], int dir, uint8_t out[32]);
int vay_record_seal(const uint8_t key[32], int dir, uint16_t client_id,
                    uint64_t counter, const uint8_t *plain, size_t plen,
                    uint8_t *out, size_t cap);
int vay_record_open(const uint8_t key[32], int dir, uint16_t client_id,
                    uint64_t counter, const uint8_t *record, size_t rlen,
                    uint8_t *plain, size_t cap);
/* Datagram UDP: client_id u16be | counter u32be | ciphertext | tag16. */
int vay_seal(const uint8_t key[32], int dir, uint16_t client_id, uint32_t counter,
             const uint8_t *plain, size_t plen, uint8_t *out, size_t cap);
int vay_open(const uint8_t key[32], int dir,
             const uint8_t *in, size_t len, uint16_t *client_id, uint32_t *counter_out,
             uint8_t *plain, size_t cap);
int vay_dns_query(uint16_t id, const char *qname, uint8_t *out, size_t cap);
int vay_dns_parse_question(const uint8_t *pkt, size_t len, char *qname, size_t cap,
                           uint16_t *qtype, size_t *qend);
int vay_dns_naptr_response(const uint8_t *query, size_t qlen, size_t qend,
                           const char *b32, uint8_t *out, size_t cap);
int vay_dns_parse_naptr(const uint8_t *pkt, size_t len, char *b32, size_t cap);
int vay_dns_query_edns(uint16_t id, const char *qname, int edns1232, uint8_t *out, size_t cap);
int vay_dns_query_has_edns(const uint8_t *pkt, size_t len, size_t qend);
int vay_dns_naptr_budget(size_t qend, int edns1232);
int vay_dns_naptr_response_b64(const uint8_t *query, size_t qlen, size_t qend, const uint8_t *wire, size_t wlen, uint8_t *out, size_t cap);
int vay_dns_aaaa_budget(size_t qend);
int vay_dns_aaaa_response(const uint8_t *query, size_t qlen, size_t qend,
                          const uint8_t *wire, size_t wlen, uint8_t *out, size_t cap);
int vay_dns_parse_down(const uint8_t *pkt, size_t len, uint8_t *wire, size_t cap);
int vay_qname_from_wire(const uint8_t *wire, size_t wlen, const char *domain,
                        char *out, size_t cap);
int vay_wire_from_qname(const char *qname, const char *domain,
                        uint8_t *out, size_t cap);


/* Downstream AAAA multi-record: 16 record x (12 header RR + 16 rdata)
 * muat paket DNS <=512 untuk poll; wire maks 239 = 3 + segmen KCP 212
 * (payload188) + segmen ACK KCP 24 yang dipak. Record pertama:
 * byte0 0x20+indeks (global unicast, anti-acak/dedup resolver),
 * byte1 panjang wire, 14 byte data; record lain 15 byte data.
 * NAPTR lama tetap diparse/dilayani wire<=155 (MTU152 payload128). */
#define VAY_EDNS_UDP_SIZE 1232
#define VAY_NAPTR_CHUNK_MAX 189
#define VAY_KCP_MTU_DOWN 212
#define VAY_KCP_MTU_DOWN_NAPTR 152
#define VAY_DOWN_WIRE_MAX 960
/* 128 by.U/8.8.8.8: EDNS 1232 multi-RR hilang, DATA macet. NAPTR ringan: satu RR, DNS <=512. */
#define VAY_NAPTR_RESP_MAX 512
#define VAY_DOWN_B32_MAX 248
#define VAY_AAAA_RECORD_MAX 16
#define VAY_KCP_WND 192




#endif
