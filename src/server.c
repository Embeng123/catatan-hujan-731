#define _POSIX_C_SOURCE 200809L
#include "vaydns.h"
#include "ikcp.h"
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/ioctl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>
#define MAX_SESSIONS 64
#define MAX_STREAMS 64
#define MAX_UDP_FLOWS 32
static volatile sig_atomic_t stop_flag = 0;
typedef struct session session;
typedef struct { int used; int fd; uint32_t id; int connecting; struct addrinfo *addrs, *next_addr; char target[300]; uint64_t connect_deadline, open_deadline; int open_ok_sent, sent_any, recv_any, retried, sent_overflow; uint8_t sent_buf[8192]; size_t sent_len; uint8_t out[65536]; size_t out_len, out_off; } stream;
typedef struct { int fd; uint16_t flow; uint8_t ip[4]; uint16_t port; uint64_t last_seen; } udpflow;
struct session {
  int used, handshake; uint16_t client_id; uint64_t tx_counter, rx_counter;
  uint8_t salt_c[8], salt_s[8], tx_key[32], rx_key[32]; ikcpcb *kcp;
  uint8_t tx_udp_key[32], rx_udp_key[32]; uint32_t tx_udp_counter; vay_replay rx_udp_replay;
  uint16_t tx_frag_id; vay_frag frags[16]; udpflow udpflows[MAX_UDP_FLOWS];
  uint64_t last_seen; stream streams[MAX_STREAMS];
  uint8_t kcp_in[65536]; size_t kcp_in_len;
  uint8_t downq[512][VAY_DOWN_WIRE_MAX]; int downq_len[512], downq_head, downq_tail;
};
typedef struct { char domain[256]; uint8_t key[32]; int dns_fd; session sessions[MAX_SESSIONS]; } server;
static server *G;
static void set_nonblock(int fd) { int f = fcntl(fd, F_GETFL, 0); fcntl(fd, F_SETFL, f | O_NONBLOCK); }
static int small_pending(int fd) { int n = 0; return ioctl(fd, FIONREAD, &n) == 0 && n > 0 && n <= 512; }
static int queue_down(session *s, const uint8_t *wire, int len) {
  int next = (s->downq_tail + 1) % 512;
  if (next == s->downq_head || len > VAY_DOWN_WIRE_MAX) return -1;
  memcpy(s->downq[s->downq_tail], wire, len); s->downq_len[s->downq_tail] = len; s->downq_tail = next; return 0;
}
static int downq_count(session *s){ return (s->downq_tail-s->downq_head+512)%512; }
static int downq_pop_at(session *s, int off, uint8_t *wire){
  int cnt=downq_count(s); if(off<0||off>=cnt) return -1;
  int idx=(s->downq_head+off)%512; int len=s->downq_len[idx];
  memcpy(wire,s->downq[idx],(size_t)len);
  for(int i=off;i+1<cnt;i++){
    int a=(s->downq_head+i)%512; int b=(s->downq_head+i+1)%512;
    memcpy(s->downq[a],s->downq[b],(size_t)s->downq_len[b]); s->downq_len[a]=s->downq_len[b];
  }
  s->downq_tail=(s->downq_tail+511)%512;
  return len;
}
/* Satu respons: segmen pertama yang muat budget (kepala bulk yang tidak
 * muat di respons query upstream dilewati segmen kecil/ACK di belakangnya),
 * lalu pak segmen KCP kecil berikutnya sampai budget penuh. */
static int build_down_wire(session *s, int budget, uint8_t *wire){
  int cnt=downq_count(s); if(cnt==0||budget<3) return 0;
  int pick=-1;
  for(int i=0;i<cnt&&i<64;i++){
    int idx=(s->downq_head+i)%512;
    if(s->downq_len[idx]<=budget){ pick=i; break; }
  }
  if(pick<0) return 0;
  int wlen=downq_pop_at(s,pick,wire);
  if(wlen<3) return 0;
  if((wire[2]&VAY_WIRE_TYPE_MASK)==VAY_WIRE_KCP){
    for(;;){
      cnt=downq_count(s); pick=-1;
      for(int i=0;i<cnt&&i<64;i++){
        int idx=(s->downq_head+i)%512; int l=s->downq_len[idx];
        if(l>=3&&(s->downq[idx][2]&VAY_WIRE_TYPE_MASK)==VAY_WIRE_KCP&&wlen+(l-3)<=budget){ pick=i; break; }
      }
      if(pick<0) break;
      uint8_t extra[VAY_DOWN_WIRE_MAX]; int elen=downq_pop_at(s,pick,extra);
      if(elen<3) break;
      memcpy(wire+wlen,extra+3,(size_t)(elen-3)); wlen+=elen-3;
    }
  }
  if(downq_count(s)>0) wire[2]|=VAY_WIRE_MORE;
  return wlen;
}
static int kcp_output(const char *buf, int len, ikcpcb *kcp, void *user) {
  (void)kcp; session *s = user;
  int occ = (s->downq_tail - s->downq_head + 512) % 512;
  if (len > VAY_KCP_MTU_DOWN || occ > 384) return 0;
  uint8_t wire[VAY_DOWN_WIRE_MAX]; wire[0] = s->client_id >> 8; wire[1] = s->client_id; wire[2] = VAY_WIRE_KCP;
  memcpy(wire + 3, buf, len); queue_down(s, wire, len + 3); return 0;
}
static void send_frame(session *s, uint32_t id, int type, const uint8_t *data, size_t len) { fprintf(stderr, "[frame] server kirim type=%d id=%u len=%zu hs=%d\n", type, id, len, s->handshake);
  if (!s->handshake) return;
  uint8_t f[VAY_FRAME_HDR + VAY_FRAME_DATA_MAX]; if (len > VAY_FRAME_DATA_MAX) len = VAY_FRAME_DATA_MAX;
  f[0] = id >> 24; f[1] = id >> 16; f[2] = id >> 8; f[3] = id; f[4] = type; f[5] = len >> 8; f[6] = len;
  if (len) memcpy(f + 7, data, len);
  uint8_t rec[2 + VAY_FRAME_HDR + VAY_FRAME_DATA_MAX + 16];
  int n = vay_record_seal(s->tx_key, 1, s->client_id, s->tx_counter++, f, 7 + len, rec, sizeof rec);
  if (n < 0) return;
  ikcp_send(s->kcp, (const char *)rec, n);
}
static stream *find_stream(session *s, uint32_t id) { for (int i = 0; i < MAX_STREAMS; i++) if (s->streams[i].used && s->streams[i].id == id) return &s->streams[i]; return NULL; }
static void close_stream(session *s, stream *st, int notify) { if (!st->used) return; if (notify) send_frame(s, st->id, VAY_F_CLOSE, NULL, 0); if (st->fd >= 0) close(st->fd); st->fd = -1; st->used = 0; if (st->addrs) { freeaddrinfo(st->addrs); st->addrs = st->next_addr = NULL; } st->out_len = st->out_off = 0; }
/* Target menutup koneksi idle sebelum data pertama (mis. ClientHello masih di tunnel DNS lambat, build 95): jangan kirim CLOSE, tahan stream dan sambung ulang saat DATA tiba. */ static void park_stream(stream *st) { if (st->fd >= 0) close(st->fd); st->fd = -1; st->connecting = 0; if (st->addrs) { freeaddrinfo(st->addrs); st->addrs = st->next_addr = NULL; } st->retried = 0; st->open_deadline = 0; fprintf(stderr, "[open] id=%u target=%s tutup sebelum data pertama; stream ditahan menunggu data\n", st->id, st->target); } static void queue_out(stream *st, const uint8_t *data, size_t len) {
  if (st->out_off) { memmove(st->out, st->out + st->out_off, st->out_len - st->out_off); st->out_len -= st->out_off; st->out_off = 0; }
  if (len > sizeof st->out - st->out_len) len = sizeof st->out - st->out_len;
  memcpy(st->out + st->out_len, data, len); st->out_len += len; fprintf(stderr, "[stream] queue id=%u len=%zu out=%zu", st->id, len, st->out_len); fputc(10, stderr);
}
/* OPEN mencoba semua alamat resolusi (IPv4 dulu): alamat pertama bisa menolak, menutup, atau menggantung walau alamat lain sehat; dulu itu langsung OPEN_FAIL atau OPEN_OK lalu CLOSE. */ static void addr_str(const struct addrinfo *ai, char *buf, size_t n) { const void *p = ai->ai_family == AF_INET6 ? (const void *)&((struct sockaddr_in6 *)ai->ai_addr)->sin6_addr : (const void *)&((struct sockaddr_in *)ai->ai_addr)->sin_addr; if (!inet_ntop(ai->ai_family, p, buf, n)) snprintf(buf, n, "?"); } static int try_next_addr(stream *st) { while (st->next_addr && vay_now_ms() < st->open_deadline) { struct addrinfo *ai = st->next_addr; st->next_addr = ai->ai_next; char ab[64]; addr_str(ai, ab, sizeof ab); int fd = socket(ai->ai_family, SOCK_STREAM, 0); if (fd < 0) continue; set_nonblock(fd); if (connect(fd, ai->ai_addr, ai->ai_addrlen) < 0 && errno != EINPROGRESS) { fprintf(stderr, "[open] id=%u target=%s addr=%s gagal=%s\n", st->id, st->target, ab, strerror(errno)); close(fd); continue; } fprintf(stderr, "[open] id=%u target=%s coba addr=%s fam=%d\n", st->id, st->target, ab, ai->ai_family); st->fd = fd; st->connecting = 1; uint64_t dl = vay_now_ms() + 3000; st->connect_deadline = dl < st->open_deadline ? dl : st->open_deadline; return 1; } return 0; } static int open_target(stream *st, const char *target) {
  char buf[300]; snprintf(buf, sizeof buf, "%s", target); char *colon = strrchr(buf, ':'); if (!colon) return -1; *colon = 0;
  struct addrinfo hints = {0}, *res = NULL; hints.ai_socktype = SOCK_STREAM;
  int gai = getaddrinfo(buf, colon + 1, &hints, &res); if (gai || !res) { fprintf(stderr, "[open] id=%u target=%s resolusi gagal=%s ", st->id, target, gai_strerror(gai)); fputc(10, stderr); if (res) freeaddrinfo(res); return -1; } struct addrinfo *v4 = NULL, **v4t = &v4, *rest = NULL, **restt = &rest; for (struct addrinfo *ai = res; ai; ) { struct addrinfo *nx = ai->ai_next; ai->ai_next = NULL; if (ai->ai_family == AF_INET) { *v4t = ai; v4t = &ai->ai_next; } else { *restt = ai; restt = &ai->ai_next; } ai = nx; } *v4t = rest; st->addrs = st->next_addr = v4 ? v4 : rest; snprintf(st->target, sizeof st->target, "%s", target); if (!st->open_deadline) st->open_deadline = vay_now_ms() + 10000; if (!try_next_addr(st)) { freeaddrinfo(st->addrs); st->addrs = st->next_addr = NULL; return -1; } return 0; } /* Putus sebelum balasan apa pun: coba alamat berikut / resolusi ulang sekali, putar ulang byte yang sudah terkirim (mis. ClientHello), jangan kirim CLOSE dulu. */ static int retry_open(session *s, stream *st, const char *why) { if (st->recv_any || st->sent_overflow) return 0; if (vay_now_ms() >= st->open_deadline) { if (st->open_ok_sent && !st->sent_any && st->out_len == st->out_off) { park_stream(st); return 1; } return 0; } size_t pending = st->out_len - st->out_off; if (st->sent_len + pending > sizeof st->out) return 0; fprintf(stderr, "[open] id=%u target=%s %s sebelum balasan, coba lagi ", st->id, st->target, why); fputc(10, stderr); if (st->fd >= 0) close(st->fd); st->fd = -1; st->connecting = 0; int ok = try_next_addr(st); if (!ok && !st->retried) { st->retried = 1; char tgt[300]; snprintf(tgt, sizeof tgt, "%s", st->target); if (st->addrs) freeaddrinfo(st->addrs); st->addrs = st->next_addr = NULL; ok = open_target(st, tgt) == 0; } if (!ok) { if (st->open_ok_sent && !st->sent_any && st->out_len == st->out_off) { park_stream(st); return 1; } send_frame(s, st->id, st->open_ok_sent ? VAY_F_CLOSE : VAY_F_OPEN_FAIL, NULL, 0); close_stream(s, st, 0); return 1; } if (st->sent_len) { memmove(st->out + st->sent_len, st->out + st->out_off, pending); memcpy(st->out, st->sent_buf, st->sent_len); st->out_len = st->sent_len + pending; st->out_off = 0; st->sent_len = 0; st->sent_any = 0; } return 1; }
  static void handle_frame(session *s, const uint8_t *f, size_t len) { if (len >= 7) fprintf(stderr, "[frame] server terima type=%d len=%zu\n", f[4], len);
  if (len < VAY_FRAME_HDR) return;
  uint32_t id = ((uint32_t)f[0] << 24) | ((uint32_t)f[1] << 16) | ((uint32_t)f[2] << 8) | f[3];
  int type = f[4]; size_t plen = ((size_t)f[5] << 8) | f[6]; if (plen > len - 7) return;
  if (type == VAY_F_OPEN) {
    if (find_stream(s, id)) return;
    char target[300]; if (plen >= sizeof target) { send_frame(s, id, VAY_F_OPEN_FAIL, NULL, 0); return; }
    memcpy(target, f + 7, plen); target[plen] = 0;
    stream *slot = NULL; for (int i = 0; i < MAX_STREAMS; i++) if (!s->streams[i].used) { slot = &s->streams[i]; break; }
    if (!slot) { send_frame(s, id, VAY_F_OPEN_FAIL, NULL, 0); return; }
    memset(slot, 0, sizeof *slot); slot->used = 1; slot->fd = -1; slot->id = id;
    if (open_target(slot, target) < 0) { close_stream(s, slot, 0); send_frame(s, id, VAY_F_OPEN_FAIL, NULL, 0); return; }
    /* connecting/deadline diisi try_next_addr */
  } else if (type == VAY_F_DATA) { stream *st = find_stream(s, id); if (st && st->fd < 0) { char tgt[300]; snprintf(tgt, sizeof tgt, "%s", st->target); if (open_target(st, tgt) < 0) { send_frame(s, id, VAY_F_CLOSE, NULL, 0); close_stream(s, st, 0); st = NULL; } } if (st) queue_out(st, f + 7, plen); }
  else if (type == VAY_F_CLOSE) { stream *st = find_stream(s, id); if (st) close_stream(s, st, 0); }
}
static void drain_kcp(session *s) {
  for (;;) {
    int n = ikcp_recv(s->kcp, (char *)s->kcp_in + s->kcp_in_len, (int)(sizeof s->kcp_in - s->kcp_in_len));
    if (n <= 0) break; s->kcp_in_len += n;
  }
  size_t off = 0;
  for (;;) {
    if (!s->handshake) {
      if (s->kcp_in_len - off < VAY_HELLO_LEN) break;
      uint8_t *h = s->kcp_in + off;
      if (h[0] != 'V' || h[1] != '1' || (((uint16_t)h[10] << 8) | h[11]) != s->client_id) { fprintf(stderr, "[vaydns] handshake ditolak client_id=%u\n", s->client_id); off = s->kcp_in_len; break; }
      memcpy(s->salt_c, h + 2, 8); vay_random(s->salt_s, 8);
      vay_derive_session_key(G->key, s->salt_c, s->salt_s, 0, s->rx_key);
      vay_derive_session_key(G->key, s->salt_c, s->salt_s, 1, s->tx_key);
      vay_derive_udp_key(G->key, s->salt_c, s->salt_s, 0, s->rx_udp_key);
      vay_derive_udp_key(G->key, s->salt_c, s->salt_s, 1, s->tx_udp_key);
      s->handshake = 1; s->tx_counter = 0; s->rx_counter = 0; s->tx_udp_counter = 0; memset(&s->rx_udp_replay, 0, sizeof s->rx_udp_replay); off += VAY_HELLO_LEN;
      uint8_t hello[VAY_HELLO_LEN]; hello[0] = 'V'; hello[1] = '1'; memcpy(hello + 2, s->salt_s, 8); hello[10] = s->client_id >> 8; hello[11] = s->client_id;
      ikcp_send(s->kcp, (const char *)hello, sizeof hello);
      fprintf(stderr, "[vaydns] handshake salt sesi selesai client_id=%u\n", s->client_id); continue;
    }
    if (s->kcp_in_len - off < 2) break;
    size_t rlen = ((size_t)s->kcp_in[off] << 8) | s->kcp_in[off + 1];
    if (rlen < 16 || rlen > VAY_FRAME_HDR + VAY_FRAME_DATA_MAX + 16) { off = s->kcp_in_len; break; }
    if (s->kcp_in_len - off < 2 + rlen) break;
    uint8_t plain[VAY_FRAME_HDR + VAY_FRAME_DATA_MAX];
    int plen = vay_record_open(s->rx_key, 0, s->client_id, s->rx_counter, s->kcp_in + off + 2, rlen, plain, sizeof plain);
    if (plen < 0) { fprintf(stderr, "[vaydns] record tolak client_id=%u\n", s->client_id); off = s->kcp_in_len; break; }
    s->rx_counter++; handle_frame(s, plain, plen); off += 2 + rlen;
  }
  if (off) { memmove(s->kcp_in, s->kcp_in + off, s->kcp_in_len - off); s->kcp_in_len -= off; }
}
static session *session_for(uint16_t cid, uint64_t now, uint16_t qtype) {
  session *free_slot = NULL;
  for (int i = 0; i < MAX_SESSIONS; i++) {
    session *s = &G->sessions[i];
    if (s->used && s->client_id == cid) { s->last_seen = now; return s; }
    if (!s->used && !free_slot) free_slot = s;
  }
  if (!free_slot) return NULL;
  session *s = free_slot; memset(s, 0, sizeof *s);
  s->used = 1; s->client_id = cid; s->last_seen = now;
  for (int i = 0; i < MAX_STREAMS; i++) s->streams[i].fd = -1;
  for (int i = 0; i < MAX_UDP_FLOWS; i++) s->udpflows[i].fd = -1;
  s->kcp = ikcp_create(cid, s); ikcp_setoutput(s->kcp, kcp_output);
  ikcp_setmtu(s->kcp, qtype==VAY_QTYPE_AAAA?VAY_KCP_MTU_DOWN:VAY_KCP_MTU_DOWN_NAPTR); ikcp_nodelay(s->kcp, 1, 10, 2, 1); ikcp_wndsize(s->kcp, VAY_KCP_WND, VAY_KCP_WND);
  s->kcp->rx_minrto = 200;
  return s;
}
static void send_udp_down(session *s, uint16_t flow, const uint8_t ip[4], uint16_t port, const uint8_t *data, size_t len) {
  if (!s->handshake || len > VAY_UDP_DATA_MAX) return;
  int cnt = len ? (int)((len + VAY_UDP_FRAG_DATA - 1) / VAY_UDP_FRAG_DATA) : 1;
  uint16_t fid = s->tx_frag_id++;
  for (int i = 0; i < cnt; i++) {
    size_t off = (size_t)i * VAY_UDP_FRAG_DATA, chunk = len > off ? len - off : 0;
    if (chunk > VAY_UDP_FRAG_DATA) chunk = VAY_UDP_FRAG_DATA;
    uint8_t plain[VAY_UDP_HDR + VAY_UDP_FRAG_DATA];
    plain[0] = flow >> 8; plain[1] = flow; plain[2] = fid >> 8; plain[3] = fid; plain[4] = i; plain[5] = cnt;
    memcpy(plain + 6, ip, 4); plain[10] = port >> 8; plain[11] = port;
    if (chunk) memcpy(plain + VAY_UDP_HDR, data + off, chunk);
    uint8_t wire[VAY_DOWN_WIRE_MAX]; wire[0] = s->client_id >> 8; wire[1] = s->client_id; wire[2] = VAY_WIRE_UDP;
    int n = vay_seal(s->tx_udp_key, 1, s->client_id, s->tx_udp_counter++, plain, VAY_UDP_HDR + chunk, wire + 3, sizeof wire - 3);
    if (n < 0 || queue_down(s, wire, n + 3) < 0) return;
  }
}
static void on_udp_wire(session *s, const uint8_t *wire, size_t wlen, uint64_t now) {
  if (!s->handshake || wlen < 3) return;
  uint8_t plain[VAY_UDP_HDR + VAY_UDP_FRAG_DATA]; uint32_t counter = 0;
  uint16_t ocid = 0; int plen = vay_open(s->rx_udp_key, 0, wire + 3, wlen - 3, &ocid, &counter, plain, sizeof plain);
  if (plen < 0 || ocid != s->client_id || vay_replay_check(&s->rx_udp_replay, counter) < 0) return;
  uint8_t data[VAY_UDP_DATA_MAX], ip[4]; uint16_t flow = 0, port = 0;
  int dlen = vay_frag_feed(s->frags, 16, plain, plen, now, &flow, ip, &port, data, sizeof data);
  if (dlen < 0) return;
  if (dlen == 0 && plen > VAY_UDP_HDR) return;
  udpflow *uf = NULL, *free_slot = NULL;
  for (int i = 0; i < MAX_UDP_FLOWS; i++) {
    if (s->udpflows[i].fd >= 0 && s->udpflows[i].flow == flow) uf = &s->udpflows[i];
    if (s->udpflows[i].fd < 0 && !free_slot) free_slot = &s->udpflows[i];
  }
  if (uf && (memcmp(uf->ip, ip, 4) || uf->port != port)) { close(uf->fd); uf->fd = -1; free_slot = uf; uf = NULL; }
  if (!uf) {
    if (!free_slot) return;
    int fd = socket(AF_INET, SOCK_DGRAM, 0); if (fd < 0) return;
    struct sockaddr_in dst = {0}; dst.sin_family = AF_INET; memcpy(&dst.sin_addr, ip, 4); dst.sin_port = htons(port);
    if (connect(fd, (struct sockaddr *)&dst, sizeof dst) < 0) { close(fd); return; }
    set_nonblock(fd); uf = free_slot; uf->fd = fd; uf->flow = flow; memcpy(uf->ip, ip, 4); uf->port = port;
  }
  uf->last_seen = now;
  if (dlen > 0) send(uf->fd, data, dlen, 0);
}
static void on_query_one(void) {
  uint8_t pkt[2048]; struct sockaddr_storage from; socklen_t flen = sizeof from;
  ssize_t n = recvfrom(G->dns_fd, pkt, sizeof pkt, 0, (struct sockaddr *)&from, &flen);
  if (n <= 0) return;
  char qname[1024]; uint16_t qtype = 0; size_t qend = 0;
  if (vay_dns_parse_question(pkt, n, qname, sizeof qname, &qtype, &qend) < 0) return;
  if (qtype != VAY_QTYPE_AAAA && qtype != VAY_QTYPE_NAPTR) return;
  uint8_t wire[VAY_QUERY_WIRE_MAX]; int wlen = vay_wire_from_qname(qname, G->domain, wire, sizeof wire);
  if (wlen < 2) return;
  /* Buang nonce seq32 client (qname unik anti-cache resolver). */
  if (wlen >= 7 && (wire[2] & VAY_WIRE_NONCE)) { wlen -= 4; wire[2] &= ~VAY_WIRE_NONCE; }
  uint16_t cid = ((uint16_t)wire[0] << 8) | wire[1];
  uint64_t now = vay_now_ms();
  session *s = session_for(cid, now, qtype); if (!s) return;
  int type = wlen >= 3 ? (wire[2] & VAY_WIRE_TYPE_MASK) : VAY_WIRE_KCP;
  if (type == VAY_WIRE_KCP && wlen > 3) { ikcp_input(s->kcp, (const char *)wire + 3, wlen - 3); drain_kcp(s); static uint64_t last_stat; if (now - last_stat > 5000) { last_stat = now; fprintf(stderr, "[stat] server downq=%d waitsnd=%d hs=%d", (s->downq_tail - s->downq_head + 512) % 512, ikcp_waitsnd(s->kcp), s->handshake); fputc(10, stderr); } }
  else if (type == VAY_WIRE_UDP) on_udp_wire(s, wire, wlen, now);
  ikcp_update(s->kcp, (IUINT32)now); for (int j = 0; j < MAX_STREAMS; j++) { stream *st = &s->streams[j]; if (st->fd >= 0 && st->connecting && now > st->connect_deadline) { st->connecting = 0; if (!retry_open(s, st, "connect timeout")) { send_frame(s, st->id, VAY_F_OPEN_FAIL, NULL, 0); close_stream(s, st, 0); } } }
  ikcp_flush(s->kcp); uint8_t down[VAY_DOWN_WIRE_MAX]; int dlen; static uint64_t last_stat2; if (now - last_stat2 > 5000) { last_stat2 = now; fprintf(stderr, "[stat] serverpoll wlen=%d downq=%d waitsnd=%d kcpin=%zu txctr=%llu cid=%u hs=%d", wlen, (s->downq_tail - s->downq_head + 512) % 512, ikcp_waitsnd(s->kcp), s->kcp_in_len, (unsigned long long)s->tx_counter, s->client_id, s->handshake); fputc(10, stderr); }
  int edns = qtype == VAY_QTYPE_NAPTR && vay_dns_query_has_edns(pkt, (size_t)n, qend); int budget = qtype == VAY_QTYPE_AAAA ? vay_dns_aaaa_budget(qend) : vay_dns_naptr_budget(qend, edns);
  dlen = build_down_wire(s, budget, down);
  if (dlen == 0) { down[0] = cid >> 8; down[1] = cid; down[2] = VAY_WIRE_KCP; dlen = 3; }
  if (downq_count(s) > 0 || ikcp_waitsnd(s->kcp) > 0) down[2] |= VAY_WIRE_MORE;
  uint8_t resp[2048]; int rlen;
  if (qtype == VAY_QTYPE_AAAA) rlen = vay_dns_aaaa_response(pkt, (size_t)n, qend, down, (size_t)dlen, resp, sizeof resp);
  else if (edns) rlen = vay_dns_naptr_response_b64(pkt, (size_t)n, qend, down, (size_t)dlen, resp, sizeof resp); else { char b32[VAY_DOWN_B32_MAX + 1]; if (vay_b32_encode(down, (size_t)dlen, b32, sizeof b32) < 0) return; rlen = vay_dns_naptr_response(pkt, (size_t)n, qend, b32, resp, sizeof resp); }
  if (rlen > 0) sendto(G->dns_fd, resp, rlen, 0, (struct sockaddr *)&from, flen);
}
static void on_query(void) { for (int i = 0; i < 96; i++) on_query_one(); }
static void on_signal(int sig) { (void)sig; stop_flag = 1; }
int main(int argc, char **argv) {
  const char *domain = NULL, *psk_hex = NULL, *bind_addr = "0.0.0.0"; int port = 5353;
  for (int i = 1; i + 1 < argc; i += 2) {
    if (!strcmp(argv[i], "--domain")) domain = argv[i + 1];
    else if (!strcmp(argv[i], "--psk")) psk_hex = argv[i + 1];
    else if (!strcmp(argv[i], "--port")) port = atoi(argv[i + 1]);
    else if (!strcmp(argv[i], "--bind")) bind_addr = argv[i + 1];
    else { fprintf(stderr, "argumen tidak dikenal: %s\n", argv[i]); return 2; }
  }
  if (!domain || !psk_hex) { fprintf(stderr, "pakai: %s --domain tun.contoh.id --psk <64hex> [--port 5353] [--bind 0.0.0.0]\n", argv[0]); return 2; }
  static server srv; G = &srv; memset(&srv, 0, sizeof srv);
  snprintf(srv.domain, sizeof srv.domain, "%s", domain);
  if (vay_hex32(psk_hex, srv.key) < 0) { fprintf(stderr, "psk harus 64 hex\n"); return 2; }
  srv.dns_fd = socket(AF_INET, SOCK_DGRAM, 0);
  struct sockaddr_in addr = {0}; addr.sin_family = AF_INET; addr.sin_port = htons(port);
  if (inet_pton(AF_INET, bind_addr, &addr.sin_addr) != 1) { fprintf(stderr, "bind tidak valid\n"); return 2; }
  int one = 1; setsockopt(srv.dns_fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
  if (bind(srv.dns_fd, (struct sockaddr *)&addr, sizeof addr) < 0) { perror("bind"); return 1; }
  set_nonblock(srv.dns_fd);
  signal(SIGINT, on_signal); signal(SIGTERM, on_signal); signal(SIGPIPE, SIG_IGN);
  fprintf(stderr, "[vaydns] server domain=%s port=%d qtype=NAPTR-edns1232/legacy/AAAA-lama mtu=%d udp=murni\n", domain, port, VAY_KCP_MTU_DOWN);
  while (!stop_flag) {
    struct pollfd pf[1 + MAX_SESSIONS * (MAX_STREAMS + MAX_UDP_FLOWS)];
    int si[1 + MAX_SESSIONS * (MAX_STREAMS + MAX_UDP_FLOWS)], ti[1 + MAX_SESSIONS * (MAX_STREAMS + MAX_UDP_FLOWS)], np = 0;
    pf[np] = (struct pollfd){srv.dns_fd, POLLIN, 0}; si[np] = -1; ti[np] = -1; np++;
    for (int i = 0; i < MAX_SESSIONS; i++) {
      session *s = &srv.sessions[i]; if (!s->used) continue;
      for (int j = 0; j < MAX_STREAMS; j++) {
        stream *st = &s->streams[j]; if (st->fd < 0) continue;
        short ev = 0;
        if (st->connecting) ev |= POLLOUT;
        else { if ((ikcp_waitsnd(s->kcp) <= 96 || small_pending(st->fd))) ev |= POLLIN; if (st->out_len > st->out_off) ev |= POLLOUT; }
        pf[np] = (struct pollfd){st->fd, ev, 0}; si[np] = i; ti[np] = j; np++;
      }
      for (int j = 0; j < MAX_UDP_FLOWS; j++) {
        udpflow *uf = &s->udpflows[j]; if (uf->fd < 0) continue;
        pf[np] = (struct pollfd){uf->fd, POLLIN, 0}; si[np] = i; ti[np] = MAX_STREAMS + j; np++;
      }
    }
    int r = poll(pf, np, 5); uint64_t now = vay_now_ms();
    if (r > 0) for (int k = 0; k < np; k++) {
      if (!pf[k].revents) continue;
      if (si[k] < 0) { on_query(); continue; }
      session *s = &srv.sessions[si[k]];
      if (ti[k] >= MAX_STREAMS) {
        udpflow *uf = &s->udpflows[ti[k] - MAX_STREAMS];
        if (uf->fd != pf[k].fd) continue;
        uint8_t buf[VAY_UDP_DATA_MAX]; ssize_t n = recv(uf->fd, buf, sizeof buf, 0);
        if (n > 0) { uf->last_seen = now; send_udp_down(s, uf->flow, uf->ip, uf->port, buf, n); }
        continue;
      }
      stream *st = &s->streams[ti[k]]; if (st->fd != pf[k].fd) continue;
      if (st->connecting && (pf[k].revents & (POLLOUT | POLLERR | POLLHUP))) {
        int err = 0; socklen_t elen = sizeof err; getsockopt(st->fd, SOL_SOCKET, SO_ERROR, &err, &elen);
        st->connecting = 0;
        if (err) { if (retry_open(s, st, strerror(err))) continue; send_frame(s, st->id, VAY_F_OPEN_FAIL, NULL, 0); close_stream(s, st, 0); continue; } if (pf[k].revents & (POLLERR | POLLHUP)) { if (retry_open(s, st, "peer menutup saat connect")) continue; send_frame(s, st->id, VAY_F_OPEN_FAIL, NULL, 0); close_stream(s, st, 0); continue; }
        fprintf(stderr, "[open] id=%u target=%s tersambung ", st->id, st->target); fputc(10, stderr); if (!st->open_ok_sent) { st->open_ok_sent = 1; send_frame(s, st->id, VAY_F_OPEN_OK, NULL, 0); }
      }
      if (pf[k].revents & POLLIN) {
        uint8_t buf[1024]; ssize_t n = recv(st->fd, buf, sizeof buf, 0);
        if (n > 0) { st->recv_any = 1; send_frame(s, st->id, VAY_F_DATA, buf, n); }
        else if (n == 0 || (errno != EAGAIN && errno != EWOULDBLOCK)) { if (!retry_open(s, st, n == 0 ? "peer menutup" : strerror(errno))) close_stream(s, st, 1); }
      }
      if (st->fd >= 0 && (pf[k].revents & POLLOUT) && st->out_len > st->out_off) {
        ssize_t n = send(st->fd, st->out + st->out_off, st->out_len - st->out_off, 0);
        if (n > 0) { st->sent_any = 1; if (!st->recv_any && !st->sent_overflow) { if (st->sent_len + (size_t)n <= sizeof st->sent_buf) { memcpy(st->sent_buf + st->sent_len, st->out + st->out_off, n); st->sent_len += n; } else st->sent_overflow = 1; } st->out_off += n; if (st->out_off == st->out_len) st->out_off = st->out_len = 0; }
        else if (n < 0 && errno != EAGAIN && errno != EWOULDBLOCK) { if (!retry_open(s, st, strerror(errno))) close_stream(s, st, 1); }
      }
      if (st->fd >= 0 && (pf[k].revents & (POLLERR | POLLHUP)) && !st->connecting) { if (!retry_open(s, st, "peer menutup")) close_stream(s, st, 1); }
    }
    for (int i = 0; i < MAX_SESSIONS; i++) {
      session *s = &srv.sessions[i]; if (!s->used) continue;
      ikcp_update(s->kcp, (IUINT32)now); for (int j = 0; j < MAX_STREAMS; j++) { stream *st = &s->streams[j]; if (st->fd >= 0 && st->connecting && now > st->connect_deadline) { st->connecting = 0; if (!retry_open(s, st, "connect timeout")) { send_frame(s, st->id, VAY_F_OPEN_FAIL, NULL, 0); close_stream(s, st, 0); } } }
      for (int j = 0; j < MAX_UDP_FLOWS; j++) {
        udpflow *uf = &s->udpflows[j];
        if (uf->fd >= 0 && now > uf->last_seen && now - uf->last_seen > 120000) { close(uf->fd); uf->fd = -1; }
      }
      if (now > s->last_seen && now - s->last_seen > 180000) {
        for (int j = 0; j < MAX_STREAMS; j++) { if (s->streams[j].fd >= 0) close(s->streams[j].fd); if (s->streams[j].addrs) { freeaddrinfo(s->streams[j].addrs); s->streams[j].addrs = s->streams[j].next_addr = NULL; } }
        for (int j = 0; j < MAX_UDP_FLOWS; j++) if (s->udpflows[j].fd >= 0) close(s->udpflows[j].fd);
        ikcp_release(s->kcp); fprintf(stderr, "[sesi] kedaluwarsa cid=%u hs=%d now=%llu last=%llu", s->client_id, s->handshake, (unsigned long long)now, (unsigned long long)s->last_seen); fputc(10, stderr); s->used = 0;
      }
    }
  }
  return 0;
}
