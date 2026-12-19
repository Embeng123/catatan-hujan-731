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
#define MAX_STREAMS 64
#define MAX_INFLIGHT 32
static uint64_t stat_sent, stat_resp, stat_fail;
#define MAX_UDP_FLOWS 64
volatile sig_atomic_t vay_stop = 0; static int vay_running = 0;
typedef struct { int fd; uint32_t id; int state; uint8_t in[8192]; size_t in_len; uint8_t out[131072]; size_t out_len, out_off; } stream;
typedef struct { int used; uint16_t flow; uint8_t hdr[12]; struct sockaddr_in local; uint64_t last_seen; } udpflow;
typedef struct {
  char domain[256]; struct sockaddr_in resolver;
  uint8_t key[32], tx_key[32], rx_key[32], salt_c[8], salt_s[8];
  uint8_t tx_udp_key[32], rx_udp_key[32]; uint32_t tx_udp_counter; vay_replay rx_udp_replay;
  uint16_t client_id, next_flow, tx_frag_id; uint64_t tx_counter, rx_counter; int handshake;
  ikcpcb *kcp; int dns_fd, listen_fd, udp_fd; stream streams[MAX_STREAMS]; uint32_t next_id;
  udpflow udpflows[MAX_UDP_FLOWS]; vay_frag frags[16];
  uint8_t kcp_in[65536]; size_t kcp_in_len;
  uint8_t pending[262144]; size_t pending_len;
  uint8_t upq[512][VAY_WIRE_MAX]; int upq_len[512], upq_head, upq_tail;
  int inflight; uint16_t query_id; uint32_t query_seq; uint64_t last_poll, last_send, last_down; int down_more; int edns_off; int bad_down;
  int64_t pacer_milli; uint64_t pacer_last;
} client;
static client *G;
static void set_nonblock(int fd) { int f = fcntl(fd, F_GETFL, 0); fcntl(fd, F_SETFL, f | O_NONBLOCK); }
static int small_pending(int fd) { int n = 0; return ioctl(fd, FIONREAD, &n) == 0 && n > 0 && n <= 512; }
static int queue_up(client *c, const uint8_t *wire, int len, int is_kcp) {
  int occ = (c->upq_tail - c->upq_head + 512) % 512;
  if (len > VAY_WIRE_MAX || occ >= 511) return -1;
  if (is_kcp && occ > 384) return -1;
  memcpy(c->upq[c->upq_tail], wire, len); c->upq_len[c->upq_tail] = len;
  c->upq_tail = (c->upq_tail + 1) % 512; return 0;
}
static int kcp_output(const char *buf, int len, ikcpcb *kcp, void *user) {
  (void)kcp; client *c = user; if (len > VAY_KCP_MTU) return 0;
  uint8_t wire[VAY_WIRE_MAX]; wire[0] = c->client_id >> 8; wire[1] = c->client_id; wire[2] = VAY_WIRE_KCP;
  memcpy(wire + 3, buf, len); queue_up(c, wire, len + 3, 1); return 0;
}
static int pacer_take(client *c, uint64_t now) {
  if (!c->pacer_last) { c->pacer_last = now; c->pacer_milli = VAY_PACER_BURST * 1000; }
  uint64_t elapsed = now > c->pacer_last ? now - c->pacer_last : 0;
  c->pacer_last = now;
  c->pacer_milli += (int64_t)elapsed * VAY_PACER_PPS;
  if (c->pacer_milli > VAY_PACER_BURST * 1000) c->pacer_milli = VAY_PACER_BURST * 1000;
  if (c->pacer_milli < 1000) return 0;
  c->pacer_milli -= 1000; return 1;
}
static void send_record(client *c, const uint8_t *frame, size_t len) {
  uint8_t rec[2 + VAY_FRAME_HDR + VAY_FRAME_DATA_MAX + 16];
  int n = vay_record_seal(c->tx_key, 0, c->client_id, c->tx_counter++, frame, len, rec, sizeof rec);
  if (n < 0) return; ikcp_send(c->kcp, (const char *)rec, n);
}
static void send_frame(client *c, uint32_t id, int type, const uint8_t *data, size_t len) { fprintf(stderr, "[frame] client kirim type=%d id=%u len=%zu hs=%d\n", type, id, len, c->handshake);
  uint8_t f[VAY_FRAME_HDR + VAY_FRAME_DATA_MAX]; if (len > VAY_FRAME_DATA_MAX) len = VAY_FRAME_DATA_MAX;
  f[0] = id >> 24; f[1] = id >> 16; f[2] = id >> 8; f[3] = id; f[4] = type; f[5] = len >> 8; f[6] = len;
  if (len) memcpy(f + 7, data, len);
  if (!c->handshake) { if (c->pending_len + 7 + len <= sizeof c->pending) { memcpy(c->pending + c->pending_len, f, 7 + len); c->pending_len += 7 + len; } return; }
  send_record(c, f, 7 + len);
}
static void flush_pending(client *c) {
  size_t off = 0;
  while (c->pending_len - off >= 7) { size_t len = ((size_t)c->pending[off + 5] << 8) | c->pending[off + 6]; if (c->pending_len - off < 7 + len) break; send_record(c, c->pending + off, 7 + len); off += 7 + len; }
  c->pending_len = 0;
}
static stream *find_stream(client *c, uint32_t id) { for (int i = 0; i < MAX_STREAMS; i++) if (c->streams[i].fd >= 0 && c->streams[i].id == id) return &c->streams[i]; return NULL; }
static void close_stream(client *c, stream *s, int notify) { if (s->fd < 0) return; if (notify) send_frame(c, s->id, VAY_F_CLOSE, NULL, 0); close(s->fd); s->fd = -1; s->out_len = s->out_off = 0; }
static void queue_out(stream *s, const uint8_t *data, size_t len) {
  if (s->out_off) { memmove(s->out, s->out + s->out_off, s->out_len - s->out_off); s->out_len -= s->out_off; s->out_off = 0; }
  if (len > sizeof s->out - s->out_len) len = sizeof s->out - s->out_len;
  memcpy(s->out + s->out_len, data, len); s->out_len += len;
}
static void handle_frame(client *c, const uint8_t *f, size_t len) { if (len >= 7) fprintf(stderr, "[frame] client terima type=%d len=%zu\n", f[4], len);
  if (len < VAY_FRAME_HDR) return;
  uint32_t id = ((uint32_t)f[0] << 24) | ((uint32_t)f[1] << 16) | ((uint32_t)f[2] << 8) | f[3];
  int type = f[4]; size_t plen = ((size_t)f[5] << 8) | f[6]; if (plen > len - 7) return;
  stream *s = find_stream(c, id); if (!s) return;
  if (type == VAY_F_OPEN_OK && s->state == 3) { s->state = 4; uint8_t r[10] = {5,0,0,1,127,0,0,1,0,0}; queue_out(s, r, 10); }
  else if (type == VAY_F_OPEN_FAIL && s->state == 3) { uint8_t r[10] = {5,5,0,1,0,0,0,0,0,0}; queue_out(s, r, 10); s->state = 5; }
  else if (type == VAY_F_DATA) queue_out(s, f + 7, plen);
  else if (type == VAY_F_CLOSE) { if (s->out_len > s->out_off) s->state = 5; else close_stream(c, s, 0); }
}
static void drain_kcp(client *c) {
  for (;;) { int n = ikcp_recv(c->kcp, (char *)c->kcp_in + c->kcp_in_len, (int)(sizeof c->kcp_in - c->kcp_in_len)); if (n <= 0) break; c->kcp_in_len += n; }
  size_t off = 0;
  for (;;) {
    if (!c->handshake) {
      if (c->kcp_in_len - off < VAY_HELLO_LEN) break;
      uint8_t *h = c->kcp_in + off;
      if (h[0] != 'V' || h[1] != '1' || (((uint16_t)h[10] << 8) | h[11]) != c->client_id) { off = c->kcp_in_len; break; }
      memcpy(c->salt_s, h + 2, 8);
      vay_derive_session_key(c->key, c->salt_c, c->salt_s, 0, c->tx_key);
      vay_derive_session_key(c->key, c->salt_c, c->salt_s, 1, c->rx_key);
      vay_derive_udp_key(c->key, c->salt_c, c->salt_s, 0, c->tx_udp_key);
      vay_derive_udp_key(c->key, c->salt_c, c->salt_s, 1, c->rx_udp_key);
      c->handshake = 1; c->tx_counter = 0; c->rx_counter = 0; c->tx_udp_counter = 0; memset(&c->rx_udp_replay, 0, sizeof c->rx_udp_replay); off += VAY_HELLO_LEN;
      fprintf(stderr, "[vaydns] handshake salt sesi selesai client_id=%u\n", c->client_id);
      flush_pending(c); continue;
    }
    if (c->kcp_in_len - off < 2) break;
    size_t rlen = ((size_t)c->kcp_in[off] << 8) | c->kcp_in[off + 1];
    if (rlen < 16 || rlen > VAY_FRAME_HDR + VAY_FRAME_DATA_MAX + 16) { off = c->kcp_in_len; break; }
    if (c->kcp_in_len - off < 2 + rlen) break;
    uint8_t plain[VAY_FRAME_HDR + VAY_FRAME_DATA_MAX];
    int plen = vay_record_open(c->rx_key, 1, c->client_id, c->rx_counter, c->kcp_in + off + 2, rlen, plain, sizeof plain);
    if (plen < 0) { fprintf(stderr, "[vaydns] record tolak client_id=%u\n", c->client_id); off = c->kcp_in_len; break; }
    c->rx_counter++; handle_frame(c, plain, plen); off += 2 + rlen;
  }
  if (off) { memmove(c->kcp_in, c->kcp_in + off, c->kcp_in_len - off); c->kcp_in_len -= off; }
}
static void on_udp_down(client *c, const uint8_t *wire, size_t wlen, uint64_t now) {
  if (!c->handshake || wlen < 3) return;
  uint8_t plain[VAY_UDP_HDR + VAY_UDP_FRAG_DATA]; uint32_t counter = 0;
  uint16_t ocid = 0; int plen = vay_open(c->rx_udp_key, 1, wire + 3, wlen - 3, &ocid, &counter, plain, sizeof plain);
  if (plen < 0 || ocid != c->client_id || vay_replay_check(&c->rx_udp_replay, counter) < 0) return;
  uint8_t data[VAY_UDP_DATA_MAX], ip[4]; uint16_t flow = 0, port = 0;
  int dlen = vay_frag_feed(c->frags, 16, plain, plen, now, &flow, ip, &port, data, sizeof data);
  if (dlen < 0 || (dlen == 0 && plen > VAY_UDP_HDR)) return;
  for (int i = 0; i < MAX_UDP_FLOWS; i++) {
    udpflow *uf = &c->udpflows[i];
    if (!uf->used || uf->flow != flow) continue;
    uf->last_seen = now;
    uint8_t out[12 + VAY_UDP_DATA_MAX];
    memcpy(out, ip, 4); out[4] = port >> 8; out[5] = port; memcpy(out + 6, uf->hdr, 6);
    if (dlen) memcpy(out + 12, data, dlen);
    sendto(c->udp_fd, out, 12 + dlen, 0, (struct sockaddr *)&uf->local, sizeof uf->local);
    return;
  }
}
static void on_dns_one(client *c, uint64_t now) {
  uint8_t pkt[2048]; ssize_t n = recv(c->dns_fd, pkt, sizeof pkt, 0); if (n <= 0) return;
  uint8_t wire[VAY_DOWN_WIRE_MAX]; int wlen = vay_dns_parse_down(pkt, (size_t)n, wire, sizeof wire);
  if (n >= 3 && (pkt[2] & 2) && !c->edns_off) { c->edns_off = 1; fputs("edns1232 TC, fallback NAPTR legacy\n", stderr); } if (wlen < 3) { if (!c->edns_off && ++c->bad_down >= 8) { c->edns_off = 1; fputs("downstream rusak berulang, fallback NAPTR legacy\n", stderr); } } else c->bad_down = 0; if (wlen < 0) { stat_fail++; if (c->inflight > 0) c->inflight--; return; } stat_resp++;
  if (wlen < 2) return;
  uint16_t cid = ((uint16_t)wire[0] << 8) | wire[1]; if (cid != c->client_id) { if (c->inflight > 0) c->inflight--; return; }
  if (c->inflight > 0) c->inflight--;
  if (wlen >= 3) { c->down_more = (wire[2] & VAY_WIRE_MORE) != 0; if (wlen > 3) c->last_down = now; } int type = wlen >= 3 ? (wire[2] & VAY_WIRE_TYPE_MASK) : VAY_WIRE_KCP;
  if (type == VAY_WIRE_KCP && wlen > 3) { ikcp_input(c->kcp, (const char *)wire + 3, wlen - 3); drain_kcp(c); ikcp_flush(c->kcp); }
  else if (type == VAY_WIRE_UDP) on_udp_down(c, wire, wlen, now);
}
static void on_dns(client *c, uint64_t now) { for (int i = 0; i < 96; i++) on_dns_one(c, now); }
static void on_udp_relay(client *c, uint64_t now) {
  for (int iter = 0; iter < 64; iter++) {
    uint8_t pkt[12 + VAY_UDP_DATA_MAX]; struct sockaddr_in from; socklen_t flen = sizeof from;
    ssize_t n = recvfrom(c->udp_fd, pkt, sizeof pkt, 0, (struct sockaddr *)&from, &flen);
    if (n < 12) return;
    if (!c->handshake) continue;
    size_t dlen = n - 12;
    udpflow *uf = NULL, *free_slot = NULL;
    for (int i = 0; i < MAX_UDP_FLOWS; i++) {
      udpflow *u = &c->udpflows[i];
      if (u->used && !memcmp(u->hdr, pkt, 12) && u->local.sin_addr.s_addr == from.sin_addr.s_addr && u->local.sin_port == from.sin_port) uf = u;
      if (!u->used && !free_slot) free_slot = u;
    }
    if (!uf) {
      if (!free_slot) continue;
      uf = free_slot; memset(uf, 0, sizeof *uf); uf->used = 1; uf->flow = ++c->next_flow; if (!uf->flow) uf->flow = ++c->next_flow;
      memcpy(uf->hdr, pkt, 12); uf->local = from;
    }
    uf->last_seen = now;
    int cnt = dlen ? (int)((dlen + VAY_UDP_FRAG_DATA - 1) / VAY_UDP_FRAG_DATA) : 1;
    uint16_t fid = c->tx_frag_id++;
    for (int i = 0; i < cnt; i++) {
      size_t off = (size_t)i * VAY_UDP_FRAG_DATA, chunk = dlen > off ? dlen - off : 0;
      if (chunk > VAY_UDP_FRAG_DATA) chunk = VAY_UDP_FRAG_DATA;
      uint8_t plain[VAY_UDP_HDR + VAY_UDP_FRAG_DATA];
      plain[0] = uf->flow >> 8; plain[1] = uf->flow; plain[2] = fid >> 8; plain[3] = fid; plain[4] = i; plain[5] = cnt;
      memcpy(plain + 6, pkt + 6, 6);
      if (chunk) memcpy(plain + VAY_UDP_HDR, pkt + 12 + off, chunk);
      uint8_t wire[VAY_WIRE_MAX]; wire[0] = c->client_id >> 8; wire[1] = c->client_id; wire[2] = VAY_WIRE_UDP;
      int sn = vay_seal(c->tx_udp_key, 0, c->client_id, c->tx_udp_counter++, plain, VAY_UDP_HDR + chunk, wire + 3, sizeof wire - 3);
      if (sn < 0 || queue_up(c, wire, sn + 3, 0) < 0) break;
    }
  }
}
static void send_dns(client *c, const uint8_t *wire, size_t wlen, uint64_t now) { 
  char qname[512]; uint8_t qwire[VAY_QUERY_WIRE_MAX];
  if (wlen < 3 || wlen > VAY_WIRE_MAX) return;
  /* Nonce seq32: qname tiap query unik, resolver rekursif (mis. 8.8.8.8)
   * tidak bisa menyajikan poll/segmen ulang dari cache atau coalesce
   * query identik; tanpa ini downstream berhenti di server. */
  memcpy(qwire, wire, wlen); qwire[2] |= VAY_WIRE_NONCE;
  uint32_t seq = ++c->query_seq; qwire[wlen] = seq >> 24; qwire[wlen + 1] = seq >> 16;
  qwire[wlen + 2] = seq >> 8; qwire[wlen + 3] = seq; wire = qwire; wlen += 4;
  if (vay_qname_from_wire(wire, wlen, c->domain, qname, sizeof qname) < 0) return;
  uint8_t pkt[2048]; int n = vay_dns_query_edns(c->query_id++, qname, !c->edns_off, pkt, sizeof pkt);
  if (n > 0 && sendto(c->dns_fd, pkt, n, 0, (struct sockaddr *)&c->resolver, sizeof c->resolver) > 0) { c->inflight++; stat_sent++; c->last_send = now; }
}
static void pacer(client *c, uint64_t now) { static uint64_t last_stat; if (now - last_stat > 5000) { last_stat = now; fprintf(stderr, "[stat] client inflight=%d upq=%d waitsnd=%d hs=%d milli=%lld kcpin=%zu rxctr=%llu sent=%llu resp=%llu fail=%llu", c->inflight, (c->upq_tail - c->upq_head + 512) % 512, ikcp_waitsnd(c->kcp), c->handshake, (long long)c->pacer_milli, c->kcp_in_len, (unsigned long long)c->rx_counter, (unsigned long long)stat_sent, (unsigned long long)stat_resp, (unsigned long long)stat_fail); fputc(10, stderr); }
  ikcp_update(c->kcp, (IUINT32)now);
  while (c->upq_head != c->upq_tail && c->inflight < MAX_INFLIGHT && pacer_take(c, now)) {
    uint8_t wire[VAY_WIRE_MAX]; int wlen = c->upq_len[c->upq_head];
    memcpy(wire, c->upq[c->upq_head], (size_t)wlen); c->upq_head = (c->upq_head + 1) % 512;
    if ((wire[2] & VAY_WIRE_TYPE_MASK) == VAY_WIRE_KCP) {
      while (c->upq_head != c->upq_tail) {
        int nl = c->upq_len[c->upq_head];
        if (nl < 3 || (c->upq[c->upq_head][2] & VAY_WIRE_TYPE_MASK) != VAY_WIRE_KCP || wlen + (nl - 3) > VAY_WIRE_MAX) break;
        memcpy(wire + wlen, c->upq[c->upq_head] + 3, (size_t)(nl - 3)); wlen += nl - 3;
        c->upq_head = (c->upq_head + 1) % 512;
      }
    }
    send_dns(c, wire, (size_t)wlen, now);
  }
  if (!c->edns_off && c->handshake && c->last_down && now - c->last_down > 3000 && (c->down_more || ikcp_waitsnd(c->kcp) > 0)) { c->edns_off = 1; fprintf(stderr, "[edns] downstream macet >3 dtk, fallback NAPTR legacy ringan\n"); } int active = c->upq_head != c->upq_tail || ikcp_waitsnd(c->kcp) > 0;
  for (int i = 0; i < MAX_STREAMS; i++) if (c->streams[i].fd > 0 && c->streams[i].state >= 3) active = 1; for (int i = 0; i < MAX_STREAMS; i++) if (c->streams[i].fd > 0 && c->streams[i].state >= 3) active = 1; int hot = c->down_more || (active && c->last_send && now - c->last_send < 3000) || (c->last_down && now - c->last_down < 2000) || c->upq_head != c->upq_tail || ikcp_waitsnd(c->kcp) > 0; uint64_t interval = hot ? 1 : (active ? 2 : 500); int refill = hot ? 24 : (active ? 8 : 1); int due = now - c->last_poll >= interval;
  for (int n = 0; n < refill && c->inflight < MAX_INFLIGHT && due && pacer_take(c, now); n++) {
    c->last_poll = now;
    uint8_t poll_wire[3] = {c->client_id >> 8, c->client_id, VAY_WIRE_KCP};
    send_dns(c, poll_wire, 3, now);
  }
  if (c->inflight > 0 && now - c->last_send > 500) c->inflight = 0;
}
static void accept_stream(client *c) {
  int fd = accept(c->listen_fd, NULL, NULL); if (fd < 0) return; set_nonblock(fd);
  for (int i = 0; i < MAX_STREAMS; i++) if (c->streams[i].fd < 0) {
    memset(&c->streams[i], 0, sizeof c->streams[i]); c->streams[i].fd = fd; c->streams[i].id = ++c->next_id; c->streams[i].state = 0; return;
  }
  close(fd);
}
static void stream_readable(client *c, stream *s) {
  uint8_t buf[1024]; ssize_t n = recv(s->fd, buf, sizeof buf, 0);
  if (n == 0) { close_stream(c, s, s->state >= 3); return; }
  if (n < 0) { if (errno != EAGAIN && errno != EWOULDBLOCK) close_stream(c, s, s->state >= 3); return; }
  if (s->state == 4) {
    size_t off = 0;
    while (off < (size_t)n) { size_t chunk = n - off; if (chunk > VAY_FRAME_DATA_MAX) chunk = VAY_FRAME_DATA_MAX; send_frame(c, s->id, VAY_F_DATA, buf + off, chunk); off += chunk; }
    return;
  }
  if (s->in_len + n > sizeof s->in) { close_stream(c, s, 0); return; }
  memcpy(s->in + s->in_len, buf, n); s->in_len += n;
  if (s->state == 0) {
    if (s->in_len < 2) return;
    if (s->in[0] != 5) { close_stream(c, s, 0); return; }
    size_t need = 2 + s->in[1]; if (s->in_len < need) return;
    uint8_t r[2] = {5, 0}; queue_out(s, r, 2);
    memmove(s->in, s->in + need, s->in_len - need); s->in_len -= need; s->state = 1;
  }
  if (s->state == 1) {
    if (s->in_len < 4) return;
    if (s->in[0] != 5 || s->in[1] != 1) { uint8_t r[10] = {5,7,0,1,0,0,0,0,0,0}; queue_out(s, r, 10); s->state = 5; return; }
    char target[300]; size_t consumed = 0;
    if (s->in[3] == 1) {
      if (s->in_len < 10) return;
      snprintf(target, sizeof target, "%u.%u.%u.%u:%u", s->in[4], s->in[5], s->in[6], s->in[7], (s->in[8] << 8) | s->in[9]); consumed = 10;
    } else if (s->in[3] == 3) {
      if (s->in_len < 5) return; size_t hl = s->in[4]; if (s->in_len < 5 + hl + 2) return;
      char host[256]; memcpy(host, s->in + 5, hl); host[hl] = 0;
      snprintf(target, sizeof target, "%s:%u", host, (s->in[5 + hl] << 8) | s->in[6 + hl]); consumed = 5 + hl + 2;
    } else if (s->in[3] == 4) {
      if (s->in_len < 22) return;
      char ip[64]; inet_ntop(AF_INET6, s->in + 4, ip, sizeof ip);
      snprintf(target, sizeof target, "[%s]:%u", ip, (s->in[20] << 8) | s->in[21]); consumed = 22;
    } else { uint8_t r[10] = {5,8,0,1,0,0,0,0,0,0}; queue_out(s, r, 10); s->state = 5; return; }
    send_frame(c, s->id, VAY_F_OPEN, (uint8_t *)target, strlen(target));
    s->state = 3;
    if (s->in_len > consumed) send_frame(c, s->id, VAY_F_DATA, s->in + consumed, s->in_len - consumed);
    s->in_len = 0;
  }
}
int vay_client_run(const char *domain, const char *resolver, const char *psk_hex, int socks_port);
static void close_fd(int *fd) { if (*fd >= 0) close(*fd); *fd = -1; } static int client_finish(client *c, int rc) { for (int i = 0; i < MAX_STREAMS; i++) close_fd(&c->streams[i].fd); close_fd(&c->listen_fd); close_fd(&c->udp_fd); close_fd(&c->dns_fd); if (c->kcp) { ikcp_release(c->kcp); c->kcp = NULL; } if (G == c) G = NULL; __atomic_store_n(&vay_running, 0, __ATOMIC_SEQ_CST); return rc; } static int bind_retry(int fd, const struct sockaddr *addr, socklen_t len) { for (int i = 0; i < 50; i++) { if (bind(fd, addr, len) == 0) return 0; if (errno != EADDRINUSE || vay_stop) return -1; poll(NULL, 0, 100); } errno = EADDRINUSE; return -1; } void vay_client_stop(void) { vay_stop = 1; } int vay_client_run(const char *domain, const char *resolver, const char *psk_hex, int socks_port) { vay_stop = 0;
  if (__atomic_exchange_n(&vay_running, 1, __ATOMIC_SEQ_CST)) { fprintf(stderr, "client sudah berjalan; start ganda diabaikan"); return 3; } vay_stop = 0; static client cli; G = &cli; memset(&cli, 0, sizeof cli); client *c = &cli; c->dns_fd = c->listen_fd = c->udp_fd = -1;
  snprintf(c->domain, sizeof c->domain, "%s", domain);
  if (vay_hex32(psk_hex, c->key) < 0) { fprintf(stderr, "psk harus 64 hex"); return client_finish(c, 2); }
  char rbuf[256]; snprintf(rbuf, sizeof rbuf, "%s", resolver);
  char *colon = strrchr(rbuf, ':'); int rport = 53; if (colon) { *colon = 0; rport = atoi(colon + 1); }
  c->resolver.sin_family = AF_INET; c->resolver.sin_port = htons(rport);
  if (inet_pton(AF_INET, rbuf, &c->resolver.sin_addr) != 1) { fprintf(stderr, "resolver tidak valid"); return client_finish(c, 2); }
  vay_random(&c->client_id, 2); if (!c->client_id) c->client_id = 1;
  vay_random(c->salt_c, 8); vay_random(&c->query_id, 2); vay_random(&c->query_seq, 4);
  for (int i = 0; i < MAX_STREAMS; i++) c->streams[i].fd = -1;
  c->dns_fd = socket(AF_INET, SOCK_DGRAM, 0); set_nonblock(c->dns_fd);
  c->listen_fd = socket(AF_INET, SOCK_STREAM, 0); if (c->dns_fd < 0 || c->listen_fd < 0) { perror("socket client"); return client_finish(c, 1); }
  int one = 1; setsockopt(c->listen_fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
  struct sockaddr_in la = {0}; la.sin_family = AF_INET; la.sin_addr.s_addr = htonl(INADDR_LOOPBACK); la.sin_port = htons(socks_port);
  if (bind_retry(c->listen_fd, (struct sockaddr *)&la, sizeof la) < 0 || listen(c->listen_fd, 64) < 0) { perror("socks bind"); return client_finish(c, 1); }
  set_nonblock(c->listen_fd);
  c->udp_fd = socket(AF_INET, SOCK_DGRAM, 0); if (c->udp_fd >= 0) setsockopt(c->udp_fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
  struct sockaddr_in ua = {0}; ua.sin_family = AF_INET; ua.sin_addr.s_addr = htonl(INADDR_LOOPBACK); ua.sin_port = htons(socks_port + 1);
  if (bind_retry(c->udp_fd, (struct sockaddr *)&ua, sizeof ua) < 0) { perror("udp relay bind"); return client_finish(c, 1); }
  set_nonblock(c->udp_fd);
  c->kcp = ikcp_create(c->client_id, c); ikcp_setoutput(c->kcp, kcp_output);
  ikcp_setmtu(c->kcp, VAY_KCP_MTU); ikcp_nodelay(c->kcp, 1, 10, 2, 1); ikcp_wndsize(c->kcp, VAY_KCP_WND, VAY_KCP_WND);
  c->kcp->rx_minrto = 200;
  uint8_t hello[VAY_HELLO_LEN]; hello[0] = 'V'; hello[1] = '1'; memcpy(hello + 2, c->salt_c, 8); hello[10] = c->client_id >> 8; hello[11] = c->client_id;
  ikcp_send(c->kcp, (const char *)hello, sizeof hello);
  fprintf(stderr, "[vaydns] client domain=%s resolver=%s socks=127.0.0.1:%d udp-relay=127.0.0.1:%d client_id=%u pacer=%dpps\n", domain, resolver, socks_port, socks_port + 1, c->client_id, VAY_PACER_PPS);
  while (!vay_stop) {
    struct pollfd pf[3 + MAX_STREAMS]; int np = 0;
    pf[np++] = (struct pollfd){c->listen_fd, POLLIN, 0};
    pf[np++] = (struct pollfd){c->dns_fd, POLLIN, 0};
    pf[np++] = (struct pollfd){c->udp_fd, POLLIN, 0};
    for (int i = 0; i < MAX_STREAMS; i++) {
      stream *s = &c->streams[i];
      if (s->fd < 0) { pf[np++] = (struct pollfd){-1, 0, 0}; continue; }
      short ev = 0;
      if (s->state != 5 && (ikcp_waitsnd(c->kcp) <= 128 || small_pending(s->fd))) ev |= POLLIN;
      if (s->out_len > s->out_off) ev |= POLLOUT;
      pf[np++] = (struct pollfd){s->fd, ev, 0};
    }
    int r = poll(pf, np, 5); uint64_t now = vay_now_ms();
    if (r > 0) {
      if (pf[0].revents & POLLIN) accept_stream(c);
      if (pf[1].revents & POLLIN) on_dns(c, now);
      if (pf[2].revents & POLLIN) on_udp_relay(c, now);
      for (int i = 0; i < MAX_STREAMS; i++) {
        stream *s = &c->streams[i]; if (s->fd < 0) continue;
        if (pf[3 + i].revents & POLLIN) stream_readable(c, s);
        if (s->fd >= 0 && (pf[3 + i].revents & POLLOUT) && s->out_len > s->out_off) {
          ssize_t n = send(s->fd, s->out + s->out_off, s->out_len - s->out_off, 0);
          if (n > 0) { s->out_off += n; if (s->out_off == s->out_len) { s->out_off = s->out_len = 0; if (s->state == 5) close_stream(c, s, 0); } }
          else if (n < 0 && errno != EAGAIN && errno != EWOULDBLOCK) close_stream(c, s, 0);
        }
        if (s->fd >= 0 && (pf[3 + i].revents & (POLLERR | POLLHUP))) close_stream(c, s, s->state >= 3);
      }
    }
    for (int i = 0; i < MAX_UDP_FLOWS; i++) if (c->udpflows[i].used && now > c->udpflows[i].last_seen && now - c->udpflows[i].last_seen > 120000) c->udpflows[i].used = 0;
    pacer(c, now); } return client_finish(c, 0);
}
#ifndef VAY_NO_MAIN
static void on_signal(int sig) { (void)sig; vay_stop = 1; }
int main(int argc, char **argv) {
  const char *domain = NULL, *resolver = NULL, *psk = NULL; int socks = 1080;
  for (int i = 1; i + 1 < argc; i += 2) {
    if (!strcmp(argv[i], "--domain")) domain = argv[i + 1];
    else if (!strcmp(argv[i], "--resolver")) resolver = argv[i + 1];
    else if (!strcmp(argv[i], "--psk")) psk = argv[i + 1];
    else if (!strcmp(argv[i], "--socks")) socks = atoi(argv[i + 1]);
    else { fprintf(stderr, "argumen tidak dikenal: %s\n", argv[i]); return 2; }
  }
  if (!domain || !resolver || !psk) { fprintf(stderr, "pakai: %s --domain tun.contoh.id --resolver 1.1.1.1 --psk <64hex> [--socks 1080]\n", argv[0]); return 2; }
  signal(SIGINT, on_signal); signal(SIGTERM, on_signal); signal(SIGPIPE, SIG_IGN);
  return vay_client_run(domain, resolver, psk, socks);
}
#endif
