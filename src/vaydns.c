#include "vaydns.h"
#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <time.h>
#ifdef __ANDROID__
#include <sys/random.h>
#else
#include <fcntl.h>
#include <unistd.h>
#endif

static const char B32[] = "abcdefghijklmnopqrstuvwxyz234567";
int vay_b32_encode(const uint8_t *in, size_t len, char *out, size_t cap) {
  size_t o = 0; uint32_t acc = 0; int bits = 0;
  for (size_t i = 0; i < len; i++) {
    acc = (acc << 8) | in[i]; bits += 8;
    while (bits >= 5) { bits -= 5; if (o + 1 >= cap) return -1; out[o++] = B32[(acc >> bits) & 31]; }
  }
  if (bits) { if (o + 1 >= cap) return -1; out[o++] = B32[(acc << (5 - bits)) & 31]; }
  if (o >= cap) return -1; out[o] = 0; return (int)o;
}
int vay_b32_decode(const char *in, size_t len, uint8_t *out, size_t cap) {
  size_t o = 0; uint32_t acc = 0; int bits = 0;
  for (size_t i = 0; i < len; i++) {
    char c = (char)tolower((unsigned char)in[i]); int v;
    if (c >= 'a' && c <= 'z') v = c - 'a';
    else if (c >= '2' && c <= '7') v = 26 + c - '2';
    else return -1;
    acc = (acc << 5) | (uint32_t)v; bits += 5;
    if (bits >= 8) { bits -= 8; if (o >= cap) return -1; out[o++] = (uint8_t)(acc >> bits); }
  }
  return (int)o;
}
int vay_hex32(const char *hex, uint8_t out[32]) {
  if (!hex || strlen(hex) != 64) return -1;
  for (int i = 0; i < 32; i++) {
    unsigned v; char tmp[3] = {hex[2*i], hex[2*i+1], 0};
    char *end; v = (unsigned)strtoul(tmp, &end, 16);
    if (*end) return -1; out[i] = (uint8_t)v;
  }
  return 0;
}
uint64_t vay_now_ms(void) {
  struct timespec ts; clock_gettime(CLOCK_MONOTONIC, &ts);
  return (uint64_t)ts.tv_sec * 1000 + (uint64_t)ts.tv_nsec / 1000000;
}
void vay_random(void *buf, size_t len) {
#ifdef __ANDROID__
  arc4random_buf(buf, len); return;
#else
  int fd = open("/dev/urandom", O_RDONLY);
  if (fd >= 0) { ssize_t n = read(fd, buf, len); close(fd); if (n == (ssize_t)len) return; }
#endif
  uint8_t *p = buf; uint64_t x = vay_now_ms() ^ (uint64_t)(uintptr_t)buf;
  for (size_t i = 0; i < len; i++) { x ^= x << 13; x ^= x >> 7; x ^= x << 17; p[i] = (uint8_t)x; }
}

/* ChaCha20-Poly1305 RFC 8439. */
static uint32_t ld32(const uint8_t *p){return (uint32_t)p[0]|((uint32_t)p[1]<<8)|((uint32_t)p[2]<<16)|((uint32_t)p[3]<<24);}

static void hmac_sha256(const uint8_t*,size_t,const uint8_t*,size_t,uint8_t*);void vay_derive_udp_key(const uint8_t psk[32], const uint8_t salt_c[8],
                        const uint8_t salt_s[8], int dir, uint8_t out[32]) {
  uint8_t salt[16]; memcpy(salt, salt_c, 8); memcpy(salt + 8, salt_s, 8);
  const char *info = dir ? "embeng-vaydns-v3 udp-s2c" : "embeng-vaydns-v3 udp-c2s";
  uint8_t prk[32],info2[64];hmac_sha256(salt,16,psk,32,prk);memcpy(info2,info,strlen(info));info2[strlen(info)]=1;hmac_sha256(prk,32,info2,strlen(info)+1,out);
}
int vay_frag_feed(vay_frag *slots, int nslots, const uint8_t *plain, size_t plen,
                  uint64_t now_ms, uint16_t *flow_out, uint8_t ip_out[4],
                  uint16_t *port_out, uint8_t *out, size_t cap) {
  if (plen < VAY_UDP_HDR) return -1;
  uint16_t flow = (uint16_t)((plain[0] << 8) | plain[1]);
  uint16_t fid = (uint16_t)((plain[2] << 8) | plain[3]);
  uint8_t idx = plain[4], cnt = plain[5];
  size_t dlen = plen - VAY_UDP_HDR;
  if (!cnt || cnt > VAY_UDP_FRAG_MAX || idx >= cnt || dlen > VAY_UDP_FRAG_DATA) return -1;
  if (idx + 1 < cnt && dlen != VAY_UDP_FRAG_DATA) return -1;
  vay_frag *s = NULL, *free_slot = NULL;
  for (int i = 0; i < nslots; i++) {
    if (slots[i].used && slots[i].expires_ms < now_ms) slots[i].used = 0;
    if (slots[i].used && slots[i].flow == flow && slots[i].frag_id == fid) s = &slots[i];
    if (!slots[i].used && !free_slot) free_slot = &slots[i];
  }
  if (!s) {
    if (!free_slot) return -1;
    s = free_slot; memset(s, 0, sizeof(*s));
    s->used = 1; s->flow = flow; s->frag_id = fid; s->cnt = cnt;
    memcpy(s->ip, plain + 6, 4);
    s->port = (uint16_t)((plain[10] << 8) | plain[11]);
  }
  if (s->cnt != cnt || memcmp(s->ip, plain + 6, 4) ||
      s->port != (uint16_t)((plain[10] << 8) | plain[11])) return -1;
  s->expires_ms = now_ms + 5000;
  if (!(s->got & (1u << idx))) {
    memcpy(s->buf + (size_t)idx * VAY_UDP_FRAG_DATA, plain + VAY_UDP_HDR, dlen);
    s->frag_len[idx] = (uint16_t)dlen;
    s->got |= (1u << idx);
  }
  uint32_t want = cnt == 32 ? 0xffffffffu : ((1u << cnt) - 1);
  if (s->got != want) return 0;
  size_t total = 0;
  for (int i = 0; i < cnt; i++) total += s->frag_len[i];
  if (total > cap) { s->used = 0; return -1; }
  memcpy(out, s->buf, total);
  *flow_out = flow; memcpy(ip_out, s->ip, 4); *port_out = s->port;
  s->used = 0;
  return (int)total;
}

static void chacha_xor(const uint8_t key[32],const uint8_t nonce[12],uint32_t ctr,const uint8_t *in,uint8_t *out,size_t len); static void vay_derive_old_unused(const uint8_t psk[32],const uint8_t salt_c[8],const uint8_t salt_s[8],int dir,uint8_t out[32]){
  uint8_t in[64]={0},nonce[12]={0};
  memcpy(in,"embeng-vaydns-v2-session",24); memcpy(in+24,salt_c,8); memcpy(in+32,salt_s,8); in[40]=(uint8_t)dir;
  memcpy(nonce,salt_c,4); memcpy(nonce+4,salt_s,4); nonce[8]=(uint8_t)dir; nonce[9]='V'; nonce[10]='2';
  uint8_t tmp[64]; chacha_xor(psk,nonce,7,in,tmp,64); memcpy(out,tmp,32);
}
static void st32(uint8_t *p,uint32_t v){p[0]=v;p[1]=v>>8;p[2]=v>>16;p[3]=v>>24;}
static uint32_t rotl(uint32_t v,int n){return (v<<n)|(v>>(32-n));}
#define QR(a,b,c,d) do{a+=b;d^=a;d=rotl(d,16);c+=d;b^=c;b=rotl(b,12);a+=b;d^=a;d=rotl(d,8);c+=d;b^=c;b=rotl(b,7);}while(0)
static void chacha_block(const uint8_t key[32], const uint8_t nonce[12], uint32_t ctr, uint8_t out[64]) {
  uint32_t s[16], w[16];
  s[0]=0x61707865; s[1]=0x3320646e; s[2]=0x79622d32; s[3]=0x6b206574;
  for(int i=0;i<8;i++) s[4+i]=ld32(key+4*i);
  s[12]=ctr; s[13]=ld32(nonce); s[14]=ld32(nonce+4); s[15]=ld32(nonce+8);
  memcpy(w,s,sizeof s);
  for(int i=0;i<10;i++){QR(w[0],w[4],w[8],w[12]);QR(w[1],w[5],w[9],w[13]);QR(w[2],w[6],w[10],w[14]);QR(w[3],w[7],w[11],w[15]);QR(w[0],w[5],w[10],w[15]);QR(w[1],w[6],w[11],w[12]);QR(w[2],w[7],w[8],w[13]);QR(w[3],w[4],w[9],w[14]);}
  for(int i=0;i<16;i++) st32(out+4*i,w[i]+s[i]);
}
static void chacha_xor(const uint8_t key[32], const uint8_t nonce[12], uint32_t ctr, const uint8_t *in, uint8_t *out, size_t len){
  uint8_t block[64];
  while(len){ chacha_block(key,nonce,ctr++,block); size_t n=len>64?64:len; for(size_t i=0;i<n;i++) out[i]=in[i]^block[i]; in+=n; out+=n; len-=n; }
}
typedef struct{uint64_t r[5],h[5],pad[4];} poly;
static void poly_init(poly*p,const uint8_t key[32]){
  uint8_t t[16]; memcpy(t,key,16); t[3]&=15;t[7]&=15;t[11]&=15;t[15]&=15;t[4]&=252;t[8]&=252;t[12]&=252;
  p->r[0]=ld32(t)&0x3ffffff; p->r[1]=((ld32(t)>>26)|(ld32(t+4)<<6))&0x3ffff03;
  p->r[2]=((ld32(t+4)>>20)|(ld32(t+8)<<12))&0x3ffc0ff;
  p->r[3]=((ld32(t+8)>>14)|(ld32(t+12)<<18))&0x3f03fff;
  p->r[4]=(ld32(t+12)>>8)&0x00fffff;
  memset(p->h,0,sizeof p->h); for(int i=0;i<4;i++) p->pad[i]=ld32(key+16+4*i);
}
static void poly_block(poly*p,const uint8_t*m,size_t len){
  uint8_t t[16]={0}; memcpy(t,m,len);
  p->h[0]+=ld32(t)&0x3ffffff; p->h[1]+=((ld32(t)>>26)|(ld32(t+4)<<6))&0x3ffffff;
  p->h[2]+=((ld32(t+4)>>20)|(ld32(t+8)<<12))&0x3ffffff;
  p->h[3]+=((ld32(t+8)>>14)|(ld32(t+12)<<18))&0x3ffffff;
  p->h[4]+=(ld32(t+12)>>8); if(len==16) p->h[4]+=1u<<24; else p->h[len/4]+=1u<<((len%4)*8+ (len%4==3?0:0)) , p->h[4]+=0;
  /* Penanda akhir blok parsial ditangani pemanggil dengan padding
   * eksplisit 0x01; di sini len selalu 16 dari poly_update. */
  uint64_t d[5];
  for(int i=0;i<5;i++){ d[i]=0; for(int j=0;j<5;j++){ int k=i-j; if(k<0){k+=5; d[i]+=p->h[j]*(p->r[k]*5);} else d[i]+=p->h[j]*p->r[k]; } }
  uint64_t c;
  c=d[0]>>26; p->h[0]=d[0]&0x3ffffff; d[1]+=c; c=d[1]>>26; p->h[1]=d[1]&0x3ffffff; d[2]+=c;
  c=d[2]>>26; p->h[2]=d[2]&0x3ffffff; d[3]+=c; c=d[3]>>26; p->h[3]=d[3]&0x3ffffff; d[4]+=c;
  c=d[4]>>26; p->h[4]=d[4]&0x3ffffff; p->h[0]+=c*5; c=p->h[0]>>26; p->h[0]&=0x3ffffff; p->h[1]+=c;
}
static void poly_update(poly*p,const uint8_t*m,size_t len){
  while(len>=16){poly_block(p,m,16);m+=16;len-=16;}
  if(len){uint8_t t[16]={0};memcpy(t,m,len);t[len]=1;poly_block(p,t,16);}
}
static void poly_tag(poly*p,uint8_t tag[16]){
  uint64_t c,h[5]; memcpy(h,p->h,sizeof h);
  c=h[1]>>26;h[1]&=0x3ffffff;h[2]+=c;c=h[2]>>26;h[2]&=0x3ffffff;h[3]+=c;c=h[3]>>26;h[3]&=0x3ffffff;h[4]+=c;c=h[4]>>26;h[4]&=0x3ffffff;h[0]+=c*5;c=h[0]>>26;h[0]&=0x3ffffff;h[1]+=c;
  uint64_t g[5]; g[0]=h[0]+5;c=g[0]>>26;g[0]&=0x3ffffff;g[1]=h[1]+c;c=g[1]>>26;g[1]&=0x3ffffff;g[2]=h[2]+c;c=g[2]>>26;g[2]&=0x3ffffff;g[3]=h[3]+c;c=g[3]>>26;g[3]&=0x3ffffff;g[4]=h[4]+c-(1u<<26);
  uint64_t mask=(g[4]>>63)-1, nmask=~mask;
  for(int i=0;i<5;i++) h[i]=(h[i]&nmask)|(g[i]&mask);
  uint32_t f[4]; f[0]=(uint32_t)(h[0]|(h[1]<<26)); f[1]=(uint32_t)((h[1]>>6)|(h[2]<<20)); f[2]=(uint32_t)((h[2]>>12)|(h[3]<<14)); f[3]=(uint32_t)((h[3]>>18)|(h[4]<<8));
  uint64_t acc=0; for(int i=0;i<4;i++){acc+=f[i]+p->pad[i];st32(tag+4*i,(uint32_t)acc);acc>>=32;}
}
static void poly_padded(poly *p,const uint8_t *data,size_t len){while(len>=16){poly_block(p,data,16);data+=16;len-=16;}if(len){uint8_t t[16]={0};memcpy(t,data,len);poly_block(p,t,16);}}
static void aead_tag(const uint8_t key[32],const uint8_t nonce[12],const uint8_t*aad,size_t alen,const uint8_t*ct,size_t clen,uint8_t tag[16]){
  uint8_t block[64],lens[16]={0}; chacha_block(key,nonce,0,block);
  poly p; poly_init(&p,block);
  poly_padded(&p,aad,alen);
  if(alen%16){/* padding sudah 0x01 di poly_update: untuk AEAD harus nol.
   * AAD kita selalu 6 byte; tangani khusus di bawah. */}
  poly_padded(&p,ct,clen);
  st32(lens,(uint32_t)alen); st32(lens+8,(uint32_t)clen); poly_block(&p,lens,16);
  poly_tag(&p,tag);
}

static void make_nonce(uint8_t nonce[12], int dir, uint16_t cid, uint32_t counter){
  memset(nonce,0,12); nonce[0]=(uint8_t)(dir?0x53:0x43);
  nonce[1]=cid>>8; nonce[2]=cid; st32(nonce+4,counter); nonce[8]=0x56; nonce[9]=0x44;
}
int vay_seal(const uint8_t key[32], int dir, uint16_t cid, uint32_t counter,
             const uint8_t *plain, size_t plen, uint8_t *out, size_t cap){
  if(cap<6+plen+16) return -1;
  out[0]=cid>>8; out[1]=cid; out[2]=counter>>24; out[3]=counter>>16; out[4]=counter>>8; out[5]=counter;
  uint8_t nonce[12]; make_nonce(nonce,dir,cid,counter);
  chacha_xor(key,nonce,1,plain,out+6,plen);
  aead_tag(key,nonce,out,6,out+6,plen,out+6+plen);
  return (int)(6+plen+16);
}
int vay_open(const uint8_t key[32], int dir, const uint8_t *wire, size_t wlen,
             uint16_t *cid, uint32_t *counter, uint8_t *plain, size_t cap){
  if(wlen<22) return -1;
  size_t plen=wlen-22; if(plen>cap) return -1;
  uint16_t id=(wire[0]<<8)|wire[1];
  uint32_t ctr=((uint32_t)wire[2]<<24)|((uint32_t)wire[3]<<16)|((uint32_t)wire[4]<<8)|wire[5];
  uint8_t nonce[12],tag[16]; make_nonce(nonce,dir,id,ctr);
  aead_tag(key,nonce,wire,6,wire+6,plen,tag);
  uint8_t diff=0; for(int i=0;i<16;i++) diff|=tag[i]^wire[6+plen+i];
  if(diff) return -1;
  chacha_xor(key,nonce,1,wire+6,plain,plen);
  if(cid)*cid=id; if(counter)*counter=ctr; return (int)plen;
}
int vay_replay_check(vay_replay *r, uint32_t counter){
  if(!r->init){r->init=1;r->hi=counter;r->bits=1;return 0;}
  int32_t d=(int32_t)(counter-r->hi);
  if(d>0){ r->bits = d>=64?1:((r->bits<<d)|1); r->hi=counter; return 0; }
  if(d<=-64) return -1;
  uint64_t bit=1ull<<(-d); if(r->bits&bit) return -1; r->bits|=bit; return 0;
}
static int put_name(const char *name, uint8_t *out, size_t cap){
  size_t o=0; const char *p=name;
  while(*p){ const char *dot=strchr(p,'.'); size_t n=dot?(size_t)(dot-p):strlen(p);
    if(!n||n>63||o+1+n>=cap) return -1; out[o++]=(uint8_t)n; memcpy(out+o,p,n); o+=n;
    if(!dot) break; p=dot+1; }
  if(o>=cap) return -1; out[o++]=0; return (int)o;
}
int vay_dns_query_edns(uint16_t id, const char *qname, int edns1232, uint8_t *out, size_t cap){
  if(cap<17) return -1; memset(out,0,12);
  out[0]=id>>8; out[1]=id; out[2]=0x01; out[5]=1;
  int n=put_name(qname,out+12,cap-12); if(n<0) return -1;
  size_t o=12+(size_t)n; if(o+4>cap) return -1;
  out[o]=0; out[o+1]=VAY_QTYPE_NAPTR; out[o+2]=0; out[o+3]=1; o+=4; if(edns1232){if(o+11>cap)return -1;out[11]=1;out[o++]=0;out[o++]=0;out[o++]=41;out[o++]=VAY_EDNS_UDP_SIZE>>8;out[o++]=VAY_EDNS_UDP_SIZE&255;out[o++]=0;out[o++]=0;out[o++]=0;out[o++]=0;out[o++]=0;out[o++]=0;} return (int)o;
}
static int skip_name(const uint8_t *pkt, size_t len, size_t off){
  while(off<len){ uint8_t n=pkt[off]; if(!n) return (int)(off+1);
    if((n&0xc0)==0xc0) return off+2<=len?(int)(off+2):-1;
    if(n>63||off+1+n>len) return -1; off+=1+n; }
  return -1;
}
int vay_dns_parse_question(const uint8_t *pkt, size_t len, char *qname, size_t cap,
                           uint16_t *qtype, size_t *qend){
  if(len<12||((pkt[4]<<8)|pkt[5])<1) return -1;
  size_t off=12,o=0;
  while(off<len){ uint8_t n=pkt[off++]; if(!n) break; if(n>63||off+n>len) return -1;
    if(o&&o+1<cap) qname[o++]='.';
    if(o+n>=cap) return -1; memcpy(qname+o,pkt+off,n); o+=n; off+=n; }
  if(off+4>len||o>=cap) return -1; qname[o]=0;
  if(qtype)*qtype=(pkt[off]<<8)|pkt[off+1];
  if(qend)*qend=off+4; return 0;
}
int vay_dns_naptr_response(const uint8_t *query, size_t qlen, size_t qend,
                           const char *b32, uint8_t *out, size_t cap){
  if(qend>qlen||cap<qend+32) return -1;
  memcpy(out,query,qend);
  out[2]=0x85; out[3]=0x80; out[6]=0; out[7]=1; out[8]=out[9]=out[10]=out[11]=0;
  size_t o=qend; size_t bl=strlen(b32);
  size_t rdlen=2+2+1+1+1+6+bl+1+1;
  if(o+10+rdlen>cap||6+bl+1>255) return -1;
  out[o++]=0xc0; out[o++]=0x0c; out[o++]=0; out[o++]=VAY_QTYPE_NAPTR;
  out[o++]=0; out[o++]=1; out[o++]=0;out[o++]=0;out[o++]=0;out[o++]=0;
  out[o++]=(uint8_t)(rdlen>>8); out[o++]=(uint8_t)rdlen;
  out[o++]=0;out[o++]=0;out[o++]=0;out[o++]=0;
  out[o++]=0; out[o++]=0;
  out[o++]=(uint8_t)(6+bl+1); memcpy(out+o,"!^.*$!",6); o+=6;
  memcpy(out+o,b32,bl); o+=bl; out[o++]='!'; out[o++]=0;
  return (int)o;
}
int vay_dns_parse_naptr(const uint8_t *pkt, size_t len, char *b32, size_t cap){
  if(len<12) return -1; int qd=(pkt[4]<<8)|pkt[5], an=(pkt[6]<<8)|pkt[7];
  size_t off=12;
  for(int i=0;i<qd;i++){ int n=skip_name(pkt,len,off); if(n<0||(size_t)n+4>len) return -1; off=(size_t)n+4; }
  for(int i=0;i<an;i++){
    int n=skip_name(pkt,len,off); if(n<0) return -1; off=(size_t)n;
    if(off+10>len) return -1;
    int type=(pkt[off]<<8)|pkt[off+1]; int rdlen=(pkt[off+8]<<8)|pkt[off+9]; off+=10;
    if(off+rdlen>len) return -1;
    if(type==VAY_QTYPE_NAPTR){
      size_t p=off+4,end=off+rdlen;
      for(int s=0;s<3;s++){ if(p>=end) return -1; size_t sl=pkt[p++]; if(p+sl>end) return -1;
        if(s==2){ if(sl<7||pkt[p]!='!') return -1;
          const char *start=(const char*)pkt+p+6; size_t bl=sl-7;
          if(bl>=cap||pkt[p+sl-1]!='!') return -1;
          memcpy(b32,start,bl); b32[bl]=0; return (int)bl; }
        p+=sl; }
    }
    off+=rdlen;
  }
  return -1;
}
int vay_dns_query(uint16_t id,const char *qname,uint8_t *out,size_t cap){return vay_dns_query_edns(id,qname,1,out,cap);}
int vay_dns_query_has_edns(const uint8_t *pkt,size_t len,size_t qend){if(!pkt||qend+11>len)return 0;if(((pkt[10]<<8)|pkt[11])<1)return 0;const uint8_t *o=pkt+qend;if(o[0]!=0||o[1]!=0||o[2]!=41)return 0;return ((o[3]<<8)|o[4])>=VAY_EDNS_UDP_SIZE;}
int vay_dns_naptr_budget(size_t qend,int edns1232){if(!edns1232||qend+11>=VAY_EDNS_UDP_SIZE)return 3+VAY_KCP_MTU_DOWN_NAPTR;size_t avail=VAY_EDNS_UDP_SIZE-11-qend;for(int w=VAY_DOWN_WIRE_MAX;w>3+VAY_KCP_MTU_DOWN_NAPTR;w--){size_t cost=0;int left=w;while(left>0){int c=left>VAY_NAPTR_CHUNK_MAX?VAY_NAPTR_CHUNK_MAX:left;cost+=24+4*((c+2)/3);left-=c;}if(cost<=avail)return w;}return 3+VAY_KCP_MTU_DOWN_NAPTR;}
int vay_dns_aaaa_budget(size_t qend){
  if(qend>=512) return 0;
  size_t rec=(512-qend)/28; if(rec>VAY_AAAA_RECORD_MAX) rec=VAY_AAAA_RECORD_MAX;
  if(rec==0) return 0;
  return (int)(14+(rec-1)*15);
}
static const char B64[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
static int b64_encode(const uint8_t *in, size_t len, char *out, size_t cap) {
  size_t o = 0;
  for (size_t i = 0; i < len; i += 3) {
    int rem = (int)(len - i); if (rem > 3) rem = 3;
    uint32_t v = (uint32_t)in[i] << 16;
    if (rem > 1) v |= (uint32_t)in[i + 1] << 8;
    if (rem > 2) v |= in[i + 2];
    if (o + 5 > cap) return -1;
    out[o++] = B64[(v >> 18) & 63]; out[o++] = B64[(v >> 12) & 63];
    out[o++] = rem > 1 ? B64[(v >> 6) & 63] : '=';
    out[o++] = rem > 2 ? B64[v & 63] : '=';
  }
  if (o >= cap) return -1; out[o] = 0; return (int)o;
}
static int b64_val(char c) {
  if (c >= 'A' && c <= 'Z') return c - 'A';
  if (c >= 'a' && c <= 'z') return 26 + c - 'a';
  if (c >= '0' && c <= '9') return 52 + c - '0';
  if (c == '+') return 62;
  if (c == '/') return 63;
  return -1;
}
static int b64_decode(const char *in, size_t len, uint8_t *out, size_t cap) {
  if (len % 4) return -1;
  size_t o = 0;
  for (size_t i = 0; i < len; i += 4) {
    int pad = 0; uint32_t v = 0;
    for (int j = 0; j < 4; j++) {
      char c = in[i + j];
      if (c == '=') { pad++; v <<= 6; }
      else { if (pad) return -1; int x = b64_val(c); if (x < 0) return -1; v = (v << 6) | (uint32_t)x; }
    }
    if (pad > 2 || (pad && i + 4 != len)) return -1;
    if (o + 3 - pad > cap) return -1;
    out[o++] = (uint8_t)(v >> 16);
    if (pad < 2) out[o++] = (uint8_t)(v >> 8);
    if (pad < 1) out[o++] = (uint8_t)v;
  }
  return (int)o;
}
int vay_dns_naptr_response_b64(const uint8_t *query, size_t qlen, size_t qend, const uint8_t *wire, size_t wlen, uint8_t *out, size_t cap) {
  if (!query || !wire || !out || qlen < qend || qend < 12 || wlen > VAY_DOWN_WIRE_MAX) return -1;
  int chunks = wlen ? (int)((wlen + VAY_NAPTR_CHUNK_MAX - 1) / VAY_NAPTR_CHUNK_MAX) : 1;
  if (cap < qend + (size_t)chunks * 300 + 11) return -1;
  memcpy(out, query, qend);
  out[2] = 0x85; out[3] = 0x80;
  out[6] = (uint8_t)(chunks >> 8); out[7] = (uint8_t)chunks;
  out[8] = out[9] = 0; out[10] = 0; out[11] = 1;
  size_t o = qend;
  for (int i = 0; i < chunks; i++) {
    size_t off = (size_t)i * VAY_NAPTR_CHUNK_MAX;
    size_t clen = wlen > off ? wlen - off : 0;
    if (clen > VAY_NAPTR_CHUNK_MAX) clen = VAY_NAPTR_CHUNK_MAX;
    char b64[256]; int bl = b64_encode(wire + off, clen, b64, sizeof b64);
    if (bl < 0) return -1;
    out[o++] = 0xc0; out[o++] = 0x0c;
    out[o++] = 0; out[o++] = VAY_QTYPE_NAPTR; out[o++] = 0; out[o++] = 1;
    out[o++] = 0; out[o++] = 0; out[o++] = 0; out[o++] = 0;
    int rdlen = 12 + bl;
    out[o++] = (uint8_t)(rdlen >> 8); out[o++] = (uint8_t)rdlen;
    out[o++] = (uint8_t)(i >> 8); out[o++] = (uint8_t)i;
    out[o++] = 0; out[o++] = 0;
    out[o++] = 1; out[o++] = 'u';
    out[o++] = 0;
    out[o++] = (uint8_t)(3 + bl); out[o++] = '!'; out[o++] = '!';
    memcpy(out + o, b64, (size_t)bl); o += (size_t)bl;
    out[o++] = '!'; out[o++] = 0;
  }
  out[o++] = 0; out[o++] = 0; out[o++] = 41;
  out[o++] = VAY_EDNS_UDP_SIZE >> 8; out[o++] = VAY_EDNS_UDP_SIZE & 255;
  out[o++] = 0; out[o++] = 0; out[o++] = 0; out[o++] = 0; out[o++] = 0; out[o++] = 0;
  return (int)o;
}
int vay_dns_aaaa_response(const uint8_t *query, size_t qlen, size_t qend,
                          const uint8_t *wire, size_t wlen, uint8_t *out, size_t cap){
  if(!query||!wire||!out||qend>qlen||wlen<3||wlen>VAY_DOWN_WIRE_MAX) return -1;
  size_t rec=wlen<=14?1:1+(wlen-14+14)/15;
  if(rec>VAY_AAAA_RECORD_MAX||qend+rec*28>512||qend+rec*28>cap) return -1;
  memcpy(out,query,qend);
  out[2]=0x85; out[3]=0x80;
  out[6]=(uint8_t)(rec>>8); out[7]=(uint8_t)rec;
  out[8]=out[9]=out[10]=out[11]=0;
  size_t o=qend;
  for(size_t i=0;i<rec;i++){
    out[o++]=0xc0; out[o++]=0x0c;
    out[o++]=0; out[o++]=VAY_QTYPE_AAAA;
    out[o++]=0; out[o++]=1;
    out[o++]=0; out[o++]=0; out[o++]=0; out[o++]=0;
    out[o++]=0; out[o++]=16;
    uint8_t *rd=out+o; memset(rd,0,16); rd[0]=(uint8_t)(0x20+i);
    size_t off=i==0?0:14+(i-1)*15;
    size_t room=i==0?14:15;
    size_t n=wlen>off?wlen-off:0; if(n>room) n=room;
    if(i==0){ rd[1]=(uint8_t)wlen; memcpy(rd+2,wire,n); }
    else memcpy(rd+1,wire+off,n);
    o+=16;
  }
  return (int)o;
}
static int parse_naptr_multi(const uint8_t *pkt,size_t len,uint8_t *wire,size_t cap){if(!pkt||!wire||len<12)return-1;int qd=(pkt[4]<<8)|pkt[5],an=(pkt[6]<<8)|pkt[7];size_t off=12;for(int i=0;i<qd;i++){off=skip_name(pkt,len,off);if(off==(size_t)-1||off+4>len)return-1;off+=4;}uint8_t tmp[VAY_DOWN_WIRE_MAX];int lens[8];int seen=0,maxord=-1;for(int i=0;i<8;i++)lens[i]=-1;for(int i=0;i<an;i++){off=skip_name(pkt,len,off);if(off==(size_t)-1||off+10>len)return-1;int type=(pkt[off]<<8)|pkt[off+1];int rdlen=(pkt[off+8]<<8)|pkt[off+9];size_t rd=off+10;if(rd+(size_t)rdlen>len)return-1;if(type==VAY_QTYPE_NAPTR){if(rdlen<7)return-1;int order=(pkt[rd]<<8)|pkt[rd+1];size_t p=rd+4,end=rd+(size_t)rdlen;const uint8_t *strs[3];int slens[3];for(int s=0;s<3;s++){if(p>=end)return-1;int sl=pkt[p++];if(p+(size_t)sl>end)return-1;strs[s]=pkt+p;slens[s]=sl;p+=(size_t)sl;}if(p>=end||pkt[end-1]!=0)return-1;const uint8_t *re=strs[2];int rl=slens[2];if(rl>=3&&re[0]=='!'&&re[1]=='!'&&re[rl-1]=='!'){if(order>=8||(seen&(1<<order)))return-1;int n=b64_decode((const char*)re+2,(size_t)rl-3,tmp+(size_t)order*VAY_NAPTR_CHUNK_MAX,VAY_NAPTR_CHUNK_MAX);if(n<0)return-1;lens[order]=n;seen|=1<<order;if(order>maxord)maxord=order;}else if(rl>=7&&re[0]=='!'&&re[5]=='!'&&re[rl-1]=='!'){return vay_b32_decode((const char*)re+6,(size_t)rl-7,wire,cap);}else return-1;}off=rd+(size_t)rdlen;}if(maxord<0)return-1;size_t total=0;for(int i=0;i<=maxord;i++){if(lens[i]<0)return-1;if(i<maxord&&lens[i]!=VAY_NAPTR_CHUNK_MAX)return-1;total+=(size_t)lens[i];}if(total>cap)return-1;memcpy(wire,tmp,total);return(int)total;}
int vay_dns_parse_down(const uint8_t *pkt, size_t len, uint8_t *wire, size_t cap){
  if(!pkt||!wire||len<12) return -1;
  int qd=(pkt[4]<<8)|pkt[5]; int an=(pkt[6]<<8)|pkt[7];
  size_t off=12;
  for(int i=0;i<qd;i++){ int n=skip_name(pkt,len,off); if(n<0||(size_t)n+4>len) return -1; off=(size_t)n+4; }
  uint8_t tmp[VAY_DOWN_WIRE_MAX]; memset(tmp,0,sizeof tmp);
  int got=0,seen=0; size_t wlen=0;
  for(int i=0;i<an;i++){
    int n=skip_name(pkt,len,off); if(n<0) return -1; off=(size_t)n;
    if(off+10>len) return -1;
    int type=(pkt[off]<<8)|pkt[off+1]; int rdlen=(pkt[off+8]<<8)|pkt[off+9]; off+=10;
    if(off+(size_t)rdlen>len) return -1;
    if(type==VAY_QTYPE_AAAA&&rdlen==16){
      const uint8_t *rd=pkt+off;
      if(rd[0]<0x20||rd[0]>=0x20+VAY_AAAA_RECORD_MAX) return -1;
      int idx=rd[0]-0x20; if(got&(1<<idx)) return -1; got|=1<<idx; seen++;
      if(idx==0){ wlen=rd[1]; memcpy(tmp,rd+2,14); }
      else memcpy(tmp+14+(idx-1)*15,rd+1,15);
    }
    off+=(size_t)rdlen;
  }
  if(seen){
    if(!(got&1)||wlen<3||wlen>VAY_DOWN_WIRE_MAX||wlen>cap) return -1;
    size_t rec=wlen<=14?1:1+(wlen-14+14)/15;
    for(size_t i=0;i<rec;i++) if(!(got&(1<<(int)i))) return -1;
    memcpy(wire,tmp,wlen); return (int)wlen;
  }
  return parse_naptr_multi(pkt,len,wire,cap); char b32[VAY_DOWN_B32_MAX+1];
  int n=vay_dns_parse_naptr(pkt,len,b32,sizeof b32);
  if(n<0) return -1;
  return vay_b32_decode(b32,(size_t)n,wire,cap);
}
int vay_qname_from_wire(const uint8_t *wire, size_t wlen, const char *domain,
                        char *out, size_t cap){
  char b32[VAY_B32_MAX+1]; int n=vay_b32_encode(wire,wlen,b32,sizeof b32); if(n<0) return -1;
  size_t o=0; int pos=0;
  while(pos<n){ int chunk=n-pos>63?63:n-pos;
    if(o+(size_t)chunk+1>=cap) return -1;
    memcpy(out+o,b32+pos,chunk); o+=chunk; pos+=chunk; out[o++]='.'; }
  size_t dl=strlen(domain); if(o+dl>=cap) return -1;
  memcpy(out+o,domain,dl+1); return (int)(o+dl);
}
int vay_wire_from_qname(const char *qname, const char *domain,
                        uint8_t *out, size_t cap){
  size_t ql=strlen(qname),dl=strlen(domain);
  if(ql<=dl+1||qname[ql-dl-1]!='.') return -1;
  if(strcasecmp(qname+ql-dl,domain)!=0) return -1;
  char b32[VAY_B32_MAX+1]; size_t o=0;
  for(size_t i=0;i<ql-dl-1;i++){ if(qname[i]=='.') continue; if(o>=sizeof b32-1) return -1; b32[o++]=qname[i]; }
  b32[o]=0; return vay_b32_decode(b32,o,out,cap);
}

/* SHA256 + HMAC + HKDF untuk subkunci c2s/s2c. */
typedef struct{uint32_t h[8];uint64_t len;uint8_t buf[64];size_t n;} sha256_ctx;
static uint32_t rotr32(uint32_t x,int n){return (x>>n)|(x<<(32-n));}
static void sha256_block(sha256_ctx*s,const uint8_t*p){
  static const uint32_t K[64]={0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2};
  uint32_t w[64];for(int i=0;i<16;i++)w[i]=((uint32_t)p[i*4]<<24)|((uint32_t)p[i*4+1]<<16)|((uint32_t)p[i*4+2]<<8)|p[i*4+3];
  for(int i=16;i<64;i++){uint32_t s0=rotr32(w[i-15],7)^rotr32(w[i-15],18)^(w[i-15]>>3);uint32_t s1=rotr32(w[i-2],17)^rotr32(w[i-2],19)^(w[i-2]>>10);w[i]=w[i-16]+s0+w[i-7]+s1;}
  uint32_t a=s->h[0],b=s->h[1],c=s->h[2],d=s->h[3],e=s->h[4],f=s->h[5],g=s->h[6],h=s->h[7];
  for(int i=0;i<64;i++){uint32_t S1=rotr32(e,6)^rotr32(e,11)^rotr32(e,25);uint32_t ch=(e&f)^((~e)&g);uint32_t t1=h+S1+ch+K[i]+w[i];uint32_t S0=rotr32(a,2)^rotr32(a,13)^rotr32(a,22);uint32_t mj=(a&b)^(a&c)^(b&c);uint32_t t2=S0+mj;h=g;g=f;f=e;e=d+t1;d=c;c=b;b=a;a=t1+t2;}
  s->h[0]+=a;s->h[1]+=b;s->h[2]+=c;s->h[3]+=d;s->h[4]+=e;s->h[5]+=f;s->h[6]+=g;s->h[7]+=h;
}
static void sha256_init(sha256_ctx*s){memcpy(s->h,(uint32_t[]){0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19},32);s->len=0;s->n=0;}
static void sha256_update(sha256_ctx*s,const uint8_t*data,size_t len){s->len+=len;while(len){size_t take=64-s->n;if(take>len)take=len;memcpy(s->buf+s->n,data,take);s->n+=take;data+=take;len-=take;if(s->n==64){sha256_block(s,s->buf);s->n=0;}}}
static void sha256_final(sha256_ctx*s,uint8_t out[32]){uint64_t bits=s->len*8;uint8_t pad=0x80;sha256_update(s,&pad,1);pad=0;while(s->n!=56)sha256_update(s,&pad,1);uint8_t lb[8];for(int i=0;i<8;i++)lb[i]=(uint8_t)(bits>>(56-8*i));s->len-=8;sha256_update(s,lb,8);for(int i=0;i<8;i++){out[i*4]=s->h[i]>>24;out[i*4+1]=s->h[i]>>16;out[i*4+2]=s->h[i]>>8;out[i*4+3]=s->h[i];}}
static void hmac_sha256(const uint8_t*key,size_t klen,const uint8_t*data,size_t dlen,uint8_t out[32]){
  uint8_t k[64]={0},ipad[64],opad[64],inner[32];
  if(klen>64){sha256_ctx s;sha256_init(&s);sha256_update(&s,key,klen);sha256_final(&s,k);}else memcpy(k,key,klen);
  for(int i=0;i<64;i++){ipad[i]=k[i]^0x36;opad[i]=k[i]^0x5c;}
  sha256_ctx s;sha256_init(&s);sha256_update(&s,ipad,64);sha256_update(&s,data,dlen);sha256_final(&s,inner);
  sha256_init(&s);sha256_update(&s,opad,64);sha256_update(&s,inner,32);sha256_final(&s,out);
}
void vay_derive_session_key(const uint8_t psk[32],const uint8_t salt_c[8],const uint8_t salt_s[8],int dir,uint8_t out[32]){
  uint8_t salt[16],prk[32],info[64];memcpy(salt,salt_c,8);memcpy(salt+8,salt_s,8);
  hmac_sha256(salt,16,psk,32,prk);
  const char*label=dir?"embeng-vaydns-v3 s2c":"embeng-vaydns-v3 c2s";size_t il=strlen(label);
  memcpy(info,label,il);info[il]=1;
  hmac_sha256(prk,32,info,il+1,out);
}
static void record_nonce(int dir,uint16_t cid,uint64_t ctr,uint8_t nonce[12]){nonce[0]=(uint8_t)dir;for(int i=0;i<8;i++)nonce[1+i]=(uint8_t)(ctr>>(56-8*i));nonce[9]=cid>>8;nonce[10]=cid;nonce[11]='V';}
int vay_record_seal(const uint8_t key[32],int dir,uint16_t cid,uint64_t ctr,const uint8_t*plain,size_t plen,uint8_t*out,size_t cap){
  if(cap<2+plen+16||plen+16>65535)return-1;uint8_t nonce[12],aad[5];record_nonce(dir,cid,ctr,nonce);
  size_t rlen=plen+16;aad[0]=(uint8_t)dir;aad[1]=cid>>8;aad[2]=cid;aad[3]=rlen>>8;aad[4]=rlen;
  out[0]=rlen>>8;out[1]=rlen;chacha_xor(key,nonce,1,plain,out+2,plen);
  aead_tag(key,nonce,aad,5,out+2,plen,out+2+plen);return(int)(2+rlen);
}
int vay_record_open(const uint8_t key[32],int dir,uint16_t cid,uint64_t ctr,const uint8_t*record,size_t rlen,uint8_t*plain,size_t cap){
  if(rlen<16||rlen-16>cap)return-1;size_t plen=rlen-16;uint8_t nonce[12],aad[5],tag[16];record_nonce(dir,cid,ctr,nonce);
  aad[0]=(uint8_t)dir;aad[1]=cid>>8;aad[2]=cid;aad[3]=rlen>>8;aad[4]=rlen;
  aead_tag(key,nonce,aad,5,record,plen,tag);
  uint8_t diff=0;for(int i=0;i<16;i++)diff|=tag[i]^record[plen+i];if(diff)return-1;
  chacha_xor(key,nonce,1,record,plain,plen);return(int)plen;
}
