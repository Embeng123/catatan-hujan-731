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
  if (getrandom(buf, len, 0) == (ssize_t)len) return;
#else
  int fd = open("/dev/urandom", O_RDONLY);
  if (fd >= 0) { ssize_t n = read(fd, buf, len); close(fd); if (n == (ssize_t)len) return; }
#endif
  uint8_t *p = buf; uint64_t x = vay_now_ms() ^ (uint64_t)(uintptr_t)buf;
  for (size_t i = 0; i < len; i++) { x ^= x << 13; x ^= x >> 7; x ^= x << 17; p[i] = (uint8_t)x; }
}

/* ChaCha20-Poly1305 RFC 8439. */
static uint32_t ld32(const uint8_t *p){return (uint32_t)p[0]|((uint32_t)p[1]<<8)|((uint32_t)p[2]<<16)|((uint32_t)p[3]<<24);}

static void chacha_xor(const uint8_t key[32],const uint8_t nonce[12],uint32_t ctr,const uint8_t *in,uint8_t *out,size_t len); void vay_derive_session_key(const uint8_t psk[32],const uint8_t salt_c[8],const uint8_t salt_s[8],int dir,uint8_t out[32]){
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
int vay_dns_query(uint16_t id, const char *qname, uint8_t *out, size_t cap){
  if(cap<17) return -1; memset(out,0,12);
  out[0]=id>>8; out[1]=id; out[2]=0x01; out[5]=1;
  int n=put_name(qname,out+12,cap-12); if(n<0) return -1;
  size_t o=12+(size_t)n; if(o+4>cap) return -1;
  out[o]=0; out[o+1]=VAY_QTYPE_NAPTR; out[o+2]=0; out[o+3]=1; return (int)(o+4);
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
  out[o++]=0; out[o++]=1; out[o++]=out[o++]=0;out[o++]=0;out[o++]=0;
  out[o++]=(uint8_t)(rdlen>>8); out[o++]=(uint8_t)rdlen;
  out[o++]=out[o++]=0;out[o++]=0;out[o++]=0;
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
int vay_qname_from_wire(const uint8_t *wire, size_t wlen, const char *domain,
                        char *out, size_t cap){
  char b32[VAY_B32_MAX+1]; int n=vay_b32_encode(wire,wlen,b32,sizeof b32); if(n<0) return -1;
  size_t o=0; int pos=0;
  while(pos<n){ int chunk=n-pos>62?62:n-pos;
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
