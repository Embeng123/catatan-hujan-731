#include "vaydns.h"
#include <stdio.h>
#include <string.h>
#include <ctype.h>
static int fails=0;
#define CHECK(c,m) do{if(!(c)){printf("GAGAL %s\n",m);fails++;}else printf("ok %s\n",m);}while(0)
int main(void){
  uint8_t key[32];
  CHECK(vay_hex32("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",key)==0,"psk hex");
  uint8_t data[82];for(int i=0;i<82;i++)data[i]=(uint8_t)(i*37+11);
  char b32[256];int bl=vay_b32_encode(data,82,b32,sizeof b32);
  CHECK(bl>0&&bl<=132,"base32 panjang wire82");
  int clean=1;for(int i=0;i<bl;i++)if(b32[i]=='='||isupper((unsigned char)b32[i]))clean=0;
  CHECK(clean,"base32 lowercase tanpa padding");
  uint8_t back[128];int dl=vay_b32_decode(b32,bl,back,sizeof back);
  CHECK(dl==82&&!memcmp(data,back,82),"base32 roundtrip");
  char qname[512];int ql=vay_qname_from_wire(data,82,"d.example.com",qname,sizeof qname);
  CHECK(ql>0,"qname buat");
  int labels_ok=1;char tmp[512];snprintf(tmp,sizeof tmp,"%s",qname);
  for(char*t=strtok(tmp,".");t;t=strtok(NULL,"."))if(strlen(t)>63)labels_ok=0;
  CHECK(labels_ok,"label <63");
  uint8_t wire2[128];int wl=vay_wire_from_qname(qname,"d.example.com",wire2,sizeof wire2);
  CHECK(wl==82&&!memcmp(data,wire2,82),"qname gabung label roundtrip");
  uint8_t salt_c[8]={1,2,3,4,5,6,7,8},salt_s[8]={9,10,11,12,13,14,15,16},salt_s2[8]={9,10,11,12,13,14,15,17};
  uint8_t k0[32],k1[32],k0b[32];
  vay_derive_session_key(key,salt_c,salt_s,0,k0);
  vay_derive_session_key(key,salt_c,salt_s,1,k1);
  vay_derive_session_key(key,salt_c,salt_s2,0,k0b);
  CHECK(memcmp(k0,k1,32)&&memcmp(k0,k0b,32),"kunci sesi beda arah dan salt");
  const char*msg="halo vaydns kcp naptr";uint8_t sealed[128];
  int sl=vay_record_seal(k0,0,0x1234,0,(const uint8_t*)msg,strlen(msg),sealed,sizeof sealed);
  CHECK(sl==(int)(2+strlen(msg)+16)&&sealed[0]==0&&sealed[1]==strlen(msg)+16,"record len2 ct tag16");
  uint8_t plain[128];
  int pl=vay_record_open(k0,0,0x1234,0,sealed+2,sl-2,plain,sizeof plain);
  CHECK(pl==(int)strlen(msg)&&!memcmp(plain,msg,pl),"record aead roundtrip counter64-0");
  sealed[sl-1]^=1;
  CHECK(vay_record_open(k0,0,0x1234,0,sealed+2,sl-2,plain,sizeof plain)<0,"tag rusak ditolak");
  sl=vay_record_seal(k0,0,0x1234,4294967296ULL,(const uint8_t*)msg,strlen(msg),sealed,sizeof sealed);
  CHECK(vay_record_open(k1,1,0x1234,4294967296ULL,sealed+2,sl-2,plain,sizeof plain)<0,"kunci arah lain ditolak");CHECK(vay_record_open(k0,0,0x1234,4294967296ULL,sealed+2,sl-2,plain,sizeof plain)==(int)strlen(msg),"counter64 besar roundtrip");
  uint8_t q[512];int qlen=vay_dns_query(0x4242,qname,q,sizeof q);
  CHECK(qlen>12,"dns query naptr");
  char qn[512];uint16_t qt=0;size_t qend=0;
  CHECK(vay_dns_parse_question(q,qlen,qn,sizeof qn,&qt,&qend)==0&&qt==35&&!strcmp(qn,qname),"dns parse question qtype35");
  uint8_t resp[1024];int rl=vay_dns_naptr_response(q,qlen,qend,b32,resp,sizeof resp);
  CHECK(rl>qlen,"dns respons naptr");
  char got[256];int gl=vay_dns_parse_naptr(resp,rl,got,sizeof got);
  CHECK(gl==bl&&!memcmp(got,b32,bl),"naptr regexp roundtrip");
  printf(fails?"SELFTEST GAGAL %d\n":"SELFTEST LULUS\n",fails);
  return fails?1:0;
}
