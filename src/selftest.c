#include "vaydns.h"
#include <stdio.h>
#include <string.h>
#include <ctype.h>
static int fails=0;
#define CHECK(c,m) do{if(!(c)){printf("GAGAL %s\n",m);fails++;}else printf("ok %s\n",m);}while(0)
int main(void){
  uint8_t key[32];
  CHECK(vay_hex32("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",key)==0,"psk hex");
  uint8_t data[102];for(int i=0;i<102;i++)data[i]=(uint8_t)(i*37+11);
  char b32[256];int bl=vay_b32_encode(data,102,b32,sizeof b32);
  CHECK(bl>0&&bl<=164,"base32 panjang");
  int clean=1;for(int i=0;i<bl;i++)if(b32[i]=='='||isupper((unsigned char)b32[i]))clean=0;
  CHECK(clean,"base32 lowercase tanpa padding");
  uint8_t back[128];int dl=vay_b32_decode(b32,bl,back,sizeof back);
  CHECK(dl==102&&!memcmp(data,back,102),"base32 roundtrip");
  char qname[512];int ql=vay_qname_from_wire(data,102,"d.example.com",qname,sizeof qname);
  CHECK(ql>0,"qname buat");
  int labels_ok=1;char tmp[512];snprintf(tmp,sizeof tmp,"%s",qname);
  for(char*t=strtok(tmp,".");t;t=strtok(NULL,"."))if(strlen(t)>63)labels_ok=0;
  CHECK(labels_ok,"label <=63");
  uint8_t wire2[128];int wl=vay_wire_from_qname(qname,"d.example.com",wire2,sizeof wire2);
  CHECK(wl==102&&!memcmp(data,wire2,102),"qname gabung label roundtrip");
  const char*msg="halo vaydns kcp naptr";uint8_t sealed[128];
  int sl=vay_seal(key,0,0x1234,1000,(const uint8_t*)msg,strlen(msg),sealed,sizeof sealed);
  CHECK(sl==(int)(6+strlen(msg)+16),"seal panjang");
  uint16_t cid=0;uint32_t ctr=0;uint8_t plain[128];
  int pl=vay_open(key,0,sealed,sl,&cid,&ctr,plain,sizeof plain);
  CHECK(pl==(int)strlen(msg)&&cid==0x1234&&ctr==1000&&!memcmp(plain,msg,pl),"aead roundtrip cid ctr");
  sealed[sl-1]^=1;
  CHECK(vay_open(key,0,sealed,sl,&cid,&ctr,plain,sizeof plain)<0,"tag rusak ditolak");
  sl=vay_seal(key,0,0x1234,1001,(const uint8_t*)msg,strlen(msg),sealed,sizeof sealed);
  CHECK(vay_open(key,1,sealed,sl,&cid,&ctr,plain,sizeof plain)<0,"arah salah ditolak");
  vay_replay rp={0};
  CHECK(vay_replay_check(&rp,100)==0,"replay pertama");
  CHECK(vay_replay_check(&rp,100)<0,"replay duplikat ditolak");
  CHECK(vay_replay_check(&rp,99)==0,"replay urut mundur dalam jendela");
  CHECK(vay_replay_check(&rp,10)<0,"replay terlalu tua ditolak");
  uint8_t q[512];int qlen=vay_dns_make_query(0x4242,qname,q,sizeof q);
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
