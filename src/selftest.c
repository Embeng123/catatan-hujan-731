#include "vaydns.h"
#include <stdio.h>
#include <string.h>
#include <ctype.h>
static int fails = 0;
#define CHECK(c,m) do{if(!(c)){printf("GAGAL %s\n",m);fails++;}else printf("ok %s\n",m);}while(0)
int main(void){
uint8_t key[32];
CHECK(vay_hex32("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",key)==0,"psk hex");
uint8_t data[VAY_QUERY_WIRE_MAX];for(int i=0;i<VAY_QUERY_WIRE_MAX;i++)data[i]=(uint8_t)(i*37+11);
data[2]=VAY_WIRE_UDP;
char b32[256];int bl=vay_b32_encode(data,VAY_QUERY_WIRE_MAX,b32,sizeof b32);
CHECK(bl>0&&bl<=138,"base32 panjang query86");
int clean=1;for(int i=0;i<bl;i++)if(b32[i]=='='||isupper((unsigned char)b32[i]))clean=0;
CHECK(clean,"base32 lowercase tanpa padding");
uint8_t back[128];int dl=vay_b32_decode(b32,bl,back,sizeof back);
CHECK(dl==VAY_QUERY_WIRE_MAX&&!memcmp(data,back,VAY_QUERY_WIRE_MAX),"base32 roundtrip");
char qname[512];int ql=vay_qname_from_wire(data,VAY_QUERY_WIRE_MAX,"d.example.com",qname,sizeof qname);
CHECK(ql>0,"qname buat");
int labels_ok=1;char tmp[512];snprintf(tmp,sizeof tmp,"%s",qname);
for(char*t=strtok(tmp,".");t;t=strtok(NULL,"."))if(strlen(t)>63)labels_ok=0;
CHECK(labels_ok,"label <=63");
uint8_t wire2[128];int wl=vay_wire_from_qname(qname,"d.example.com",wire2,sizeof wire2);
CHECK(wl==VAY_QUERY_WIRE_MAX&&!memcmp(data,wire2,VAY_QUERY_WIRE_MAX)&&wire2[2]==VAY_WIRE_UDP,"qname gabung label flag tipe roundtrip");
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
CHECK(vay_record_open(k1,1,0x1234,4294967296ULL,sealed+2,sl-2,plain,sizeof plain)<0,"kunci arah lain ditolak");
pl=vay_record_open(k0,0,0x1234,4294967296ULL,sealed+2,sl-2,plain,sizeof plain);
CHECK(pl==(int)strlen(msg)&&!memcmp(plain,msg,pl),"record counter64 besar");
uint8_t uk0[32],uk1[32];
vay_derive_udp_key(key,salt_c,salt_s,0,uk0);
vay_derive_udp_key(key,salt_c,salt_s,1,uk1);
CHECK(memcmp(uk0,uk1,32)&&memcmp(uk0,k0,32)&&memcmp(uk1,k1,32),"subkunci udp beda arah dan dari kcp");
uint8_t upl[VAY_UDP_HDR+20]={0,7,0,9,0,1,127,0,0,1,0x0d,0xa6};
memcpy(upl+VAY_UDP_HDR,"stun-binding-request",20);
uint8_t usealed[128];
int usl=vay_seal(uk0,0,0x1234,0xdeadbeef,upl,sizeof upl,usealed,sizeof usealed);
CHECK(usl==(int)(2+4+sizeof upl+16)&&usealed[2]==0xde&&usealed[5]==0xef,"udp counter4 eksplisit");
uint32_t uctr=0;uint16_t ucid=0;uint8_t uplain[128];
int upl2=vay_open(uk0,0,usealed,usl,&ucid,&uctr,uplain,sizeof uplain);
CHECK(upl2==(int)sizeof upl&&ucid==0x1234&&uctr==0xdeadbeef&&!memcmp(uplain,upl,sizeof upl),"udp aead roundtrip");
CHECK(vay_open(uk1,1,usealed,usl,&ucid,&uctr,uplain,sizeof uplain)<0,"udp kunci arah lain ditolak");
vay_replay rp={0};
CHECK(vay_replay_check(&rp,10)==0&&vay_replay_check(&rp,12)==0&&vay_replay_check(&rp,11)==0&&vay_replay_check(&rp,11)<0&&vay_replay_check(&rp,10)<0,"udp replay window");
uint8_t big[100];for(int i=0;i<100;i++)big[i]=(uint8_t)(i*13+7);
static vay_frag slots[4];memset(slots,0,sizeof slots);
uint8_t out[VAY_UDP_DATA_MAX],fip[4];uint16_t fflow=0,fport=0;int done=-2;
int order[3]={2,0,1};
for(int k=0;k<3;k++){int idx=order[k];size_t off=(size_t)idx*VAY_UDP_FRAG_DATA;size_t chunk=100-off;if(chunk>VAY_UDP_FRAG_DATA)chunk=VAY_UDP_FRAG_DATA;
uint8_t fp[VAY_UDP_HDR+VAY_UDP_FRAG_DATA]={0,7,0,42,(uint8_t)idx,3,127,0,0,1,0x0d,0xa7};
memcpy(fp+VAY_UDP_HDR,big+off,chunk);
done=vay_frag_feed(slots,4,fp,VAY_UDP_HDR+chunk,1000,&fflow,fip,&fport,out,sizeof out);}
CHECK(done==100&&fflow==7&&fport==0x0da7&&!memcmp(out,big,100),"fragmentasi udp acak urutan utuh");
uint8_t q[512];int qlen=vay_dns_query(0x4242,qname,q,sizeof q);
CHECK(qlen>12,"dns query naptr edns");
char qn[512];uint16_t qt=0;size_t qend=0;
CHECK(vay_dns_parse_question(q,qlen,qn,sizeof qn,&qt,&qend)==0&&qt==35&&!strcmp(qn,qname),"dns parse question");
uint8_t down[VAY_DOWN_WIRE_MAX];for(int i=0;i<VAY_DOWN_WIRE_MAX;i++)down[i]=(uint8_t)(i*7+3);
int bl2=vay_dns_naptr_budget(qend,1);CHECK(bl2==VAY_NAPTR_CHUNK_MAX&&vay_dns_query_has_edns(q,qlen,qend)&&vay_dns_naptr_budget(260,1)==162,"naptr budget edns ringan satu RR");CHECK(vay_dns_naptr_budget(qend,0)==155,"naptr budget legacy 155");
uint8_t resp[2048];int rl=vay_dns_naptr_response_b64(q,qlen,qend,down,(size_t)bl2,resp,sizeof resp);
CHECK(rl>qlen&&rl<=512&&resp[6]==0&&resp[7]==1,"naptr respons upstream ringan <=512 satu RR");
uint8_t gotw[VAY_DOWN_WIRE_MAX];int gl=vay_dns_parse_down(resp,rl,gotw,sizeof gotw);
CHECK(gl==bl2&&!memcmp(gotw,down,(size_t)bl2),"naptr base64 upstream roundtrip");
uint8_t pq[512];int pqlen=vay_dns_query(0x4243,"abcdefghijkl.d.example.com",pq,sizeof pq);
size_t pqend=0;CHECK(vay_dns_parse_question(pq,pqlen,qn,sizeof qn,&qt,&pqend)==0&&qt==35,"dns parse poll");
int pbl=vay_dns_naptr_budget(pqend,1);CHECK(pbl==VAY_NAPTR_CHUNK_MAX,"naptr budget poll edns ringan");
rl=vay_dns_naptr_response_b64(pq,pqlen,pqend,down,(size_t)pbl,resp,sizeof resp);
CHECK(rl>pqlen&&rl<=512,"naptr respons poll ringan <=512");
CHECK(resp[pqend+6]==0&&resp[pqend+7]==0&&resp[pqend+8]==0&&resp[pqend+9]==0,"naptr ttl0");CHECK(((resp[6]<<8)|resp[7])==1,"naptr satu RR");CHECK(resp[pqend+16]==1&&resp[pqend+17]=='u',"naptr flags u");
/* urutan RR dibaca dari ORDER */
gl=vay_dns_parse_down(resp,rl,gotw,sizeof gotw);
CHECK(gl==pbl&&!memcmp(gotw,down,(size_t)pbl),"naptr multi-RR roundtrip");
char db32[VAY_DOWN_B32_MAX+1];int dbl=vay_b32_encode(down,155,db32,sizeof db32);
CHECK(dbl==248,"downstream b32 248");
int rl2=vay_dns_naptr_response(q,qlen,qend,db32,resp,sizeof resp);
CHECK(rl2>qlen,"dns respons naptr fallback");
gl=vay_dns_parse_down(resp,rl2,gotw,sizeof gotw);
CHECK(gl==155&&!memcmp(gotw,down,155),"naptr fallback roundtrip");
printf(fails?"SELFTEST GAGAL %d\n":"SELFTEST LULUS\n",fails);
return fails?1:0;
}
