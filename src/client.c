#define _POSIX_C_SOURCE 200809L
#include "vaydns.h"
#include "ikcp.h"
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>
#define MAX_STREAMS 64
#define MAX_INFLIGHT 32
volatile sig_atomic_t vay_stop=0;
typedef struct{int fd;uint32_t id;int state;uint8_t in[8192];size_t in_len;uint8_t out[65536];size_t out_len,out_off;} stream;
typedef struct{
  char domain[256];struct sockaddr_in resolver;
  uint8_t key[32],tx_key[32],rx_key[32],salt_c[8],salt_s[8];
  uint16_t client_id;uint64_t tx_counter,rx_counter;int handshake;
  ikcpcb*kcp;int dns_fd,listen_fd;stream streams[MAX_STREAMS];uint32_t next_id;
  uint8_t kcp_in[65536];size_t kcp_in_len;
  uint8_t pending[262144];size_t pending_len;
  uint8_t upq[256][VAY_WIRE_MAX];int upq_len[256],upq_head,upq_tail;
  int inflight;uint16_t query_id;uint64_t last_poll,last_send;
} client;
static client*G;
static void set_nonblock(int fd){int f=fcntl(fd,F_GETFL,0);fcntl(fd,F_SETFL,f|O_NONBLOCK);}
static int kcp_output(const char*buf,int len,ikcpcb*kcp,void*user){
  (void)kcp;client*c=user;int next=(c->upq_tail+1)%256;
  if(next==c->upq_head||len>VAY_KCP_MTU)return 0;
  c->upq[c->upq_tail][0]=c->client_id>>8;c->upq[c->upq_tail][1]=c->client_id;
  memcpy(c->upq[c->upq_tail]+2,buf,len);c->upq_len[c->upq_tail]=len+2;c->upq_tail=next;return 0;
}
static void send_record(client*c,const uint8_t*frame,size_t len){
  uint8_t rec[2+VAY_FRAME_HDR+VAY_FRAME_DATA_MAX+16];
  int n=vay_record_seal(c->tx_key,0,c->client_id,c->tx_counter++,frame,len,rec,sizeof rec);
  if(n<0)return;ikcp_send(c->kcp,(const char*)rec,n);
}
static void send_frame(client*c,uint32_t id,int type,const uint8_t*data,size_t len){
  uint8_t f[VAY_FRAME_HDR+VAY_FRAME_DATA_MAX];if(len>VAY_FRAME_DATA_MAX)len=VAY_FRAME_DATA_MAX;
  f[0]=id>>24;f[1]=id>>16;f[2]=id>>8;f[3]=id;f[4]=type;f[5]=len>>8;f[6]=len;
  if(len)memcpy(f+7,data,len);
  if(!c->handshake){ if(c->pending_len+7+len<=sizeof c->pending){memcpy(c->pending+c->pending_len,f,7+len);c->pending_len+=7+len;} return; }
  send_record(c,f,7+len);
}
static void flush_pending(client*c){size_t off=0;while(c->pending_len-off>=7){size_t len=((size_t)c->pending[off+5]<<8)|c->pending[off+6];if(c->pending_len-off<7+len)break;send_record(c,c->pending+off,7+len);off+=7+len;}c->pending_len=0;}
static stream*find_stream(client*c,uint32_t id){for(int i=0;i<MAX_STREAMS;i++)if(c->streams[i].fd>=0&&c->streams[i].id==id)return &c->streams[i];return NULL;}
static void close_stream(client*c,stream*s,int notify){if(s->fd<0)return;if(notify)send_frame(c,s->id,VAY_F_CLOSE,NULL,0);close(s->fd);s->fd=-1;s->in_len=s->out_len=s->out_off=0;}
static void queue_out(stream*s,const uint8_t*data,size_t len){if(s->out_off){memmove(s->out,s->out+s->out_off,s->out_len-s->out_off);s->out_len-=s->out_off;s->out_off=0;}if(len>sizeof s->out-s->out_len)len=sizeof s->out-s->out_len;memcpy(s->out+s->out_len,data,len);s->out_len+=len;}
static void handle_frame(client*c,const uint8_t*f,size_t len){
  if(len<VAY_FRAME_HDR)return;uint32_t id=((uint32_t)f[0]<<24)|((uint32_t)f[1]<<16)|((uint32_t)f[2]<<8)|f[3];
  int type=f[4];size_t plen=((size_t)f[5]<<8)|f[6];if(plen>len-7)return;stream*s=find_stream(c,id);if(!s)return;
  if(type==VAY_F_OPEN_OK){s->state=4;uint8_t r[10]={5,0,0,1,127,0,0,1,0,0};queue_out(s,r,10);}
  else if(type==VAY_F_OPEN_FAIL){uint8_t r[10]={5,5,0,1,0,0,0,0,0,0};queue_out(s,r,10);s->state=5;}
  else if(type==VAY_F_DATA)queue_out(s,f+7,plen);
  else if(type==VAY_F_CLOSE){if(s->out_len>s->out_off)s->state=5;else close_stream(c,s,0);}
}
static void drain_kcp(client*c){
  for(;;){int n=ikcp_recv(c->kcp,(char*)c->kcp_in+c->kcp_in_len,(int)(sizeof c->kcp_in-c->kcp_in_len));if(n<=0)break;c->kcp_in_len+=n;
    size_t off=0;
    for(;;){
      if(!c->handshake){
        if(c->kcp_in_len-off<VAY_HELLO_LEN)break;
        uint8_t*h=c->kcp_in+off;
        if(h[0]!='V'||h[1]!='1'||(((uint16_t)h[10]<<8)|h[11])!=c->client_id){fprintf(stderr,"[vaydns] handshake server tidak valid\n");off=c->kcp_in_len;break;}
        memcpy(c->salt_s,h+2,8);
        vay_derive_session_key(c->key,c->salt_c,c->salt_s,0,c->tx_key);
        vay_derive_session_key(c->key,c->salt_c,c->salt_s,1,c->rx_key);
        c->handshake=1;c->tx_counter=0;c->rx_counter=0;off+=VAY_HELLO_LEN;
        fprintf(stderr,"[vaydns] handshake salt sesi selesai client_id=%u\n",c->client_id);
        flush_pending(c);continue;
      }
      if(c->kcp_in_len-off<2)break;
      size_t rlen=((size_t)c->kcp_in[off]<<8)|c->kcp_in[off+1];
      if(rlen<7+16||rlen>VAY_FRAME_HDR+VAY_FRAME_DATA_MAX+16){fprintf(stderr,"[vaydns] record len tidak valid %zu\n",rlen);off=c->kcp_in_len;break;}
      if(c->kcp_in_len-off<2+rlen)break;
      uint8_t plain[VAY_FRAME_HDR+VAY_FRAME_DATA_MAX];
      int pl=vay_record_open(c->rx_key,1,c->client_id,c->rx_counter,c->kcp_in+off+2,rlen,plain,sizeof plain);
      if(pl<0){fprintf(stderr,"[vaydns] record AEAD ditolak harap=%llu\n",(unsigned long long)c->rx_counter);off+=2+rlen;continue;}
      c->rx_counter++;handle_frame(c,plain,pl);off+=2+rlen;
    }
    memmove(c->kcp_in,c->kcp_in+off,c->kcp_in_len-off);c->kcp_in_len-=off;
    if(c->kcp_in_len>=sizeof c->kcp_in)c->kcp_in_len=0;
  }
}
static void send_dns(client*c,const uint8_t*wire,int wlen){
  char qname[512];if(vay_qname_from_wire(wire,wlen,c->domain,qname,sizeof qname)<0)return;
  uint8_t q[1024];int qlen=vay_dns_query(c->query_id++,qname,q,sizeof q);if(qlen<0)return;
  sendto(c->dns_fd,q,qlen,0,(struct sockaddr*)&c->resolver,sizeof c->resolver);
  c->inflight++;c->last_send=vay_now_ms();
}
static void pacer(client*c){
  uint64_t now=vay_now_ms();int active=c->upq_head!=c->upq_tail||ikcp_waitsnd(c->kcp)>0;
  uint64_t interval=active?5:500;
  if(c->inflight>=MAX_INFLIGHT)return;
  if(c->upq_head!=c->upq_tail){
    while(c->upq_head!=c->upq_tail&&c->inflight<MAX_INFLIGHT){send_dns(c,c->upq[c->upq_head],c->upq_len[c->upq_head]);c->upq_head=(c->upq_head+1)%256;}
    c->last_poll=now;return;
  }
  if(now-c->last_poll>=interval){uint8_t poll[2]={c->client_id>>8,c->client_id};send_dns(c,poll,2);c->last_poll=now;}
}
static void on_dns_one(client*c){
  uint8_t pkt[2048];ssize_t n=recv(c->dns_fd,pkt,sizeof pkt,0);if(n<=0)return;if(c->inflight>0)c->inflight--;
  char b32[VAY_B32_MAX+8];int bl=vay_dns_parse_naptr(pkt,n,b32,sizeof b32);if(bl<0)return;
  uint8_t wire[VAY_WIRE_MAX+16];int wl=vay_b32_decode(b32,bl,wire,sizeof wire);if(wl<2)return;
  uint16_t cid=((uint16_t)wire[0]<<8)|wire[1];if(cid!=c->client_id)return;
  if(wl>2)ikcp_input(c->kcp,(const char*)wire+2,wl-2);
  drain_kcp(c);
}
static void on_dns(client*c){for(int i=0;i<64;i++){struct pollfd p={c->dns_fd,POLLIN,0};if(poll(&p,1,0)<=0)break;on_dns_one(c);}} static void socks_process(client*c,stream*s){
  if(s->state==1){if(s->in_len<2||s->in_len<2u+s->in[1])return;if(s->in[0]!=5){close_stream(c,s,0);return;}uint8_t r[2]={5,0};queue_out(s,r,2);s->state=2;s->in_len=0;return;}
  if(s->state==2){if(s->in_len<4)return;if(s->in[0]!=5||s->in[1]!=1){close_stream(c,s,0);return;}
    char host[256];int port=0;size_t need=0;
    if(s->in[3]==1){need=10;if(s->in_len<need)return;snprintf(host,sizeof host,"%u.%u.%u.%u",s->in[4],s->in[5],s->in[6],s->in[7]);port=(s->in[8]<<8)|s->in[9];}
    else if(s->in[3]==3){if(s->in_len<5)return;size_t hl=s->in[4];need=5+hl+2;if(s->in_len<need||hl>=sizeof host)return;memcpy(host,s->in+5,hl);host[hl]=0;port=(s->in[5+hl]<<8)|s->in[6+hl];}
    else if(s->in[3]==4){need=22;if(s->in_len<need)return;inet_ntop(AF_INET6,s->in+4,host,sizeof host);port=(s->in[20]<<8)|s->in[21];}
    else{close_stream(c,s,0);return;}
    char target[300];snprintf(target,sizeof target,"%s:%d",host,port);
    send_frame(c,s->id,VAY_F_OPEN,(const uint8_t*)target,strlen(target));s->state=3;
    memmove(s->in,s->in+need,s->in_len-need);s->in_len-=need;}
}
static void stream_readable(client*c,stream*s){
  ssize_t n=recv(s->fd,s->in+s->in_len,sizeof s->in-s->in_len,0);
  if(n<=0){if(n==0||errno!=EAGAIN)close_stream(c,s,s->state>=3);return;}
  s->in_len+=n;if(s->state<3){socks_process(c,s);if(s->fd<0)return;}
  if(s->state==4&&s->in_len){size_t off=0;while(off<s->in_len){size_t chunk=s->in_len-off;if(chunk>VAY_FRAME_DATA_MAX)chunk=VAY_FRAME_DATA_MAX;if(ikcp_waitsnd(c->kcp)>256)break;send_frame(c,s->id,VAY_F_DATA,s->in+off,chunk);off+=chunk;}memmove(s->in,s->in+off,s->in_len-off);s->in_len-=off;}
}
static int parse_resolver(const char*s,struct sockaddr_in*out){char buf[256];snprintf(buf,sizeof buf,"%s",s);char*colon=strrchr(buf,':');int port=53;if(colon){*colon=0;port=atoi(colon+1);}memset(out,0,sizeof*out);out->sin_family=AF_INET;out->sin_port=htons(port);return inet_pton(AF_INET,buf,&out->sin_addr)==1?0:-1;}
int vay_client_run(const char*domain,const char*resolver,const char*psk_hex,int socks_port){
  client*c=calloc(1,sizeof*c);if(!c)return-1;G=c;snprintf(c->domain,sizeof c->domain,"%s",domain);
  if(parse_resolver(resolver,&c->resolver)<0||vay_hex32(psk_hex,c->key)<0){free(c);return-1;}
  vay_random(&c->client_id,2);if(!c->client_id)c->client_id=1;vay_random(c->salt_c,8);vay_random(&c->query_id,2);c->next_id=1;
  for(int i=0;i<MAX_STREAMS;i++)c->streams[i].fd=-1;
  c->kcp=ikcp_create(c->client_id,c);if(!c->kcp){free(c);return-1;}
  ikcp_setoutput(c->kcp,kcp_output);ikcp_setmtu(c->kcp,VAY_KCP_MTU);ikcp_nodelay(c->kcp,1,10,2,1);ikcp_wndsize(c->kcp,128,128);c->kcp->rx_minrto=200;
  uint8_t hello[VAY_HELLO_LEN];hello[0]='V';hello[1]='1';memcpy(hello+2,c->salt_c,8);hello[10]=c->client_id>>8;hello[11]=c->client_id;
  ikcp_send(c->kcp,(const char*)hello,sizeof hello);
  c->dns_fd=socket(AF_INET,SOCK_DGRAM,0);c->listen_fd=socket(AF_INET,SOCK_STREAM,0);
  int one=1;setsockopt(c->listen_fd,SOL_SOCKET,SO_REUSEADDR,&one,sizeof one);
  struct sockaddr_in a={0};a.sin_family=AF_INET;a.sin_port=htons(socks_port);a.sin_addr.s_addr=htonl(INADDR_LOOPBACK);
  if(c->dns_fd<0||c->listen_fd<0||bind(c->listen_fd,(struct sockaddr*)&a,sizeof a)<0||listen(c->listen_fd,64)<0){perror("client socket");return-1;}
  set_nonblock(c->dns_fd);set_nonblock(c->listen_fd);
  fprintf(stderr,"[vaydns] client_id=%u domain=%s resolver=%s socks=127.0.0.1:%d qtype=NAPTR mtu=%d AEAD-di-atas-KCP\n",c->client_id,c->domain,resolver,socks_port,VAY_KCP_MTU);
  vay_stop=0;
  while(!vay_stop){
    struct pollfd pf[2+MAX_STREAMS];int idx[2+MAX_STREAMS];int np=0;
    pf[np]=(struct pollfd){c->dns_fd,POLLIN,0};idx[np++]=-2;pf[np]=(struct pollfd){c->listen_fd,POLLIN,0};idx[np++]=-1;
    for(int i=0;i<MAX_STREAMS;i++)if(c->streams[i].fd>=0){short ev=POLLIN;if(c->streams[i].out_len>c->streams[i].out_off)ev|=POLLOUT;pf[np]=(struct pollfd){c->streams[i].fd,ev,0};idx[np++]=i;}
    int r=poll(pf,np,10);if(r<0&&errno!=EINTR)break;
    for(int i=0;i<np;i++){if(!pf[i].revents)continue;
      if(idx[i]==-2)on_dns(c);
      else if(idx[i]==-1){int fd=accept(c->listen_fd,NULL,NULL);if(fd>=0){set_nonblock(fd);int placed=0;for(int j=0;j<MAX_STREAMS;j++)if(c->streams[j].fd<0){memset(&c->streams[j],0,sizeof(stream));c->streams[j].fd=fd;c->streams[j].id=c->next_id++;c->streams[j].state=1;placed=1;break;}if(!placed)close(fd);}}
      else{stream*s=&c->streams[idx[i]];if(pf[i].revents&POLLIN)stream_readable(c,s);
        if(s->fd>=0&&(pf[i].revents&POLLOUT)){ssize_t n=send(s->fd,s->out+s->out_off,s->out_len-s->out_off,0);if(n>0){s->out_off+=n;if(s->out_off>=s->out_len){s->out_len=s->out_off=0;if(s->state==5)close_stream(c,s,0);}}else if(n<0&&errno!=EAGAIN)close_stream(c,s,1);}
        if(s->fd>=0&&(pf[i].revents&(POLLHUP|POLLERR)))close_stream(c,s,s->state>=3);}}
    ikcp_update(c->kcp,(IUINT32)vay_now_ms());drain_kcp(c);
    for(int i=0;i<MAX_STREAMS;i++){stream*s=&c->streams[i];if(s->fd>=0&&s->state==4&&s->in_len&&ikcp_waitsnd(c->kcp)<=256){size_t chunk=s->in_len>VAY_FRAME_DATA_MAX?VAY_FRAME_DATA_MAX:s->in_len;send_frame(c,s->id,VAY_F_DATA,s->in,chunk);memmove(s->in,s->in+chunk,s->in_len-chunk);s->in_len-=chunk;}}
    pacer(c);if(vay_now_ms()-c->last_send>3000)c->inflight=0;
  }
  ikcp_release(c->kcp);close(c->dns_fd);close(c->listen_fd);free(c);G=NULL;return 0;
}
void vay_client_stop(void){vay_stop=1;}
#ifndef VAY_NO_MAIN
static void on_sig(int s){(void)s;vay_stop=1;}
int main(int argc,char**argv){const char*domain=NULL,*resolver="8.8.8.8:53",*psk=getenv("VAYDNS_PSK");int port=1080;
  for(int i=1;i<argc;i++){if(!strcmp(argv[i],"--domain")&&i+1<argc)domain=argv[++i];else if(!strcmp(argv[i],"--resolver")&&i+1<argc)resolver=argv[++i];else if(!strcmp(argv[i],"--psk")&&i+1<argc)psk=argv[++i];else if(!strcmp(argv[i],"--socks")&&i+1<argc)port=atoi(argv[++i]);}
  if(!domain||!psk){fprintf(stderr,"pakai: %s --domain d.example --resolver 8.8.8.8:53 --psk <64hex> [--socks 1080]\n",argv[0]);return 2;}
  signal(SIGINT,on_sig);signal(SIGTERM,on_sig);return vay_client_run(domain,resolver,psk,port);}
#endif
