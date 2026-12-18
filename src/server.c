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
#define MAX_SESSIONS 64
#define MAX_STREAMS 64
static volatile sig_atomic_t stop_flag=0;
typedef struct session session;
typedef struct{int fd;uint32_t id;int connecting;uint8_t out[65536];size_t out_len,out_off;} stream;
struct session{
  int used,handshake;uint16_t client_id;uint64_t tx_counter,rx_counter;
  uint8_t salt_c[8],salt_s[8],tx_key[32],rx_key[32];ikcpcb*kcp;
  uint64_t last_seen;stream streams[MAX_STREAMS];
  uint8_t kcp_in[65536];size_t kcp_in_len;
  uint8_t downq[256][VAY_WIRE_MAX];int downq_len[256],downq_head,downq_tail;
};
typedef struct{char domain[256];uint8_t key[32];int dns_fd;session sessions[MAX_SESSIONS];} server;
static server*G;
static void set_nonblock(int fd){int f=fcntl(fd,F_GETFL,0);fcntl(fd,F_SETFL,f|O_NONBLOCK);}
static int kcp_output(const char*buf,int len,ikcpcb*kcp,void*user){(void)kcp;session*s=user;int next=(s->downq_tail+1)%256;if(next==s->downq_head||len>VAY_KCP_MTU)return 0;s->downq[s->downq_tail][0]=s->client_id>>8;s->downq[s->downq_tail][1]=s->client_id;memcpy(s->downq[s->downq_tail]+2,buf,len);s->downq_len[s->downq_tail]=len+2;s->downq_tail=next;return 0;}
static void send_frame(session*s,uint32_t id,int type,const uint8_t*data,size_t len){
  if(!s->handshake)return;
  uint8_t f[VAY_FRAME_HDR+VAY_FRAME_DATA_MAX];if(len>VAY_FRAME_DATA_MAX)len=VAY_FRAME_DATA_MAX;
  f[0]=id>>24;f[1]=id>>16;f[2]=id>>8;f[3]=id;f[4]=type;f[5]=len>>8;f[6]=len;if(len)memcpy(f+7,data,len);
  uint8_t rec[2+VAY_FRAME_HDR+VAY_FRAME_DATA_MAX+16];
  int n=vay_record_seal(s->tx_key,1,s->client_id,s->tx_counter++,f,7+len,rec,sizeof rec);if(n<0)return;
  ikcp_send(s->kcp,(const char*)rec,n);
}
static stream*find_stream(session*s,uint32_t id){for(int i=0;i<MAX_STREAMS;i++)if(s->streams[i].fd>=0&&s->streams[i].id==id)return &s->streams[i];return NULL;}
static void close_stream(session*s,stream*st,int notify){if(st->fd<0)return;if(notify)send_frame(s,st->id,VAY_F_CLOSE,NULL,0);close(st->fd);st->fd=-1;st->out_len=st->out_off=0;st->connecting=0;}
static void queue_out(stream*st,const uint8_t*data,size_t len){if(st->out_off){memmove(st->out,st->out+st->out_off,st->out_len-st->out_off);st->out_len-=st->out_off;st->out_off=0;}if(len>sizeof st->out-st->out_len)len=sizeof st->out-st->out_len;memcpy(st->out+st->out_len,data,len);st->out_len+=len;}
static int connect_target(const char*target){char buf[300];snprintf(buf,sizeof buf,"%s",target);char*colon=strrchr(buf,':');if(!colon)return-1;*colon=0;struct addrinfo hints={0},*res=NULL;hints.ai_socktype=SOCK_STREAM;hints.ai_family=AF_UNSPEC;if(getaddrinfo(buf,colon+1,&hints,&res)!=0)return-1;int fd=-1;for(struct addrinfo*ai=res;ai;ai=ai->ai_next){fd=socket(ai->ai_family,ai->ai_socktype,ai->ai_protocol);if(fd<0)continue;set_nonblock(fd);int r=connect(fd,ai->ai_addr,ai->ai_addrlen);if(r==0||errno==EINPROGRESS)break;close(fd);fd=-1;}freeaddrinfo(res);return fd;}
static void handle_frame(session*s,const uint8_t*f,size_t len){
  if(len<VAY_FRAME_HDR)return;uint32_t id=((uint32_t)f[0]<<24)|((uint32_t)f[1]<<16)|((uint32_t)f[2]<<8)|f[3];int type=f[4];size_t plen=((size_t)f[5]<<8)|f[6];if(plen>len-7)return;
  if(type==VAY_F_OPEN){if(find_stream(s,id))return;char target[300];if(plen>=sizeof target){send_frame(s,id,VAY_F_OPEN_FAIL,NULL,0);return;}memcpy(target,f+7,plen);target[plen]=0;int fd=connect_target(target);if(fd<0){send_frame(s,id,VAY_F_OPEN_FAIL,NULL,0);return;}for(int i=0;i<MAX_STREAMS;i++)if(s->streams[i].fd<0){memset(&s->streams[i],0,sizeof(stream));s->streams[i].fd=fd;s->streams[i].id=id;s->streams[i].connecting=1;return;}close(fd);send_frame(s,id,VAY_F_OPEN_FAIL,NULL,0);}
  else if(type==VAY_F_DATA){stream*st=find_stream(s,id);if(st)queue_out(st,f+7,plen);}
  else if(type==VAY_F_CLOSE){stream*st=find_stream(s,id);if(st)close_stream(s,st,0);}
}
static void drain_kcp(session*s){
  for(;;){int n=ikcp_recv(s->kcp,(char*)s->kcp_in+s->kcp_in_len,(int)(sizeof s->kcp_in-s->kcp_in_len));if(n<=0)break;s->kcp_in_len+=n;size_t off=0;
    for(;;){
      if(!s->handshake){if(s->kcp_in_len-off<VAY_HELLO_LEN)break;uint8_t*h=s->kcp_in+off;
        if(h[0]!='V'||h[1]!='1'||(((uint16_t)h[10]<<8)|h[11])!=s->client_id){fprintf(stderr,"[vaydns] handshake client tidak valid cid=%u\n",s->client_id);off=s->kcp_in_len;break;}
        memcpy(s->salt_c,h+2,8);vay_random(s->salt_s,8);
        vay_derive_session_key(G->key,s->salt_c,s->salt_s,0,s->rx_key);
        vay_derive_session_key(G->key,s->salt_c,s->salt_s,1,s->tx_key);
        s->handshake=1;s->tx_counter=0;s->rx_counter=0;off+=VAY_HELLO_LEN;
        uint8_t hello[VAY_HELLO_LEN];hello[0]='V';hello[1]='1';memcpy(hello+2,s->salt_s,8);hello[10]=s->client_id>>8;hello[11]=s->client_id;
        ikcp_send(s->kcp,(const char*)hello,sizeof hello);
        fprintf(stderr,"[vaydns] handshake salt sesi selesai client_id=%u\n",s->client_id);continue;}
      if(s->kcp_in_len-off<2)break;size_t rlen=((size_t)s->kcp_in[off]<<8)|s->kcp_in[off+1];
      if(rlen<7+16||rlen>VAY_FRAME_HDR+VAY_FRAME_DATA_MAX+16){fprintf(stderr,"[vaydns] record len tidak valid %zu\n",rlen);off=s->kcp_in_len;break;}
      if(s->kcp_in_len-off<2+rlen)break;
      uint8_t plain[VAY_FRAME_HDR+VAY_FRAME_DATA_MAX];
      int pl=vay_record_open(s->rx_key,0,s->client_id,s->rx_counter,s->kcp_in+off+2,rlen,plain,sizeof plain);
      if(pl<0){fprintf(stderr,"[vaydns] record AEAD ditolak cid=%u harap=%llu\n",s->client_id,(unsigned long long)s->rx_counter);off+=2+rlen;continue;}
      s->rx_counter++;handle_frame(s,plain,pl);off+=2+rlen;
    }
    memmove(s->kcp_in,s->kcp_in+off,s->kcp_in_len-off);s->kcp_in_len-=off;if(s->kcp_in_len>=sizeof s->kcp_in)s->kcp_in_len=0;
  }
}
static session*get_session(uint16_t cid){session*empty=NULL;for(int i=0;i<MAX_SESSIONS;i++){if(G->sessions[i].used&&G->sessions[i].client_id==cid)return &G->sessions[i];if(!G->sessions[i].used&&!empty)empty=&G->sessions[i];}if(!empty)return NULL;memset(empty,0,sizeof*empty);empty->used=1;empty->client_id=cid;empty->last_seen=vay_now_ms();for(int i=0;i<MAX_STREAMS;i++)empty->streams[i].fd=-1;empty->kcp=ikcp_create(cid,empty);if(!empty->kcp){empty->used=0;return NULL;}ikcp_setoutput(empty->kcp,kcp_output);ikcp_setmtu(empty->kcp,VAY_KCP_MTU);ikcp_nodelay(empty->kcp,1,10,2,1);ikcp_wndsize(empty->kcp,128,128);empty->kcp->rx_minrto=200;fprintf(stderr,"[vaydns] sesi baru client_id=%u\n",cid);return empty;}
static void free_session(session*s){for(int i=0;i<MAX_STREAMS;i++)if(s->streams[i].fd>=0)close(s->streams[i].fd);if(s->kcp)ikcp_release(s->kcp);memset(s,0,sizeof*s);}
static void on_query_one(void){
  uint8_t q[2048];struct sockaddr_storage from;socklen_t fl=sizeof from;
  ssize_t n=recvfrom(G->dns_fd,q,sizeof q,0,(struct sockaddr*)&from,&fl);if(n<12)return;
  char qname[1024];uint16_t qtype=0;size_t qend=0;
  if(vay_dns_parse_question(q,n,qname,sizeof qname,&qtype,&qend)<0||qtype!=VAY_QTYPE_NAPTR)return;
  uint8_t wire[VAY_WIRE_MAX+16];int wl=vay_wire_from_qname(qname,G->domain,wire,sizeof wire);if(wl<2)return;
  uint16_t cid=((uint16_t)wire[0]<<8)|wire[1];session*s=get_session(cid);if(!s)return;
  s->last_seen=vay_now_ms();
  if(wl>2)ikcp_input(s->kcp,(const char*)wire+2,wl-2);
  ikcp_update(s->kcp,(IUINT32)vay_now_ms());drain_kcp(s);
  uint8_t down[VAY_WIRE_MAX];int dl;
  if(s->downq_head!=s->downq_tail){dl=s->downq_len[s->downq_head];memcpy(down,s->downq[s->downq_head],dl);s->downq_head=(s->downq_head+1)%256;}
  else{down[0]=cid>>8;down[1]=cid;dl=2;}
  char b32[VAY_B32_MAX+8];int bl=vay_b32_encode(down,dl,b32,sizeof b32);if(bl<0)return;
  uint8_t resp[2048];int rl=vay_dns_naptr_response(q,n,qend,b32,resp,sizeof resp);
  if(rl>0)sendto(G->dns_fd,resp,rl,0,(struct sockaddr*)&from,fl);
}
static void on_query(void){for(int i=0;i<64;i++){struct pollfd p={G->dns_fd,POLLIN,0};if(poll(&p,1,0)<=0)break;on_query_one();}} static void on_sig(int s){(void)s;stop_flag=1;}
int main(int argc,char**argv){
  const char*domain=NULL,*psk=getenv("VAYDNS_PSK"),*bind_addr="0.0.0.0";int port=5353;
  for(int i=1;i<argc;i++){if(!strcmp(argv[i],"--domain")&&i+1<argc)domain=argv[++i];else if(!strcmp(argv[i],"--psk")&&i+1<argc)psk=argv[++i];else if(!strcmp(argv[i],"--port")&&i+1<argc)port=atoi(argv[++i]);else if(!strcmp(argv[i],"--bind")&&i+1<argc)bind_addr=argv[++i];}
  if(!domain||!psk){fprintf(stderr,"pakai: %s --domain d.example --psk <64hex> [--port 5353] [--bind 0.0.0.0]\n",argv[0]);return 2;}
  server*sv=calloc(1,sizeof*sv);G=sv;snprintf(sv->domain,sizeof sv->domain,"%s",domain);
  if(vay_hex32(psk,sv->key)<0){fprintf(stderr,"psk harus 64 hex\n");return 2;}
  sv->dns_fd=socket(AF_INET,SOCK_DGRAM,0);int one=1;setsockopt(sv->dns_fd,SOL_SOCKET,SO_REUSEADDR,&one,sizeof one);
  struct sockaddr_in a={0};a.sin_family=AF_INET;a.sin_port=htons(port);if(inet_pton(AF_INET,bind_addr,&a.sin_addr)!=1)return 2;
  if(bind(sv->dns_fd,(struct sockaddr*)&a,sizeof a)<0){perror("bind dns");return 1;}
  set_nonblock(sv->dns_fd);signal(SIGINT,on_sig);signal(SIGTERM,on_sig);
  fprintf(stderr,"[vaydns] server domain=%s udp=%s:%d qtype=NAPTR mtu=%d AEAD-di-atas-KCP\n",domain,bind_addr,port,VAY_KCP_MTU);
  while(!stop_flag){
    struct pollfd pf[1+MAX_SESSIONS*MAX_STREAMS];int si[1+MAX_SESSIONS*MAX_STREAMS],ti[1+MAX_SESSIONS*MAX_STREAMS],np=0;
    pf[np]=(struct pollfd){sv->dns_fd,POLLIN,0};si[np]=-1;ti[np]=-1;np++;
    for(int i=0;i<MAX_SESSIONS;i++)if(sv->sessions[i].used)for(int j=0;j<MAX_STREAMS;j++){stream*st=&sv->sessions[i].streams[j];if(st->fd<0)continue;short ev=POLLIN;if(st->connecting||st->out_len>st->out_off)ev|=POLLOUT;pf[np]=(struct pollfd){st->fd,ev,0};si[np]=i;ti[np]=j;np++;}
    int r=poll(pf,np,10);if(r<0&&errno!=EINTR)break;
    for(int i=0;i<np;i++){if(!pf[i].revents)continue;if(si[i]<0){on_query();continue;}
      session*s=&sv->sessions[si[i]];stream*st=&s->streams[ti[i]];if(st->fd<0)continue;
      if(st->connecting&&(pf[i].revents&(POLLOUT|POLLERR|POLLHUP))){int err=0;socklen_t el=sizeof err;getsockopt(st->fd,SOL_SOCKET,SO_ERROR,&err,&el);st->connecting=0;if(err){send_frame(s,st->id,VAY_F_OPEN_FAIL,NULL,0);close_stream(s,st,0);continue;}send_frame(s,st->id,VAY_F_OPEN_OK,NULL,0);}
      if(st->fd>=0&&!st->connecting&&(pf[i].revents&POLLIN)&&ikcp_waitsnd(s->kcp)<=128){uint8_t buf[VAY_FRAME_DATA_MAX];ssize_t n=recv(st->fd,buf,sizeof buf,0);if(n>0)send_frame(s,st->id,VAY_F_DATA,buf,n);else if(n==0)close_stream(s,st,1);else if(n<0&&errno!=EAGAIN)close_stream(s,st,1);}
      if(st->fd>=0&&(pf[i].revents&POLLOUT)&&st->out_len>st->out_off){ssize_t n=send(st->fd,st->out+st->out_off,st->out_len-st->out_off,0);if(n>0){st->out_off+=n;if(st->out_off>=st->out_len)st->out_len=st->out_off=0;}else if(n<0&&errno!=EAGAIN)close_stream(s,st,1);}}
    uint64_t now=vay_now_ms();
    for(int i=0;i<MAX_SESSIONS;i++)if(sv->sessions[i].used){session*s=&sv->sessions[i];if(now-s->last_seen>180000){free_session(s);continue;}ikcp_update(s->kcp,(IUINT32)now);drain_kcp(s);}
  }
  return 0;
}
