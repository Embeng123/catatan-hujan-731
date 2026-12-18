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
#define MAX_INFLIGHT 16
volatile sig_atomic_t vay_stop = 0;
typedef struct {
  int fd; uint32_t id; int state; /*0 kosong 1 socks-hello 2 socks-req 3 open-wait 4 relay*/
  uint8_t in[8192]; size_t in_len;
  uint8_t out[65536]; size_t out_len, out_off;
} stream;
typedef struct {
  char domain[256]; struct sockaddr_in resolver;
  uint8_t key[32]; uint16_t client_id; uint32_t counter;
  vay_replay replay; ikcpcb *kcp; int dns_fd, listen_fd;
  stream streams[MAX_STREAMS]; uint32_t next_id;
  uint8_t kcp_in[65536]; size_t kcp_in_len;
  uint8_t upq[64][VAY_WIRE_MAX]; int upq_len[64], upq_head, upq_tail;
  int inflight; uint64_t last_poll, last_send;
} client;
static client *G;
static void set_nonblock(int fd){int f=fcntl(fd,F_GETFL,0);fcntl(fd,F_SETFL,f|O_NONBLOCK);}
static int kcp_output(const char *buf,int len,ikcpcb *kcp,void *user){
  (void)kcp; client *c=user;
  int next=(c->upq_tail+1)%64; if(next==c->upq_head||len>VAY_KCP_MTU) return 0;
  int n=vay_seal(c->key,0,c->client_id,c->counter++,(const uint8_t*)buf,len,c->upq[c->upq_tail],VAY_WIRE_MAX);
  if(n<0) return 0; c->upq_len[c->upq_tail]=n; c->upq_tail=next; return 0;
}
static void send_frame(client *c,uint32_t id,int type,const uint8_t *data,size_t len){
  uint8_t frame[VAY_FRAME_HDR+VAY_FRAME_DATA_MAX];
  if(len>VAY_FRAME_DATA_MAX) len=VAY_FRAME_DATA_MAX;
  frame[0]=id>>24;frame[1]=id>>16;frame[2]=id>>8;frame[3]=id;frame[4]=type;
  frame[5]=len>>8;frame[6]=len; if(len)memcpy(frame+7,data,len);
  ikcp_send(c->kcp,(const char*)frame,(int)(7+len));
}
static stream *find_stream(client *c,uint32_t id){
  for(int i=0;i<MAX_STREAMS;i++) if(c->streams[i].fd>=0&&c->streams[i].id==id) return &c->streams[i];
  return NULL;
}
static void close_stream(client *c,stream *s,int notify){
  if(s->fd<0) return; if(notify) send_frame(c,s->id,VAY_F_CLOSE,NULL,0);
  close(s->fd); s->fd=-1; s->state=0; s->in_len=s->out_len=s->out_off=0;
}
static void queue_out(stream *s,const uint8_t *data,size_t len){
  if(s->out_off){memmove(s->out,s->out+s->out_off,s->out_len-s->out_off);s->out_len-=s->out_off;s->out_off=0;}
  if(len>sizeof s->out-s->out_len) len=sizeof s->out-s->out_len;
  memcpy(s->out+s->out_len,data,len); s->out_len+=len;
}
static void handle_frame(client *c,const uint8_t *f,size_t len){
  if(len<VAY_FRAME_HDR) return;
  uint32_t id=((uint32_t)f[0]<<24)|((uint32_t)f[1]<<16)|((uint32_t)f[2]<<8)|f[3];
  int type=f[4]; size_t plen=((size_t)f[5]<<8)|f[6];
  if(plen>len-7) return;
  stream *s=find_stream(c,id); if(!s) return;
  if(type==VAY_F_OPEN_OK&&s->state==3){
    static const uint8_t ok[10]={5,0,0,1,0,0,0,0,0,0}; queue_out(s,ok,10); s->state=4;
  }else if(type==VAY_F_OPEN_FAIL){
    static const uint8_t no[10]={5,5,0,1,0,0,0,0,0,0}; queue_out(s,no,10); s->state=4;
  }else if(type==VAY_F_DATA&&s->state==4){
    queue_out(s,f+7,plen);
  }else if(type==VAY_F_CLOSE){
    if(s->out_len>s->out_off){s->state=5;}else close_stream(c,s,0);
  }
}
static void drain_kcp(client *c){
  for(;;){ int n=ikcp_recv(c->kcp,(char*)c->kcp_in+c->kcp_in_len,(int)(sizeof c->kcp_in-c->kcp_in_len));
    if(n<=0) break; c->kcp_in_len+=n;
    size_t off=0;
    while(c->kcp_in_len-off>=VAY_FRAME_HDR){
      size_t plen=((size_t)c->kcp_in[off+5]<<8)|c->kcp_in[off+6];
      if(c->kcp_in_len-off<7+plen) break;
      handle_frame(c,c->kcp_in+off,7+plen); off+=7+plen;
    }
    memmove(c->kcp_in,c->kcp_in+off,c->kcp_in_len-off); c->kcp_in_len-=off;
    if(c->kcp_in_len>=sizeof c->kcp_in) c->kcp_in_len=0;
  }
}
static void send_dns(client *c,const uint8_t *wire,size_t wlen){
  char qname[512]; if(vay_qname_from_wire(wire,wlen,c->domain,qname,sizeof qname)<0) return;
  uint8_t pkt[1024]; uint16_t id; vay_random(&id,2);
  int n=vay_dns_make_query(id,qname,pkt,sizeof pkt); if(n<0) return;
  if(sendto(c->dns_fd,pkt,n,0,(struct sockaddr*)&c->resolver,sizeof c->resolver)>0){
    c->inflight++; c->last_send=vay_now_ms();
  }
}
static void pacer(client *c){
  uint64_t now=vay_now_ms();
  /* Pacer tipis: maks 16 query terbang, poll 40ms saat aktif. */
  while(c->inflight<MAX_INFLIGHT&&c->upq_head!=c->upq_tail){
    send_dns(c,c->upq[c->upq_head],c->upq_len[c->upq_head]);
    c->upq_head=(c->upq_head+1)%64;
  }
  int active=ikcp_waitsnd(c->kcp)>0;
  for(int i=0;i<MAX_STREAMS;i++) if(c->streams[i].fd>=0) active=1;
  uint64_t interval=active?40:500;
  if(c->inflight<MAX_INFLIGHT&&now-c->last_poll>=interval){
    uint8_t wire[VAY_WIRE_MAX];
    int n=vay_seal(c->key,0,c->client_id,c->counter++,NULL,0,wire,sizeof wire);
    if(n>0) send_dns(c,wire,n);
    c->last_poll=now;
  }
}
static void on_dns(client *c){
  uint8_t pkt[2048]; ssize_t n=recv(c->dns_fd,pkt,sizeof pkt,0);
  if(n<=0) return; if(c->inflight>0)c->inflight--;
  char b32[VAY_B32_MAX+1]; int bl=vay_dns_parse_naptr(pkt,n,b32,sizeof b32); if(bl<0) return;
  uint8_t wire[VAY_WIRE_MAX]; int wl=vay_b32_decode(b32,bl,wire,sizeof wire); if(wl<22) return;
  uint8_t plain[VAY_KCP_MTU]; uint16_t cid; uint32_t ctr;
  int plen=vay_open(c->key,1,wire,wl,&cid,&ctr,plain,sizeof plain);
  if(plen<0||cid!=c->client_id) return;
  if(vay_replay_check(&c->replay,ctr)<0) return;
  if(plen>0) ikcp_input(c->kcp,(const char*)plain,plen);
  drain_kcp(c);
}
static void socks_process(client *c,stream *s){
  if(s->state==1){
    if(s->in_len<2||s->in_len<2u+s->in[1]) return;
    if(s->in[0]!=5){close_stream(c,s,0);return;}
    uint8_t r[2]={5,0}; queue_out(s,r,2); s->state=2; s->in_len=0; return;
  }
  if(s->state==2){
    if(s->in_len<4) return;
    if(s->in[0]!=5||s->in[1]!=1){close_stream(c,s,0);return;}
    char host[256]; int port=0; size_t need=0;
    if(s->in[3]==1){ need=10; if(s->in_len<need) return;
      snprintf(host,sizeof host,"%u.%u.%u.%u",s->in[4],s->in[5],s->in[6],s->in[7]);
      port=(s->in[8]<<8)|s->in[9];
    }else if(s->in[3]==3){ if(s->in_len<5) return; size_t hl=s->in[4]; need=5+hl+2;
      if(s->in_len<need||hl>=sizeof host) return;
      memcpy(host,s->in+5,hl); host[hl]=0; port=(s->in[5+hl]<<8)|s->in[6+hl];
    }else if(s->in[3]==4){ need=22; if(s->in_len<need) return;
      inet_ntop(AF_INET6,s->in+4,host,sizeof host); port=(s->in[20]<<8)|s->in[21];
    }else{close_stream(c,s,0);return;}
    char target[300]; snprintf(target,sizeof target,"%s:%d",host,port);
    send_frame(c,s->id,VAY_F_OPEN,(const uint8_t*)target,strlen(target));
    s->state=3;
    memmove(s->in,s->in+need,s->in_len-need); s->in_len-=need;
    return;
  }
}
static void stream_readable(client *c,stream *s){
  ssize_t n=recv(s->fd,s->in+s->in_len,sizeof s->in-s->in_len,0);
  if(n<=0){ if(n==0||errno!=EAGAIN) close_stream(c,s,s->state>=3); return; }
  s->in_len+=n;
  if(s->state<3){socks_process(c,s); if(s->fd<0) return;}
  if(s->state==4&&s->in_len){
    size_t off=0;
    while(off<s->in_len){ size_t chunk=s->in_len-off; if(chunk>VAY_FRAME_DATA_MAX)chunk=VAY_FRAME_DATA_MAX;
      if(ikcp_waitsnd(c->kcp)>256) break;
      send_frame(c,s->id,VAY_F_DATA,s->in+off,chunk); off+=chunk; }
    memmove(s->in,s->in+off,s->in_len-off); s->in_len-=off;
  }
}
static int parse_resolver(const char *s,struct sockaddr_in *out){
  char buf[256]; snprintf(buf,sizeof buf,"%s",s);
  char *colon=strrchr(buf,':'); int port=53;
  if(colon){*colon=0;port=atoi(colon+1);}
  memset(out,0,sizeof *out); out->sin_family=AF_INET; out->sin_port=htons(port);
  return inet_pton(AF_INET,buf,&out->sin_addr)==1?0:-1;
}
int vay_client_run(const char *domain,const char *resolver,const char *psk_hex,int socks_port){
  client *c=calloc(1,sizeof *c); if(!c) return -1; G=c;
  snprintf(c->domain,sizeof c->domain,"%s",domain);
  if(parse_resolver(resolver,&c->resolver)<0||vay_hex32(psk_hex,c->key)<0){free(c);return -1;}
  vay_random(&c->client_id,2); if(!c->client_id)c->client_id=1;
  vay_random(&c->counter,4); c->next_id=1;
  for(int i=0;i<MAX_STREAMS;i++) c->streams[i].fd=-1;
  c->kcp=ikcp_create(c->client_id,c); if(!c->kcp){free(c);return -1;}
  ikcp_setoutput(c->kcp,kcp_output);
  ikcp_setmtu(c->kcp,VAY_KCP_MTU);
  ikcp_nodelay(c->kcp,1,20,2,1);
  ikcp_wndsize(c->kcp,128,128);
  c->kcp->rx_minrto=200;
  c->dns_fd=socket(AF_INET,SOCK_DGRAM,0);
  c->listen_fd=socket(AF_INET,SOCK_STREAM,0);
  int one=1; setsockopt(c->listen_fd,SOL_SOCKET,SO_REUSEADDR,&one,sizeof one);
  struct sockaddr_in a={0}; a.sin_family=AF_INET; a.sin_port=htons(socks_port);
  a.sin_addr.s_addr=htonl(INADDR_LOOPBACK);
  if(c->dns_fd<0||c->listen_fd<0||bind(c->listen_fd,(struct sockaddr*)&a,sizeof a)<0||listen(c->listen_fd,64)<0){
    perror("client socket"); return -1; }
  set_nonblock(c->dns_fd); set_nonblock(c->listen_fd);
  fprintf(stderr,"[vaydns] client_id=%u domain=%s resolver=%s socks=127.0.0.1:%d qtype=NAPTR mtu=%d\n",
          c->client_id,c->domain,resolver,socks_port,VAY_KCP_MTU);
  vay_stop=0;
  while(!vay_stop){
    struct pollfd pf[2+MAX_STREAMS]; int idx[2+MAX_STREAMS]; int np=0;
    pf[np]=(struct pollfd){c->dns_fd,POLLIN,0}; idx[np++]=-2;
    pf[np]=(struct pollfd){c->listen_fd,POLLIN,0}; idx[np++]=-1;
    for(int i=0;i<MAX_STREAMS;i++) if(c->streams[i].fd>=0){
      short ev=POLLIN; if(c->streams[i].out_len>c->streams[i].out_off) ev|=POLLOUT;
      pf[np]=(struct pollfd){c->streams[i].fd,ev,0}; idx[np++]=i; }
    int r=poll(pf,np,10); if(r<0&&errno!=EINTR) break;
    for(int i=0;i<np;i++){
      if(!pf[i].revents) continue;
      if(idx[i]==-2) on_dns(c);
      else if(idx[i]==-1){ int fd=accept(c->listen_fd,NULL,NULL); if(fd>=0){ set_nonblock(fd);
        int placed=0; for(int j=0;j<MAX_STREAMS;j++) if(c->streams[j].fd<0){
          memset(&c->streams[j],0,sizeof(stream)); c->streams[j].fd=fd;
          c->streams[j].id=c->next_id++; c->streams[j].state=1; placed=1; break; }
        if(!placed) close(fd); } }
      else { stream *s=&c->streams[idx[i]];
        if(pf[i].revents&POLLIN) stream_readable(c,s);
        if(s->fd>=0&&(pf[i].revents&POLLOUT)){
          ssize_t n=send(s->fd,s->out+s->out_off,s->out_len-s->out_off,0);
          if(n>0){s->out_off+=n; if(s->out_off>=s->out_len){s->out_len=s->out_off=0; if(s->state==5)close_stream(c,s,0);}}
          else if(n<0&&errno!=EAGAIN) close_stream(c,s,1);
        }
        if(s->fd>=0&&(pf[i].revents&(POLLHUP|POLLERR))) close_stream(c,s,s->state>=3);
      }
    }
    ikcp_update(c->kcp,(IUINT32)vay_now_ms());
    drain_kcp(c);
    /* Kirim sisa buffer SOCKS yang tertahan window KCP. */
    for(int i=0;i<MAX_STREAMS;i++){stream *s=&c->streams[i];
      if(s->fd>=0&&s->state==4&&s->in_len&&ikcp_waitsnd(c->kcp)<=256){
        size_t chunk=s->in_len>VAY_FRAME_DATA_MAX?VAY_FRAME_DATA_MAX:s->in_len;
        send_frame(c,s->id,VAY_F_DATA,s->in,chunk);
        memmove(s->in,s->in+chunk,s->in_len-chunk); s->in_len-=chunk; }}
    pacer(c);
    if(vay_now_ms()-c->last_send>3000) c->inflight=0;
  }
  ikcp_release(c->kcp); close(c->dns_fd); close(c->listen_fd); free(c); G=NULL; return 0;
}
void vay_client_stop(void){vay_stop=1;}
#ifndef VAY_NO_MAIN
static void on_sig(int s){(void)s;vay_stop=1;}
int main(int argc,char **argv){
  const char *domain=NULL,*resolver="8.8.8.8:53",*psk=getenv("VAYDNS_PSK"); int port=1080;
  for(int i=1;i<argc;i++){
    if(!strcmp(argv[i],"--domain")&&i+1<argc)domain=argv[++i];
    else if(!strcmp(argv[i],"--resolver")&&i+1<argc)resolver=argv[++i];
    else if(!strcmp(argv[i],"--psk")&&i+1<argc)psk=argv[++i];
    else if(!strcmp(argv[i],"--socks")&&i+1<argc)port=atoi(argv[++i]);
  }
  if(!domain||!psk){fprintf(stderr,"pakai: %s --domain d.example --resolver 8.8.8.8:53 --psk <64hex> [--socks 1080]\n",argv[0]);return 2;}
  signal(SIGINT,on_sig); signal(SIGTERM,on_sig);
  return vay_client_run(domain,resolver,psk,port);
}
#endif
