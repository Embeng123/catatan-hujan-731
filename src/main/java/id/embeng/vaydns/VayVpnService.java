package id.embeng.vaydns;
import android.content.Intent;
import android.net.VpnService;
import android.os.ParcelFileDescriptor;
import android.util.Log;
import java.io.*;
import java.net.*;
import java.util.*;
import java.util.concurrent.ConcurrentHashMap;
public class VayVpnService extends VpnService {
  static final String TAG="VayVpn";
  ParcelFileDescriptor tun; FileOutputStream tunOut; volatile boolean running;
  DatagramSocket udpRelay;
  Map<String,Flow> flows=new ConcurrentHashMap<>();
  static class Flow{ byte[] src,dst; int sport,dport; long clientNext,serverSeq,acked; int window=65535; Socket sock; OutputStream out; volatile boolean established,closed; }
  public int onStartCommand(Intent intent,int flags,int startId){
    if(running) return START_STICKY;
    try{
      Builder b=new Builder(); b.setSession("EmbengDNS VayDNS"); b.setMtu(1500);
      b.addAddress("10.7.0.2",32); b.addRoute("0.0.0.0",0); b.addDnsServer("8.8.8.8");
      try{ b.addDisallowedApplication(getPackageName()); }catch(Exception e){ Log.w(TAG,"disallow gagal",e); }
      tun=b.establish(); if(tun==null) return START_NOT_STICKY;
      tunOut=new FileOutputStream(tun.getFileDescriptor()); running=true;
      udpRelay=new DatagramSocket();
      new Thread(this::loop).start();
      new Thread(this::udpLoop).start();
      Log.i(TAG,"TUN jalan, UDP murni relay 1081, DNS fallback relay TCP");
    }catch(Exception e){ Log.e(TAG,"start gagal",e); }
    return START_STICKY;
  }
  public void onDestroy(){ running=false; try{ if(udpRelay!=null)udpRelay.close(); }catch(Exception ignored){} try{ if(tun!=null)tun.close(); }catch(Exception ignored){} super.onDestroy(); }
  void loop(){
    FileInputStream in=new FileInputStream(tun.getFileDescriptor()); byte[] pkt=new byte[32767];
    while(running){ try{ int n=in.read(pkt); if(n>0) handle(Arrays.copyOf(pkt,n)); }catch(Exception e){ if(running) Log.w(TAG,"baca TUN",e); break; } }
  }
  void udpLoop(){
    byte[] buf=new byte[65535];
    while(running){
      try{
        DatagramPacket dp=new DatagramPacket(buf,buf.length);
        udpRelay.receive(dp);
        int n=dp.getLength(); if(n<12) continue;
        byte[] remote=Arrays.copyOfRange(buf,0,4); int rport=u16(buf,4);
        byte[] app=Arrays.copyOfRange(buf,6,10); int aport=u16(buf,10);
        byte[] payload=Arrays.copyOfRange(buf,12,n);
        byte[] seg=new byte[8+payload.length];
        p16(seg,0,rport); p16(seg,2,aport); p16(seg,4,seg.length);
        System.arraycopy(payload,0,seg,8,payload.length);
        byte[] pseudo=new byte[12+seg.length];
        System.arraycopy(remote,0,pseudo,0,4); System.arraycopy(app,0,pseudo,4,4);
        pseudo[9]=17; p16(pseudo,10,seg.length); System.arraycopy(seg,0,pseudo,12,seg.length);
        int c=checksum(pseudo,0,pseudo.length); p16(seg,6,c==0?0xffff:c);
        writeTun(ipPacket(remote,app,17,seg));
      }catch(Exception e){ if(running) Log.w(TAG,"udp relay terima",e); }
    }
  }
  static int u16(byte[]b,int o){return ((b[o]&255)<<8)|(b[o+1]&255);}
  static long u32(byte[]b,int o){return ((long)(b[o]&255)<<24)|((b[o+1]&255)<<16)|((b[o+2]&255)<<8)|(b[o+3]&255);}
  static void p16(byte[]b,int o,int v){b[o]=(byte)(v>>8);b[o+1]=(byte)v;}
  static void p32(byte[]b,int o,long v){b[o]=(byte)(v>>24);b[o+1]=(byte)(v>>16);b[o+2]=(byte)(v>>8);b[o+3]=(byte)v;}
  static String ip(byte[]b){return (b[0]&255)+"."+(b[1]&255)+"."+(b[2]&255)+"."+(b[3]&255);}
  static int checksum(byte[]b,int off,int len){
    long sum=0; for(int i=0;i<len;i+=2){int w=(b[off+i]&255)<<8; if(i+1<len)w|=b[off+i+1]&255; sum+=w;}
    while((sum>>16)!=0)sum=(sum&0xffff)+(sum>>16); return (int)(~sum&0xffff);
  }
  synchronized void writeTun(byte[]pkt){try{tunOut.write(pkt);tunOut.flush();}catch(Exception e){Log.w(TAG,"tulis TUN",e);}}
  byte[] ipPacket(byte[]src,byte[]dst,int proto,byte[]payload){
    byte[]p=new byte[20+payload.length]; p[0]=0x45;p16(p,2,p.length);p16(p,4,(int)(Math.random()*65535));
    p[8]=64;p[9]=(byte)proto;
    System.arraycopy(src,0,p,12,4); System.arraycopy(dst,0,p,16,4); System.arraycopy(payload,0,p,20,payload.length);
    p16(p,10,checksum(p,0,20));return p;
  }
  void sendTcp(Flow f,int flags,byte[]data,int off,int len){
    byte[]seg=new byte[20+len];p16(seg,0,f.dport);p16(seg,2,f.sport);p32(seg,4,f.serverSeq);p32(seg,8,f.clientNext);
    seg[12]=0x50; seg[13]=(byte)flags;p16(seg,14,65535);if(len>0)System.arraycopy(data,off,seg,20,len);
    byte[]pseudo=new byte[12+seg.length]; System.arraycopy(f.dst,0,pseudo,0,4); System.arraycopy(f.src,0,pseudo,4,4);
    pseudo[9]=6;p16(pseudo,10,seg.length); System.arraycopy(seg,0,pseudo,12,seg.length);
    p16(seg,16,checksum(pseudo,0,pseudo.length));
    writeTun(ipPacket(f.dst,f.src,6,seg));
    f.serverSeq+=len;if((flags&0x03)!=0)f.serverSeq++;
  }
  Socket socksConnect(String host,int port)throws Exception{
    Proxy proxy=new Proxy(Proxy.Type.SOCKS,new InetSocketAddress("127.0.0.1",1080));
    Socket s=new Socket(proxy); s.connect(InetSocketAddress.createUnresolved(host,port),20000); s.setTcpNoDelay(true); return s;
  }
  void closeFlow(String key,Flow f){f.closed=true; flows.remove(key);try{if(f.sock!=null)f.sock.close();}catch(Exception ignored){}}
  void handle(byte[]p){
    if(p.length<20||(p[0]>>4)!=4)return;
    int ihl=(p[0]&15)*4; if(ihl<20||p.length<ihl)return;
    int proto=p[9]&255; byte[]src=Arrays.copyOfRange(p,12,16),dst=Arrays.copyOfRange(p,16,20);
    if(proto==17)handleUdp(p,ihl,src,dst);
    else if(proto==6)handleTcp(p,ihl,src,dst);
  }
  void handleUdp(byte[]p,int ihl,byte[]src,byte[]dst){
    if(p.length<ihl+8)return; int sport=u16(p,ihl),dport=u16(p,ihl+2),ulen=u16(p,ihl+4);
    int plen=Math.min(p.length,ihl+ulen)-(ihl+8); if(plen<0)return;
    byte[]payload=Arrays.copyOfRange(p,ihl+8,ihl+8+plen);
    if(dport!=53){
      try{
        byte[]out=new byte[12+plen];
        System.arraycopy(src,0,out,0,4); p16(out,4,sport);
        System.arraycopy(dst,0,out,6,4); p16(out,10,dport);
        System.arraycopy(payload,0,out,12,plen);
        udpRelay.send(new DatagramPacket(out,out.length,InetAddress.getByName("127.0.0.1"),1081));
      }catch(Exception e){ Log.w(TAG,"udp murni kirim",e); }
      return;
    }
    new Thread(()->{
      try(Socket s=socksConnect(ip(dst),53)){
        OutputStream o=s.getOutputStream(); InputStream in=s.getInputStream();
        o.write((plen>>8)&255);o.write(plen&255);o.write(payload);o.flush();
        int hi=in.read(),lo=in.read(); if(hi<0||lo<0)return; int rlen=(hi<<8)|lo;
        byte[]resp=new byte[rlen]; int got=0; while(got<rlen){int n=in.read(resp,got,rlen-got); if(n<0)return; got+=n;}
        byte[]seg=new byte[8+rlen];p16(seg,0,53);p16(seg,2,sport);p16(seg,4,seg.length);
        System.arraycopy(resp,0,seg,8,rlen);
        byte[]pseudo=new byte[12+seg.length];System.arraycopy(dst,0,pseudo,0,4);System.arraycopy(src,0,pseudo,4,4);
        pseudo[9]=17;p16(pseudo,10,seg.length);System.arraycopy(seg,0,pseudo,12,seg.length);
        p16(seg,6,checksum(pseudo,0,pseudo.length));
        writeTun(ipPacket(dst,src,17,seg));
      }catch(Exception e){Log.w(TAG,"dns fallback relay",e);}
    }).start();
  }
  void handleTcp(byte[]p,int ihl,byte[]src,byte[]dst){
    if(p.length<ihl+20)return;
    int sport=u16(p,ihl),dport=u16(p,ihl+2); long seq=u32(p,ihl+4),ack=u32(p,ihl+8);
    int doff=((p[ihl+12]>>4)&15)*4; if(doff<20||p.length<ihl+doff)return;
    int flags=p[ihl+13]&255; int plen=p.length-(ihl+doff);
    String key=ip(src)+":"+sport+"->"+ip(dst)+":"+dport;
    Flow f=flows.get(key);
    if((flags&0x02)!=0){
      if(f!=null)return;
      f=new Flow(); f.src=src;f.dst=dst;f.sport=sport;f.dport=dport;
      f.clientNext=seq+1; f.serverSeq=(long)(Math.random()*1000000000L); f.acked=seq;
      flows.put(key,f); Flow flow=f;
      new Thread(()->{
        try{
          flow.sock=socksConnect(ip(dst),dport); flow.out=flow.sock.getOutputStream(); flow.established=true;
          sendTcp(flow,0x12,null,0,0);
          InputStream in=flow.sock.getInputStream(); byte[]buf=new byte[8192]; int n;
          while(!flow.closed&&(n=in.read(buf))>=0){ if(n>0)sendTcp(flow,0x18,buf,0,n); }
          if(!flow.closed)sendTcp(flow,0x11,null,0,0);
        }catch(Exception e){ Log.w(TAG,"tcp flow",e); if(!flow.closed)sendTcp(flow,0x14,null,0,0); }
        closeFlow(key,flow);
      }).start();
      return;
    }
    if(f==null)return;
    if((flags&0x04)!=0){closeFlow(key,f);return;}
    if(plen>0&&seq==f.clientNext){
      f.clientNext+=plen;
      if(f.out!=null){try{f.out.write(p,ihl+doff,plen);f.out.flush();}catch(Exception e){closeFlow(key,f);return;}}
      sendTcp(f,0x10,null,0,0);
    }else if(plen>0){
      sendTcp(f,0x10,null,0,0);
    }
    if((flags&0x01)!=0){
      f.clientNext=seq+plen+1;
      sendTcp(f,0x11,null,0,0);
      closeFlow(key,f);
    }
  }
}
