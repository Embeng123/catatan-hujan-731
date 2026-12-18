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
      new Thread(this::loop).start(); Log.i(TAG,"TUN jalan, aplikasi sendiri dikecualikan agar client DNS tidak loop");
    }catch(Exception e){ Log.e(TAG,"start gagal",e); }
    return START_STICKY;
  }
  public void onDestroy(){ running=false; try{if(tun!=null)tun.close();}catch(Exception ignored){} super.onDestroy(); }
  void loop(){
    FileInputStream in=new FileInputStream(tun.getFileDescriptor()); byte[] pkt=new byte[32767];
    while(running){ try{ int n=in.read(pkt); if(n>0) handle(Arrays.copyOf(pkt,n)); }catch(Exception e){ if(running) Log.w(TAG,"baca TUN",e); break; } }
  }
  static int u16(byte[]b,int o){return ((b[o]&255)<<8)|(b[o+1]&255);}
  static long u32(byte[]b,int o){return ((long)(b[o]&255)<<24)|((b[o+1]&255)<<16)|((b[o+2]&255)<<8)|(b[o+3]&255);}
  static void p16(byte[]b,int o,int v){b[o]=(byte)(v>>8);b[o+1]=(byte)v;}
  static void p32(byte[]b,int o,long v){b[o]=(byte)(v>>24);b[o+1]=(byte)(v>>16);b[o+2]=(byte)(v>>8);b[o+3]=(byte)v;}
  static String ip(byte[]b){return (b[0]&255)+"."+(b[1]&255)+"."+(b[2]&255)+"."+(b[3]&255);}
  static int checksum(byte[]b,int off,int len){
    long sum=0; for(int i=0;i<len;i+=2){ int w=(b[off+i]&255)<<8; if(i+1<len) w|=b[off+i+1]&255; sum+=w; }
    while((sum>>16)!=0) sum=(sum&0xffff)+(sum>>16); return (int)(~sum&0xffff);
  }
  synchronized void writeTun(byte[]pkt){ try{tunOut.write(pkt);tunOut.flush();}catch(Exception e){Log.w(TAG,"tulis TUN",e);} }
  byte[] ipPacket(byte[]src,byte[]dst,int proto,byte[]payload){
    byte[]p=new byte[20+payload.length]; p[0]=0x45; p16(p,2,p.length); p16(p,4,(int)(Math.random()*65535)); p[6]=0x40; p[8]=64; p[9]=(byte)proto;
    System.arraycopy(src,0,p,12,4); System.arraycopy(dst,0,p,16,4); System.arraycopy(payload,0,p,20,payload.length);
    p16(p,10,checksum(p,0,20)); return p;
  }
  void sendTcp(Flow f,int flags,byte[]data,int off,int len){
    byte[]seg=new byte[20+len]; p16(seg,0,f.dport); p16(seg,2,f.sport); p32(seg,4,f.serverSeq); p32(seg,8,f.clientNext);
    seg[12]=0x50; seg[13]=(byte)flags; p16(seg,14,65535); if(len>0)System.arraycopy(data,off,seg,20,len);
    byte[]pseudo=new byte[12+seg.length]; System.arraycopy(f.dst,0,pseudo,0,4); System.arraycopy(f.src,0,pseudo,4,4);
    pseudo[9]=6; p16(pseudo,10,seg.length); System.arraycopy(seg,0,pseudo,12,seg.length);
    p16(seg,16,checksum(pseudo,0,pseudo.length));
    writeTun(ipPacket(f.dst,f.src,6,seg));
    f.serverSeq+=len; if((flags&0x03)!=0) f.serverSeq++;
  }
  Socket socksConnect(String host,int port) throws Exception {
    Proxy proxy=new Proxy(Proxy.Type.SOCKS,new InetSocketAddress("127.0.0.1",1080));
    Socket s=new Socket(proxy); s.connect(InetSocketAddress.createUnresolved(host,port),20000); s.setTcpNoDelay(true); return s;
  }
  void closeFlow(String key,Flow f){ f.closed=true; flows.remove(key); try{if(f.sock!=null)f.sock.close();}catch(Exception ignored){} }
  void handle(byte[]p){
    if(p.length<20||(p[0]>>4)!=4) return;
    int ihl=(p[0]&15)*4; if(p.length<ihl) return;
    int proto=p[9]&255; byte[]src=Arrays.copyOfRange(p,12,16), dst=Arrays.copyOfRange(p,16,20);
    if(proto==17) handleUdp(p,ihl,src,dst);
    else if(proto==6) handleTcp(p,ihl,src,dst);
  }
  void handleUdp(byte[]p,int ihl,byte[]src,byte[]dst){
    if(p.length<ihl+8) return; int sport=u16(p,ihl), dport=u16(p,ihl+2), len=u16(p,ihl+4)-8;
    if(dport!=53||len<0||ihl+8+len>p.length) return;
    byte[]query=Arrays.copyOfRange(p,ihl+8,ihl+8+len);
    new Thread(()->{ try{ Socket s=socksConnect(ip(dst),53); OutputStream o=s.getOutputStream(); InputStream in=s.getInputStream();
      o.write(query.length>>8); o.write(query.length); o.write(query); o.flush();
      int hi=in.read(), lo=in.read(); if(hi<0||lo<0){s.close();return;} int rl=(hi<<8)|lo; byte[]resp=new byte[rl]; int got=0;
      while(got<rl){ int n=in.read(resp,got,rl-got); if(n<0)break; got+=n; } s.close();
      byte[]udp=new byte[8+got]; p16(udp,0,53); p16(udp,2,sport); p16(udp,4,8+got); System.arraycopy(resp,0,udp,8,got);
      writeTun(ipPacket(dst,src,17,udp));
    }catch(Exception e){ Log.w(TAG,"DNS UDP via tunnel gagal",e); } }).start();
  }
  void handleTcp(byte[]p,int ihl,byte[]src,byte[]dst){
    if(p.length<ihl+20) return;
    int sport=u16(p,ihl), dport=u16(p,ihl+2); long seq=u32(p,ihl+4), ack=u32(p,ihl+8);
    int doff=((p[ihl+12]>>4)&15)*4; int flags=p[ihl+13]&255; int win=u16(p,ihl+14);
    int dataOff=ihl+doff, dataLen=p.length-dataOff; if(dataLen<0) return;
    String key=ip(src)+":"+sport+"-"+ip(dst)+":"+dport;
    if((flags&0x04)!=0){ Flow f=flows.get(key); if(f!=null)closeFlow(key,f); return; }
    if((flags&0x02)!=0&&(flags&0x10)==0){
      if(flows.containsKey(key)) return;
      Flow f=new Flow(); f.src=src; f.dst=dst; f.sport=sport; f.dport=dport; f.clientNext=seq+1; f.window=win;
      f.serverSeq=(long)(Math.random()*1000000000L); f.acked=f.serverSeq; flows.put(key,f);
      new Thread(()->{ try{ f.sock=socksConnect(ip(dst),dport); f.out=f.sock.getOutputStream(); f.established=true;
        sendTcp(f,0x12,null,0,0); reader(key,f);
      }catch(Exception e){ Log.w(TAG,"TCP ke SOCKS gagal "+key,e); sendTcp(f,0x14,null,0,0); closeFlow(key,f); } }).start();
      return;
    }
    Flow f=flows.get(key); if(f==null) return; f.window=win;
    if((flags&0x10)!=0 && ack>f.acked) f.acked=ack;
    if(dataLen>0){
      if(seq==f.clientNext && f.out!=null){ try{ f.out.write(p,dataOff,dataLen); f.out.flush(); f.clientNext+=dataLen; }catch(Exception e){ closeFlow(key,f); return; } }
      sendTcp(f,0x10,null,0,0);
    }
    if((flags&0x01)!=0){ if(seq+dataLen==f.clientNext) f.clientNext++; sendTcp(f,0x10,null,0,0);
      try{ if(f.sock!=null) f.sock.shutdownOutput(); }catch(Exception ignored){} }
  }
  void reader(String key,Flow f){
    try{ InputStream in=f.sock.getInputStream(); byte[]buf=new byte[1200]; int n;
      while(!f.closed&&(n=in.read(buf))>0){ int off=0; while(off<n){ int chunk=Math.min(1200,n-off);
        while(!f.closed && f.serverSeq-f.acked>Math.max(4096,f.window)) Thread.sleep(20);
        sendTcp(f,0x18,buf,off,chunk); off+=chunk; } }
    }catch(Exception e){ Log.w(TAG,"reader TCP",e); }
    if(!f.closed){ sendTcp(f,0x11,null,0,0); }
    closeFlow(key,f);
  }
}
