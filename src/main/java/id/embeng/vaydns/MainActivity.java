package id.embeng.vaydns;
import android.app.Activity;
import android.content.Intent;
import android.content.SharedPreferences;
import android.net.VpnService;
import android.os.Bundle;
import android.widget.*;
import java.io.*;
import java.net.*;
import java.security.cert.Certificate;
import javax.net.ssl.*;
public class MainActivity extends Activity {
  static { System.loadLibrary("vaydns"); }
  native int nativeRun(String domain,String resolver,String psk,int port);
  native void nativeStop();
  EditText domain,resolver,psk; TextView log; Button start,stop; Thread nativeThread; volatile boolean running;
  void say(String s){ runOnUiThread(()->{ log.append(s+"\n"); }); }
  EditText field(LinearLayout root,String hint,String val){ EditText e=new EditText(this); e.setHint(hint); e.setText(val); e.setSingleLine(true); root.addView(e); return e; }
  protected void onCreate(Bundle b){ super.onCreate(b);
    SharedPreferences p=getSharedPreferences("vay",MODE_PRIVATE);
    LinearLayout root=new LinearLayout(this); root.setOrientation(LinearLayout.VERTICAL); root.setPadding(32,32,32,32);
    TextView title=new TextView(this); title.setText("EmbengDNS VayDNS\nNAPTR saja, KCP ikcp, PSK ChaCha20-Poly1305"); title.setTextSize(20); root.addView(title);
    domain=field(root,"Domain tunnel, mis. d.example.com",p.getString("domain",""));
    resolver=field(root,"Resolver, mis. 8.8.8.8:53",p.getString("resolver","8.8.8.8:53"));
    psk=field(root,"PSK 64 hex",p.getString("psk",""));
    start=new Button(this); start.setText("Mulai: SOCKS, verifikasi TLS penuh, lalu VPN"); root.addView(start);
    stop=new Button(this); stop.setText("Berhenti"); root.addView(stop);
    log=new TextView(this); ScrollView sv=new ScrollView(this); sv.addView(log); root.addView(sv);
    setContentView(root);
    start.setOnClickListener(v->startAll());
    stop.setOnClickListener(v->{ nativeStop(); stopService(new Intent(this,VayVpnService.class)); say("Berhenti diminta."); });
  }
  void startAll(){
    String d=domain.getText().toString().trim(), r=resolver.getText().toString().trim(), k=psk.getText().toString().trim();
    if(d.isEmpty()||r.isEmpty()||k.length()!=64){ say("Isi domain, resolver, PSK 64 hex."); return; }
    getSharedPreferences("vay",MODE_PRIVATE).edit().putString("domain",d).putString("resolver",r).putString("psk",k).apply();
    if(!running){ running=true; nativeThread=new Thread(()->{ int rc=nativeRun(d,r,k,1080); running=false; say("Client native berhenti rc="+rc); }); nativeThread.start(); }
    say("Client SOCKS 127.0.0.1:1080 jalan. Verifikasi TLS ClientHello penuh lewat tunnel...");
    new Thread(()->{
      try{ String info=verifyTls(); say("TLS LULUS: "+info); say("Baru sekarang VpnService diminta.");
        runOnUiThread(()->{ Intent prep=VpnService.prepare(this); if(prep!=null) startActivityForResult(prep,7); else startVpn(); });
      }catch(Exception e){ say("TLS GAGAL, VpnService TIDAK dimulai: "+e); }
    }).start();
  }
  void startVpn(){ startService(new Intent(this,VayVpnService.class)); say("VpnService dimulai."); }
  protected void onActivityResult(int req,int res,Intent data){ super.onActivityResult(req,res,data); if(req==7&&res==RESULT_OK) startVpn(); else if(req==7) say("Izin VPN ditolak."); }
  String verifyTls() throws Exception {
    Exception last=null;
    for(int attempt=1;attempt<=12;attempt++){
      try{
        Proxy proxy=new Proxy(Proxy.Type.SOCKS,new InetSocketAddress("127.0.0.1",1080));
        Socket raw=new Socket(proxy); raw.connect(InetSocketAddress.createUnresolved("example.com",443),15000); raw.setSoTimeout(20000);
        SSLSocketFactory f=(SSLSocketFactory)SSLSocketFactory.getDefault();
        SSLSocket ssl=(SSLSocket)f.createSocket(raw,"example.com",443,true);
        SSLParameters params=ssl.getSSLParameters(); params.setEndpointIdentificationAlgorithm("HTTPS"); ssl.setSSLParameters(params);
        ssl.startHandshake();
        SSLSession s=ssl.getSession(); Certificate[] certs=s.getPeerCertificates();
        if(certs.length==0) throw new IOException("sertifikat peer kosong");
        OutputStream out=ssl.getOutputStream(); out.write("GET / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n".getBytes("UTF-8")); out.flush();
        BufferedReader in=new BufferedReader(new InputStreamReader(ssl.getInputStream(),"UTF-8"));
        String line=in.readLine(); ssl.close();
        if(line==null||!line.contains("200")) throw new IOException("HTTP tidak 200: "+line);
        return s.getProtocol()+" "+s.getCipherSuite()+" cert="+certs[0].getType()+" "+line;
      }catch(Exception e){ last=e; say("TLS coba "+attempt+" belum: "+e.getMessage()); Thread.sleep(2500); }
    }
    throw last;
  }
}
