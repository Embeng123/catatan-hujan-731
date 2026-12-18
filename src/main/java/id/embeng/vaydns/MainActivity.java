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
  static native int nativeRun(String domain, String resolver, String psk, int port);
  static native void nativeStop();
  EditText domain, resolver, psk;
  TextView log; TextView statusView; ScrollView scrollView; int shownSvcLog; android.os.Handler uiHandler = new android.os.Handler(android.os.Looper.getMainLooper()); Runnable statusPoll = () -> { updateStatus(); uiHandler.postDelayed(statusPoll, 700); };
  Button start, stop;
  // State proses, bukan state Activity: rotasi/buka ulang layar tidak boleh
  // melahirkan client native kedua yang berebut SOCKS 1080 (rc=1 di #79).
  static Thread nativeThread;
  static volatile boolean desired;
  static volatile int generation;
  static String activeConfig = "";
  void say(String s) { String line = "[" + new java.text.SimpleDateFormat("HH:mm:ss", java.util.Locale.US).format(new java.util.Date()) + "] " + s; runOnUiThread(() -> { if (log != null) { log.append(line).append((char) 10); if (scrollView != null) scrollView.post(() -> scrollView.fullScroll(android.view.View.FOCUS_DOWN)); } }); } void updateStatus() { if (statusView == null) return; String svc = VayVpnService.logSnapshot(); if (svc.length() < shownSvcLog) shownSvcLog = 0; if (svc.length() > shownSvcLog) { if (log != null) log.append(svc.substring(shownSvcLog)); shownSvcLog = svc.length(); if (scrollView != null) scrollView.post(() -> scrollView.fullScroll(android.view.View.FOCUS_DOWN)); } statusView.setText("Status: " + VayVpnService.vpnStatus + (desired && !VayVpnService.vpnRunning ? " (client/supervise jalan, menunggu TUN)" : "")); if (start != null) start.setEnabled(!desired); if (stop != null) stop.setEnabled(desired || VayVpnService.vpnRunning); } void stopVpnService() { Intent i = new Intent(this, VayVpnService.class); i.setAction(VayVpnService.ACTION_STOP); try { startService(i); } catch (Exception e) { say("Kirim ACTION_STOP ke VpnService gagal: " + e); } stopService(new Intent(this, VayVpnService.class)); } protected void onDestroy() { uiHandler.removeCallbacks(statusPoll); super.onDestroy(); }
  EditText field(LinearLayout root, String hint, String val) {
    EditText e = new EditText(this); e.setHint(hint); e.setText(val); e.setSingleLine(true);
    root.addView(e); return e;
  }
  protected void onCreate(Bundle b) {
    super.onCreate(b);
    SharedPreferences p = getSharedPreferences("vay", MODE_PRIVATE);
    LinearLayout root = new LinearLayout(this);
    root.setOrientation(LinearLayout.VERTICAL); root.setPadding(32, 32, 32, 32);
    TextView title = new TextView(this);
    title.setText("EmbengDNS VayDNS\nNAPTR saja, KCP ikcp, PSK ChaCha20-Poly1305");
    title.setTextSize(20); root.addView(title); statusView = new TextView(this); statusView.setTextSize(17); statusView.setText("Status: " + VayVpnService.vpnStatus); root.addView(statusView);
    domain = field(root, "Domain tunnel, mis. d.example.com", p.getString("domain", ""));
    resolver = field(root, "Resolver, mis. 8.8.8.8:53", p.getString("resolver", "8.8.8.8:53"));
    psk = field(root, "PSK 64 hex", p.getString("psk", ""));
    start = new Button(this); start.setText("Mulai: SOCKS, verifikasi TLS penuh, lalu VPN"); root.addView(start);
    stop = new Button(this); stop.setText("Berhenti"); root.addView(stop);
    log = new TextView(this); scrollView = new ScrollView(this); scrollView.addView(log); root.addView(scrollView);
    setContentView(root);
    start.setOnClickListener(v -> startAll());
    stop.setOnClickListener(v -> stopAll()); updateStatus(); uiHandler.removeCallbacks(statusPoll); uiHandler.post(statusPoll); if (!desired && !VayVpnService.vpnRunning) say("Siap — Status: ○ Berhenti. Tekan Mulai; log tahap client, verifikasi TLS, lalu VPN tampil di sini (auto-scroll).");
    if (desired) say("Client native masih berjalan dari sesi layar sebelumnya; SOCKS 127.0.0.1:1080 tetap dipakai, tidak start ganda.");
  }
  void stopAll() {
    synchronized (MainActivity.class) { desired = false; generation++; activeConfig = ""; nativeStop(); }
    stopVpnService();
    say("■ Berhenti ditekan: client native dimatikan (nativeStop), ACTION_STOP + stopService dikirim ke VpnService untuk menutup TUN. Tunggu log ○ VPN BERHENTI, Status jadi ○ Berhenti, dan logo VPN hilang dari status bar."); updateStatus(); tekan Mulai untuk restart bersih.");
  }
  void supervise(int gen, String d, String r, String k) {
    int failures = 0, busy = 0, lastRc = 0;
    try {
      while (desired && gen == generation) {
        long t0 = System.currentTimeMillis();
        int rc;
        try { rc = nativeRun(d, r, k, 1080); }
        catch (Throwable t) { rc = -1; say("Client native exception: " + t); }
        lastRc = rc;
        if (!desired || gen != generation) break;
        if (System.currentTimeMillis() - t0 > 30000) failures = 0;
        if (rc == 3 && ++busy <= 20) {
          // Instance lama masih menutup socket; tunggu, jangan hitung gagal.
          say("Client native lama masih berhenti; menunggu SOCKS 1080 bebas...");
          Thread.sleep(500); continue;
        }
        busy = 0; failures++;
        if (failures >= 10) {
          synchronized (MainActivity.class) { if (gen == generation) { desired = false; activeConfig = ""; } }
          say("Client native berhenti rc=" + rc + " dan gagal hidup lagi 10 kali. VpnService dihentikan agar internet tidak blackhole; tekan Mulai untuk coba lagi.");
          stopVpnService();
          break;
        }
        say("Client native berhenti rc=" + rc + ". Menghidupkan lagi SOCKS 1080 (percobaan " + failures + "/10) tanpa mematikan VpnService...");
        Thread.sleep(1500);
      }
    } catch (InterruptedException e) {
      Thread.currentThread().interrupt();
    } finally {
      synchronized (MainActivity.class) {
        if (nativeThread == Thread.currentThread()) nativeThread = null;
      }
      say("Supervisor client native selesai rc=" + lastRc + ".");
    }
  }
  void startAll() {
    String d = domain.getText().toString().trim(), r = resolver.getText().toString().trim(), k = psk.getText().toString().trim();
    if (d.isEmpty() || r.isEmpty() || k.length() != 64) { say("Isi domain, resolver, PSK 64 hex."); return; }
    getSharedPreferences("vay", MODE_PRIVATE).edit().putString("domain", d).putString("resolver", r).putString("psk", k).apply();
    String config = d + "|" + r + "|" + k;
    int gen; Thread spawn = null; boolean already = false, restarted = false;
    synchronized (MainActivity.class) {
      if (desired && config.equals(activeConfig)) {
        gen = generation; already = nativeThread != null && nativeThread.isAlive();
      } else {
        restarted = desired;
        desired = true; activeConfig = config; gen = ++generation;
        if (restarted) nativeStop();
      }
      if (nativeThread == null || !nativeThread.isAlive()) {
        spawn = new Thread(() -> supervise(gen, d, r, k), "vay-native");
        nativeThread = spawn;
      }
    }
    if (spawn != null) { spawn.start(); say(restarted ? "Konfigurasi berubah; client native di-restart, SOCKS 127.0.0.1:1080 dihidupkan lagi." : "Client SOCKS 127.0.0.1:1080 dimulai."); }
    else if (already) say("Client native sudah berjalan; memakai SOCKS 127.0.0.1:1080 yang ada, tidak start ganda.");
    say("Verifikasi TLS ClientHello penuh lewat tunnel...");
    final int verifyGen = gen;
    new Thread(() -> {
      try {
        String info = verifyTls(verifyGen);
        if (!desired || verifyGen != generation) { say("Start dibatalkan sebelum VpnService dimulai."); return; }
        say("TLS LULUS: " + info); say("Baru sekarang VpnService diminta.");
        runOnUiThread(() -> {
          if (!desired || verifyGen != generation) return;
          Intent prep = VpnService.prepare(this);
          if (prep != null) startActivityForResult(prep, 7); else startVpn();
        });
      } catch (Exception e) {
        if (desired && verifyGen == generation) say("TLS GAGAL, VpnService TIDAK dimulai: " + e);
        else say("Verifikasi TLS dibatalkan.");
      }
    }, "vay-verify").start();
  }
  void startVpn() {
    if (!desired) { say("VpnService tidak dimulai karena Berhenti sudah ditekan."); return; }
    say("▶ Memulai VpnService/TUN — tunggu log ● VPN BERJALAN dan Status ● Berjalan"); startService(new Intent(this, VayVpnService.class)); runOnUiThread(() -> updateStatus()); say("VpnService dimulai.");
  }
  protected void onActivityResult(int req, int res, Intent data) {
    super.onActivityResult(req, res, data);
    if (req == 7 && res == RESULT_OK) startVpn();
    else if (req == 7) say("Izin VPN ditolak.");
  }
  String verifyTls(int gen) throws Exception {
    Exception last = null;
    for (int attempt = 1; attempt <= 12; attempt++) {
      if (!desired || gen != generation) throw new IOException("start dibatalkan");
      Socket raw = null; SSLSocket ssl = null;
      try {
        Proxy proxy = new Proxy(Proxy.Type.SOCKS, new InetSocketAddress("127.0.0.1", 1080));
        raw = new Socket(proxy);
        raw.connect(InetSocketAddress.createUnresolved("example.com", 443), 30000); // server boleh coba alamat berikut s.d. 10 dtk; DNS lambat jangan potong di 15 dtk
        raw.setSoTimeout(30000);
        SSLSocketFactory f = (SSLSocketFactory) SSLSocketFactory.getDefault();
        ssl = (SSLSocket) f.createSocket(raw, "example.com", 443, true);
        SSLParameters params = ssl.getSSLParameters();
        params.setEndpointIdentificationAlgorithm("HTTPS"); ssl.setSSLParameters(params);
        ssl.startHandshake();
        SSLSession s = ssl.getSession(); Certificate[] certs = s.getPeerCertificates();
        if (certs.length == 0) throw new IOException("sertifikat peer kosong");
        OutputStream out = ssl.getOutputStream();
        out.write("GET / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n".getBytes("UTF-8")); out.flush();
        BufferedReader in = new BufferedReader(new InputStreamReader(ssl.getInputStream(), "UTF-8"));
        String line = in.readLine();
        if (line == null || !line.contains("200")) throw new IOException("HTTP tidak 200: " + line);
        return s.getProtocol() + " " + s.getCipherSuite() + " cert=" + certs[0].getType() + " " + line;
      } catch (Exception e) {
        last = e;
        if (!desired || gen != generation) throw e;
        say("TLS coba " + attempt + " belum: " + e.getMessage());
        Thread.sleep(2500);
      } finally {
        try { if (ssl != null) ssl.close(); else if (raw != null) raw.close(); } catch (Exception ignored) {}
      }
    }
    throw last;
  }
}
