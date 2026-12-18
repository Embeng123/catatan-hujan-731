package id.embeng.vaydns;
import android.content.Intent;
import android.net.VpnService;
import android.os.ParcelFileDescriptor;
import android.util.Log;
import java.io.*;
import java.net.*;
import java.util.*;
import java.util.concurrent.*;
public class VayVpnService extends VpnService { public static final String ACTION_STOP = "id.embeng.vaydns.STOP"; public static volatile boolean vpnRunning; public static volatile String vpnStatus = "○ Berhenti — VPN mati"; private static final StringBuilder SVC_LOG = new StringBuilder(); static void slog(String m) { String line = "[" + new java.text.SimpleDateFormat("HH:mm:ss", java.util.Locale.US).format(new java.util.Date()) + "] " + m; Log.i(TAG, line); synchronized (SVC_LOG) { SVC_LOG.append(line).append((char) 10); if (SVC_LOG.length() > 20000) SVC_LOG.delete(0, SVC_LOG.length() - 20000); } } public static String logSnapshot() { synchronized (SVC_LOG) { return SVC_LOG.toString(); } }
  static final String TAG = "VayVpn";
  final Object lock = new Object();
  final Object tunLock = new Object();
  ParcelFileDescriptor tun;
  FileOutputStream tunOut;
  DatagramSocket udpRelay;
  ExecutorService pool;
  volatile boolean running;
  volatile int generation;
  Map<String, Flow> flows = new ConcurrentHashMap<>();
  static class Flow {
    byte[] src, dst;
    int sport, dport, gen;
    long clientNext, serverSeq;
    volatile Socket sock;
    volatile OutputStream out;
    volatile boolean established, closed, clientFin;
    final ByteArrayOutputStream pending = new ByteArrayOutputStream();
  }
  public int onStartCommand(Intent intent, int flags, int startId) { if (intent != null && ACTION_STOP.equals(intent.getAction())) { slog("■ Berhenti diterima VpnService: mematikan client, menutup TUN, stopSelf()"); try { MainActivity.nativeStop(); } catch (Throwable e) { slog("nativeStop gagal: " + e); } synchronized (lock) { cleanupLocked(); } stopSelf(); return START_NOT_STICKY; } if (intent == null) { slog("VpnService dimulai ulang sistem tanpa perintah (intent null) — tidak menyalakan VPN sendiri, stopSelf()"); synchronized (lock) { cleanupLocked(); } stopSelf(); return START_NOT_STICKY; }
    synchronized (lock) {
      if (running && tun != null) {
        Log.i(TAG, "VpnService sudah berjalan; start ganda diabaikan, TUN/SOCKS yang ada tetap dipakai");
        return START_NOT_STICKY;
      }
      cleanupLocked();
      try {
        Builder b = new Builder();
        b.setSession("EmbengDNS VayDNS"); b.setMtu(1500);
        b.addAddress("10.7.0.2", 32); b.addRoute("0.0.0.0", 0); b.addDnsServer("8.8.8.8");
        try { b.addDisallowedApplication(getPackageName()); }
        catch (Exception e) { Log.w(TAG, "disallow gagal", e); }
        tun = b.establish();
        if (tun == null) { vpnRunning = false; vpnStatus = "○ Berhenti — establish() null, izin VPN belum diberikan/dicabut"; slog("✕ establish() null — izin VPN belum diberikan/dicabut, VpnService stopSelf()"); stopSelf(); return START_NOT_STICKY; }
        tunOut = new FileOutputStream(tun.getFileDescriptor());
        udpRelay = new DatagramSocket();
        try { protect(udpRelay); } catch (Exception ignored) {}
        pool = Executors.newCachedThreadPool();
        running = true; vpnRunning = true; vpnStatus = "● Berjalan — TUN aktif, client SOCKS 127.0.0.1:1080";
        final int gen = ++generation;
        final ParcelFileDescriptor tunFd = tun;
        final DatagramSocket relay = udpRelay;
        new Thread(() -> loop(gen, tunFd), "vay-tun").start();
        new Thread(() -> udpLoop(gen, relay), "vay-udp").start();
        slog("● VPN BERJALAN: TUN jalan gen=" + gen + ", TCP via SOCKS 1080, UDP relay 1081, DNS 8.8.8.8 — logo VPN di status bar normal selama ini");
      } catch (Exception e) {
        Log.e(TAG, "start gagal", e); slog("✕ VpnService GAGAL mulai: " + e + " — TUN dibersihkan, stopSelf()");
        cleanupLocked();
        stopSelf();
        return START_NOT_STICKY;
      }
    }
    return START_NOT_STICKY;
  }
  void cleanupLocked() { boolean wasRunning = running || tun != null; vpnRunning = false; vpnStatus = "○ Berhenti — VPN mati";
    running = false;
    generation++;
    for (Flow f : flows.values()) {
      f.closed = true;
      try { if (f.sock != null) f.sock.close(); } catch (Exception ignored) {}
    }
    flows.clear();
    if (pool != null) { pool.shutdownNow(); pool = null; }
    if (udpRelay != null) { udpRelay.close(); udpRelay = null; }
    synchronized (tunLock) { if (tunOut != null) { try { tunOut.close(); } catch (Exception ignored) {} tunOut = null; } }
    if (tun != null) { try { tun.close(); } catch (Exception ignored) {} tun = null; } if (wasRunning) slog("○ VPN BERHENTI: TUN ditutup, flow/UDP/pool dibersihkan — logo VPN harus hilang dari status bar");
  }
  void cleanup() { synchronized (lock) { cleanupLocked(); } }
  public void onDestroy() { slog("VpnService onDestroy(): cleanup TUN"); cleanup(); super.onDestroy(); }
  public void onRevoke() { slog("VPN dicabut sistem (onRevoke): mematikan client, cleanup TUN, stopSelf()"); try { MainActivity.nativeStop(); } catch (Throwable ignored) {} cleanup(); stopSelf(); super.onRevoke(); }
  void loop(int gen, ParcelFileDescriptor tunFd) {
    FileInputStream in = new FileInputStream(tunFd.getFileDescriptor());
    byte[] pkt = new byte[32767];
    while (running && gen == generation) {
      try {
        int n = in.read(pkt);
        if (n > 0) handle(Arrays.copyOf(pkt, n), gen);
        else if (n < 0) break;
      } catch (Exception e) {
        if (running && gen == generation) Log.w(TAG, "baca TUN", e);
        break;
      }
    }
    if (gen == generation && running) {
      try { in.close(); } catch (Exception ignored) {} slog("✕ Loop TUN berhenti — cleanup dan stopSelf() agar internet tidak blackhole; tekan Berhenti lalu Mulai untuk restart bersih");
      cleanup();
      stopSelf();
    }
  }
  void udpLoop(int gen, DatagramSocket relay) {
    byte[] buf = new byte[65535];
    while (running && gen == generation) {
      try {
        DatagramPacket dp = new DatagramPacket(buf, buf.length);
        relay.receive(dp);
        int n = dp.getLength(); if (n < 12) continue;
        byte[] remote = Arrays.copyOfRange(buf, 0, 4); int rport = u16(buf, 4);
        byte[] app = Arrays.copyOfRange(buf, 6, 10); int aport = u16(buf, 10);
        byte[] payload = Arrays.copyOfRange(buf, 12, n);
        byte[] seg = new byte[8 + payload.length];
        p16(seg, 0, rport); p16(seg, 2, aport); p16(seg, 4, seg.length);
        System.arraycopy(payload, 0, seg, 8, payload.length);
        byte[] pseudo = new byte[12 + seg.length];
        System.arraycopy(remote, 0, pseudo, 0, 4);
        System.arraycopy(app, 0, pseudo, 4, 4);
        pseudo[9] = 17; p16(pseudo, 10, seg.length);
        System.arraycopy(seg, 0, pseudo, 12, seg.length);
        int c = checksum(pseudo, 0, pseudo.length);
        p16(seg, 6, c == 0 ? 0xffff : c);
        writeTun(ipPacket(remote, app, 17, seg), gen);
      } catch (Exception e) {
        if (running && gen == generation) Log.w(TAG, "udp relay terima", e);
        if (relay.isClosed()) break;
      }
    }
  }
  static int u16(byte[] b, int o) { return ((b[o] & 255) << 8) | (b[o + 1] & 255); }
  static long u32(byte[] b, int o) { return ((long) (b[o] & 255) << 24) | ((b[o + 1] & 255) << 16) | ((b[o + 2] & 255) << 8) | (b[o + 3] & 255); }
  static void p16(byte[] b, int o, int v) { b[o] = (byte) (v >> 8); b[o + 1] = (byte) v; }
  static void p32(byte[] b, int o, long v) { b[o] = (byte) (v >> 24); b[o + 1] = (byte) (v >> 16); b[o + 2] = (byte) (v >> 8); b[o + 3] = (byte) v; }
  static String ip(byte[] b) { return (b[0] & 255) + "." + (b[1] & 255) + "." + (b[2] & 255) + "." + (b[3] & 255); }
  static int checksum(byte[] b, int off, int len) {
    long sum = 0;
    for (int i = 0; i + 1 < len; i += 2) sum += u16(b, off + i);
    if ((len & 1) != 0) sum += (b[off + len - 1] & 255) << 8;
    while ((sum >> 16) != 0) sum = (sum & 0xffff) + (sum >> 16);
    return (int) (~sum & 0xffff);
  }
  byte[] ipPacket(byte[] src, byte[] dst, int proto, byte[] seg) {
    byte[] p = new byte[20 + seg.length];
    p[0] = 0x45; p16(p, 2, p.length); p[8] = 64; p[9] = (byte) proto;
    System.arraycopy(src, 0, p, 12, 4);
    System.arraycopy(dst, 0, p, 16, 4);
    p16(p, 10, checksum(p, 0, 20));
    System.arraycopy(seg, 0, p, 20, seg.length);
    return p;
  }
  void writeTun(byte[] p, int gen) {
    synchronized (tunLock) {
      if (!running || gen != generation || tunOut == null) return;
      try { tunOut.write(p); tunOut.flush(); }
      catch (Exception e) { Log.w(TAG, "tulis TUN", e); }
    }
  }
  void sendTcpLocked(Flow f, int flags, byte[] payload, long seq) {
    int len = payload == null ? 0 : payload.length;
    byte[] seg = new byte[20 + len];
    p16(seg, 0, f.dport); p16(seg, 2, f.sport);
    p32(seg, 4, seq); p32(seg, 8, f.clientNext);
    seg[12] = 5 << 4; seg[13] = (byte) flags; p16(seg, 14, 65535);
    if (len > 0) System.arraycopy(payload, 0, seg, 20, len);
    byte[] pseudo = new byte[12 + seg.length];
    System.arraycopy(f.dst, 0, pseudo, 0, 4);
    System.arraycopy(f.src, 0, pseudo, 4, 4);
    pseudo[9] = 6; p16(pseudo, 10, seg.length);
    System.arraycopy(seg, 0, pseudo, 12, seg.length);
    p16(seg, 16, checksum(pseudo, 0, pseudo.length));
    writeTun(ipPacket(f.dst, f.src, 6, seg), f.gen);
  }
  void sendTcp(Flow f, int flags, byte[] payload) {
    synchronized (f) {
      int len = payload == null ? 0 : payload.length;
      sendTcpLocked(f, flags, payload, f.serverSeq);
      f.serverSeq += len + ((flags & 0x03) != 0 ? 1 : 0);
    }
  }
  void resendSynAck(Flow f) {
    synchronized (f) { sendTcpLocked(f, 0x12, null, f.serverSeq - 1); }
  }
  Socket socksConnect(String host, int port) throws Exception {
    Proxy proxy = new Proxy(Proxy.Type.SOCKS, new InetSocketAddress("127.0.0.1", 1080));
    Socket s = new Socket(proxy);
    s.connect(InetSocketAddress.createUnresolved(host, port), 20000);
    s.setTcpNoDelay(true);
    return s;
  }
  void closeFlow(String key, Flow f) {
    f.closed = true;
    flows.remove(key, f);
    try { if (f.sock != null) f.sock.close(); } catch (Exception ignored) {}
  }
  void handle(byte[] p, int gen) {
    if (p.length < 20 || (p[0] >> 4) != 4) return;
    int ihl = (p[0] & 15) * 4;
    if (ihl < 20 || p.length < ihl) return;
    int proto = p[9] & 255;
    byte[] src = Arrays.copyOfRange(p, 12, 16), dst = Arrays.copyOfRange(p, 16, 20);
    if (proto == 17) handleUdp(p, ihl, src, dst, gen);
    else if (proto == 6) handleTcp(p, ihl, src, dst, gen);
  }
  void handleUdp(byte[] p, int ihl, byte[] src, byte[] dst, int gen) {
    if (p.length < ihl + 8) return;
    int sport = u16(p, ihl), dport = u16(p, ihl + 2), ulen = u16(p, ihl + 4);
    int plen = Math.min(p.length, ihl + ulen) - (ihl + 8);
    if (plen < 0) return;
    byte[] payload = Arrays.copyOfRange(p, ihl + 8, ihl + 8 + plen);
    if (dport != 53) {
      try {
        DatagramSocket relay = udpRelay;
        if (relay == null) return;
        byte[] out = new byte[12 + plen];
        System.arraycopy(src, 0, out, 0, 4); p16(out, 4, sport);
        System.arraycopy(dst, 0, out, 6, 4); p16(out, 10, dport);
        System.arraycopy(payload, 0, out, 12, plen);
        relay.send(new DatagramPacket(out, out.length, InetAddress.getByName("127.0.0.1"), 1081));
      } catch (Exception e) { Log.w(TAG, "udp murni kirim", e); }
      return;
    }
    ExecutorService ex = pool;
    if (ex == null) return;
    try {
      ex.execute(() -> {
        try (Socket s = socksConnect(ip(dst), 53)) {
          OutputStream o = s.getOutputStream();
          o.write((plen >> 8) & 255); o.write(plen & 255); o.write(payload); o.flush();
          InputStream in = s.getInputStream();
          int hi = in.read(), lo = in.read();
          if (hi < 0 || lo < 0) return;
          int rlen = (hi << 8) | lo;
          byte[] resp = new byte[rlen]; int got = 0;
          while (got < rlen) { int n = in.read(resp, got, rlen - got); if (n < 0) return; got += n; }
          byte[] seg = new byte[8 + rlen];
          p16(seg, 0, 53); p16(seg, 2, sport); p16(seg, 4, seg.length);
          System.arraycopy(resp, 0, seg, 8, rlen);
          byte[] pseudo = new byte[12 + seg.length];
          System.arraycopy(dst, 0, pseudo, 0, 4);
          System.arraycopy(src, 0, pseudo, 4, 4);
          pseudo[9] = 17; p16(pseudo, 10, seg.length);
          System.arraycopy(seg, 0, pseudo, 12, seg.length);
          int c = checksum(pseudo, 0, pseudo.length);
          p16(seg, 6, c == 0 ? 0xffff : c);
          writeTun(ipPacket(dst, src, 17, seg), gen);
        } catch (Exception e) { Log.w(TAG, "dns fallback relay", e); }
      });
    } catch (RejectedExecutionException ignored) {}
  }
  void openFlow(String key, Flow f) {
    ExecutorService ex = pool;
    if (ex == null) { sendTcp(f, 0x14, null); closeFlow(key, f); return; }
    try {
      ex.execute(() -> {
        Socket s = null;
        try {
          s = socksConnect(ip(f.dst), f.dport);
          synchronized (f) {
            if (f.closed || f.gen != generation) { s.close(); return; }
            f.sock = s;
            f.out = s.getOutputStream();
            f.established = true;
            if (f.pending.size() > 0) { f.pending.writeTo(f.out); f.pending.reset(); }
            f.out.flush();
            if (f.clientFin) s.shutdownOutput();
          }
          sendTcp(f, 0x12, null);
          InputStream in = s.getInputStream();
          byte[] buf = new byte[8192]; int n;
          while (!f.closed && (n = in.read(buf)) >= 0) {
            if (n > 0) sendTcp(f, 0x18, Arrays.copyOf(buf, n));
          }
          if (!f.closed && f.gen == generation) sendTcp(f, 0x11, null);
        } catch (Exception e) {
          if (!f.closed && f.gen == generation) {
            Log.w(TAG, "SOCKS gagal " + ip(f.dst) + ":" + f.dport + " (" + e.getMessage() + "); RST ke aplikasi agar retry, bukan timeout");
            sendTcp(f, 0x14, null);
          }
        } finally {
          closeFlow(key, f);
        }
      });
    } catch (RejectedExecutionException e) {
      sendTcp(f, 0x14, null);
      closeFlow(key, f);
    }
  }
  void handleTcp(byte[] p, int ihl, byte[] src, byte[] dst, int gen) {
    if (p.length < ihl + 20) return;
    int sport = u16(p, ihl), dport = u16(p, ihl + 2);
    long seq = u32(p, ihl + 4), ack = u32(p, ihl + 8);
    int doff = ((p[ihl + 12] >> 4) & 15) * 4;
    if (doff < 20 || p.length < ihl + doff) return;
    int flags = p[ihl + 13] & 255;
    int plen = p.length - (ihl + doff);
    String key = ip(src) + ":" + sport + "->" + ip(dst) + ":" + dport;
    Flow f = flows.get(key);
    if ((flags & 0x02) != 0) {
      if (f != null && !f.closed) {
        if (f.established) resendSynAck(f);
        return;
      }
      f = new Flow();
      f.src = src; f.dst = dst; f.sport = sport; f.dport = dport; f.gen = gen;
      f.clientNext = seq + 1;
      f.serverSeq = (long) (Math.random() * 1000000000L);
      flows.put(key, f);
      openFlow(key, f);
      return;
    }
    if (f == null) {
      if ((flags & 0x04) == 0) {
        // Koneksi lama setelah restart VPN/SOCKS: RST agar aplikasi retry.
        Flow t = new Flow();
        t.src = src; t.dst = dst; t.sport = sport; t.dport = dport; t.gen = gen;
        t.clientNext = seq + plen + ((flags & 0x01) != 0 ? 1 : 0);
        t.serverSeq = ack;
        sendTcp(t, 0x14, null);
      }
      return;
    }
    if ((flags & 0x04) != 0) { closeFlow(key, f); return; }
    try {
      if (plen > 0) {
        synchronized (f) {
          if (seq + plen <= f.clientNext) {
            // Duplikat yang sudah di-ACK.
          } else if (seq > f.clientNext) {
            // Celah urutan: jangan ACK data yang belum diterima.
          } else {
            int skip = (int) (f.clientNext - seq);
            int take = plen - skip;
            byte[] data = Arrays.copyOfRange(p, ihl + doff + skip, ihl + doff + plen);
            if (f.out != null) { f.out.write(data); f.out.flush(); }
            else {
              if (f.pending.size() + take > 262144) throw new IOException("pending flow penuh");
              f.pending.write(data);
            }
            f.clientNext += take;
          }
        }
        sendTcp(f, 0x10, null);
      }
      if ((flags & 0x01) != 0) {
        synchronized (f) {
          if (seq + plen == f.clientNext) f.clientNext++;
          f.clientFin = true;
          if (f.sock != null && f.established) {
            try { f.sock.shutdownOutput(); } catch (Exception ignored) {}
          }
        }
        sendTcp(f, 0x10, null);
      }
    } catch (Exception e) {
      Log.w(TAG, "tcp flow gagal", e);
      if (!f.closed) sendTcp(f, 0x14, null);
      closeFlow(key, f);
    }
  }
}
