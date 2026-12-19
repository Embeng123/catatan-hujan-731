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
  final Map<String, DnsEntry> dnsCache = new ConcurrentHashMap<>();
  final Map<String, List<DnsWaiter>> dnsInflight = new HashMap<>();
  static class DnsWaiter { byte[] src, dst, query; int sport, dport, gen, id; }
  static class DnsEntry { byte[] resp; long stored, expires; int[] ttlOffsets, ttls; }
  static class Flow {
    byte[] src, dst;
    int sport, dport, gen;
    long clientNext, serverSeq; volatile long clientAck; volatile int clientWindow = 65535;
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
        b.addAddress("10.7.0.2", 32); b.addRoute("0.0.0.0", 0); b.addDnsServer("8.8.8.8"); b.addAddress("fd00:7::2", 128); b.addRoute("::", 0);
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
    flows.clear(); dnsCache.clear(); dnsInflight.clear();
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
    s.connect(InetSocketAddress.createUnresolved(host, port), 12000);
    s.setTcpNoDelay(true);
    return s;
  }
  void closeFlow(String key, Flow f) {
    f.closed = true;
    flows.remove(key, f);
    try { if (f.sock != null) f.sock.close(); } catch (Exception ignored) {}
  }
  void handle(byte[] p, int gen) {
    if (p.length >= 40 && (p[0] >> 4) == 6) { handleIpv6(p, gen); return; } if (p.length < 20 || (p[0] >> 4) != 4) return;
    int ihl = (p[0] & 15) * 4;
    if (ihl < 20 || p.length < ihl) return;
    int proto = p[9] & 255;
    byte[] src = Arrays.copyOfRange(p, 12, 16), dst = Arrays.copyOfRange(p, 16, 20);
    if (proto == 17) handleUdp(p, ihl, src, dst, gen);
    else if (proto == 6) handleTcp(p, ihl, src, dst, gen);
  }
  int awaitWindow(Flow f, int want) {
    long deadline = System.currentTimeMillis() + 3000;
    while (!f.closed && f.gen == generation) {
      long unacked = (f.serverSeq - f.clientAck) & 0xffffffffL;
      if (unacked >= 0x80000000L) unacked = 0;
      long avail = (long) f.clientWindow - unacked;
      if (avail >= want) return want;
      if (avail >= 256) return (int) Math.min(want, avail);
      if (System.currentTimeMillis() >= deadline) return want;
      try { Thread.sleep(15); } catch (InterruptedException e) { Thread.currentThread().interrupt(); return 0; }
    }
    return 0;
  }
  void handleIpv6(byte[] p, int gen) {
    if (p.length < 40) return;
    int payloadLen = u16(p, 4);
    int end = payloadLen > 0 ? Math.min(p.length, 40 + payloadLen) : p.length;
    int next = p[6] & 255, off = 40;
    byte[] src = Arrays.copyOfRange(p, 8, 24), dst = Arrays.copyOfRange(p, 24, 40);
    while (next == 0 || next == 43 || next == 60 || next == 51) {
      if (off + 2 > end) return;
      int following = p[off] & 255;
      off += next == 51 ? ((p[off + 1] & 255) + 2) * 4 : ((p[off + 1] & 255) + 1) * 8;
      next = following;
      if (off > end) return;
    }
    if (next == 44) return;
    if (next == 6 && end - off >= 20) {
      int sport = u16(p, off), dport = u16(p, off + 2);
      long seq = u32(p, off + 4), ack = u32(p, off + 8);
      int tcpHl = ((p[off + 12] >> 4) & 15) * 4, flags = p[off + 13] & 255;
      if ((flags & 0x04) != 0) return;
      int plen = Math.max(0, end - off - tcpHl);
      byte[] rst = new byte[20];
      p16(rst, 0, dport); p16(rst, 2, sport);
      if ((flags & 0x10) != 0) { p32(rst, 4, ack); rst[13] = 0x04; }
      else { p32(rst, 8, seq + plen + ((flags & 0x02) != 0 ? 1 : 0) + ((flags & 0x01) != 0 ? 1 : 0)); rst[13] = 0x14; }
      rst[12] = 0x50; p16(rst, 16, checksum6(dst, src, 6, rst));
      writeTun(ipv6Packet(dst, src, 6, rst), gen);
    } else if (next == 17 && end - off >= 8) {
      int sport = u16(p, off), dport = u16(p, off + 2);
      byte[] payload = Arrays.copyOfRange(p, off + 8, end);
      if (dport == 53) { handleDns(src, sport, dst, dport, payload, gen); return; }
      sendIcmp6Unreachable(p, src, dst, gen);
    } else if (next != 58) sendIcmp6Unreachable(p, src, dst, gen);
  }
  void sendIcmp6Unreachable(byte[] orig, byte[] src, byte[] dst, int gen) {
    int quote = Math.min(orig.length, 1232);
    byte[] icmp = new byte[8 + quote];
    icmp[0] = 1; icmp[1] = 4;
    System.arraycopy(orig, 0, icmp, 8, quote);
    p16(icmp, 2, checksum6(dst, src, 58, icmp));
    writeTun(ipv6Packet(dst, src, 58, icmp), gen);
  }
  static byte[] ipv6Packet(byte[] src, byte[] dst, int next, byte[] payload) {
    byte[] p = new byte[40 + payload.length];
    p[0] = 0x60; p16(p, 4, payload.length); p[6] = (byte) next; p[7] = 64;
    System.arraycopy(src, 0, p, 8, 16); System.arraycopy(dst, 0, p, 24, 16);
    System.arraycopy(payload, 0, p, 40, payload.length);
    return p;
  }
  static int checksum6(byte[] src, byte[] dst, int next, byte[] payload) {
    byte[] pseudo = new byte[40 + payload.length];
    System.arraycopy(src, 0, pseudo, 0, 16); System.arraycopy(dst, 0, pseudo, 16, 16);
    p32(pseudo, 32, payload.length); pseudo[39] = (byte) next;
    System.arraycopy(payload, 0, pseudo, 40, payload.length);
    return checksum(pseudo, 0, pseudo.length);
  }
  void sendUdp(byte[] src, int sport, byte[] dst, int dport, byte[] payload, int gen) {
    byte[] seg = new byte[8 + payload.length];
    p16(seg, 0, sport); p16(seg, 2, dport); p16(seg, 4, seg.length);
    System.arraycopy(payload, 0, seg, 8, payload.length);
    byte[] pseudo = new byte[12 + seg.length];
    System.arraycopy(src, 0, pseudo, 0, 4); System.arraycopy(dst, 0, pseudo, 4, 4);
    pseudo[9] = 17; p16(pseudo, 10, seg.length);
    System.arraycopy(seg, 0, pseudo, 12, seg.length);
    int c = checksum(pseudo, 0, pseudo.length); p16(seg, 6, c == 0 ? 0xffff : c);
    writeTun(ipPacket(src, dst, 17, seg), gen);
  }
  void sendUdp6(byte[] src, int sport, byte[] dst, int dport, byte[] payload, int gen) {
    byte[] udp = new byte[8 + payload.length];
    p16(udp, 0, sport); p16(udp, 2, dport); p16(udp, 4, udp.length);
    System.arraycopy(payload, 0, udp, 8, payload.length);
    int c = checksum6(src, dst, 17, udp); p16(udp, 6, c == 0 ? 0xffff : c);
    writeTun(ipv6Packet(src, dst, 17, udp), gen);
  }
  void handleDns(byte[] src, int sport, byte[] dst, int dport, byte[] q, int gen) {
    if (q.length < 12 || pool == null) return;
    DnsWaiter w = new DnsWaiter();
    w.src = src; w.dst = dst; w.sport = sport; w.dport = dport; w.gen = gen; w.query = q; w.id = u16(q, 0);
    int qend = u16(q, 4) == 1 ? dnsQuestionEnd(q) : -1;
    String key = null;
    if (qend > 0) {
      int qtype = u16(q, qend - 4), qclass = u16(q, qend - 2);
      if (qtype == 28 || qtype == 64 || qtype == 65) { deliverDns(w, dnsError(q, 0)); return; }
      key = hex(dst) + "/" + dnsQname(q) + "/" + qtype + "/" + qclass + "/" + (u16(q, 2) & 0x01f0);
      DnsEntry e = dnsCache.get(key);
      if (e != null) {
        long now = System.currentTimeMillis();
        if (now < e.expires) {
          byte[] resp = e.resp.clone();
          long elapsed = (now - e.stored) / 1000;
          for (int i = 0; i < e.ttlOffsets.length; i++) p32(resp, e.ttlOffsets[i], Math.max(1, e.ttls[i] - elapsed));
          deliverDns(w, resp); return;
        }
        dnsCache.remove(key, e);
      }
    }
    final String fkey = key;
    List<DnsWaiter> waiters = new ArrayList<>(); waiters.add(w);
    synchronized (dnsInflight) {
      if (fkey != null && dnsInflight.containsKey(fkey)) { dnsInflight.get(fkey).add(w); return; }
      if (fkey != null) dnsInflight.put(fkey, waiters);
    }
    ExecutorService pp = pool; if (pp == null) return;
    pp.execute(() -> {
      byte[] resp = null;
      try {
        Socket s = socksConnect(dst.length == 16 ? "8.8.8.8" : ip(dst), 53);
        try {
          s.setSoTimeout(9000);
          OutputStream out = s.getOutputStream(); InputStream in = s.getInputStream();
          out.write((q.length >> 8) & 255); out.write(q.length & 255); out.write(q); out.flush();
          int hi = in.read(), lo = in.read();
          if (hi >= 0 && lo >= 0) {
            int rlen = (hi << 8) | lo;
            if (rlen >= 12 && rlen <= 65535) {
              byte[] r = new byte[rlen]; int got = 0;
              while (got < rlen) { int n = in.read(r, got, rlen - got); if (n < 0) break; got += n; }
              if (got == rlen) resp = r;
            }
          }
        } finally { try { s.close(); } catch (Exception ignored) {} }
      } catch (Exception e) { Log.w(TAG, "DNS upstream gagal", e); }
      if (resp != null && fkey != null) storeDnsCache(fkey, resp);
      List<DnsWaiter> done;
      synchronized (dnsInflight) { done = fkey != null ? dnsInflight.remove(fkey) : waiters; }
      if (done == null) done = waiters;
      for (DnsWaiter waiter : done) deliverDns(waiter, resp != null ? resp : dnsError(waiter.query, 2));
    });
  }
  void deliverDns(DnsWaiter w, byte[] resp) {
    if (resp == null || w.gen != generation || !running) return;
    byte[] r = resp.clone(); if (r.length >= 2) p16(r, 0, w.id);
    if (w.src.length == 16) sendUdp6(w.dst, w.dport, w.src, w.sport, r, w.gen);
    else sendUdp(w.dst, w.dport, w.src, w.sport, r, w.gen);
  }
  static int dnsQuestionEnd(byte[] q) {
    int off = 12;
    while (off < q.length) {
      int l = q[off] & 255;
      if (l == 0) { off++; break; }
      if ((l & 0xc0) != 0) return -1;
      off += 1 + l;
    }
    return off + 4 <= q.length ? off + 4 : -1;
  }
  static String dnsQname(byte[] q) {
    StringBuilder sb = new StringBuilder(); int off = 12;
    while (off < q.length) {
      int l = q[off] & 255; if (l == 0) break;
      if (off + 1 + l > q.length) break;
      if (sb.length() > 0) sb.append('.');
      sb.append(new String(q, off + 1, l).toLowerCase(java.util.Locale.ROOT));
      off += 1 + l;
    }
    return sb.toString();
  }
  static byte[] dnsError(byte[] q, int rcode) {
    int qend = u16(q, 4) == 1 ? dnsQuestionEnd(q) : -1;
    byte[] r = new byte[qend > 0 ? qend : 12];
    System.arraycopy(q, 0, r, 0, Math.min(q.length, r.length));
    p16(r, 2, 0x8000 | (u16(q, 2) & 0x0100) | 0x0080 | rcode);
    p16(r, 4, qend > 0 ? 1 : 0); p16(r, 6, 0); p16(r, 8, 0); p16(r, 10, 0);
    return r;
  }
  void storeDnsCache(String key, byte[] resp) {
    try {
      if ((u16(resp, 2) & 15) != 0) return;
      int qd = u16(resp, 4), an = u16(resp, 6), ns = u16(resp, 8), off = 12;
      for (int i = 0; i < qd; i++) { off = dnsSkipName(resp, off); if (off < 0) return; off += 4; }
      List<Integer> offsets = new ArrayList<>(), ttls = new ArrayList<>();
      long minTtl = Long.MAX_VALUE;
      for (int i = 0; i < an + ns; i++) {
        off = dnsSkipName(resp, off); if (off < 0 || off + 10 > resp.length) return;
        long ttl = u32(resp, off + 4); int rdlen = u16(resp, off + 8);
        offsets.add(off + 4); ttls.add((int) Math.min(ttl, Integer.MAX_VALUE));
        if (ttl < minTtl) minTtl = ttl;
        off += 10 + rdlen; if (off > resp.length) return;
      }
      if (an == 0) minTtl = 30;
      if (minTtl <= 0) return;
      DnsEntry e = new DnsEntry();
      e.resp = resp.clone(); e.stored = System.currentTimeMillis();
      e.expires = e.stored + Math.min(minTtl, 300) * 1000;
      e.ttlOffsets = new int[offsets.size()]; e.ttls = new int[ttls.size()];
      for (int i = 0; i < offsets.size(); i++) { e.ttlOffsets[i] = offsets.get(i); e.ttls[i] = ttls.get(i); }
      if (dnsCache.size() > 512) dnsCache.clear();
      dnsCache.put(key, e);
    } catch (Exception ignored) {}
  }
  static int dnsSkipName(byte[] p, int off) {
    while (off < p.length) {
      int l = p[off] & 255;
      if (l == 0) return off + 1;
      if ((l & 0xc0) == 0xc0) return off + 2 <= p.length ? off + 2 : -1;
      off += 1 + l;
    }
    return -1;
  }
  static String hex(byte[] b) { StringBuilder sb = new StringBuilder(); for (byte x : b) sb.append(String.format(java.util.Locale.ROOT, "%02x", x)); return sb.toString(); }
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
    handleDns(src, sport, dst, dport, payload, gen);
    if (true) return;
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
            int off = 0;
            while (off < n && !f.closed) {
              int chunk = Math.min(1200, n - off);
              int allowed = awaitWindow(f, chunk);
              if (allowed <= 0) break;
              chunk = Math.min(chunk, allowed);
              sendTcp(f, 0x18, Arrays.copyOfRange(buf, off, off + chunk));
              off += chunk;
            }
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
      f.serverSeq = (long) (Math.random() * 1000000000L); f.clientAck = f.serverSeq + 1; f.clientWindow = u16(p, ihl + 14);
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
    if ((flags & 0x10) != 0) { f.clientAck = ack; f.clientWindow = u16(p, ihl + 14); }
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
