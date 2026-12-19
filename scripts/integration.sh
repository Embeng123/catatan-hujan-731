#!/bin/sh
set -eu
PSK=000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f
TMP=$(mktemp -d)
python3 -c "import os,sys;open(sys.argv[1],'wb').write(os.urandom(200000))" "$TMP/blob.bin"
openssl req -x509 -newkey rsa:2048 -keyout "$TMP/key.pem" -out "$TMP/cert.pem" -days 1 -nodes -subj "/CN=localhost" >/dev/null 2>&1
(cd "$TMP" && python3 -m http.server 18080 --bind 127.0.0.1 >/dev/null 2>&1) &
HTTP_PID=$!
openssl s_server -accept 18443 -cert "$TMP/cert.pem" -key "$TMP/key.pem" -www >"$TMP/tls.log" 2>&1 &
TLS_PID=$!
python3 - <<'PYEOF' &
import socket, struct
stun=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); stun.bind(('127.0.0.1',13478))
echo=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); echo.bind(('127.0.0.1',13479))
import select
while True:
    r,_,_=select.select([stun,echo],[],[],1)
    for s in r:
        data,addr=s.recvfrom(65535)
        if s is echo:
            s.sendto(data,addr); continue
        if len(data)>=20 and data[:2]==b'\x00\x01' and data[4:8]==b'\x21\x12\xa4\x42':
            xport=addr[1]^0x2112
            xip=bytes(b^c for b,c in zip(socket.inet_aton(addr[0]),b'\x21\x12\xa4\x42'))
            attr=struct.pack('!HHBBH',0x0020,8,0,1,xport)+xip
            resp=struct.pack('!HH',0x0101,len(attr))+data[4:20]+attr
            s.sendto(resp,addr)
PYEOF
UDP_PID=$!
cc -g -fsanitize=address,undefined -std=gnu11 -Ithird_party/kcp -o "$TMP/server-asan" src/server.c src/vaydns.c third_party/kcp/ikcp.c && "$TMP/server-asan" --domain d.example.com --psk "$PSK" --port 15353 --bind 127.0.0.1 >"$TMP/server.log" 2>&1 &
SERVER_PID=$!
# Resolver rekursif simulasi: cache qname+qtype selamanya + delay 15ms.
# Poll/segmen identik disajikan dari cache dan downstream macet; qname
# unik (nonce) wajib lolos. Regresi lapangan by.U/8.8.8.8.
python3 - <<'PY' >"$TMP/resolver.log" 2>&1 &
import socket, threading, time
cache = {}
lock = threading.Lock()
srv = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
srv.bind(('127.0.0.1', 15354))
def handle(data, addr):
    try:
        i = 12
        while data[i]:
            i += data[i] + 1
        key = data[12:i+5].lower()
        with lock:
            hit = cache.get(key)
        if hit is not None:
            srv.sendto(data[:2] + hit[2:], addr)
            return
        time.sleep(0.015)
        up = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        up.settimeout(3)
        up.sendto(data, ('127.0.0.1', 15353))
        resp, _ = up.recvfrom(4096)
        up.close()
        with lock:
            cache[key] = resp
        srv.sendto(resp, addr)
    except Exception:
        pass
while True:
    data, addr = srv.recvfrom(4096)
    threading.Thread(target=handle, args=(data, addr), daemon=True).start()
PY
PROXY_PID=$!
cc -g -fsanitize=address,undefined -std=gnu11 -Ithird_party/kcp -o "$TMP/client-asan" src/client.c src/vaydns.c third_party/kcp/ikcp.c && "$TMP/client-asan" --domain d.example.com --resolver 127.0.0.1:15354 --psk "$PSK" --socks 11080 >"$TMP/client.log" 2>&1 &
CLIENT_PID=$!
cleanup(){ kill $HTTP_PID $TLS_PID $UDP_PID $SERVER_PID $CLIENT_PID $PROXY_PID 2>/dev/null || true; echo ---server---; cat "$TMP/server.log" || true; echo ---client---; cat "$TMP/client.log" || true; }
trap cleanup EXIT
sleep 15
echo "Uji TLS ClientHello penuh lewat SOCKS-KCP..."
curl -kfsS --max-time 60 --socks5-hostname 127.0.0.1:11080 https://127.0.0.1:18443/ -o "$TMP/tls.html"
grep -qi "s_server" "$TMP/tls.html" || grep -qi "SSL" "$TMP/tls.html"
echo "TLS LULUS lewat tunnel"
curl -fsS --max-time 90 --socks5-hostname 127.0.0.1:11080 http://127.0.0.1:18080/blob.bin -o "$TMP/got.bin"
cmp "$TMP/blob.bin" "$TMP/got.bin"
echo "TCP KCP LULUS 200000 byte"
python3 - <<'PYEOF'
import socket, struct
def relay(dst_port, payload, timeout=20):
    s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.settimeout(timeout)
    hdr=socket.inet_aton('10.7.0.2')+struct.pack('!H',50000)+socket.inet_aton('127.0.0.1')+struct.pack('!H',dst_port)
    s.sendto(hdr+payload,('127.0.0.1',11081))
    data,_=s.recvfrom(65535); s.close()
    assert data[:4]==socket.inet_aton('127.0.0.1') and struct.unpack('!H',data[4:6])[0]==dst_port, data[:12]
    assert data[6:10]==socket.inet_aton('10.7.0.2') and struct.unpack('!H',data[10:12])[0]==50000, data[:12]
    return data[12:]
txn=bytes(range(12))
req=struct.pack('!HH',0x0001,0)+b'\x21\x12\xa4\x42'+txn
resp=relay(13478,req)
assert resp[:2]==b'\x01\x01' and resp[4:8]==b'\x21\x12\xa4\x42' and resp[8:20]==txn, resp.hex()
assert resp[20:22]==b'\x00\x20', resp.hex()
print('STUN LULUS lewat UDP murni')
big=bytes((i*13+7)%256 for i in range(500))
got=relay(13479,big)
assert got==big, (len(got),got[:32].hex())
print('UDP FRAGMENTASI LULUS 500 byte')
PYEOF
echo "INTEGRASI LULUS TLS + TCP 200000 + STUN + UDP fragmentasi"; echo "Uji OPEN target tutup dua koneksi sebelum data pertama (regresi build 95)..."; python3 -c "import socket,time; srv=socket.socket(); srv.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1); srv.bind(('127.0.0.1',18099)); srv.listen(5); srv.settimeout(15); s=socket.create_connection(('127.0.0.1',11080),timeout=15); f=s.makefile('rb'); s.sendall(bytes([5,1,0])); assert f.read(2)==bytes([5,0]); s.sendall(bytes([5,1,0,1,127,0,0,1,18099>>8,18099&255])); c1,_=srv.accept(); c1.close(); rep=f.read(10); assert len(rep)==10 and rep[1]==0,rep; c2,_=srv.accept(); c2.close(); time.sleep(2); s.sendall(b'halo-open'); c3,_=srv.accept(); d=c3.recv(4096); c3.sendall(b'echo:'+d); got=f.read(14); assert got==b'echo:halo-open',got; print('OPEN PARKIR SEBELUM DATA LULUS target tutup dua koneksi sebelum data')"

echo "Uji restart client native dalam satu proses (regresi #79)..."
kill $CLIENT_PID 2>/dev/null || true
sleep 2
cat >"$TMP/restart_test.c" <<'CEOF'
#include <pthread.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <sys/socket.h>
int vay_client_run(const char *, const char *, const char *, int);
void vay_client_stop(void);
static const char *psk;
static void *run_client(void *arg) { long *rc = arg; *rc = vay_client_run("d.example.com", "127.0.0.1:15354", psk, 11080); return NULL; }
static int socks_http(void) {
  int fd = socket(AF_INET, SOCK_STREAM, 0);
  struct sockaddr_in a; memset(&a, 0, sizeof a);
  a.sin_family = AF_INET; a.sin_port = htons(11080);
  inet_pton(AF_INET, "127.0.0.1", &a.sin_addr);
  struct timeval tv; tv.tv_sec = 3; tv.tv_usec = 0;
  setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
  setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);
  if (connect(fd, (struct sockaddr *)&a, sizeof a) < 0) { close(fd); return -1; }
  unsigned char hello[] = {5, 1, 0};
  if (send(fd, hello, 3, 0) != 3) { close(fd); return -1; }
  unsigned char resp[2];
  if (recv(fd, resp, 2, MSG_WAITALL) != 2 || resp[0] != 5 || resp[1] != 0) { close(fd); return -1; }
  unsigned char req[] = {5, 1, 0, 1, 127, 0, 0, 1, 0x46, 0xa0};
  if (send(fd, req, 10, 0) != 10) { close(fd); return -1; }
  unsigned char rep[10];
  if (recv(fd, rep, 10, MSG_WAITALL) != 10 || rep[1] != 0) { close(fd); return -1; }
  char get[] = {'G','E','T',' ','/',' ','H','T','T','P','/','1','.','0',13,10,13,10,0};
  if (send(fd, get, strlen(get), 0) < 0) { close(fd); return -1; }
  char buf[4096]; int n = recv(fd, buf, sizeof buf - 1, 0); close(fd);
  if (n <= 0) return -1;
  buf[n] = 0;
  return strstr(buf, "200") ? 0 : -1;
}
int main(int argc, char **argv) {
  if (argc < 2) return 2;
  psk = argv[1];
  for (int i = 1; i <= 3; i++) {
    long rc = -99; pthread_t th;
    if (pthread_create(&th, NULL, run_client, &rc)) return 2;
    int ok = -1;
    for (int t = 0; t < 30 && ok < 0; t++) { ok = socks_http(); if (ok < 0) sleep(1); }
    if (ok < 0) { printf("RESTART %d SOCKS TIDAK HIDUP\n", i); vay_client_stop(); pthread_join(th, NULL); return 1; }
    printf("RESTART %d SOCKS LULUS\n", i); fflush(stdout);
    vay_client_stop(); pthread_join(th, NULL);
    if (rc != 0) { printf("RESTART %d rc=%ld\n", i, rc); return 1; }
  }
  return 0;
}
CEOF
cc -g -fsanitize=address,undefined -std=gnu11 -DVAY_NO_MAIN -Ithird_party/kcp -o "$TMP/restart-test" "$TMP/restart_test.c" src/client.c src/vaydns.c third_party/kcp/ikcp.c -pthread
"$TMP/restart-test" "$PSK"
echo "RESTART CLIENT NATIVE LULUS 3x SATU PROSES"
