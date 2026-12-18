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
cc -g -fsanitize=address,undefined -std=gnu11 -Ithird_party/kcp -o "$TMP/client-asan" src/client.c src/vaydns.c third_party/kcp/ikcp.c && "$TMP/client-asan" --domain d.example.com --resolver 127.0.0.1:15353 --psk "$PSK" --socks 11080 >"$TMP/client.log" 2>&1 &
CLIENT_PID=$!
cleanup(){ kill $HTTP_PID $TLS_PID $UDP_PID $SERVER_PID $CLIENT_PID 2>/dev/null || true; echo ---server---; cat "$TMP/server.log" || true; echo ---client---; cat "$TMP/client.log" || true; }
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
echo "INTEGRASI LULUS TLS + TCP 200000 + STUN + UDP fragmentasi"
