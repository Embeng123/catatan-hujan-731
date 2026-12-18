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
./embengdns-vaydns-server --domain d.example.com --psk "$PSK" --port 15353 --bind 127.0.0.1 >"$TMP/server.log" 2>&1 &
SERVER_PID=$!
./embengdns-vaydns-client --domain d.example.com --resolver 127.0.0.1:15353 --psk "$PSK" --socks 11080 >"$TMP/client.log" 2>&1 &
CLIENT_PID=$!
cleanup(){ kill $HTTP_PID $TLS_PID $SERVER_PID $CLIENT_PID 2>/dev/null || true; echo ---server---; cat "$TMP/server.log" || true; echo ---client---; cat "$TMP/client.log" || true; }
trap cleanup EXIT
sleep 1
echo "Uji TLS ClientHello penuh lewat SOCKS-KCP..."
curl -kfsS --max-time 60 --socks5-hostname 127.0.0.1:11080 https://127.0.0.1:18443/ -o "$TMP/tls.html"
grep -qi "s_server" "$TMP/tls.html" || grep -qi "SSL" "$TMP/tls.html"
echo "TLS LULUS lewat tunnel"
curl -fsS --max-time 90 --socks5-hostname 127.0.0.1:11080 http://127.0.0.1:18080/blob.bin -o "$TMP/got.bin"
cmp "$TMP/blob.bin" "$TMP/got.bin"
echo "INTEGRASI LULUS TLS + 200000 byte lewat SOCKS5-NAPTR-KCP-PSK"
