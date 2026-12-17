#!/usr/bin/env bash
# Generates a Go PGO profile for Xray-core (passed to `go build -pgo=...` by build.sh through MV_XRAY_PGO).
#
# A host xray runs both ends of a VLESS + XHTTP (h2) + TLS tunnel on loopback, with sniffing and routing like the
# app's generated config, and curl pushes downloads and uploads through it while the client's pprof endpoint
# (metrics.listen) records a CPU profile. PGO profiles are keyed by function, so a profile taken on the x86_64
# runner also guides the arm64 / arm / x86 Android builds. Never fatal: when anything fails no profile is written
# and the build simply runs without PGO.
#
#   .github/scripts/gen-xray-pgo.sh <out.pgo>
set -u
OUT="${1:?usage: gen-xray-pgo.sh <out.pgo>}"
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
W="$(mktemp -d)"
PIDS=()
cleanup() { for p in "${PIDS[@]}"; do kill "$p" 2>/dev/null; done; wait 2>/dev/null; rm -rf "$W"; }
trap cleanup EXIT
fail() { echo "gen-xray-pgo: $*, building without PGO" >&2; exit 0; }

command -v openssl >/dev/null && command -v curl >/dev/null && command -v python3 >/dev/null || fail "missing openssl/curl/python3"
echo "==> host xray for profiling"
( cd "$ROOT/core/xray-core" && CGO_ENABLED=0 go build -trimpath -o "$W/xray" ./main ) || fail "host build failed"

# throwaway CA + leaf so the client really verifies TLS (the crypto path is most of a phone's CPU time)
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 2 -subj /CN=pgo-ca \
    -keyout "$W/ca.key" -out "$W/ca.pem" >/dev/null 2>&1 || fail "CA"
openssl req -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -subj /CN=pgo.test \
    -keyout "$W/leaf.key" -out "$W/leaf.csr" >/dev/null 2>&1 || fail "CSR"
printf 'subjectAltName=DNS:pgo.test\n' > "$W/ext"
openssl x509 -req -in "$W/leaf.csr" -CA "$W/ca.pem" -CAkey "$W/ca.key" -CAcreateserial -days 2 \
    -extfile "$W/ext" -out "$W/leaf.pem" >/dev/null 2>&1 || fail "leaf"

UUID=6d7b2a3c-1e4f-4a5b-8c9d-0e1f2a3b4c5d
cat > "$W/server.json" <<EOF
{"log":{"loglevel":"none"},
 "inbounds":[{"listen":"127.0.0.1","port":24443,"protocol":"vless",
   "settings":{"clients":[{"id":"$UUID"}],"decryption":"none"},
   "streamSettings":{"network":"xhttp","security":"tls","xhttpSettings":{"path":"/pgo","mode":"auto"},
     "tlsSettings":{"alpn":["h2"],"certificates":[{"certificateFile":"$W/leaf.pem","keyFile":"$W/leaf.key"}]}}}],
 "outbounds":[{"protocol":"freedom"}]}
EOF
cat > "$W/client.json" <<EOF
{"log":{"loglevel":"warning"},
 "metrics":{"tag":"metrics","listen":"127.0.0.1:21111"},
 "inbounds":[{"tag":"tun-in","listen":"127.0.0.1","port":21080,"protocol":"socks","settings":{"udp":true},
   "sniffing":{"enabled":true,"destOverride":["http","tls","quic"],"routeOnly":true}}],
 "outbounds":[{"tag":"proxy","protocol":"vless",
   "settings":{"vnext":[{"address":"pgo.test","port":24443,"users":[{"id":"$UUID","encryption":"none"}]}]},
   "streamSettings":{"network":"xhttp","security":"tls","xhttpSettings":{"path":"/pgo","mode":"auto"},
     "sockopt":{"domainStrategy":"UseIP"},
     "tlsSettings":{"serverName":"pgo.test","alpn":["h2"],"certificates":[{"usage":"verify","certificateFile":"$W/ca.pem"}]}}},
   {"tag":"direct","protocol":"freedom"},{"tag":"block","protocol":"blackhole"}],
 "dns":{"hosts":{"pgo.test":"127.0.0.1"},"servers":["localhost"]},
 "routing":{"domainStrategy":"AsIs","rules":[
   {"type":"field","domain":["geosite:category-ads-all"],"outboundTag":"block"},
   {"type":"field","ip":["10.0.0.0/8","192.168.0.0/16"],"outboundTag":"direct"},
   {"type":"field","inboundTag":["tun-in"],"network":"tcp,udp","outboundTag":"proxy"}]}}
EOF
export XRAY_LOCATION_ASSET="$ROOT/module/bin"

# loopback HTTP origin: a big file to download, and POST sink for uploads
head -c 64M /dev/urandom > "$W/blob"
cat > "$W/origin.py" <<'EOF'
import http.server, sys, os
os.chdir(sys.argv[1])
class H(http.server.SimpleHTTPRequestHandler):
    def log_message(self, *a): pass
    def do_POST(self):
        n = int(self.headers.get('Content-Length', 0))
        while n > 0:
            b = self.rfile.read(min(n, 1 << 16))
            if not b: break
            n -= len(b)
        self.send_response(204); self.end_headers()
http.server.ThreadingHTTPServer(('127.0.0.1', 18080), H).serve_forever()
EOF
python3 "$W/origin.py" "$W" & PIDS+=($!)
"$W/xray" run -c "$W/server.json" >/dev/null 2>&1 & PIDS+=($!)
"$W/xray" run -c "$W/client.json" > "$W/client.log" 2>&1 & PIDS+=($!)
for _ in $(seq 50); do curl -s -o /dev/null http://127.0.0.1:21111/debug/pprof/ && break; sleep 0.2; done
curl -s --max-time 20 --socks5-hostname 127.0.0.1:21080 -o /dev/null http://127.0.0.1:18080/blob || { cat "$W/client.log" >&2; fail "tunnel does not work"; }

load() {   # parallel downloads, uploads and many short requests, like a phone with several apps open
    end=$((SECONDS + 32))
    while [ $SECONDS -lt $end ]; do
        for _ in 1 2 3; do curl -s --max-time 30 --socks5-hostname 127.0.0.1:21080 -o /dev/null http://127.0.0.1:18080/blob & done
        curl -s --max-time 30 --socks5-hostname 127.0.0.1:21080 -o /dev/null --data-binary @"$W/blob" http://127.0.0.1:18080/up &
        for _ in $(seq 20); do curl -s --max-time 5 --socks5-hostname 127.0.0.1:21080 -o /dev/null http://127.0.0.1:18080/ & done
        wait
    done
}
load & LOADPID=$!
sleep 2
echo "==> recording 25 s CPU profile"
curl -s --max-time 40 -o "$W/cpu.pgo" "http://127.0.0.1:21111/debug/pprof/profile?seconds=25" || fail "profile download"
wait "$LOADPID" 2>/dev/null
[ -s "$W/cpu.pgo" ] && go tool pprof -top "$W/cpu.pgo" >/dev/null 2>&1 || fail "profile unreadable"
mkdir -p "$(dirname "$OUT")"
cp "$W/cpu.pgo" "$OUT"
echo "==> wrote $OUT ($(wc -c < "$OUT") bytes)"
go tool pprof -top -nodecount=15 "$OUT" 2>/dev/null | sed -n '1,25p'
exit 0
