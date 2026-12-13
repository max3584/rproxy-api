#!/usr/bin/env bash
# 実際の coturn（TURN）と MediaMTX（RTSP）を rproxy の後ろに置いて通し、10000 ポートの範囲ルールの
# 起動時間・メモリ・ファイル数を測る（issue #16）。CI の Alpine のコンテナ用（root で動かす。パッケージは
# ワークフローが apk で入れる：bash coreutils curl tar openssl iproute2 coturn ffmpeg。MediaMTX はここで落とす）。
#
#   cargo build && scripts/interop/media.sh
#
# ポートは root のいらない番号にしている（23478 = TURN 3478、25349 = TURNS / DTLS 5349、28554 = RTSP 554、
# 28322 = RTSPS 322）。使い捨てのコンテナの外（rproxy-api を本番で動かしている機械）では実行しない。
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/../.." && pwd)
BIN=${BIN:-$ROOT/target/debug/rproxy-api}
WORK=$(mktemp -d)
API=http://127.0.0.1:18400
MEDIAMTX_VERSION=${MEDIAMTX_VERSION:-v1.21.1}
PIDS=()

fail() { echo "FAIL: $*" >&2; tail -n 30 "$WORK"/*.log >&2 || true; ss -ltnup >&2 || true; exit 1; }
cleanup() { kill "${PIDS[@]}" 2>/dev/null || true; }
trap cleanup EXIT
# listening <tcp|udp> <port>...: waits up to 10 s for each port to be listened on (TCP) or bound (UDP), from
# /proc/net (any address, IPv4 or IPv6). A server started in the background may not have bound yet: a datagram
# sent before is lost and a connection refused
listening() {
	local proto=$1 state=0A port files=()
	shift
	[ "$proto" = udp ] && state=07
	for f in "/proc/net/$proto" "/proc/net/${proto}6"; do [ -e "$f" ] && files+=("$f"); done
	for port; do
		for _ in $(seq 100); do
			awk -v p="$(printf ':%04X' "$port")" -v s="$state" \
				'$4 == s && substr($2, length($2) - 4) == p { f = 1 } END { exit !f }' "${files[@]}" && continue 2
			sleep 0.1
		done
		return 1
	done
}
# stopped <pid>...: waits up to 10 s for each process to be gone
stopped() {
	local pid
	for pid; do
		for _ in $(seq 100); do kill -0 "$pid" 2>/dev/null || continue 2; sleep 0.1; done
		return 1
	done
}

[ "$(id -u)" = 0 ] || { echo "run as root (in a throwaway container)" >&2; exit 1; }

echo "== MediaMTX"
# a static Go binary: runs on musl as well
curl -fsSL "https://github.com/bluenviron/mediamtx/releases/download/$MEDIAMTX_VERSION/mediamtx_${MEDIAMTX_VERSION}_linux_amd64.tar.gz" \
	| tar -xz -C "$WORK" mediamtx mediamtx.yml

echo "== test CA and the media.test certificate"
grep -q ' media.test$' /etc/hosts || echo '127.0.0.1 media.test' >> /etc/hosts
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 -subj /CN=interop-ca \
	-keyout "$WORK/ca.key" -out "$WORK/ca.pem" 2>/dev/null
openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj /CN=media.test \
	-keyout "$WORK/media.key" -out "$WORK/media.csr" 2>/dev/null
printf 'subjectAltName=DNS:media.test\n' > "$WORK/san.ext"
openssl x509 -req -in "$WORK/media.csr" -CA "$WORK/ca.pem" -CAkey "$WORK/ca.key" -CAcreateserial -days 2 \
	-extfile "$WORK/san.ext" -out "$WORK/media.pem" 2>/dev/null
# a P-384 key for DTLS (#432)
openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-384 -nodes -subj /CN=media.test \
	-keyout "$WORK/media384.key" -out "$WORK/media384.csr" 2>/dev/null
openssl x509 -req -in "$WORK/media384.csr" -CA "$WORK/ca.pem" -CAkey "$WORK/ca.key" -CAcreateserial -days 2 \
	-extfile "$WORK/san.ext" -out "$WORK/media384.pem" 2>/dev/null

echo "== rproxy"
(cd "$WORK" && RPROXY_API_PORT=18400 exec "$BIN" > "$WORK/rproxy.log" 2>&1) &
PIDS+=($!)
RP=${PIDS[-1]}
for _ in $(seq 50); do curl -sf "$API/healthz" >/dev/null && break; sleep 0.2; done
curl -sf "$API/healthz" >/dev/null || fail "rproxy did not start"
tls="{\"mode\":\"terminate\",\"certificates\":[{\"cert_file\":\"$WORK/media.pem\",\"key_file\":\"$WORK/media.key\"}]}"
rule() { # rule <json>
	local code
	code=$(curl -s -o "$WORK/resp" -w '%{http_code}' -X POST "$API/rules" -d "$1")
	[ "$code" = 201 ] || fail "rule $1: $code $(cat "$WORK/resp")"
}

echo "== TURN (coturn)"
# relayed addresses are advertised as 127.0.0.2 and reach coturn through a range rule, as a public IP would
cat > "$WORK/turnserver.conf" <<EOF
listening-ip=127.0.0.1
listening-port=13478
relay-ip=127.0.0.1
external-ip=127.0.0.2/127.0.0.1
min-port=49200
max-port=49299
no-tls
no-dtls
lt-cred-mech
user=interop:interop-pass
realm=interop.test
fingerprint
allow-loopback-peers
no-cli
no-multicast-peers
log-file=stdout
EOF
turnserver -c "$WORK/turnserver.conf" > "$WORK/coturn.log" 2>&1 &
PIDS+=($!)
turnutils_peer -p 13480 -L 127.0.0.1 > "$WORK/peer.log" 2>&1 &
PIDS+=($!)
# both bound before the first client (instead of a fixed second)
listening udp 13478 || fail "coturn is not listening on UDP 13478"
listening tcp 13478 || fail "coturn is not listening on TCP 13478"
listening udp 13480 || fail "turnutils_peer is not listening on UDP 13480"
rule '{"protocol":"udp","listen_addr":"127.0.0.1","listen_port":23478,"remote_addr":"127.0.0.1","remote_port":13478}'
rule '{"protocol":"tcp","listen_addr":"127.0.0.1","listen_port":23478,"remote_addr":"127.0.0.1","remote_port":13478}'
rule "{\"protocol\":\"tcp\",\"listen_addr\":\"127.0.0.1\",\"listen_port\":25349,\"remote_addr\":\"127.0.0.1\",\"remote_port\":13478,\"tls\":$tls}"
tls384="{\"mode\":\"terminate\",\"certificates\":[{\"cert_file\":\"$WORK/media384.pem\",\"key_file\":\"$WORK/media384.key\"}]}"
# DTLS termination with `tls.dtls_engine: webrtc` written (#442): deprecated from v0.5.3, when the webrtc-rs
# implementation was removed; such a rule still loads and runs dtls13. The tls objects above with it added
tls_webrtc="${tls%\}},\"dtls_engine\":\"webrtc\"}"
tls384_webrtc="${tls384%\}},\"dtls_engine\":\"webrtc\"}"
rule "{\"protocol\":\"udp\",\"listen_addr\":\"127.0.0.1\",\"listen_port\":25349,\"remote_addr\":\"127.0.0.1\",\"remote_port\":13478,\"tls\":$tls_webrtc}"
rule "{\"protocol\":\"udp\",\"listen_addr\":\"127.0.0.1\",\"listen_port\":25350,\"remote_addr\":\"127.0.0.1\",\"remote_port\":13478,\"tls\":$tls384_webrtc}"
# the same with the engine left out: dtls13, the default
rule "{\"protocol\":\"udp\",\"listen_addr\":\"127.0.0.1\",\"listen_port\":25351,\"remote_addr\":\"127.0.0.1\",\"remote_port\":13478,\"tls\":$tls}"
rule "{\"protocol\":\"udp\",\"listen_addr\":\"127.0.0.1\",\"listen_port\":25352,\"remote_addr\":\"127.0.0.1\",\"remote_port\":13478,\"tls\":$tls384}"
rule '{"protocol":"udp","listen_addr":"127.0.0.2","listen_port":49200,"listen_port_end":49299,"remote_addr":"127.0.0.1","remote_port":49200}'

turn() { # turn <name> <port> [uclient flags]
	local name=$1 port=$2
	shift 2
	# 10 messages from 1 client to the peer through the relayed address (-e / -r)
	if ! timeout 60 turnutils_uclient -u interop -w interop-pass -p "$port" -e 127.0.0.1 -r 13480 -n 10 -m 1 -l 64 "$@" 127.0.0.1 \
		> "$WORK/uclient-$name.log" 2>&1; then
		fail "turn $name: turnutils_uclient failed"
	fi
	local sent recv lost
	sent=$(sed -n 's/.*tot_send_msgs=\([0-9]*\).*/\1/p' "$WORK/uclient-$name.log" | tail -n1)
	recv=$(sed -n 's/.*tot_recv_msgs=\([0-9]*\).*/\1/p' "$WORK/uclient-$name.log" | tail -n1)
	lost=$(sed -n 's/.*Total lost packets \([0-9]*\).*/\1/p' "$WORK/uclient-$name.log" | tail -n1)
	echo "turn $name: sent=${sent:-?} received=${recv:-?} lost=${lost:-?}"
	if [ -z "$sent" ] || [ "$sent" = 0 ] || [ "$sent" != "$recv" ]; then
		cat "$WORK/uclient-$name.log" >&2
		fail "turn $name: messages did not come back"
	fi
}
turn udp 23478
turn tcp 23478 -t
turn tls 25349 -t -S
turn dtls-webrtc 25349 -S
turn dtls-webrtc-p384 25350 -S
turn dtls13 25351 -S
turn dtls13-p384 25352 -S

echo "== DTLS with a P-384 key (OpenSSL, a rule with the deprecated webrtc value: dtls13)"
# the chain checked against the CA; the server's signature is ecdsa_secp384r1_sha384, so a
# client offering only ecdsa_secp256r1_sha256 cannot finish the handshake
dtls384() { # dtls384 <sigalgs>
	timeout 10 openssl s_client -dtls1_2 -connect 127.0.0.1:25350 -servername media.test -CAfile "$WORK/ca.pem" \
		-verify_return_error -sigalgs "$1" < /dev/null > "$WORK/s_client-$1.log" 2>&1
}
dtls384 ecdsa_secp384r1_sha384 || { cat "$WORK/s_client-ecdsa_secp384r1_sha384.log" >&2; fail "dtls p384: no handshake"; }
grep -q 'Verify return code: 0 (ok)' "$WORK/s_client-ecdsa_secp384r1_sha384.log" || fail "dtls p384: the chain was not verified"
grep -q 'Peer signing digest: SHA384' "$WORK/s_client-ecdsa_secp384r1_sha384.log" || fail "dtls p384: not signed with SHA-384"
# OpenSSL 3.5 names the scheme, older ones say ECDSA
grep -Eq 'Peer signature type: (ecdsa_secp384r1_sha384|ECDSA)' "$WORK/s_client-ecdsa_secp384r1_sha384.log" || fail "dtls p384: not an ECDSA signature"
# s_client prints "Verify return code: 0" even when no handshake took place: the exit status
# and the cipher tell
if dtls384 ecdsa_secp256r1_sha256 || ! grep -q 'Cipher is (NONE)' "$WORK/s_client-ecdsa_secp256r1_sha256.log"; then
	fail "dtls p384: a handshake without ecdsa_secp384r1_sha384"
fi
echo "dtls p384: ecdsa_secp384r1_sha384, chain verified"

echo "== RTSP (MediaMTX)"
(cd "$WORK" && MTX_RTSPADDRESS=127.0.0.1:18554 MTX_RTSPTRANSPORTS=tcp MTX_RTMP=no MTX_HLS=no MTX_WEBRTC=no MTX_SRT=no \
	MTX_API=no MTX_METRICS=no MTX_PPROF=no MTX_PLAYBACK=no exec ./mediamtx > "$WORK/mediamtx.log" 2>&1) &
PIDS+=($!)
for _ in $(seq 50); do grep -q 'RTSP\] started' "$WORK/mediamtx.log" && break; sleep 0.2; done
grep -q 'RTSP\] started' "$WORK/mediamtx.log" || fail "MediaMTX did not start"
rule '{"protocol":"tcp","listen_addr":"127.0.0.1","listen_port":28554,"remote_addr":"127.0.0.1","remote_port":18554}'
rule "{\"protocol\":\"tcp\",\"listen_addr\":\"127.0.0.1\",\"listen_port\":28322,\"remote_addr\":\"127.0.0.1\",\"remote_port\":18554,\"tls\":$tls}"

# publish through rproxy (TCP interleaved)
ffmpeg -nostdin -loglevel error -re -f lavfi -i testsrc=size=320x240:rate=15 -t 40 -c:v libx264 -preset ultrafast \
	-tune zerolatency -f rtsp -rtsp_transport tcp rtsp://127.0.0.1:28554/interop > "$WORK/publish.log" 2>&1 &
PIDS+=($!)
probe() { # probe <url>; rtsps is verified against the test CA (newer ffmpeg verifies certificates)
	SSL_CERT_FILE="$WORK/ca.pem" timeout 20 ffprobe -v error -rtsp_transport tcp -show_entries stream=codec_name,width,height -of csv=p=0 "$1" 2>&1
}
for _ in $(seq 30); do out=$(probe rtsp://127.0.0.1:28554/interop || true); [[ $out == h264,320,240* ]] && break; sleep 1; done
echo "rtsp: $out"
[[ $out == h264,320,240* ]] || fail "rtsp: no stream through rproxy"
out=$(probe rtsps://media.test:28322/interop || true)
echo "rtsps: $out"
[[ $out == h264,320,240* ]] || fail "rtsps: no stream through rproxy's TLS termination"

echo "== a 10000-port range rule"
# stop the servers above so none of their ports (MediaMTX also listens on 8892, ...) is inside the range
kill "${PIDS[@]:1}" 2>/dev/null || true
stopped "${PIDS[@]:1}" || fail "the servers did not stop"
# rproxy が数えている間にも fd を開け閉めするので、find が消えた fd を読めずに誤りを返すことがある。
# 誤りは捨てて、見えた数だけを数える（pipefail でも止まらないように find の失敗は無視する）
fds() { { find "/proc/$RP/fd" -mindepth 1 -maxdepth 1 2>/dev/null || true; } | wc -l; }
rss() { awk '/VmRSS/ {print $2}' "/proc/$RP/status"; }
before_fds=$(fds)
before_rss=$(rss)
start=$(date +%s%N)
# below the ephemeral range (32768-60999) and away from the other ports of this script
rule '{"protocol":"udp","listen_addr":"127.0.0.1","listen_port":2000,"listen_port_end":11999,"remote_addr":"127.0.0.1","remote_port":2000}'
ms=$(( ($(date +%s%N) - start) / 1000000 ))
during_fds=$(fds)
during_rss=$(rss)
# count the rule's own sockets: the fd total also moves when other connections close meanwhile
range_socks=$(ss -Hunlp 'sport >= :2000 and sport <= :11999' | grep -c 'rproxy-api' || true)
curl -s -o /dev/null -X DELETE "$API/rules/udp/127.0.0.1/2000"
# the sockets are closed as the rule's tasks end: up to 10 s for the fds to come back (checked below)
for _ in $(seq 100); do [ $(($(fds) - before_fds)) -lt 50 ] && break; sleep 0.1; done
after_fds=$(fds)
echo "range 10000 ports: created in ${ms} ms; sockets ${range_socks}; fds ${before_fds} -> ${during_fds} -> ${after_fds}; RSS ${before_rss} -> ${during_rss} kB"
[ "$range_socks" -ge 10000 ] || fail "the range did not open 10000 sockets"
[ $((after_fds - before_fds)) -lt 50 ] || fail "sockets were not released after DELETE"
[ "$ms" -lt 30000 ] || fail "creating the range took ${ms} ms"
[ $((during_rss - before_rss)) -lt 262144 ] || fail "the range took more than 256 MiB"
echo "OK"
