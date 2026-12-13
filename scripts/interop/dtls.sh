#!/usr/bin/env bash
# DTLS termination (dtls13, #442) against OpenSSL's s_client: DTLS 1.3 (OpenSSL 4.1 or later: the first with
# DTLS 1.3) and DTLS 1.2, X25519MLKEM768, the cookie exchange, client certificates and ECDSA P-256 / P-384 /
# Ed25519 server keys, a lost ServerHello (the drop pattern of openssl/openssl#34329, where a blocking OpenSSL
# client stalls without a NewSessionTicket); a rule that leaves `tls.dtls_engine` out gets dtls13 (the default
# from v0.5.0), and one with `webrtc` (deprecated from v0.5.3: the webrtc-rs implementation is gone) runs dtls13
# too, DTLS 1.3 included, with a `rule.deprecated` warning. And DTLS towards the backend (dtls13; v0.5.2 with
# `tls.upstream.dtls_engine: dtls13`, the default from v0.5.3) against OpenSSL's s_server (-dtls1_3 and
# -dtls1_2): X25519MLKEM768 and `key_exchange: classic`, the backend's chain and name, the P-256 / P-384 /
# Ed25519 keys of the backend, a client certificate towards it; `upstream.dtls_engine` left out, `dtls13` and
# the deprecated `webrtc` all run dtls13.
# Needs no root: rproxy, a UDP echo backend and a relay that drops one datagram (python3, dtls-drop.py) on
# loopback ports.
#
#   cargo build && OPENSSL=/path/to/openssl-4.1/apps/openssl scripts/interop/dtls.sh
#
# OPENSSL defaults to `openssl` on the PATH. When it has no -dtls1_3 the DTLS 1.3 cases are skipped (said so),
# unless REQUIRE_DTLS13=1 (the CI job builds OpenSSL 4.1 and sets it).
set -euo pipefail
# the file owner check refuses certificates others may write (net::files)
umask 022

ROOT=$(cd "$(dirname "$0")/../.." && pwd)
BIN=${BIN:-$ROOT/target/debug/rproxy-api}
OPENSSL=${OPENSSL:-openssl}
WORK=$(mktemp -d)
API_PORT=${API_PORT:-18410}
API=http://127.0.0.1:$API_PORT
BACKEND=${BACKEND_PORT:-16100}
BASE=${BASE_PORT:-26100}
DROP=${DROP_PORT:-16101}
PIDS=()

fail() { echo "FAIL: $*" >&2; tail -n 30 "$WORK"/*.log >&2 || true; exit 1; }
cleanup() { kill "${PIDS[@]}" 2>/dev/null || true; rm -rf "$WORK"; }
trap cleanup EXIT

# a build run from its source tree (apps/openssl) finds its configuration next to it
if [ -z "${OPENSSL_CONF:-}" ]; then
	cnf="$(dirname "$(command -v "$OPENSSL")")/openssl.cnf"
	if [ -f "$cnf" ]; then export OPENSSL_CONF=$cnf; fi
fi
"$OPENSSL" version
DTLS13=1
if ! grep -q -- -dtls1_3 <<<"$("$OPENSSL" s_client -help 2>&1)"; then
	[ "${REQUIRE_DTLS13:-0}" = 1 ] && fail "$OPENSSL has no -dtls1_3 (OpenSSL 4.1 or later is needed)"
	echo "SKIP: $OPENSSL has no -dtls1_3: the DTLS 1.3 cases are left out"
	DTLS13=0
fi

echo "== test CA, server keys (P-256, P-384, Ed25519) and a client certificate"
"$OPENSSL" req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 -subj /CN=interop-ca \
	-keyout "$WORK/ca.key" -out "$WORK/ca.pem" 2>/dev/null
printf 'subjectAltName=DNS:media.test\nkeyUsage=digitalSignature\n' > "$WORK/server.ext"
printf 'extendedKeyUsage=clientAuth\nkeyUsage=digitalSignature\n' > "$WORK/client.ext"
issue() { # issue <name> <subject> <ext> <keygen args...>
	local name=$1 subject=$2 ext=$3
	shift 3
	"$OPENSSL" req -newkey "$@" -nodes -subj "/CN=$subject" -keyout "$WORK/$name.key" -out "$WORK/$name.csr" 2>/dev/null
	"$OPENSSL" x509 -req -in "$WORK/$name.csr" -CA "$WORK/ca.pem" -CAkey "$WORK/ca.key" -CAcreateserial -days 2 \
		-extfile "$WORK/$ext" -out "$WORK/$name.pem" 2>/dev/null
	chmod 600 "$WORK/$name.key"
}
issue p256 media.test server.ext ec -pkeyopt ec_paramgen_curve:P-256
issue p384 media.test server.ext ec -pkeyopt ec_paramgen_curve:P-384
issue ed25519 media.test server.ext ed25519
issue alice alice client.ext ec -pkeyopt ec_paramgen_curve:P-256
# P-384 under two intermediate CAs, all three sent (chain-384.pem): a server flight longer than dtls13's MTU
printf 'basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign\n' > "$WORK/inter.ext"
under() { # under <issuer> <name> <subject> <ext>: a P-384 key and certificate issued by <issuer>
	"$OPENSSL" req -newkey ec -pkeyopt ec_paramgen_curve:P-384 -nodes -subj "/CN=$3" -keyout "$WORK/$2.key" \
		-out "$WORK/$2.csr" 2>/dev/null
	"$OPENSSL" x509 -req -in "$WORK/$2.csr" -CA "$WORK/$1.pem" -CAkey "$WORK/$1.key" -CAcreateserial -days 2 \
		-extfile "$WORK/$4" -out "$WORK/$2.pem" 2>/dev/null
	chmod 600 "$WORK/$2.key"
}
under ca inter1 interop-intermediate-1 inter.ext
under inter1 inter2 interop-intermediate-2 inter.ext
under inter2 leaf-384 media.test server.ext
cat "$WORK/leaf-384.pem" "$WORK/inter2.pem" "$WORK/inter1.pem" > "$WORK/chain-384.pem"
cp "$WORK/leaf-384.key" "$WORK/chain-384.key"

echo "== backend (UDP echo, E: in front) and rproxy"
python3 -c '
import socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("127.0.0.1", int(sys.argv[1])))
print("ready", flush=True)
while True:
    d, a = s.recvfrom(65535)
    s.sendto(b"E:" + d, a)
' "$BACKEND" > "$WORK/backend.log" 2>&1 &
PIDS+=($!)
(cd "$WORK" && RPROXY_API_PORT=$API_PORT exec "$BIN" > "$WORK/rproxy.log" 2>&1) &
PIDS+=($!)
for _ in $(seq 50); do curl -sf "$API/healthz" >/dev/null && break; sleep 0.2; done
curl -sf "$API/healthz" >/dev/null || fail "rproxy did not start"
# the backend too: a datagram sent before it is bound is lost (ICMP port unreachable), and the first client
# gets no echo. A cold start of python3 (its files out of the page cache, as right after a build) took longer
# than rproxy's start and the first handshake (about 0.6 s) and failed p256-13 now and then
ready() { # ready <file> <pattern>: waits up to 10 s for <pattern> in <file>
	for _ in $(seq 100); do grep -q "$2" "$1" 2>/dev/null && return 0; sleep 0.1; done
	return 1
}
ready "$WORK/backend.log" '^ready' || fail "the UDP echo backend did not start"

rule() { # rule <port> <key> <engine or ""> [client_auth json]
	local port=$1 key=$2 engine=$3 auth=${4:-} tls code
	tls="{\"mode\":\"terminate\",\"certificates\":[{\"cert_file\":\"$WORK/$key.pem\",\"key_file\":\"$WORK/$key.key\"}]"
	[ -n "$engine" ] && tls="$tls,\"dtls_engine\":\"$engine\""
	[ -n "$auth" ] && tls="$tls,\"client_auth\":$auth"
	tls="$tls}"
	code=$(curl -s -o "$WORK/resp" -w '%{http_code}' -X POST "$API/rules" \
		-d "{\"protocol\":\"udp\",\"listen_addr\":\"127.0.0.1\",\"listen_port\":$port,\"remote_addr\":\"127.0.0.1\",\"remote_port\":$BACKEND,\"tls\":$tls}")
	[ "$code" = 201 ] || fail "rule $port: $code $(cat "$WORK/resp")"
}
P256=$BASE P384=$((BASE + 1)) ED25519=$((BASE + 2)) MTLS=$((BASE + 3)) WEBRTC=$((BASE + 4)) CHAIN=$((BASE + 5))
# the engine left out: dtls13, the default (v0.5.0)
rule "$P256" p256 ""
rule "$P384" p384 dtls13
rule "$ED25519" ed25519 dtls13
rule "$MTLS" p256 dtls13 "{\"mode\":\"required\",\"ca_file\":\"$WORK/ca.pem\"}"
rule "$WEBRTC" p256 webrtc
rule "$CHAIN" chain-384 dtls13

# client <name> <port> <s_client flags...>: one handshake, "ping-<name>" sent, the echo expected back (stdin is
# held open CLIENT_WAIT seconds, 1.5 by default)
client() {
	local name=$1 port=$2
	shift 2
	(printf 'ping-%s\n' "$name"; sleep "${CLIENT_WAIT:-1.5}") | timeout 10 "$OPENSSL" s_client -connect "127.0.0.1:$port" -servername media.test \
		-CAfile "$WORK/ca.pem" -verify_return_error -msg "$@" > "$WORK/s_client-$name.log" 2>&1 || true
	grep -q "E:ping-$name" "$WORK/s_client-$name.log" || { cat "$WORK/s_client-$name.log" >&2; fail "$name: no echo"; }
	grep -q 'Verify return code: 0 (ok)' "$WORK/s_client-$name.log" || fail "$name: the chain was not verified"
}
expect() { # expect <name> <regex>: in what s_client printed
	grep -Eq "$2" "$WORK/s_client-$1.log" || { cat "$WORK/s_client-$1.log" >&2; fail "$1: no /$2/"; }
}

if [ "$DTLS13" = 1 ]; then
	echo "== dtls13, DTLS 1.3"
	client p256-13 "$P256" -dtls1_3
	expect p256-13 'Protocol: DTLSv1\.3|New, DTLSv1\.3'
	# the default groups: X25519MLKEM768 first (OpenSSL 4.1 offers it with a key share). s_client does not name the
	# group: the ServerHello's key_share (0x0033) holds an X25519MLKEM768 (0x11ec) share of 1120 bytes
	expect p256-13 '00 33 04 64 11 ec'
	# the rule leaves the engine out: dtls13 (the default), DTLS 1.3 with X25519MLKEM768 in its conn.open
	grep -q "\"rule\":\"udp/127.0.0.1:$P256\".*\"dtls_engine\":\"dtls13\",\"dtls_version\":\"1.3\",\"dtls_group\":\"X25519MLKEM768\"" \
		"$WORK/rproxy.log" || fail "p256-13: the default engine did not take DTLS 1.3 with X25519MLKEM768 (rproxy's log)"
	# the stateless cookie: always a HelloRetryRequest first (CookiePolicy::Always), so two ClientHellos and two
	# ServerHellos (the first is the HelloRetryRequest)
	[ "$(grep -c 'Handshake \[length [0-9a-f]*\], ClientHello$' "$WORK/s_client-p256-13.log")" = 2 ] || fail "p256-13: no cookie exchange"
	[ "$(grep -c 'Handshake \[length [0-9a-f]*\], ServerHello$' "$WORK/s_client-p256-13.log")" = 2 ] || fail "p256-13: no HelloRetryRequest"
	client p384-13 "$P384" -dtls1_3
	expect p384-13 'Peer signature type: ecdsa_secp384r1_sha384'
	client ed25519-13 "$ED25519" -dtls1_3
	expect ed25519-13 'Peer signature type: (ed25519|Ed25519)'
	# classical groups only: X25519
	client x25519-13 "$P256" -dtls1_3 -groups X25519
	expect x25519-13 '00 33 00 24 00 1d'
	# client certificates: refused without one, through with one of the CA
	(printf 'ping\n'; sleep 1) | timeout 10 "$OPENSSL" s_client -connect "127.0.0.1:$MTLS" -servername media.test -CAfile "$WORK/ca.pem" \
		-dtls1_3 > "$WORK/s_client-nocert-13.log" 2>&1 || true
	if grep -q 'E:ping' "$WORK/s_client-nocert-13.log"; then fail "mtls: a client without a certificate was forwarded"; fi
	client mtls-13 "$MTLS" -dtls1_3 -cert "$WORK/alice.pem" -key "$WORK/alice.key"
	# the CA of ca_file is named to the client (certificate_authorities), as TLS over TCP does
	expect mtls-13 'Acceptable client certificate CA names'
	grep -q 'CN *= *interop-ca' <<<"$(grep -A1 'Acceptable client certificate CA names' "$WORK/s_client-mtls-13.log")" || fail "mtls-13: the CA is not named"
	echo "dtls13 DTLS 1.3: X25519MLKEM768, HelloRetryRequest cookie, P-256 / P-384 / Ed25519, client certificates"

	echo "== dtls13, 20 DTLS 1.3 clients at once"
	MANY=()
	for i in $(seq 20); do
		client "many-$i" "$P256" -dtls1_3 &
		MANY+=($!)
	done
	for job in "${MANY[@]}"; do wait "$job" || fail "not every client got through"; done
	echo "20 clients: each got its echo"

	# openssl/openssl#34329: when the server's datagram with the ServerHello (after the HelloRetryRequest) is lost
	# while a later datagram of the same flight (encrypted records up to the Finished) arrives, OpenSSL 4.1.1's
	# s_client completes the handshake inside SSL_read() on the server's ACK and then goes on to read application
	# data (despite SSL_MODE_AUTO_RETRY being cleared); on its blocking socket with no retransmission timer left it
	# stays in recvfrom() and never sends the line. After a NewSessionTicket OpenSSL returns to the caller instead
	# (the OpenSSL maintainer's analysis, 2026-12-11; -nbio avoids it too). dtls13 sends an
	# empty one by default (ServerConfigBuilder::with_empty_session_ticket: ticket_lifetime 0, no resumption; dtls13
	# docs/DESIGN.md "As implemented (M9)" and §9.5, issue 2), and rproxy keeps that default, so the client gets
	# through. rproxy has no setting to turn the ticket off, so the case without it is not run here (dtls13's own
	# interop harness shows the stall with DTLS13_TICKET=0). The flight has to span datagrams: rproxy has no MTU
	# setting and dtls13 packs into 1200 bytes, which a P-256 certificate alone fits, so the rule serves P-384 under
	# two intermediate CAs (chain-384.pem, about 1.6 KB of flight): the ServerHello and the start of the encrypted
	# records in the first datagram, the rest up to the Finished after it. -groups X25519 keeps the ServerHello whole
	# (an X25519MLKEM768 one alone is about 1.2 KB), as in the issue. dtls-drop.py picks the datagram by content (the
	# first plaintext ServerHello after the HelloRetryRequest), not by position.
	echo "== dtls13, DTLS 1.3, the ServerHello lost after the HelloRetryRequest (openssl#34329)"
	python3 "$ROOT/scripts/interop/dtls-drop.py" "$DROP" "$CHAIN" > "$WORK/drop.log" 2>&1 &
	PIDS+=($!)
	ready "$WORK/drop.log" '^listening on' || fail "dtls-drop.py did not start"
	CLIENT_WAIT=5 client lost-server-hello "$DROP" -dtls1_3 -groups X25519
	cat "$WORK/drop.log"
	grep -q 'ServerHello: dropped' "$WORK/drop.log" || fail "lost-server-hello: no ServerHello was dropped"
	# the pattern of the issue: the rest of the flight arrived before the ServerHello came again
	grep -q 'reproduced' "$WORK/drop.log" || fail "lost-server-hello: nothing of the flight arrived after the drop"
	grep -q 'ServerHello again' "$WORK/drop.log" || fail "lost-server-hello: the ServerHello was not resent"
	# the empty ticket that lets OpenSSL 4.1.1 finish
	expect lost-server-hello 'NewSessionTicket'
	echo "lost ServerHello: the client finished and its data went through (the empty NewSessionTicket)"
fi

echo "== dtls13, DTLS 1.2"
client p256-12 "$P256" -dtls1_2
expect p256-12 'Protocol: DTLSv1\.2|New, DTLSv1\.2'
# DTLS 1.2: the stateless HelloVerifyRequest cookie
expect p256-12 'HelloVerifyRequest'
client p384-12 "$P384" -dtls1_2 -sigalgs ecdsa_secp384r1_sha384
expect p384-12 'Peer signing digest: SHA384'
client mtls-12 "$MTLS" -dtls1_2 -cert "$WORK/alice.pem" -key "$WORK/alice.key"
grep -q 'CN *= *interop-ca' <<<"$(grep -A1 'Acceptable client certificate CA names' "$WORK/s_client-mtls-12.log")" || fail "mtls-12: the CA is not named"
echo "dtls13 DTLS 1.2: HelloVerifyRequest cookie, P-384, client certificates"

echo "== webrtc (deprecated from v0.5.3: runs dtls13), DTLS 1.2 and 1.3"
client webrtc-12 "$WEBRTC" -dtls1_2
expect webrtc-12 'Protocol: DTLSv1\.2|New, DTLSv1\.2'
expect webrtc-12 'HelloVerifyRequest'
if [ "$DTLS13" = 1 ]; then
	# dtls13 runs: a DTLS 1.3 client gets through too (the webrtc-rs implementation, up to v0.5.2, had DTLS 1.2 only)
	client webrtc-13 "$WEBRTC" -dtls1_3
	expect webrtc-13 'Protocol: DTLSv1\.3|New, DTLSv1\.3'
fi
grep "\"rule\":\"udp/127.0.0.1:$WEBRTC\"" "$WORK/rproxy.log" | grep '"event":"conn.open"' | grep -q '"dtls_engine":"dtls13"' \
	|| fail "webrtc: the session did not run dtls13 (rproxy's log)"
grep "\"rule\":\"udp/127.0.0.1:$WEBRTC\"" "$WORK/rproxy.log" | grep '"event":"rule.deprecated"' | grep -q '"field":"tls.dtls_engine"' \
	|| fail "webrtc: no rule.deprecated warning (rproxy's log)"
echo "webrtc (deprecated): dtls13, with a warning"

echo "== dtls13 towards the backend (tls.upstream, v0.5.2; the default from v0.5.3): OpenSSL s_server as the backend"
# upstream <name> <key> <s_server flags> -- <upstream json fields>: an OpenSSL DTLS server (one connection) as the
# backend of a new rule that terminates DTLS (dtls13, P-256) and re-encrypts for media.test under the test CA
# (dtls13: `upstream.dtls_engine` left out unless the fields name it); an s_client of that rule sends "ping-<name>", the backend sends "pong-<name>" from its standard input
# as soon as rproxy has connected, and each side has to see the other's line. Ports from BASE + 10 on.
NEXT_UPSTREAM=$((BASE + 10))
upstream() {
	local name=$1 key=$2 flags=() fields front back tls code
	shift 2
	while [ "$1" != -- ]; do flags+=("$1"); shift; done
	fields=$2
	back=$NEXT_UPSTREAM front=$((NEXT_UPSTREAM + 1))
	NEXT_UPSTREAM=$((NEXT_UPSTREAM + 2))
	(printf 'pong-%s\n' "$name"; sleep 8) | timeout 10 "$OPENSSL" s_server -accept "127.0.0.1:$back" -cert "$WORK/$key.pem" \
		-key "$WORK/$key.key" -naccept 1 -msg "${flags[@]}" > "$WORK/s_server-$name.log" 2>&1 &
	PIDS+=($!)
	# s_server prints ACCEPT once it listens (the same race as the echo backend's)
	ready "$WORK/s_server-$name.log" '^ACCEPT' || fail "upstream $name: s_server did not start"
	tls="{\"mode\":\"terminate\",\"certificates\":[{\"cert_file\":\"$WORK/p256.pem\",\"key_file\":\"$WORK/p256.key\"}]"
	case $fields in *server_name*) ;; *) fields=",\"server_name\":\"media.test\"$fields" ;; esac
	tls="$tls,\"upstream\":{\"tls\":true,\"ca_file\":\"$WORK/ca.pem\"$fields}}"
	code=$(curl -s -o "$WORK/resp" -w '%{http_code}' -X POST "$API/rules" \
		-d "{\"protocol\":\"udp\",\"listen_addr\":\"127.0.0.1\",\"listen_port\":$front,\"remote_addr\":\"127.0.0.1\",\"remote_port\":$back,\"tls\":$tls}")
	[ "$code" = 201 ] || fail "upstream rule $front: $code $(cat "$WORK/resp")"
	(printf 'ping-%s\n' "$name"; sleep 3) | timeout 10 "$OPENSSL" s_client -connect "127.0.0.1:$front" -servername media.test \
		-CAfile "$WORK/ca.pem" -dtls1_2 > "$WORK/s_client-up-$name.log" 2>&1 || true
	UPSTREAM_RULE="udp/127.0.0.1:$front"
}
# both ways through: the backend saw the client's line and the client the backend's
through() { # through <name>
	grep -aq "ping-$1" "$WORK/s_server-$1.log" || { cat "$WORK/s_server-$1.log" >&2; fail "upstream $1: the backend got nothing"; }
	grep -aq "pong-$1" "$WORK/s_client-up-$1.log" || { cat "$WORK/s_client-up-$1.log" >&2; fail "upstream $1: nothing came back"; }
}
# the backend refused rproxy (or rproxy the backend): nothing went either way
refused() { # refused <name>
	if grep -aq "pong-$1" "$WORK/s_client-up-$1.log"; then fail "upstream $1: a session was forwarded"; fi
}
opened_with() { # opened_with <name> <regex>: rproxy's conn.open of the rule just made
	grep "\"rule\":\"$UPSTREAM_RULE\"" "$WORK/rproxy.log" | grep '"event":"conn.open"' | grep -Eq "$2" \
		|| { grep "$UPSTREAM_RULE" "$WORK/rproxy.log" >&2; fail "upstream $1: no /$2/ in conn.open"; }
}
if [ "$DTLS13" = 1 ]; then
	upstream up-13 p256 -dtls1_3 -- ""
	through up-13
	opened_with up-13 '"upstream_dtls_engine":"dtls13","upstream_dtls_version":"1.3","upstream_dtls_group":"X25519MLKEM768"'
	upstream up-13-classic p256 -dtls1_3 -- ",\"key_exchange\":\"classic\""
	through up-13-classic
	opened_with up-13-classic '"upstream_dtls_version":"1.3","upstream_dtls_group":"x25519"'
	upstream up-13-p384 p384 -dtls1_3 -- ",\"dtls_engine\":\"dtls13\""
	through up-13-p384
	upstream up-13-ed25519 ed25519 -dtls1_3 -- ""
	through up-13-ed25519
	upstream up-13-mtls p256 -dtls1_3 -Verify 1 -CAfile "$WORK/ca.pem" -- ",\"cert_file\":\"$WORK/alice.pem\",\"key_file\":\"$WORK/alice.key\""
	through up-13-mtls
	grep -q 'CN *= *alice' "$WORK/s_server-up-13-mtls.log" || fail "upstream up-13-mtls: the backend did not get rproxy's certificate"
	upstream up-13-nocert p256 -dtls1_3 -Verify 1 -CAfile "$WORK/ca.pem" -- ""
	refused up-13-nocert
	echo "dtls13 towards OpenSSL DTLS 1.3: X25519MLKEM768 and classic, P-256 / P-384 / Ed25519, a client certificate"
fi
upstream up-12 p256 -dtls1_2 -- ""
through up-12
opened_with up-12 '"upstream_dtls_engine":"dtls13","upstream_dtls_version":"1.2"'
upstream up-12-p384 p384 -dtls1_2 -- ",\"dtls_engine\":\"dtls13\""
through up-12-p384
# `webrtc` (deprecated from v0.5.3): dtls13, with a warning
upstream up-12-webrtc p256 -dtls1_2 -- ",\"dtls_engine\":\"webrtc\""
through up-12-webrtc
opened_with up-12-webrtc '"upstream_dtls_engine":"dtls13","upstream_dtls_version":"1.2"'
grep "\"rule\":\"$UPSTREAM_RULE\"" "$WORK/rproxy.log" | grep '"event":"rule.deprecated"' | grep -q '"field":"tls.upstream.dtls_engine"' \
	|| fail "upstream up-12-webrtc: no rule.deprecated warning"
upstream up-12-mtls p256 -dtls1_2 -Verify 1 -CAfile "$WORK/ca.pem" -- ",\"cert_file\":\"$WORK/alice.pem\",\"key_file\":\"$WORK/alice.key\""
through up-12-mtls
# the backend's certificate is checked for server_name (or skipped with insecure_skip_verify)
upstream up-12-name p256 -dtls1_2 -- ",\"server_name\":\"elsewhere.test\""
refused up-12-name
upstream up-12-skip p256 -dtls1_2 -- ",\"server_name\":\"elsewhere.test\",\"insecure_skip_verify\":true"
through up-12-skip
echo "dtls13 towards OpenSSL DTLS 1.2: P-256 / P-384, a client certificate, the name checked (or skipped)"

grep -q '"dtls_engine":"dtls13"' "$WORK/rproxy.log" || fail "no dtls13 session in the log"
echo "OK"
