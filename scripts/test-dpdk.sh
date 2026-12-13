#!/bin/bash
# The DPDK path (#261) end to end, against the kernel's own UDP stack:
#
#   kernel: dtap0 10.99.0.1/24 ---- DPDK port 0 (net_tap0)       10.99.0.2/24
#   kernel: veth-k 10.98.0.1/24 --- DPDK port 1 (net_af_packet0 on veth-d) 10.98.0.2/24
#
# rproxy runs with global.performance.dpdk and three UDP rules on the DPDK
# addresses; echo servers and clients are ordinary kernel sockets:
#   - 10.99.0.2:5300 -> 10.99.0.1:7000 (both on port 0)
#   - 10.98.0.2:5300 -> 10.99.0.1:7001 (client on port 1, backend on port 0: the
#     source towards the backend is port 0's address)
#   - 10.99.0.2:5400-5401 -> 10.99.0.1:7100-7101 (a port range)
#   - 10.99.0.2:5500 -> 10.99.0.1:7000 with max_connections: 1 (#341): a second
#     client's session is refused (target_full), and counted in stats.limited
# Clients send datagrams of many sizes (0-1472 bytes) from many sockets and
# compare every answer (SHA-256 of the payload and the sequence number). Then
# GET /capabilities must show performance.dpdk active; a run with a port that
# does not exist must fall back (degraded, active false), and with
# fallback: false must not start.
#
# Needs root (net_tap, hugepages) and DPDK's PMD plugins (Ubuntu: libdpdk-dev).
# Correctness only: the numbers of a GitHub runner say nothing about DPDK's speed.
# Usage: cargo build --features dpdk && sudo scripts/test-dpdk.sh
set -e
ROOT=$(cd "$(dirname "$0")/.." && pwd)
BIN=${BIN:-$ROOT/target/debug/rproxy-api}
WORK=$(mktemp -d)
LCORES=${LCORES:-1-2}
API=18260
RP=
FAIL=
cleanup() {
  [ -n "$RP" ] && kill "$RP" 2>/dev/null && wait "$RP" 2>/dev/null
  # shellcheck disable=SC2046
  kill $(jobs -p) 2>/dev/null || true
  ip link del veth-k 2>/dev/null || true
}
trap cleanup EXIT

ip link add veth-k type veth peer name veth-d
ip addr add 10.98.0.1/24 dev veth-k
ip link set veth-k up
ip link set veth-d up
# the kernel leaves UDP checksums to the "hardware" on veth (CHECKSUM_PARTIAL): what af_packet reads on
# veth-d would carry only the pseudo-header sum. A real NIC's wire always has full checksums
ethtool -K veth-k tx off >/dev/null
# the kernel must not answer on veth-d itself (DPDK owns it)
sysctl -qw net.ipv6.conf.veth-d.disable_ipv6=1 || true

config() {
  # $1: the extra port's vdev, $2: fallback
  cat > "$WORK/rproxy.yaml" <<EOF
version: 1
global:
  performance:
    dpdk:
      enabled: true
      lcores: "$LCORES"
      eal_args: ["--in-memory", "--no-telemetry"]
      mempool: { mbufs: 8191, cache: 128 }
      burst: 32
      fallback: $2
      ports:
        - vdev: "net_tap0,iface=dtap0"
          rx_queues: 2
          tx_queues: 2
          addresses: ["10.99.0.2/24"]
        - vdev: "$1"
          rx_queues: 2
          tx_queues: 2
          addresses: ["10.98.0.2/24"]
rules:
  - { protocol: udp, listen_addr: 10.99.0.2, listen_port: 5300, remote_addr: 10.99.0.1, remote_port: 7000 }
  - { protocol: udp, listen_addr: 10.98.0.2, listen_port: 5300, remote_addr: 10.99.0.1, remote_port: 7001 }
  - { protocol: udp, listen_addr: 10.99.0.2, listen_port: 5400, listen_port_end: 5401, remote_addr: 10.99.0.1, remote_port: 7100 }
  - { protocol: udp, listen_addr: 10.99.0.2, listen_port: 5500, targets: [{ addr: 10.99.0.1, port: 7000, max_connections: 1 }] }
EOF
}

start() {
  (cd "$WORK" && RPROXY_API_PORT=$API RPROXY_CONFIG="$WORK/rproxy.yaml" exec "$BIN" > "$WORK/rproxy.out" 2>&1) & RP=$!
  for _ in $(seq 1 150); do
    curl -sf localhost:$API/healthz >/dev/null && return 0
    kill -0 "$RP" 2>/dev/null || return 1
    sleep 0.2
  done
  return 1
}

stop() {
  kill "$RP" 2>/dev/null || true
  wait "$RP" 2>/dev/null || true
  RP=
}

logs() {
  tail -80 "$WORK/rproxy.out"
}

# ready <file> <pattern>: waits up to 10 s for <pattern> in <file> (what a process started in the background
# prints once it has bound or started capturing)
ready() {
  for _ in $(seq 1 100); do grep -q "$2" "$1" 2>/dev/null && return 0; sleep 0.1; done
  return 1
}

# --- 1. forwarding ---
config "net_af_packet0,iface=veth-d,qpairs=2" true
start || { echo "rproxy did not start"; logs; exit 1; }
for _ in $(seq 1 50); do ip link show dtap0 >/dev/null 2>&1 && break; sleep 0.1; done
ip link show dtap0 >/dev/null 2>&1 || { echo "no dtap0 (net_tap)"; logs; exit 1; }
ip addr add 10.99.0.1/24 dev dtap0
ip link set dtap0 up
sysctl -qw net.ipv6.conf.dtap0.disable_ipv6=1 || true

caps=$(curl -sf localhost:$API/capabilities)
echo "capabilities.performance: $(echo "$caps" | python3 -c 'import json,sys; print(json.dumps(json.load(sys.stdin).get("performance")))')"
echo "$caps" | python3 -c '
import json, sys
c = json.load(sys.stdin)
d = c["performance"]["dpdk"]
assert d["requested"] == "on" and d["active"], d
assert "dpdk" in c["features"]["performance"], c["features"]["performance"]
assert "net_tap0 up" in d["mode"] and "net_af_packet0 up" in d["mode"], d["mode"]
' || { echo "capabilities do not show DPDK active"; logs; FAIL=1; }

# echo servers on the kernel side: "<port>:" + the datagram
python3 -c '
import selectors, socket
sel = selectors.DefaultSelector()
for port in (7000, 7001, 7100, 7101):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 << 20)
    s.bind(("10.99.0.1", port))
    sel.register(s, selectors.EVENT_READ, port)
print("ready", flush=True)
while True:
    for key, _ in sel.select():
        d, a = key.fileobj.recvfrom(65535)
        key.fileobj.sendto(str(key.data).encode() + b":" + d, a)
' > "$WORK/echo.log" 2>&1 &
ready "$WORK/echo.log" '^ready' || { echo "the echo servers did not start"; cat "$WORK/echo.log"; exit 1; }

check() {
  # $1 listen address, $2 port, $3 expected backend port, $4 client source address
  python3 - "$1" "$2" "$3" "$4" <<'EOF'
import hashlib, os, socket, sys
to, port, backend, src = sys.argv[1], int(sys.argv[2]), sys.argv[3], sys.argv[4]
sizes = [0, 1, 2, 17, 64, 100, 255, 256, 511, 512, 1000, 1024, 1400, 1460]
socks = []
for _ in range(20):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind((src, 0)); s.settimeout(2); s.connect((to, port))
    socks.append(s)
ok = sent = 0
for rnd in range(5):
    for i, s in enumerate(socks):
        for size in sizes:
            body = os.urandom(size)
            seq = f"{rnd}-{i}-{size}".encode()
            msg = seq + b"|" + body
            # the answer ("<port>:" + msg) must fit one 1500-byte frame too: IP fragments are not forwarded
            msg = msg[:1472 - len(backend) - 1]
            sent += 1
            s.send(msg)
            want = backend.encode() + b":" + msg
            for _ in range(3):
                try:
                    got = s.recv(65535)
                except socket.timeout:
                    s.send(msg)  # UDP: the first datagram of a session may wait for ARP
                    continue
                if got == want:
                    ok += 1
                    break
                print("mismatch", seq, len(got), len(want), hashlib.sha256(got).hexdigest()[:12], file=sys.stderr)
                break
            else:
                print("no answer", seq, file=sys.stderr)
            if sent - ok > 20:
                sys.exit(f"{to}:{port}: more than 20 lost; giving up")
print(f"{to}:{port} -> :{backend}: {ok}/{sent} answers intact")
sys.exit(0 if ok == sent else 1)
EOF
}

# what crosses the wires, for the log when a check fails
traced() {
  timeout 20 tcpdump -lni dtap0 -c 12 udp > "$WORK/tap.$2.txt" 2> "$WORK/tap.$2.err" &
  timeout 20 tcpdump -lni veth-k -c 12 'udp or arp' > "$WORK/veth.$2.txt" 2> "$WORK/veth.$2.err" &
  # tcpdump says "listening on <interface>" once it captures (only for the log: a check goes on without it)
  ready "$WORK/tap.$2.err" 'listening on' || echo "tcpdump on dtap0 did not start: $(cat "$WORK/tap.$2.err")"
  ready "$WORK/veth.$2.err" 'listening on' || echo "tcpdump on veth-k did not start: $(cat "$WORK/veth.$2.err")"
  if ! check "$@"; then
    FAIL=1
    echo "--- dtap0"; cat "$WORK/tap.$2.txt"; echo "--- veth-k"; cat "$WORK/veth.$2.txt"
  fi
}
traced 10.99.0.2 5300 7000 10.99.0.1
traced 10.98.0.2 5300 7001 10.98.0.1
traced 10.99.0.2 5400 7100 10.99.0.1
traced 10.99.0.2 5401 7101 10.99.0.1

# max_connections (#341): one session takes the only place; a second client is dropped and counted
python3 - <<'EOF' || { echo "max_connections on the DPDK path"; FAIL=1; }
import json, socket, urllib.request
def client():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("10.99.0.1", 0)); s.settimeout(1); s.connect(("10.99.0.2", 5500))
    return s
def ask(s, msg, tries=3):
    for _ in range(tries):
        s.send(msg)
        try:
            return s.recv(65535)
        except socket.timeout:
            continue
    return None
first, second = client(), client()
assert ask(first, b"one") == b"7000:one", "the first session"
assert ask(second, b"two") is None, "the second client was answered although the target is full"
assert ask(first, b"again") == b"7000:again", "the first session goes on"
rules = json.load(urllib.request.urlopen("http://localhost:18260/rules"))
rules = rules.get("rules", rules) if isinstance(rules, dict) else rules
r = next(r for r in rules if r["listen_port"] == 5500)
s = r["stats"]
assert s["limited"] >= 1 and s["targets"][0]["full"] and s["targets"][0]["connections"] == 1, s
print("max_connections on the DPDK path: limited", s["limited"], "target", s["targets"][0])
EOF

# the kernel answered ARP for nothing on DPDK's ports, and DPDK answers ping on its addresses
ping -c 2 -W 2 10.99.0.2 >/dev/null || { echo "no ping answer from 10.99.0.2"; FAIL=1; }

stats=$(curl -sf localhost:$API/rules)
echo "$stats" | python3 -c '
import json, sys
rules = json.load(sys.stdin)
rules = rules.get("rules", rules) if isinstance(rules, dict) else rules
for r in rules:
    s = r.get("stats", {})
    print(r["protocol"], r["listen_addr"], r["listen_port"], r.get("status"), "rx", s.get("rx_bytes"), "tx", s.get("tx_bytes"), "total", s.get("total"), "dropped", s.get("dropped"))
'
grep -h '"event":"performance.probe"' "$WORK/rproxy.out" | head -1
grep -qh '"path":"dpdk"' "$WORK/rproxy.out" || { echo "no conn.open with path=dpdk in the log"; FAIL=1; }
stop
grep -h '"event":"dpdk.stop"' "$WORK/rproxy.out"
if [ -n "$FAIL" ]; then
  echo "--- the forwarding run's log (first lines of each kind)"
  grep -v '^EAL\|^TAP\|^MEMIF' "$WORK/rproxy.out" | awk -F'"event":' '{k=substr($2,1,40)} c[k]++ < 3' | cut -c1-400
fi
mv "$WORK/rproxy.out" "$WORK/rproxy-forwarding.out"

# --- the same probe without starting: --check-kernel ---
"$BIN" --check-kernel --config "$WORK/rproxy.yaml" > "$WORK/check.txt" 2>&1 || true
grep -E '^dpdk|^  dpdk' "$WORK/check.txt"
grep -qE '^dpdk\.enabled=true +yes +usable' "$WORK/check.txt" || { echo "--check-kernel: DPDK not usable"; cat "$WORK/check.txt"; FAIL=1; }

# --- 2. a port that does not exist: fallback ---
ip link set dtap0 down 2>/dev/null || true
config "net_af_packet0,iface=no-such-if" true
start || { echo "rproxy did not start with fallback: true"; logs; exit 1; }
caps=$(curl -sf localhost:$API/capabilities)
echo "$caps" | python3 -c '
import json, sys
d = json.load(sys.stdin)["performance"]["dpdk"]
assert d["requested"] == "on" and not d["active"] and d["reason"], d
print("fallback:", d["reason"])
' || { echo "fallback not reported"; logs; FAIL=1; }
grep -qh '"part":"global.performance.dpdk"' "$WORK/rproxy.out" || { echo "no degraded line"; FAIL=1; }
stop

# --- 3. fallback: false stops the start ---
config "net_af_packet0,iface=no-such-if" false
if start; then echo "rproxy started although DPDK failed with fallback: false"; FAIL=1; fi
stop

if [ -n "$FAIL" ]; then
  echo "FAILED"; logs; exit 1
fi
echo "ok"
