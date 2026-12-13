#!/usr/bin/env bash
# scripts/install.sh をこの機械で実際に動かして確かめる（root と systemd が要る。GitHub の Ubuntu ランナー用）。
#
#   sudo scripts/test-install.sh target/release/rproxy-api
#
# rproxy-api を本番で動かしている機械では実行しない。
set -euo pipefail

bin=$(realpath "$1")
here=$(cd "$(dirname "$0")" && pwd)
install=$here/install.sh

fail() { echo "FAIL: $*" >&2; journalctl -u rproxy-api --no-pager -n 30 >&2 || true; exit 1; }
env_of() { sed -n "s/^$1=//p" /etc/rproxy/rproxy.env | tail -n1; }
api() { curl -s -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $(cat /etc/rproxy/tokens)" "http://127.0.0.1:$1/rules"; }
transparent() { grep -q '"transparent":true' <<<"$(curl -s -H "Authorization: Bearer $(cat /etc/rproxy/tokens)" "http://127.0.0.1:$1/capabilities")"; }
log_lines() { cat /var/log/rproxy/rproxy.*.log 2>/dev/null | wc -l; }

echo "== binary: fresh install while 8080 is taken"
python3 -m http.server 8080 --bind 127.0.0.1 >/dev/null 2>&1 &
blocker=$!
trap 'kill $blocker 2>/dev/null || true' EXIT
# taken before install.sh looks for a free port
for _ in $(seq 100); do curl -s -o /dev/null http://127.0.0.1:8080/ && break; sleep 0.1; done
curl -s -o /dev/null http://127.0.0.1:8080/ || fail "the server on 8080 did not start"
"$install" --method binary --binary "$bin"
[ "$(env_of RPROXY_API_PORT)" = 8081 ] || fail "did not move off the busy port 8080"
systemctl is-active --quiet rproxy-api || fail "not running"
systemctl is-enabled --quiet rproxy-api || fail "not enabled"
[ "$(ps -o uid= -C rproxy-api | tr -d ' ')" = "$(id -u rproxy-api)" ] || fail "not running as rproxy-api"
[ "$(id -gn rproxy-api)" = rproxy ] || fail "rproxy-api's primary group is not rproxy"
[ "$(stat -c '%a %U:%G' /etc/rproxy/tokens)" = "640 root:rproxy" ] || fail "tokens mode/owner"
[ "$(stat -c '%a %U:%G' /etc/rproxy/rproxy.env)" = "640 root:root" ] || fail "env mode/owner"
grep -Eqx '[0-9a-f]{64}' /etc/rproxy/tokens || fail "token format"
[ "$(api 8081)" = 200 ] || fail "API with the token"
[ "$(env_of RPROXY_LOG_FILE)" = /var/log/rproxy/rproxy.log ] || fail "log file is not the default"
[ "$(log_lines)" -gt 0 ] || fail "nothing in /var/log/rproxy"
grep -q '"event"' <<<"$(head -n1 /var/log/rproxy/rproxy.*.log)" || fail "log is not JSON Lines"
transparent 8081 || fail "source_ip transparent is not available (CAP_NET_ADMIN)"
grep -q '"transparent_ipv6":true' <<<"$(curl -s -H "Authorization: Bearer $(cat /etc/rproxy/tokens)" http://127.0.0.1:8081/capabilities)" ||
	fail "transparent over IPv6 is not available (IPV6_TRANSPARENT)"
token=$(cat /etc/rproxy/tokens)

echo "== binary: rerun changes only what is given"
"$install" --method binary --binary "$bin" --api-port 18090 --api-addr 127.0.0.1
[ "$(cat /etc/rproxy/tokens)" = "$token" ] || fail "rerun replaced the token"
[ "$(api 18090)" = 200 ] || fail "API did not move to 18090"
kill $blocker

echo "== binary: policy routing for transparent"
ip link add rpxt0 type dummy
ip link add rpxt1 type dummy
"$install" --method binary --binary "$bin" --transparent-clients 10.99.0.0/24,10.98.0.0/24 --transparent-iface rpxt0
systemctl is-active --quiet rproxy-transparent-routing || fail "routing unit not active"
grep -q 'iif rpxt0 lookup 100' <<<"$(ip rule show)" || fail "ip rule missing"
grep -q 'local 10.99.0.0/24' <<<"$(ip route show table 100)" || fail "route 10.99 missing"
grep -q 'local 10.98.0.0/24' <<<"$(ip route show table 100)" || fail "route 10.98 missing"
# a new setting replaces the old one
"$install" --method binary --binary "$bin" --transparent-clients 10.97.0.0/24 --transparent-iface rpxt1 --transparent-table 101
! grep -q 'iif rpxt0 lookup 100' <<<"$(ip rule show)" || fail "old rule left behind"
[ -z "$(ip route show table 100)" ] || fail "old table not flushed"
grep -q 'iif rpxt1 lookup 101' <<<"$(ip rule show)" || fail "new rule missing"
grep -q 'local 10.97.0.0/24' <<<"$(ip route show table 101)" || fail "new route missing"
! "$install" --method binary --binary "$bin" --transparent-clients 10.1.0.0/24 --transparent-iface nosuchif0 2>/dev/null || fail "accepted a missing interface"
"$install" --method binary --binary "$bin" --no-transparent-routing
! grep -q 'lookup 101' <<<"$(ip rule show)" || fail "rule left after --no-transparent-routing"
[ ! -e /etc/rproxy/transparent-routing.conf ] || fail "routing conf left behind"
# IPv6 ranges (a GUA client range, as when the inside is ULA)
"$install" --method binary --binary "$bin" --transparent-clients 2001:db8:99::/64,10.95.0.0/24 --transparent-iface rpxt0
grep -q 'iif rpxt0 lookup 100' <<<"$(ip -6 rule show)" || fail "ip -6 rule missing"
grep -q 'local 2001:db8:99::/64' <<<"$(ip -6 route show table 100)" || fail "IPv6 local route missing"
grep -q 'iif rpxt0 lookup 100' <<<"$(ip rule show)" || fail "ip rule missing for the IPv4 range"
# any client: nftables marks what goes to rproxy's transparent sockets
"$install" --method binary --binary "$bin" --transparent-clients any
grep -q 'socket transparent 1' <<<"$(nft list table inet rproxy_transparent)" || fail "nft table missing"
grep -q 'fwmark 0x1 lookup 100' <<<"$(ip rule show)" || fail "IPv4 fwmark rule missing"
grep -q 'fwmark 0x1 lookup 100' <<<"$(ip -6 rule show)" || fail "IPv6 fwmark rule missing"
# ip shows ::/0 and 0.0.0.0/0 as "default"
grep -q '^local default' <<<"$(ip -6 route show table 100)" || fail "IPv6 local default missing"
grep -q '^local default' <<<"$(ip -4 route show table 100)" || fail "IPv4 local default missing"
! grep -q 'iif rpxt0' <<<"$(ip -6 rule show)" || fail "the previous iif rules were left behind"
"$install" --method binary --binary "$bin" --transparent-clients 10.96.0.0/24 --transparent-iface rpxt0
! nft list table inet rproxy_transparent >/dev/null 2>&1 || fail "nft table left behind after leaving any"

echo "== binary: static rules must be readable by the service"
echo '[]' > /root/rules.json
! "$install" --method binary --binary "$bin" --static-rules /root/rules.json 2>/dev/null || fail "accepted a file under /root"
install -o root -g rproxy -m 0640 /dev/stdin /etc/rproxy/static-rules.json <<< '[]'
"$install" --method binary --binary "$bin" --static-rules /etc/rproxy/static-rules.json
[ "$(env_of RPROXY_STATIC_RULES)" = /etc/rproxy/static-rules.json ] || fail "static rules not set"

echo "== binary: keeps running with the capabilities taken away"
dropin=/etc/systemd/system/rproxy-api.service.d/zz-no-caps.conf
mkdir -p "$(dirname "$dropin")"
printf '[Service]\nAmbientCapabilities=\nCapabilityBoundingSet=~CAP_NET_ADMIN CAP_NET_BIND_SERVICE\n' > "$dropin"
systemctl daemon-reload && systemctl reset-failed rproxy-api && systemctl restart rproxy-api
for _ in $(seq 50); do [ "$(api 18090)" = 200 ] && break; sleep 0.2; done
[ "$(api 18090)" = 200 ] || fail "did not start without capabilities"
! transparent 18090 || fail "transparent still reported without CAP_NET_ADMIN"
post() { curl -s -H "Authorization: Bearer $(cat /etc/rproxy/tokens)" -H 'Content-Type: application/json' \
	-d "{\"protocol\":\"tcp\",\"listen_addr\":\"127.0.0.1\",\"listen_port\":$1,\"remote_addr\":\"127.0.0.1\",\"remote_port\":9}" \
	http://127.0.0.1:18090/rules; }
grep -q 'CAP_NET_BIND_SERVICE' <<<"$(post 25)" || fail "port 25 without the capability does not explain why"
grep -q '"state":"running"' <<<"$(post 18200)" || fail "an unprivileged port does not work without capabilities"
# rerunning install.sh keeps what the administrator took away
"$install" --method binary --binary "$bin"
! transparent 18090 || fail "install.sh gave CAP_NET_ADMIN back"
rm -f "$dropin"
systemctl daemon-reload && systemctl reset-failed rproxy-api && systemctl restart rproxy-api
for _ in $(seq 50); do [ "$(api 18090)" = 200 ] && break; sleep 0.2; done
[ "$(api 18090)" = 200 ] || fail "did not start with the capabilities back"
transparent 18090 || fail "transparent did not come back with the capability"

echo "== binary: log to journald with --log-file -"
"$install" --method binary --binary "$bin" --log-file -
grep -q '^# RPROXY_LOG_FILE=' /etc/rproxy/rproxy.env || fail "log file line not commented out"

echo "== binary: uninstall keeps the configuration, purge removes it"
"$install" --uninstall
! systemctl is-active --quiet rproxy-api || fail "still running"
[ ! -e /usr/local/bin/rproxy-api ] || fail "binary left behind"
! grep -q 'iif rpxt0' <<<"$(ip rule show)" || fail "uninstall left the policy routing"
[ ! -e /etc/systemd/system/rproxy-transparent-routing.service ] || fail "routing unit left behind"
[ -e /etc/rproxy/tokens ] || fail "uninstall removed the token"
"$install" --uninstall --purge
if [ -e /etc/rproxy ] || [ -e /var/log/rproxy ]; then fail "purge left files behind"; fi

echo "== binary: from v0.3 (user rproxy, same uid as rproxy-api)"
userdel rproxy-api 2>/dev/null || true
groupdel rproxy 2>/dev/null || true
getent passwd rproxy >/dev/null || useradd --system --user-group --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin rproxy
old_uid=$(id -u rproxy)
install -d -m 0750 /etc/rproxy
install -o rproxy -g rproxy -m 0640 /dev/null /etc/rproxy/service.key
"$install" --method binary --binary "$bin"
! getent passwd rproxy >/dev/null || fail "the rproxy user is still there"
[ "$(id -u rproxy-api)" = "$old_uid" ] || fail "rproxy-api does not have rproxy's uid"
[ "$(stat -c '%U:%G' /etc/rproxy/service.key)" = rproxy-api:rproxy ] || fail "the service's files changed owner"
systemctl is-active --quiet rproxy-api || fail "not running after the rename"
"$install" --uninstall --purge

echo "== apt: install the published package"
# the published package may still be v0.3, whose postinst makes the user rproxy with
# its own group: start from a host without what the v0.4 install above left behind
userdel rproxy-api 2>/dev/null || true
userdel rproxy 2>/dev/null || true
groupdel rproxy 2>/dev/null || true
"$install" --method apt
grep -q 'install ok installed' <<<"$(dpkg-query -W -f='${Status}' rproxy-api)" || fail "package not installed"
systemctl is-active --quiet rproxy-api || fail "not running"
[ "$(api "$(env_of RPROXY_API_PORT)")" = 200 ] || fail "API with the token"
[ "$(log_lines)" -gt 0 ] || fail "nothing in /var/log/rproxy"
transparent "$(env_of RPROXY_API_PORT)" || fail "transparent not available with the apt package"
"$install" --uninstall --purge
! dpkg-query -W rproxy-api >/dev/null 2>&1 || grep -q 'not-installed' <<<"$(dpkg-query -W -f='${Status}' rproxy-api)" || fail "package still installed"
[ ! -e /etc/apt/sources.list.d/rproxy-api.list ] || fail "apt source left behind"
echo "OK"
