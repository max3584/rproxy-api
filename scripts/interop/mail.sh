#!/usr/bin/env bash
# 実際の Postfix / Dovecot を rproxy の STARTTLS の終端（PROXY v2 つき）の後ろに置き、
# 送信・受信が通ることを確かめる（issue #15）。CI の Alpine のコンテナ用（root で動かす。パッケージは
# ワークフローが apk で入れる：bash coreutils curl python3 openssl postfix dovecot dovecot-pop3d）。
# 最後に OpenSSL 3.5 以降の s_client で耐量子の鍵交換 X25519MLKEM768 も確かめる（#439）。
# systemd はないので、Postfix と Dovecot はこのスクリプトが起動する。
#
#   cargo build && scripts/interop/mail.sh
#
#   client ──TLS──▶ rproxy ──平文 + PROXY v2──▶ Postfix（10587 / 10025）/ Dovecot（10143 / 10110）
#
# ポートは root のいらない番号にしている（1587 = Submission、1025 = SMTP、1143 = IMAP、1993 = IMAPS、1110 = POP3）。
# 使い捨てのコンテナの外（rproxy-api や Postfix・Dovecot を動かしている機械）では実行しない。
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/../.." && pwd)
BIN=${BIN:-$ROOT/target/debug/rproxy-api}
WORK=$(mktemp -d)
API=http://127.0.0.1:18300
PASS=mailtest-password

fail() {
	echo "FAIL: $*" >&2
	tail -n 40 /var/log/mail.log /var/log/dovecot.log >&2 || true
	doveconf -n >&2 || true
	cat "$WORK/rproxy.log" >&2 || true
	exit 1
}
[ "$(id -u)" = 0 ] || { echo "run as root (in a throwaway container)" >&2; exit 1; }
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

grep -q ' mail.test$' /etc/hosts || echo '127.0.0.1 mail.test' >> /etc/hosts
id mailtest >/dev/null 2>&1 || adduser -D mailtest

echo "== postfix: plain listeners that expect PROXY v2 from rproxy"
postconf -e myhostname=mail.test mydestination='mail.test, localhost' home_mailbox=Maildir/ \
	inet_interfaces=loopback-only inet_protocols=ipv4 maillog_file=/var/log/mail.log
for port in 10587 10025; do
	postconf -M "127.0.0.1:$port/inet=127.0.0.1:$port inet n - n - - smtpd"
	postconf -P "127.0.0.1:$port/inet/smtpd_upstream_proxy_protocol=haproxy" \
		"127.0.0.1:$port/inet/smtpd_tls_security_level=none"
done
newaliases
postfix start
# postfix start returns before master has opened every listener. Not probed by connecting: a connection without
# PROXY v2 would land in the Postfix log that the end of this script reads
listening tcp 10587 10025 || fail "postfix is not listening on 10587 / 10025"

echo "== dovecot: plain listeners that expect PROXY v2 from rproxy (TLS is terminated at rproxy)"
# the whole configuration (Dovecot 2.4), not the distribution's: the user from a file, Maildir in the home
echo "mailtest:{PLAIN}$PASS:$(id -u mailtest):$(id -g mailtest)::/home/mailtest" > /etc/dovecot/users
cat > /etc/dovecot/dovecot.conf <<'CONF'
dovecot_config_version = 2.4.0
dovecot_storage_version = 2.4.0
protocols = imap pop3
listen = 127.0.0.1
log_path = /var/log/dovecot.log
mail_driver = maildir
mail_path = %{home}/Maildir
ssl = no
auth_allow_cleartext = yes
haproxy_trusted_networks = 127.0.0.1
passdb passwd-file {
  passwd_file_path = /etc/dovecot/users
}
userdb passwd-file {
  passwd_file_path = /etc/dovecot/users
}
service imap-login {
  inet_listener imap-rproxy {
    listen = 127.0.0.1
    port = 10143
    haproxy = yes
  }
}
service pop3-login {
  inet_listener pop3-rproxy {
    listen = 127.0.0.1
    port = 10110
    haproxy = yes
  }
}
CONF
dovecot || { doveconf -n >&2 || true; fail "dovecot did not start"; }
listening tcp 10143 10110 || fail "dovecot is not listening on 10143 / 10110"

echo "== test CA and the mail.test certificate"
# the extensions Python 3.13+ checks by default (VERIFY_X509_STRICT): key usage on the CA, key identifiers on both
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 -subj /CN=interop-ca \
	-addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign,cRLSign \
	-keyout "$WORK/ca.key" -out "$WORK/ca.pem" 2>/dev/null
openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj /CN=mail.test \
	-keyout "$WORK/mail.key" -out "$WORK/mail.csr" 2>/dev/null
printf '%s\n' subjectAltName=DNS:mail.test keyUsage=critical,digitalSignature extendedKeyUsage=serverAuth \
	subjectKeyIdentifier=hash authorityKeyIdentifier=keyid > "$WORK/san.ext"
openssl x509 -req -in "$WORK/mail.csr" -CA "$WORK/ca.pem" -CAkey "$WORK/ca.key" -CAcreateserial -days 2 \
	-extfile "$WORK/san.ext" -out "$WORK/mail.pem" 2>/dev/null

echo "== rproxy"
(cd "$WORK" && RPROXY_API_PORT=18300 exec "$BIN" > "$WORK/rproxy.log" 2>&1) &
RP=$!
trap 'kill $RP 2>/dev/null || true' EXIT
for _ in $(seq 50); do curl -sf "$API/healthz" >/dev/null && break; sleep 0.2; done
curl -sf "$API/healthz" >/dev/null || fail "rproxy did not start"
tls="{\"mode\":\"terminate\",\"certificates\":[{\"cert_file\":\"$WORK/mail.pem\",\"key_file\":\"$WORK/mail.key\"}]}"
rule() { # rule <listen> <backend> <starttls or null> [starttls_required]
	local extra=''
	[ -z "${4:-}" ] || extra=",\"starttls_required\":$4"
	local code
	code=$(curl -s -o "$WORK/resp" -w '%{http_code}' -X POST "$API/rules" -d "{\"protocol\":\"tcp\",\"listen_addr\":\"127.0.0.1\",\"listen_port\":$1,
		\"remote_addr\":\"127.0.0.1\",\"remote_port\":$2,\"source_ip\":\"proxy_v2\",\"tls\":$tls,\"starttls\":$3$extra}")
	[ "$code" = 201 ] || fail "rule $1: $code $(cat "$WORK/resp")"
}
rule 1587 10587 '"smtp"'          # Submission: STARTTLS required
rule 1025 10025 '"smtp"' false    # SMTP from other MTAs: STARTTLS optional
rule 1143 10143 '"imap"'          # IMAP + STARTTLS
rule 1993 10143 null              # IMAPS
rule 1110 10110 '"pop3"'          # POP3 + STLS

echo "== clients"
python3 - "$WORK/ca.pem" "$PASS" <<'EOF' || fail "the mail clients failed"
import imaplib, poplib, smtplib, ssl, sys, time, uuid
ca, password = sys.argv[1], sys.argv[2]
ctx = ssl.create_default_context(cafile=ca)
mark = uuid.uuid4().hex[:12]

def message(subject):
    return f"From: sender@example.org\r\nTo: mailtest@mail.test\r\nSubject: {subject}\r\n\r\nhello through rproxy\r\n"

# Submission (1587): STARTTLS terminated by rproxy, then plain + PROXY v2 to Postfix
with smtplib.SMTP("mail.test", 1587, timeout=10) as s:
    s.ehlo("client.example.org")
    assert s.has_extn("starttls"), "STARTTLS is not offered"
    s.starttls(context=ctx)
    s.ehlo("client.example.org")
    assert not s.has_extn("starttls"), "STARTTLS offered again after TLS"
    s.sendmail("sender@example.org", ["mailtest@mail.test"], message(f"submission {mark}"))
print("submission (STARTTLS) sent")

# Submission refuses mail before STARTTLS
with smtplib.SMTP("mail.test", 1587, timeout=10) as s:
    s.ehlo("client.example.org")
    try:
        s.sendmail("sender@example.org", ["mailtest@mail.test"], message("must not arrive"))
        raise SystemExit("submission accepted mail without STARTTLS")
    except smtplib.SMTPException as e:
        print(f"submission without STARTTLS refused: {e.__class__.__name__}")

# SMTP (1025) with starttls_required: false: an MTA that does not use TLS is accepted
with smtplib.SMTP("mail.test", 1025, timeout=10) as s:
    s.ehlo("mta.example.org")
    s.sendmail("sender@example.org", ["mailtest@mail.test"], message(f"plain-mta {mark}"))
print("smtp without TLS sent")
with smtplib.SMTP("mail.test", 1025, timeout=10) as s:
    s.ehlo("mta.example.org")
    s.starttls(context=ctx)
    s.ehlo("mta.example.org")
    s.sendmail("sender@example.org", ["mailtest@mail.test"], message(f"tls-mta {mark}"))
print("smtp with STARTTLS sent")

def wait_for(check, what):
    for _ in range(60):
        if check():
            return
        time.sleep(0.5)
    raise SystemExit(f"timed out: {what}")

# IMAP (1143) with STARTTLS
def imap_subjects(conn):
    conn.select("INBOX")
    _, data = conn.search(None, "SUBJECT", mark)
    subjects = []
    for num in data[0].split():
        # PEEK: no \Seen flag change (Dovecot reports one as a FETCH of its own); the literal is the tuple
        _, msg = conn.fetch(num, "(BODY.PEEK[HEADER.FIELDS (SUBJECT)])")
        header = next(part[1] for part in msg if isinstance(part, tuple))
        subjects.append(header.decode().strip().removeprefix("Subject: "))
    return sorted(subjects)

expected = sorted([f"submission {mark}", f"plain-mta {mark}", f"tls-mta {mark}"])
def imap_has_all():
    with imaplib.IMAP4("mail.test", 1143, timeout=10) as m:
        m.starttls(ssl_context=ctx)
        m.login("mailtest", password)
        return imap_subjects(m) == expected
wait_for(imap_has_all, "all three mails in the mailbox")
print("imap (STARTTLS): all three mails are there")

# IMAP refuses a login before STARTTLS (rproxy requires it for IMAP)
with imaplib.IMAP4("mail.test", 1143, timeout=10) as m:
    try:
        m.login("mailtest", password)
        raise SystemExit("IMAP login accepted without STARTTLS")
    except imaplib.IMAP4.error as e:
        print(f"imap login without STARTTLS refused: {e}")

# IMAPS (1993)
with imaplib.IMAP4_SSL("mail.test", 1993, ssl_context=ctx, timeout=10) as m:
    m.login("mailtest", password)
    assert imap_subjects(m) == expected
print("imaps: ok")

# POP3 (1110) with STLS
p = poplib.POP3("mail.test", 1110, timeout=10)
p.stls(context=ctx)
p.user("mailtest")
p.pass_(password)
count, _ = p.stat()
assert count >= 3, count
p.quit()
print(f"pop3 (STLS): {count} messages")
EOF

echo "== OpenSSL s_client: the hybrid post-quantum key exchange X25519MLKEM768 (#439, OpenSSL 3.5 or later)"
openssl version
handshake() { # handshake <name> [s_client options]: TLS 1.3 to IMAPS (1993), the chain verified
	local name=$1
	shift
	timeout 10 openssl s_client -connect 127.0.0.1:1993 -servername mail.test -CAfile "$WORK/ca.pem" \
		-verify_return_error -tls1_3 "$@" < /dev/null > "$WORK/s_client-$name.log" 2>&1 \
		|| { cat "$WORK/s_client-$name.log" >&2; fail "s_client $name: no handshake"; }
	grep -q 'Verify return code: 0 (ok)' "$WORK/s_client-$name.log" || fail "s_client $name: the chain was not verified"
}
group_is() { # group_is <name> <pattern>: the group s_client reports. 3.5 prints "Negotiated TLS1.3 group: X25519MLKEM768"
	# for the hybrid, "Peer Temp Key: X25519, 253 bits" / "Peer Temp Key: ECDH, prime256v1, 256 bits" for the classical ones
	grep -Eq "^(Negotiated TLS1.3 group|Peer Temp Key): $2" "$WORK/s_client-$1.log" \
		|| { grep -E 'group|Temp Key' "$WORK/s_client-$1.log" >&2; fail "s_client $1: the group is not $2"; }
}
handshake pq -groups X25519MLKEM768
group_is pq 'X25519MLKEM768$'
handshake default                 # OpenSSL's own default list puts X25519MLKEM768 first as well
group_is default 'X25519MLKEM768$'
handshake x25519 -groups X25519   # clients without ML-KEM
group_is x25519 'X25519,'
handshake p256 -groups P-256
group_is p256 'ECDH, prime256v1,'
handshake order -groups P-384:X25519MLKEM768 # the client's order wins
group_is order 'ECDH, secp384r1,'
echo "s_client: X25519MLKEM768, and X25519 / P-256 / P-384 without ML-KEM"

echo "== the backend saw the client address from PROXY v2"
grep -q 'connect from .*\[127.0.0.1\]' /var/log/mail.log || fail "no connection in the Postfix log"
echo "OK"
