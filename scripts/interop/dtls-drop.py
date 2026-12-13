"""A UDP relay for scripts/interop/dtls.sh that loses the server's ServerHello once (openssl/openssl#34329).

    python3 dtls-drop.py <listen port> <server port>

One client at a time, on loopback. Every datagram is forwarded except one from the server: the first that starts a
plaintext DTLS 1.3 ServerHello (a handshake record of epoch 0 whose message is a server_hello at fragment offset 0)
after the HelloRetryRequest (a server_hello with the special random of RFC 8446 §4.1.3). The datagrams after it are
forwarded, so the client gets the rest of the flight (the encrypted records up to the server's Finished) without
the ServerHello, until the server resends it. Chosen by content, not by position, so a flight packed into datagrams
differently still loses the right one.

Prints one line per datagram, and "reproduced" once a datagram of the flight with an encrypted record (the DTLS 1.3
unified header, RFC 9147 §4) has been forwarded after the drop and before the ServerHello came again: the pattern
of the issue. With it, OpenSSL's s_client (blocking socket, SSL_MODE_AUTO_RETRY cleared) completes the handshake
inside SSL_read() on the server's ACK and then blocks waiting for application data, unless a NewSessionTicket
follows the ACK (the OpenSSL maintainer's analysis, 2026-12-11).
"""

import select
import socket
import sys
import time

# SHA-256("HelloRetryRequest"), the random of a HelloRetryRequest
HRR_RANDOM = bytes.fromhex("cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c")
# record header (13): type, version, epoch (2), sequence (6), length (2); handshake header (12): type, length (3),
# message_seq (2), fragment_offset (3), fragment_length (3); then legacy_version (2) and the random (32)
RANDOM_AT = 13 + 12 + 2


def server_hello(d):
    """'hrr', 'sh' or None: what the first record of a datagram from the server starts."""
    if len(d) < RANDOM_AT + 32 or d[0] != 0x16 or d[3:5] != b"\0\0" or d[13] != 0x02:
        return None
    if d[19:22] != b"\0\0\0":
        return None  # a later fragment
    return "hrr" if d[RANDOM_AT:RANDOM_AT + 32] == HRR_RANDOM else "sh"


def main():
    lport, sport = int(sys.argv[1]), int(sys.argv[2])
    front = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    front.bind(("127.0.0.1", lport))
    back = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    back.bind(("127.0.0.1", 0))
    client, hrr, state, t0 = None, False, "waiting", time.time()
    print(f"listening on {lport}, server {sport}", flush=True)
    while True:
        for sock in select.select([front, back], [], [])[0]:
            d, a = sock.recvfrom(65536)
            at = f"{time.time() - t0:7.3f}"
            if sock is front:
                client = a
                back.sendto(d, ("127.0.0.1", sport))
                print(f"{at} c->s {len(d)}", flush=True)
                continue
            kind = server_hello(d)
            note = ""
            if kind == "hrr":
                hrr, note = True, " HelloRetryRequest"
            elif kind == "sh" and hrr and state == "waiting":
                state = "dropped"
                print(f"{at} s->c {len(d)} ServerHello: dropped", flush=True)
                continue
            elif kind == "sh" and state in ("dropped", "reproduced"):
                state, note = "done", " ServerHello again"
            elif state == "dropped" and d[0] & 0xE0 == 0x20:
                state, note = "reproduced", " encrypted, after the lost ServerHello: reproduced"
            print(f"{at} s->c {len(d)}{note}", flush=True)
            if client:
                front.sendto(d, client)


if __name__ == "__main__":
    main()
