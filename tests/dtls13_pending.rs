//! dtls13 (#442, v0.5.1): the fragments of a ClientHello an acceptor waits for are given back on
//! the receive loop's own timer, without another ClientHello.
//!
//! A test binary of its own: `rproxy_api::tls::dtls13::pending_hellos` counts for the process, and
//! the handshakes of other tests (dtls13 clients towards rproxy's own dtls13 termination send their
//! ClientHello in fragments, v0.5.2) would move it meanwhile.

mod common;

use std::net::SocketAddr;
use std::time::Duration;

use reqwest::StatusCode;
use serde_json::{json, Value};
use tokio::net::UdpSocket;

use common::dimpl_client::{Dimpl, Offer};
use common::pki::Pki;
use common::*;

fn dtls_rule(port: u16, target: SocketAddr, tls: Value) -> Value {
	let mut r = rule("udp", port, target);
	r["tls"] = tls;
	r
}

/// The first ClientHello of a dimpl client offering `offer`, caught on a socket that never answers.
async fn dimpl_first_hello(offer: Offer) -> Vec<u8> {
	let catcher = UdpSocket::bind("127.0.0.1:0").await.unwrap();
	let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
	sock.connect(catcher.local_addr().unwrap()).await.unwrap();
	let mut c = Dimpl::start(sock, offer);
	c.flush().await.unwrap();
	let mut buf = vec![0u8; 4096];
	let n = tokio::time::timeout(Duration::from_secs(3), catcher.recv(&mut buf)).await.unwrap().unwrap();
	buf.truncate(n);
	buf
}

/// The first `n` bytes of the body of `hello` (one ClientHello in one record) as its first fragment,
/// the message claiming `length` bytes.
fn first_fragment(hello: &[u8], length: u32, n: usize) -> Vec<u8> {
	let body = &hello[25..];
	let mut out = hello[..11].to_vec();
	out.extend_from_slice(&(12 + n as u16).to_be_bytes());
	out.push(1);
	out.extend_from_slice(&length.to_be_bytes()[1..]);
	out.extend_from_slice(&hello[17..19]);
	out.extend_from_slice(&[0, 0, 0]);
	out.extend_from_slice(&(n as u32).to_be_bytes()[1..]);
	out.extend_from_slice(&body[..n]);
	out
}

/// dtls13 keeps the fragments of a ClientHello it waits for in a pool (up to its budget, before any
/// cookie). The receive loop gives them back on its own timer once they are past their time (5 s
/// without new bytes): before, only the next ClientHello did, so after a flood the memory stayed
#[tokio::test]
async fn dtls13_gives_back_pending_client_hellos_without_another_hello() {
	let pki = Pki::new("dtls13-pending");
	let cert = pki.server("front", &["media.test"]);
	let h = harness().await;
	let port = free_udp_port();
	let (status, v) = h
		.post(dtls_rule(
			port,
			udp_backend("F:").await,
			json!({"mode": "terminate", "certificates": [{"cert_file": cert.cert_file, "key_file": cert.key_file}]}),
		))
		.await;
	assert_eq!(status, StatusCode::CREATED, "{v}");

	// the first 64 bytes of a ClientHello from each of 8 sources; the rest never comes
	let hello = dimpl_first_hello(Offer::Dtls13).await;
	assert_eq!((hello[0], hello[13]), (22, 1), "one ClientHello record: {:?}", &hello[..14]);
	let first = first_fragment(&hello, (hello.len() - 25) as u32, 64);
	let before = rproxy_api::tls::dtls13::pending_hellos();
	let mut sources = vec![];
	for _ in 0..8 {
		let s = UdpSocket::bind("127.0.0.1:0").await.unwrap();
		s.connect(("127.0.0.1", port)).await.unwrap();
		s.send(&first).await.unwrap();
		sources.push(s);
	}
	let start = tokio::time::Instant::now();
	while rproxy_api::tls::dtls13::pending_hellos() < before + 8 {
		assert!(start.elapsed() < Duration::from_secs(3), "pending: {}", rproxy_api::tls::dtls13::pending_hellos());
		tokio::time::sleep(Duration::from_millis(20)).await;
	}
	// nothing more is sent to the rule: the timer drops them, within its period of the 5 s
	while rproxy_api::tls::dtls13::pending_hellos() > before {
		assert!(start.elapsed() < Duration::from_secs(9), "still pending: {}", rproxy_api::tls::dtls13::pending_hellos());
		tokio::time::sleep(Duration::from_millis(100)).await;
	}
	assert!(start.elapsed() >= Duration::from_secs(4), "not before their time: {:?}", start.elapsed());
	// and a client gets through as before
	let mut c = Dimpl::connect(port, Offer::Dtls13).await.unwrap();
	assert_eq!(c.roundtrip("f").await, "F:f");
}
