//! dtls13 (#442): a ClientHello with a valid cookie is admitted (the rule's caps, `limits`, the
//! descriptors) before its connection is built (the key exchange and the signature): a client the
//! rule refuses costs no public-key work, however often it sends its ClientHello again.
//!
//! A test binary of its own: `rproxy_api::tls::dtls13::connections_built` counts for the process.

mod common;

use std::sync::Arc;
use std::time::Duration;

use reqwest::StatusCode;
use serde_json::json;
use tokio::net::UdpSocket;

use common::pki::Pki;
use common::*;
use rproxy_api::tls::dtls13::connections_built;

/// A dimpl DTLS 1.3 client on `sock`, driven until it has sent its second ClientHello (the one
/// with the cookie of the server's HelloRetryRequest), which is returned.
async fn second_client_hello(sock: &UdpSocket) -> Vec<u8> {
	let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
	let cert = rcgen::CertificateParams::new(vec!["client.test".to_string()]).unwrap().self_signed(&key).unwrap();
	let cert = dimpl::DtlsCertificate { certificate: cert.der().to_vec(), private_key: key.serialize_der() };
	let now = std::time::Instant::now();
	let mut dtls = dimpl::Dtls::new_13(Arc::new(dimpl::Config::default()), cert, now);
	dtls.set_active(true);
	dtls.handle_timeout(now).unwrap();
	let (mut buf, mut out) = (vec![0u8; 4096], vec![0u8; 65536]);
	let mut hellos = 0;
	loop {
		loop {
			match dtls.poll_output(&mut buf) {
				dimpl::Output::Packet(p) => {
					sock.send(p).await.unwrap();
					// a handshake record of epoch 0 holding a ClientHello
					if p.len() > 25 && p[0] == 22 && p[3..5] == [0, 0] && p[13] == 1 {
						hellos += 1;
						if hellos == 2 {
							return p.to_vec();
						}
					}
				}
				dimpl::Output::BufferTooSmall { needed } => buf.resize(needed, 0),
				dimpl::Output::Timeout(_) => break,
				_ => {}
			}
		}
		let n = tokio::time::timeout(Duration::from_secs(3), sock.recv(&mut out)).await.expect("the HelloRetryRequest").unwrap();
		dtls.handle_packet(&out[..n]).unwrap();
	}
}

#[tokio::test]
async fn a_refused_client_costs_no_build() {
	let pki = Pki::new("dtls13-admission");
	let cert = pki.server("front", &["media.test"]);
	let h = harness().await;
	let port = free_udp_port();
	let mut body = rule("udp", port, udp_backend("A:").await);
	body["tls"] =
		json!({"mode": "terminate", "dtls_engine": "dtls13", "certificates": [{"cert_file": cert.cert_file, "key_file": cert.key_file}]});
	body["limits"] = json!({"max_connections": 1});
	let (status, v) = h.post(body).await;
	assert_eq!(status, StatusCode::CREATED, "{v}");
	let path = format!("/rules/udp/127.0.0.1/{port}");

	// the rule's one place taken: a client whose ClientHello carries a valid cookie
	let holder = UdpSocket::bind("127.0.0.1:0").await.unwrap();
	holder.connect(("127.0.0.1", port)).await.unwrap();
	second_client_hello(&holder).await;
	let deadline = std::time::Instant::now() + Duration::from_secs(3);
	while connections_built() < 1 {
		assert!(std::time::Instant::now() < deadline, "the first client's connection was not built");
		tokio::time::sleep(Duration::from_millis(20)).await;
	}
	let built = connections_built();

	// another client gets its cookie, then sends its ClientHello with it again and again: each one is
	// validated and refused at the rule's limit, and no connection is built for any of them
	let other = UdpSocket::bind("127.0.0.1:0").await.unwrap();
	other.connect(("127.0.0.1", port)).await.unwrap();
	let hello = second_client_hello(&other).await;
	for _ in 0..300 {
		other.send(&hello).await.unwrap();
		// paced: none lost in the socket buffers on the way
		tokio::time::sleep(Duration::from_millis(1)).await;
	}
	let v = wait_for(&h, &path, |v| v["stats"]["limited"].as_u64().is_some_and(|n| n >= 300)).await;
	assert_eq!(connections_built(), built, "a refused client had its connection built: {v}");
	let mut buf = vec![0u8; 4096];
	assert!(tokio::time::timeout(Duration::from_millis(300), other.recv(&mut buf)).await.is_err(), "a refused client got an answer");

	// with the place free again (the first client's handshake given up), the same ClientHello is admitted and built
	drop(holder);
	let deadline = std::time::Instant::now() + Duration::from_secs(15);
	loop {
		other.send(&hello).await.unwrap();
		if connections_built() > built {
			break;
		}
		assert!(std::time::Instant::now() < deadline, "the place never came free");
		tokio::time::sleep(Duration::from_millis(200)).await;
	}
	// its first flight comes back
	let n = tokio::time::timeout(Duration::from_secs(3), other.recv(&mut buf)).await.unwrap().unwrap();
	assert!(n > 13 && buf[0] == 22, "{:?}", &buf[..n.min(16)]);
}
