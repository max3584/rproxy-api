//! DTLS termination on UDP rules, with client certificates and re-encryption.

mod common;

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use reqwest::StatusCode;
use serde_json::{json, Value};
use tokio::net::UdpSocket;
use dtls::config::{Config, ExtendedMasterSecretType};
use dtls::conn::DTLSConn;
use dtls::signature_hash_algorithm::SignatureScheme;
use rustls::pki_types::pem::PemObject;
use webrtc_util::conn::{Conn, Listener};

use common::pki::{Issued, Pki};
use common::*;

async fn dtls_client(pki: &Pki, port: u16, name: &str, cert: Option<&Issued>) -> Result<DTLSConn, String> {
	let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
	sock.connect(("127.0.0.1", port)).await.unwrap();
	let conn: Arc<dyn Conn + Send + Sync> = Arc::new(sock);
	let config = Config {
		roots_cas: pki.roots(),
		server_name: name.to_string(),
		certificates: cert.map(|c| vec![c.dtls()]).unwrap_or_default(),
		extended_master_secret: ExtendedMasterSecretType::Require,
		..Default::default()
	};
	tokio::time::timeout(Duration::from_secs(5), DTLSConn::new(conn, config, true, None))
		.await
		.map_err(|_| "timeout".to_string())?
		.map_err(|e| e.to_string())
}

async fn dtls_roundtrip(c: &DTLSConn, msg: &str) -> String {
	c.write(msg.as_bytes(), None).await.unwrap();
	let mut buf = vec![0u8; 1500];
	let n = tokio::time::timeout(Duration::from_secs(3), c.read(&mut buf, None)).await.unwrap().unwrap();
	String::from_utf8_lossy(&buf[..n]).into_owned()
}

fn dtls_rule(port: u16, target: SocketAddr, tls: Value) -> Value {
	let mut r = rule("udp", port, target);
	r["tls"] = tls;
	r
}

#[tokio::test]
async fn dtls_is_terminated_and_forwarded_as_plain_udp() {
	let pki = Pki::new("dtls");
	let cert = pki.server("front", &["media.test"]);
	let h = harness().await;
	let port = free_udp_port();
	let tls = json!({"mode": "terminate", "certificates": [{"cert_file": cert.cert_file, "key_file": cert.key_file}]});
	let (status, v) = h.post(dtls_rule(port, udp_backend("P:").await, tls)).await;
	assert_eq!(status, StatusCode::CREATED, "{v}");

	let c = dtls_client(&pki, port, "media.test", None).await.unwrap();
	assert_eq!(dtls_roundtrip(&c, "a").await, "P:a");
	assert_eq!(dtls_roundtrip(&c, "b").await, "P:b");
	wait_for(&h, &format!("/rules/udp/127.0.0.1/{port}"), |v| v["connections"] == 1).await;
	c.close().await.unwrap();

	// a second client gets its own session
	let c2 = dtls_client(&pki, port, "media.test", None).await.unwrap();
	assert_eq!(dtls_roundtrip(&c2, "c").await, "P:c");
}

#[tokio::test]
async fn dtls_sessions_count_against_the_target_cap() {
	// #341: a terminated DTLS session takes a place of its target's max_connections
	let pki = Pki::new("dtls-caps");
	let cert = pki.server("front", &["media.test"]);
	let h = harness().await;
	let port = free_udp_port();
	let backend = udp_backend("P:").await;
	let mut body = dtls_rule(port, backend, json!({"mode": "terminate", "certificates": [{"cert_file": cert.cert_file, "key_file": cert.key_file}]}));
	let obj = body.as_object_mut().unwrap();
	obj.remove("remote_addr");
	obj.remove("remote_port");
	body["targets"] = json!([{"addr": "127.0.0.1", "port": backend.port(), "max_connections": 1}]);
	let (status, v) = h.post(body).await;
	assert_eq!(status, StatusCode::CREATED, "{v}");
	let path = format!("/rules/udp/127.0.0.1/{port}");

	let c1 = dtls_client(&pki, port, "media.test", None).await.unwrap();
	assert_eq!(dtls_roundtrip(&c1, "a").await, "P:a");
	// the target is full: the second client's datagrams are dropped (each one counted), or, had
	// a place come free meanwhile, its session would end after the handshake; nothing is forwarded
	if let Ok(c2) = dtls_client(&pki, port, "media.test", None).await {
		let _ = c2.write(b"b", None).await;
		let mut buf = vec![0u8; 1500];
		let read = tokio::time::timeout(Duration::from_millis(500), c2.read(&mut buf, None)).await;
		assert!(!matches!(read, Ok(Ok(n)) if &buf[..n] == b"P:b"), "the second session was forwarded");
	}
	let v = wait_for(&h, &path, |v| v["stats"]["limited"].as_u64().is_some_and(|n| n >= 1)).await;
	assert_eq!(v["stats"]["targets"][0]["full"], true, "{v}");
	c1.close().await.unwrap();
	wait_for(&h, &path, |v| v["stats"]["targets"][0]["connections"] == 0).await;
	let c3 = dtls_client(&pki, port, "media.test", None).await.unwrap();
	assert_eq!(dtls_roundtrip(&c3, "c").await, "P:c");
}

#[tokio::test]
async fn dtls_client_certificates_can_be_required() {
	let pki = Pki::new("dtls-mtls");
	let cert = pki.server("front", &["media.test"]);
	let alice = pki.client("alice", "alice");
	let h = harness().await;
	let port = free_udp_port();
	let tls = json!({
		"mode": "terminate",
		"certificates": [{"cert_file": cert.cert_file, "key_file": cert.key_file}],
		"client_auth": {"mode": "required", "ca_file": pki.ca_file},
	});
	h.post(dtls_rule(port, udp_backend("M:").await, tls)).await;

	assert!(dtls_client(&pki, port, "media.test", None).await.is_err(), "no client certificate");
	let c = dtls_client(&pki, port, "media.test", Some(&alice)).await.unwrap();
	assert_eq!(dtls_roundtrip(&c, "ok").await, "M:ok");
}

#[tokio::test]
async fn dtls_can_be_re_encrypted_towards_the_backend() {
	let pki = Pki::new("dtls-up");
	let front = pki.server("front", &["front.test"]);
	let back = pki.server("back", &["back.test"]);

	// a DTLS echo backend
	let listener = dtls::listener::listen(
		"127.0.0.1:0",
		Config { certificates: vec![back.dtls()], extended_master_secret: ExtendedMasterSecretType::Require, ..Default::default() },
	)
	.await
	.unwrap();
	let backend = listener.addr().await.unwrap();
	tokio::spawn(async move {
		while let Ok((conn, _)) = listener.accept().await {
			tokio::spawn(async move {
				let mut buf = vec![0u8; 1500];
				while let Ok(n) = conn.recv(&mut buf).await {
					if conn.send(&[b"D:", &buf[..n]].concat()).await.is_err() {
						break;
					}
				}
			});
		}
	});

	let h = harness().await;
	let port = free_udp_port();
	let tls = json!({
		"mode": "terminate",
		"certificates": [{"cert_file": front.cert_file, "key_file": front.key_file}],
		"upstream": {"tls": true, "server_name": "back.test", "ca_file": pki.ca_file},
	});
	let (status, v) = h.post(dtls_rule(port, backend, tls)).await;
	assert_eq!(status, StatusCode::CREATED, "{v}");

	let c = dtls_client(&pki, port, "front.test", None).await.unwrap();
	assert_eq!(dtls_roundtrip(&c, "x").await, "D:x");
}

/// A client offering only `schemes` (signature and hash pairs) for the server's signature.
async fn dtls_client_offering(pki: &Pki, port: u16, schemes: Vec<SignatureScheme>) -> Result<DTLSConn, String> {
	let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
	sock.connect(("127.0.0.1", port)).await.unwrap();
	let conn: Arc<dyn Conn + Send + Sync> = Arc::new(sock);
	let config = Config {
		roots_cas: pki.roots(),
		server_name: "media.test".to_string(),
		signature_schemes: schemes,
		extended_master_secret: ExtendedMasterSecretType::Require,
		..Default::default()
	};
	tokio::time::timeout(Duration::from_secs(5), DTLSConn::new(conn, config, true, None))
		.await
		.map_err(|_| "timeout".to_string())?
		.map_err(|e| e.to_string())
}

/// #432: DTLS terminates with a P-256 (as before), a P-384 (the patched dtls crate,
/// vendor/dtls) and an Ed25519 key, each under a CA and an intermediate of its own type
/// that the client checks.
#[tokio::test]
async fn dtls_terminates_with_p256_p384_and_ed25519_keys() {
	let h = harness().await;
	for (tag, alg) in [
		("p256", &rcgen::PKCS_ECDSA_P256_SHA256),
		("p384", &rcgen::PKCS_ECDSA_P384_SHA384),
		("ed25519", &rcgen::PKCS_ED25519),
	] {
		let pki = Pki::tiers_with_alg(&format!("dtls-{tag}"), 1, alg);
		let cert = pki.server("front", &["media.test"]);
		assert!(cert.key.is_compatible(alg), "{tag}");
		let port = free_udp_port();
		let tls = json!({"mode": "terminate", "certificates": [{"cert_file": cert.cert_file, "key_file": cert.key_file, "chain_file": pki.chain_file}]});
		let (status, v) = h.post(dtls_rule(port, udp_backend("K:").await, tls)).await;
		assert_eq!(status, StatusCode::CREATED, "{tag}: {v}");
		let c = dtls_client(&pki, port, "media.test", None).await.unwrap_or_else(|e| panic!("{tag}: {e}"));
		assert_eq!(dtls_roundtrip(&c, tag).await, format!("K:{tag}"));
		c.close().await.unwrap();
	}
}

/// #432: with a P-384 key the server signs with ecdsa_secp384r1_sha384: a client offering
/// only that pair gets through and checks the P-384 chain; one offering only
/// ecdsa_secp256r1_sha256 refuses the server's signature (the dtls crate's usual error);
/// a client that does not trust the CA refuses the chain.
#[tokio::test]
async fn dtls_with_a_p384_key_signs_with_ecdsa_secp384r1_sha384() {
	let pki = Pki::tiers_with_alg("dtls-p384-sig", 1, &rcgen::PKCS_ECDSA_P384_SHA384);
	let cert = pki.server("front", &["media.test"]);
	let h = harness().await;
	let port = free_udp_port();
	let tls = json!({"mode": "terminate", "certificates": [{"cert_file": cert.cert_file, "key_file": cert.key_file, "chain_file": pki.chain_file}]});
	let (status, v) = h.post(dtls_rule(port, udp_backend("S:").await, tls)).await;
	assert_eq!(status, StatusCode::CREATED, "{v}");

	let c = dtls_client_offering(&pki, port, vec![SignatureScheme::EcdsaWithP384AndSha384]).await.unwrap();
	assert_eq!(dtls_roundtrip(&c, "a").await, "S:a");
	c.close().await.unwrap();

	let e = dtls_client_offering(&pki, port, vec![SignatureScheme::EcdsaWithP256AndSha256]).await.err().expect("a client without ecdsa_secp384r1_sha384");
	assert!(e.contains("no SignatureScheme satisfy"), "{e}");

	let other = Pki::with_alg("dtls-p384-other", &rcgen::PKCS_ECDSA_P384_SHA384);
	let e = dtls_client(&other, port, "media.test", None).await.err().expect("a client that does not trust the CA");
	assert!(!e.contains("no SignatureScheme"), "the chain, not the signature: {e}");
}

#[tokio::test]
async fn dtls_needs_a_pkcs8_key() {
	let pki = Pki::new("dtls-key");
	let cert = pki.server("front", &["media.test"]);
	// rewrite the key as SEC1 ("EC PRIVATE KEY"), which the dtls crate cannot load
	let pem = std::fs::read_to_string(&cert.key_file).unwrap();
	assert!(pem.contains("BEGIN PRIVATE KEY"));
	let sec1_file = format!("{}.sec1", cert.key_file);
	std::fs::write(&sec1_file, pem.replace("PRIVATE KEY", "EC PRIVATE KEY")).unwrap();

	let h = harness().await;
	let tls = json!({"mode": "terminate", "certificates": [{"cert_file": cert.cert_file, "key_file": sec1_file}]});
	let (status, v) = h.post(dtls_rule(free_udp_port(), udp_backend("").await, tls)).await;
	assert_eq!((status, v["code"].as_str()), (StatusCode::BAD_REQUEST, Some("tls_config")), "{v}");
}

/// #433: the dtls crate cannot sign with an RSA key, so a DTLS rule with one is
/// refused when it is made (before, it was made and every handshake failed). The
/// same certificate and key still serve TLS over TCP.
#[tokio::test]
async fn an_rsa_key_is_refused_for_dtls_but_serves_tls_over_tcp() {
	let pki = Pki::new("dtls-rsa");
	let fixture = |f: &str| std::fs::read_to_string(format!("{}/tests/fixtures/dtls-rsa/{f}", env!("CARGO_MANIFEST_DIR"))).unwrap();
	// copied with mode 0600: the checked-in key is readable by others, which the owner check refuses
	let (cert_pem, key_pem) = (fixture("rsa2048.pem"), fixture("rsa2048.key"));
	let cert_file = pki.write("rsa.pem", &cert_pem);
	let key_file = pki.write("rsa.key", &key_pem);
	std::fs::set_permissions(&key_file, std::os::unix::fs::PermissionsExt::from_mode(0o600)).unwrap();
	let tls = json!({"mode": "terminate", "certificates": [{"cert_file": cert_file, "key_file": key_file}]});

	let h = harness().await;
	let (status, v) = h.post(dtls_rule(free_udp_port(), udp_backend("").await, tls.clone())).await;
	assert_eq!((status, v["code"].as_str()), (StatusCode::BAD_REQUEST, Some("tls_config")), "{v}");
	let e = v["error"].as_str().unwrap();
	assert!(e.contains("cannot use an RSA key") && e.contains("ECDSA P-256, ECDSA P-384 or Ed25519"), "{e}");

	let port = free_port();
	let mut r = rule("tcp", port, tcp_backend("T:").await);
	r["tls"] = tls;
	let (status, v) = h.post(r).await;
	assert_eq!(status, StatusCode::CREATED, "{v}");
	let mut roots = rustls::RootCertStore::empty();
	roots.add(rustls::pki_types::CertificateDer::from_pem_slice(cert_pem.as_bytes()).unwrap()).unwrap();
	let config = rustls::ClientConfig::builder_with_provider(Arc::new(rproxy_api::tls::crypto_provider()))
		.with_safe_default_protocol_versions()
		.unwrap()
		.with_root_certificates(roots)
		.with_no_client_auth();
	let tcp = tokio::net::TcpStream::connect(("127.0.0.1", port)).await.unwrap();
	let name = rustls::pki_types::ServerName::try_from("media.test").unwrap();
	let mut stream = tokio_rustls::TlsConnector::from(Arc::new(config)).connect(name, tcp).await.unwrap();
	use tokio::io::{AsyncReadExt, AsyncWriteExt};
	stream.write_all(b"x").await.unwrap();
	let mut buf = [0u8; 3];
	tokio::time::timeout(Duration::from_secs(5), stream.read_exact(&mut buf)).await.unwrap().unwrap();
	assert_eq!(&buf, b"T:x");
}

/// A real client's first ClientHello, caught on a socket that never answers.
async fn first_client_hello(pki: &Pki) -> Vec<u8> {
	let catcher = UdpSocket::bind("127.0.0.1:0").await.unwrap();
	let port = catcher.local_addr().unwrap().port();
	let config = Config {
		roots_cas: pki.roots(),
		server_name: "media.test".to_string(),
		extended_master_secret: ExtendedMasterSecretType::Require,
		..Default::default()
	};
	let client = tokio::spawn(async move {
		let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
		sock.connect(("127.0.0.1", port)).await.unwrap();
		let conn: Arc<dyn Conn + Send + Sync> = Arc::new(sock);
		DTLSConn::new(conn, config, true, None).await.err()
	});
	let mut buf = vec![0u8; 2048];
	let n = tokio::time::timeout(Duration::from_secs(3), catcher.recv(&mut buf)).await.unwrap().unwrap();
	client.abort();
	buf.truncate(n);
	buf
}

// #354: only a ClientHello starts a session, and a source that never answers the HelloVerifyRequest (a spoofed one)
// is given up after 5 s instead of the handshake timeout
#[tokio::test]
async fn dtls_sessions_start_with_a_client_hello_and_need_a_second() {
	let pki = Pki::new("dtls-hello");
	let cert = pki.server("front", &["media.test"]);
	let h = harness().await;
	let port = free_udp_port();
	let tls = json!({"mode": "terminate", "certificates": [{"cert_file": cert.cert_file, "key_file": cert.key_file}]});
	let (status, v) = h.post(dtls_rule(port, udp_backend("P:").await, tls)).await;
	assert_eq!(status, StatusCode::CREATED, "{v}");
	let path = format!("/rules/udp/127.0.0.1/{port}");
	let mut buf = vec![0u8; 2048];

	// an application record from a new source: dropped, nothing answers
	let stray = UdpSocket::bind("127.0.0.1:0").await.unwrap();
	stray.connect(("127.0.0.1", port)).await.unwrap();
	stray.send(&[23, 0xfe, 0xfd, 0, 1, 0, 0, 0, 0, 0, 1, 0, 2, 9, 9]).await.unwrap();
	assert!(tokio::time::timeout(Duration::from_millis(300), stray.recv(&mut buf)).await.is_err());
	wait_for(&h, &path, |v| v["stats"]["dropped"] == 1).await;

	// one ClientHello: answered with a HelloVerifyRequest, then nothing more comes
	let hello = first_client_hello(&pki).await;
	let once = UdpSocket::bind("127.0.0.1:0").await.unwrap();
	once.connect(("127.0.0.1", port)).await.unwrap();
	once.send(&hello).await.unwrap();
	let n = tokio::time::timeout(Duration::from_secs(2), once.recv(&mut buf)).await.unwrap().unwrap();
	assert!(n > 13 && buf[0] == 22 && buf[13] == 3, "a HelloVerifyRequest: {:?}", &buf[..n.min(16)]);
	let started = std::time::Instant::now();
	loop {
		let (_, v) = h.get(&path).await;
		if v["stats"]["dropped"] == 2 {
			break;
		}
		assert!(started.elapsed() < Duration::from_secs(8), "the session is given up after 5 s: {v}");
		tokio::time::sleep(Duration::from_millis(100)).await;
	}
	assert!(started.elapsed() >= Duration::from_secs(3), "not before its time");
	assert_eq!(h.get(&path).await.1["stats"]["tls_failures"], 0);

	// a real client goes through as before
	let c = dtls_client(&pki, port, "media.test", None).await.unwrap();
	assert_eq!(dtls_roundtrip(&c, "a").await, "P:a");
}

// #354: a DTLS backend that closes ends the session (it used to spin on the failed reads until udp_idle)
#[tokio::test]
async fn a_closing_dtls_backend_ends_the_session() {
	let pki = Pki::new("dtls-close");
	let front = pki.server("front", &["front.test"]);
	let back = pki.server("back", &["back.test"]);
	// answers once, then closes
	let listener = dtls::listener::listen(
		"127.0.0.1:0",
		Config { certificates: vec![back.dtls()], extended_master_secret: ExtendedMasterSecretType::Require, ..Default::default() },
	)
	.await
	.unwrap();
	let backend = listener.addr().await.unwrap();
	tokio::spawn(async move {
		while let Ok((conn, _)) = listener.accept().await {
			tokio::spawn(async move {
				let mut buf = vec![0u8; 1500];
				if let Ok(n) = conn.recv(&mut buf).await {
					let _ = conn.send(&[b"D:", &buf[..n]].concat()).await;
				}
				let _ = conn.close().await;
			});
		}
	});
	let h = harness().await;
	let port = free_udp_port();
	let tls = json!({
		"mode": "terminate",
		"certificates": [{"cert_file": front.cert_file, "key_file": front.key_file}],
		"upstream": {"tls": true, "server_name": "back.test", "ca_file": pki.ca_file},
	});
	let (status, v) = h.post(dtls_rule(port, backend, tls)).await;
	assert_eq!(status, StatusCode::CREATED, "{v}");
	let c = dtls_client(&pki, port, "front.test", None).await.unwrap();
	assert_eq!(dtls_roundtrip(&c, "x").await, "D:x");
	// udp_idle is 30 s: only the backend's close ends it this soon
	wait_for(&h, &format!("/rules/udp/127.0.0.1/{port}"), |v| v["connections"] == 0 && v["stats"]["total_connections"] == 1).await;
}
