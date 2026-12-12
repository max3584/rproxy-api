//! DTLS termination on UDP rules, with client certificates and re-encryption, for both
//! engines (`tls.dtls_engine`: dtls13, the default from v0.5.0, and the webrtc-rs `dtls` crate, #442).
//! The clients are webrtc-rs `dtls` (DTLS 1.2) and dimpl (DTLS 1.3 and 1.2).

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

use common::dimpl_client::{Dimpl, Offer};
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

/// The DTLS engines every test of both runs against: webrtc (written) and dtls13 (left out: the default).
const ENGINES: [&str; 2] = ["webrtc", "dtls13"];

/// `tls` with the engine: left out for dtls13 (the default), `dtls_engine` otherwise.
fn on(engine: &str, mut tls: Value) -> Value {
	if engine != "dtls13" {
		tls["dtls_engine"] = json!(engine);
	}
	tls
}

/// The DTLS implementations towards the backend (`tls.upstream.dtls_engine`, v0.5.2): webrtc (left
/// out: the default) and dtls13 (written).
const UPSTREAM_ENGINES: [&str; 2] = ["webrtc", "dtls13"];

/// `tls.upstream` towards a DTLS backend for `back.test` under `pki`'s CA, on `engine`.
fn dtls_upstream(engine: &str, pki: &Pki) -> Value {
	let mut up = json!({"tls": true, "server_name": "back.test", "ca_file": pki.ca_file});
	if engine != "webrtc" {
		up["dtls_engine"] = json!(engine);
	}
	up
}

/// `tls` terminating with `cert` on `engine`.
fn terminate(engine: &str, cert: &Issued) -> Value {
	on(engine, json!({"mode": "terminate", "certificates": [{"cert_file": cert.cert_file, "key_file": cert.key_file}]}))
}

#[tokio::test]
async fn dtls_is_terminated_and_forwarded_as_plain_udp() {
	let pki = Pki::new("dtls");
	let cert = pki.server("front", &["media.test"]);
	let h = harness().await;
	for engine in ENGINES {
		let port = free_udp_port();
		let (status, v) = h.post(dtls_rule(port, udp_backend("P:").await, terminate(engine, &cert))).await;
		assert_eq!(status, StatusCode::CREATED, "{engine}: {v}");

		let c = dtls_client(&pki, port, "media.test", None).await.unwrap_or_else(|e| panic!("{engine}: {e}"));
		assert_eq!(dtls_roundtrip(&c, "a").await, "P:a");
		assert_eq!(dtls_roundtrip(&c, "b").await, "P:b");
		wait_for(&h, &format!("/rules/udp/127.0.0.1/{port}"), |v| v["connections"] == 1).await;
		c.close().await.unwrap();
		// the client's close_notify ends the session
		wait_for(&h, &format!("/rules/udp/127.0.0.1/{port}"), |v| v["connections"] == 0).await;

		// a second client gets its own session
		let c2 = dtls_client(&pki, port, "media.test", None).await.unwrap();
		assert_eq!(dtls_roundtrip(&c2, "c").await, "P:c");
	}
}

#[tokio::test]
async fn dtls_sessions_count_against_the_target_cap() {
	// #341: a terminated DTLS session takes a place of its target's max_connections
	let pki = Pki::new("dtls-caps");
	let cert = pki.server("front", &["media.test"]);
	let h = harness().await;
	for engine in ENGINES {
		target_cap(&h, &pki, &cert, engine).await;
	}
}

async fn target_cap(h: &Harness, pki: &Pki, cert: &Issued, engine: &str) {
	let port = free_udp_port();
	let backend = udp_backend("P:").await;
	let mut body = dtls_rule(port, backend, terminate(engine, cert));
	let obj = body.as_object_mut().unwrap();
	obj.remove("remote_addr");
	obj.remove("remote_port");
	body["targets"] = json!([{"addr": "127.0.0.1", "port": backend.port(), "max_connections": 1}]);
	let (status, v) = h.post(body).await;
	assert_eq!(status, StatusCode::CREATED, "{v}");
	let path = format!("/rules/udp/127.0.0.1/{port}");

	let c1 = dtls_client(pki, port, "media.test", None).await.unwrap();
	assert_eq!(dtls_roundtrip(&c1, "a").await, "P:a");
	// the target is full: the second client's datagrams are dropped (each one counted), or, had
	// a place come free meanwhile, its session would end after the handshake; nothing is forwarded
	if let Ok(c2) = dtls_client(pki, port, "media.test", None).await {
		let _ = c2.write(b"b", None).await;
		let mut buf = vec![0u8; 1500];
		let read = tokio::time::timeout(Duration::from_millis(500), c2.read(&mut buf, None)).await;
		assert!(!matches!(read, Ok(Ok(n)) if &buf[..n] == b"P:b"), "the second session was forwarded");
	}
	let v = wait_for(h, &path, |v| v["stats"]["limited"].as_u64().is_some_and(|n| n >= 1)).await;
	assert_eq!(v["stats"]["targets"][0]["full"], true, "{engine}: {v}");
	c1.close().await.unwrap();
	wait_for(h, &path, |v| v["stats"]["targets"][0]["connections"] == 0).await;
	let c3 = dtls_client(pki, port, "media.test", None).await.unwrap();
	assert_eq!(dtls_roundtrip(&c3, "c").await, "P:c");
}

#[tokio::test]
async fn dtls_client_certificates_can_be_required() {
	let pki = Pki::new("dtls-mtls");
	let cert = pki.server("front", &["media.test"]);
	let alice = pki.client("alice", "alice");
	let stranger = Pki::new("dtls-mtls-other").client("mallory", "mallory");
	let h = harness().await;
	for engine in ENGINES {
		let port = free_udp_port();
		let tls = on(
			engine,
			json!({
				"mode": "terminate",
				"certificates": [{"cert_file": cert.cert_file, "key_file": cert.key_file}],
				"client_auth": {"mode": "required", "ca_file": pki.ca_file},
			}),
		);
		let (status, v) = h.post(dtls_rule(port, udp_backend("M:").await, tls)).await;
		assert_eq!(status, StatusCode::CREATED, "{engine}: {v}");

		assert!(dtls_client(&pki, port, "media.test", None).await.is_err(), "{engine}: no client certificate");
		// a certificate of another CA gets no data through
		if let Ok(c) = dtls_client(&pki, port, "media.test", Some(&stranger)).await {
			let _ = c.write(b"no", None).await;
			let mut buf = vec![0u8; 1500];
			let read = tokio::time::timeout(Duration::from_millis(500), c.read(&mut buf, None)).await;
			assert!(!matches!(read, Ok(Ok(n)) if &buf[..n] == b"M:no"), "{engine}: a client of another CA was forwarded");
		}
		let c = dtls_client(&pki, port, "media.test", Some(&alice)).await.unwrap_or_else(|e| panic!("{engine}: {e}"));
		assert_eq!(dtls_roundtrip(&c, "ok").await, "M:ok");
		let v = wait_for(&h, &format!("/rules/udp/127.0.0.1/{port}"), |v| v["stats"]["tls_failures"].as_u64() >= Some(2)).await;
		assert_eq!(v["connections"], 1, "{engine}: {v}");
	}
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
	for (engine, up) in ENGINES.into_iter().flat_map(|e| UPSTREAM_ENGINES.map(|u| (e, u))) {
		let port = free_udp_port();
		let tls = on(
			engine,
			json!({
				"mode": "terminate",
				"certificates": [{"cert_file": front.cert_file, "key_file": front.key_file}],
				"upstream": dtls_upstream(up, &pki),
			}),
		);
		let (status, v) = h.post(dtls_rule(port, backend, tls)).await;
		assert_eq!(status, StatusCode::CREATED, "{engine}/{up}: {v}");

		let c = dtls_client(&pki, port, "front.test", None).await.unwrap_or_else(|e| panic!("{engine}/{up}: {e}"));
		assert_eq!(dtls_roundtrip(&c, "x").await, "D:x", "{engine}/{up}");
		assert_eq!(dtls_roundtrip(&c, "y").await, "D:y", "{engine}/{up}");
	}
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
		for engine in ENGINES {
			let port = free_udp_port();
			let tls = on(engine, json!({"mode": "terminate", "certificates": [{"cert_file": cert.cert_file, "key_file": cert.key_file, "chain_file": pki.chain_file}]}));
			let (status, v) = h.post(dtls_rule(port, udp_backend("K:").await, tls)).await;
			assert_eq!(status, StatusCode::CREATED, "{tag} {engine}: {v}");
			let c = dtls_client(&pki, port, "media.test", None).await.unwrap_or_else(|e| panic!("{tag} {engine}: {e}"));
			assert_eq!(dtls_roundtrip(&c, tag).await, format!("K:{tag}"));
			c.close().await.unwrap();
		}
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
	for engine in ENGINES {
		let port = free_udp_port();
		let tls = on(engine, json!({"mode": "terminate", "certificates": [{"cert_file": cert.cert_file, "key_file": cert.key_file, "chain_file": pki.chain_file}]}));
		let (status, v) = h.post(dtls_rule(port, udp_backend("S:").await, tls)).await;
		assert_eq!(status, StatusCode::CREATED, "{engine}: {v}");

		let c = dtls_client_offering(&pki, port, vec![SignatureScheme::EcdsaWithP384AndSha384]).await.unwrap_or_else(|e| panic!("{engine}: {e}"));
		assert_eq!(dtls_roundtrip(&c, "a").await, "S:a");
		c.close().await.unwrap();

		let e = dtls_client_offering(&pki, port, vec![SignatureScheme::EcdsaWithP256AndSha256])
			.await
			.err()
			.unwrap_or_else(|| panic!("{engine}: a client without ecdsa_secp384r1_sha384"));
		// webrtc signs anyway and the client refuses it; dtls13 finds no scheme for its key and ends the handshake
		if engine == "webrtc" {
			assert!(e.contains("no SignatureScheme satisfy"), "{e}");
		}

		let other = Pki::with_alg("dtls-p384-other", &rcgen::PKCS_ECDSA_P384_SHA384);
		let e = dtls_client(&other, port, "media.test", None).await.err().unwrap_or_else(|| panic!("{engine}: a client that does not trust the CA"));
		assert!(!e.contains("no SignatureScheme"), "the chain, not the signature: {e}");
	}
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
	for engine in ENGINES {
		let tls = on(engine, json!({"mode": "terminate", "certificates": [{"cert_file": cert.cert_file, "key_file": sec1_file}]}));
		let (status, v) = h.post(dtls_rule(free_udp_port(), udp_backend("").await, tls)).await;
		assert_eq!((status, v["code"].as_str()), (StatusCode::BAD_REQUEST, Some("tls_config")), "{engine}: {v}");
	}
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
	for engine in ENGINES {
		let (status, v) = h.post(dtls_rule(free_udp_port(), udp_backend("").await, on(engine, tls.clone()))).await;
		assert_eq!((status, v["code"].as_str()), (StatusCode::BAD_REQUEST, Some("tls_config")), "{engine}: {v}");
		let e = v["error"].as_str().unwrap();
		assert!(e.contains("cannot use an RSA key") && e.contains("ECDSA P-256, ECDSA P-384 or Ed25519"), "{e}");
	}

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
// is given up after 5 s instead of the handshake timeout. The webrtc engine only (written: dtls13 is the default):
// dtls13 makes no session before the cookie comes back (`dtls13_keeps_nothing_before_the_cookie`)
#[tokio::test]
async fn dtls_sessions_start_with_a_client_hello_and_need_a_second() {
	let pki = Pki::new("dtls-hello");
	let cert = pki.server("front", &["media.test"]);
	let h = harness().await;
	let port = free_udp_port();
	let tls = terminate("webrtc", &cert);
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
	for (engine, up) in ENGINES.into_iter().flat_map(|e| UPSTREAM_ENGINES.map(|u| (e, u))) {
		let port = free_udp_port();
		let tls = on(
			engine,
			json!({
				"mode": "terminate",
				"certificates": [{"cert_file": front.cert_file, "key_file": front.key_file}],
				"upstream": dtls_upstream(up, &pki),
			}),
		);
		let (status, v) = h.post(dtls_rule(port, backend, tls)).await;
		assert_eq!(status, StatusCode::CREATED, "{engine}/{up}: {v}");
		let c = dtls_client(&pki, port, "front.test", None).await.unwrap_or_else(|e| panic!("{engine}/{up}: {e}"));
		assert_eq!(dtls_roundtrip(&c, "x").await, "D:x", "{engine}/{up}");
		// udp_idle is 30 s: only the backend's close ends it this soon
		wait_for(&h, &format!("/rules/udp/127.0.0.1/{port}"), |v| v["connections"] == 0 && v["stats"]["total_connections"] == 1).await;
	}
}

/// A session whose DTLS backend does not answer (its handshake would wait up to 10 s) ends at once
/// with close_notify when the rule stops, on both engines: the webrtc engine waited for the
/// backend's handshake first (and on a handoff, logged `conn.open` and closed right after)
#[tokio::test]
async fn a_dtls_session_waiting_for_its_backend_ends_at_a_stop() {
	let pki = Pki::new("dtls-backend-stop");
	let front = pki.server("front", &["front.test"]);
	// never answers
	let silent = UdpSocket::bind("127.0.0.1:0").await.unwrap();
	let backend = silent.local_addr().unwrap();
	let h = harness().await;
	for (engine, up) in ENGINES.into_iter().flat_map(|e| UPSTREAM_ENGINES.map(|u| (e, u))) {
		let port = free_udp_port();
		let tls = on(
			engine,
			json!({
				"mode": "terminate",
				"certificates": [{"cert_file": front.cert_file, "key_file": front.key_file}],
				"upstream": dtls_upstream(up, &pki),
			}),
		);
		let (status, v) = h.post(dtls_rule(port, backend, tls)).await;
		assert_eq!(status, StatusCode::CREATED, "{engine}/{up}: {v}");
		let c = dtls_client(&pki, port, "front.test", None).await.unwrap_or_else(|e| panic!("{engine}/{up}: {e}"));
		// the session now waits for the backend's handshake
		tokio::time::sleep(Duration::from_millis(300)).await;
		let start = std::time::Instant::now();
		assert_eq!(h.delete(&format!("udp/127.0.0.1/{port}")).await, StatusCode::NO_CONTENT, "{engine}/{up}");
		assert!(start.elapsed() < Duration::from_secs(3), "{engine}/{up}: the delete waited for the backend: {:?}", start.elapsed());
		let mut buf = vec![0u8; 1500];
		let read = tokio::time::timeout(Duration::from_secs(3), c.read(&mut buf, None)).await;
		assert!(matches!(read, Ok(Err(_))), "{engine}/{up}: closed with close_notify: {read:?}");
	}
}

// ---------------------------------------------------------------- dtls13 (#442)

/// The `conn.open` line of the session of `client` (the dtls13 engine adds its version and group).
async fn opened(client: SocketAddr) -> Value {
	let client = client.to_string();
	logs::wait_for("conn.open", |v| v["event"] == "conn.open" && v["client"] == client.as_str()).await
}

/// #442: `tls.dtls_engine` is a switch of udp `terminate` rules, in the rule's view only when set,
/// and `features.dtls_engines` lists the values. Left out it is dtls13 (`features.dtls_engine_default`,
/// v0.5.0); `webrtc` only when written. A PATCH turns a running rule over to the other engine
#[tokio::test]
async fn dtls_engine_is_a_switch_of_udp_terminate_rules() {
	logs::capture();
	let pki = Pki::new("dtls-engine");
	let cert = pki.server("front", &["media.test"]);
	let h = harness().await;
	let (_, caps) = h.get("/capabilities").await;
	assert_eq!(caps["features"]["dtls_engines"], json!(["webrtc", "dtls13"]), "{caps}");
	assert_eq!(caps["features"]["dtls_engine_default"], "dtls13", "{caps}");

	// where it does not apply
	let tcp = {
		let mut r = rule("tcp", free_port(), tcp_backend("").await);
		r["tls"] = terminate("webrtc", &cert);
		r
	};
	let (status, v) = h.post(tcp).await;
	assert_eq!((status, v["code"].as_str()), (StatusCode::BAD_REQUEST, Some("tls_config")), "{v}");
	assert!(v["error"].as_str().unwrap().contains("dtls_engine"), "{v}");
	let sni = dtls_rule(free_udp_port(), udp_backend("").await, json!({"mode": "sni", "dtls_engine": "dtls13"}));
	let (status, v) = h.post(sni).await;
	assert_eq!(status, StatusCode::BAD_REQUEST, "{v}");
	let unknown = dtls_rule(free_udp_port(), udp_backend("").await, on("openssl", terminate("dtls13", &cert)));
	let (status, v) = h.post(unknown).await;
	assert_eq!(status, StatusCode::BAD_REQUEST, "{v}");

	// left out: not in the view, and dtls13 runs (DTLS 1.3)
	let port = free_udp_port();
	let path = format!("udp/127.0.0.1/{port}");
	let backend = udp_backend("E:").await;
	// a PATCH gives the targets again
	let patch = |tls: Value| json!({"remote_addr": "127.0.0.1", "remote_port": backend.port(), "tls": tls});
	let (status, v) = h.post(dtls_rule(port, backend, terminate("dtls13", &cert))).await;
	assert_eq!(status, StatusCode::CREATED, "{v}");
	assert!(v["tls"].get("dtls_engine").is_none(), "{v}");
	let mut c = Dimpl::connect(port, Offer::Dtls13).await.unwrap();
	assert_eq!(c.roundtrip("13").await, "E:13");
	assert_eq!(c.peer_cert.as_deref(), Some(cert.der().as_ref()), "the rule's certificate");
	assert_eq!(opened(c.local()).await["dtls_engine"], "dtls13");

	// turned over to webrtc (written) while running: in the view, DTLS 1.2 only
	let (status, v) = h.patch(&path, patch(terminate("webrtc", &cert))).await;
	assert_eq!(status, StatusCode::OK, "{v}");
	let (_, v) = h.get(&format!("/rules/{path}")).await;
	assert_eq!(v["tls"]["dtls_engine"], "webrtc", "{v}");
	let w = dtls_client(&pki, port, "media.test", None).await.unwrap();
	assert_eq!(dtls_roundtrip(&w, "12").await, "E:12");
	assert!(Dimpl::connect(port, Offer::Dtls13).await.is_err(), "webrtc: a DTLS 1.3-only client does not get through");

	// and back, with `dtls13` written out (the same as leaving it out)
	let mut t = terminate("dtls13", &cert);
	t["dtls_engine"] = json!("dtls13");
	let (status, v) = h.patch(&path, patch(t)).await;
	assert_eq!(status, StatusCode::OK, "{v}");
	assert_eq!(v["tls"]["dtls_engine"], "dtls13", "{v}");
	let mut c = Dimpl::connect(port, Offer::Dtls13).await.unwrap();
	assert_eq!(c.roundtrip("13 again").await, "E:13 again");
}

/// #442: dtls13 speaks DTLS 1.3 and 1.2 and picks 1.3 when a client offers both; the session's
/// `conn.open` says which (and the key exchange group)
#[tokio::test]
async fn dtls13_negotiates_dtls_1_3_and_1_2() {
	logs::capture();
	let pki = Pki::new("dtls13-versions");
	let cert = pki.server("front", &["media.test"]);
	let h = harness().await;
	let port = free_udp_port();
	let (status, v) = h.post(dtls_rule(port, udp_backend("V:").await, terminate("dtls13", &cert))).await;
	assert_eq!(status, StatusCode::CREATED, "{v}");

	for (offer, version) in [(Offer::Dtls13, "1.3"), (Offer::Both, "1.3"), (Offer::Dtls12, "1.2")] {
		let mut c = Dimpl::connect(port, offer).await.unwrap_or_else(|e| panic!("{offer:?}: {e}"));
		assert_eq!(c.version(), version, "{offer:?}");
		assert_eq!(c.roundtrip("v").await, "V:v");
		let line = opened(c.local()).await;
		assert_eq!((line["dtls_engine"].as_str(), line["dtls_version"].as_str()), (Some("dtls13"), Some(version)), "{line}");
		// dimpl has no X25519MLKEM768: the server takes a classical group the client offers
		let group = line["dtls_group"].as_str().unwrap_or_default().to_ascii_lowercase();
		assert!(["x25519", "secp256r1", "secp384r1"].contains(&group.as_str()), "{line}");
	}
	// webrtc-rs: DTLS 1.2
	let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
	let local = sock.local_addr().unwrap();
	sock.connect(("127.0.0.1", port)).await.unwrap();
	let conn: Arc<dyn Conn + Send + Sync> = Arc::new(sock);
	let config = Config { roots_cas: pki.roots(), server_name: "media.test".into(), extended_master_secret: ExtendedMasterSecretType::Require, ..Default::default() };
	let w = tokio::time::timeout(Duration::from_secs(5), DTLSConn::new(conn, config, true, None)).await.unwrap().unwrap();
	assert_eq!(dtls_roundtrip(&w, "w").await, "V:w");
	assert_eq!(opened(local).await["dtls_version"], "1.2");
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

/// #383: with dtls13 a ClientHello without a cookie is answered (a HelloRetryRequest for DTLS 1.3, a
/// HelloVerifyRequest for 1.2) and nothing is kept for it: no session, no place of the rule's caps.
/// A flood of them from many sources (spoofed: none answers) leaves the one place of
/// `limits.max_connections` free for a real client, at once; the webrtc engine's session per hello
/// holds it until it is given up
#[tokio::test]
async fn dtls13_keeps_nothing_before_the_cookie() {
	let pki = Pki::new("dtls13-cookie");
	let cert = pki.server("front", &["media.test"]);
	let h = harness().await;
	let port = free_udp_port();
	let mut body = dtls_rule(port, udp_backend("C:").await, terminate("dtls13", &cert));
	body["limits"] = json!({"max_connections": 1});
	let (status, v) = h.post(body).await;
	assert_eq!(status, StatusCode::CREATED, "{v}");
	let path = format!("/rules/udp/127.0.0.1/{port}");

	let hellos = [(first_client_hello(&pki).await, 3u8), (dimpl_first_hello(Offer::Dtls13).await, 2u8)];
	let mut buf = vec![0u8; 4096];
	for (hello, reply) in &hellos {
		for _ in 0..100 {
			let s = UdpSocket::bind("127.0.0.1:0").await.unwrap();
			s.connect(("127.0.0.1", port)).await.unwrap();
			s.send(hello).await.unwrap();
			let n = tokio::time::timeout(Duration::from_secs(2), s.recv(&mut buf)).await.unwrap().unwrap();
			// a handshake record of epoch 0: a HelloVerifyRequest (3) or the ServerHello of a HelloRetryRequest (2)
			assert!(n > 25 && buf[0] == 22 && buf[3..5] == [0, 0] && buf[13] == *reply, "{:?}", &buf[..n.min(26)]);
			// three times the ClientHello at most (RFC 9147 §5.1)
			assert!(n <= 3 * hello.len(), "{n} for a ClientHello of {}", hello.len());
		}
	}
	let (_, v) = h.get(&path).await;
	assert_eq!((v["connections"].as_u64(), v["stats"]["total_connections"].as_u64()), (Some(0), Some(0)), "{v}");
	assert_eq!((v["stats"]["limited"].as_u64(), v["stats"]["dropped"].as_u64()), (Some(0), Some(0)), "{v}");
	// the place is free: real clients of both versions get through at once, one after the other
	let mut c = Dimpl::connect(port, Offer::Dtls13).await.unwrap();
	assert_eq!(c.roundtrip("a").await, "C:a");
	c.close().await;
	wait_for(&h, &path, |v| v["connections"] == 0).await;
	let w = dtls_client(&pki, port, "media.test", None).await.unwrap();
	assert_eq!(dtls_roundtrip(&w, "b").await, "C:b");
	let (_, v) = h.get(&path).await;
	assert_eq!((v["stats"]["total_connections"].as_u64(), v["stats"]["limited"].as_u64()), (Some(2), Some(0)), "{v}");
	// an application record from an address without a session: dropped, nothing answers
	let stray = UdpSocket::bind("127.0.0.1:0").await.unwrap();
	stray.connect(("127.0.0.1", port)).await.unwrap();
	stray.send(&[23, 0xfe, 0xfd, 0, 1, 0, 0, 0, 0, 0, 1, 0, 2, 9, 9]).await.unwrap();
	assert!(tokio::time::timeout(Duration::from_millis(300), stray.recv(&mut buf)).await.is_err());
	wait_for(&h, &path, |v| v["stats"]["dropped"] == 1).await;
}

/// #442, RFC 9147 §5.11: a ClientHello of a new association from the address of a dtls13 session
/// replaces the session only once it has proved the address (a cookie); a hello without one (which
/// anyone who knows the address could send) leaves the session as it is
#[tokio::test]
async fn dtls13_a_new_association_replaces_the_session_only_with_a_cookie() {
	let pki = Pki::new("dtls13-assoc");
	let cert = pki.server("front", &["media.test"]);
	let h = harness().await;
	let port = free_udp_port();
	let (status, v) = h.post(dtls_rule(port, udp_backend("N:").await, terminate("dtls13", &cert))).await;
	assert_eq!(status, StatusCode::CREATED, "{v}");
	let path = format!("/rules/udp/127.0.0.1/{port}");

	let mut first = Dimpl::connect(port, Offer::Dtls13).await.unwrap();
	assert_eq!(first.roundtrip("1").await, "N:1");
	// another client's first ClientHello, sent from the session's address: a HelloRetryRequest, the session stays
	let hello = dimpl_first_hello(Offer::Dtls13).await;
	first.sock.send(&hello).await.unwrap();
	let mut buf = vec![0u8; 4096];
	let n = tokio::time::timeout(Duration::from_secs(2), first.sock.recv(&mut buf)).await.unwrap().unwrap();
	assert!(n > 25 && buf[13] == 2, "a HelloRetryRequest: {:?}", &buf[..n.min(26)]);
	assert_eq!(first.roundtrip("2").await, "N:2");
	assert_eq!(h.get(&path).await.1["stats"]["total_connections"], 1);

	// a client that restarted on the same socket goes through the cookie and takes the address over
	let mut second = Dimpl::connect_on(first.sock, Offer::Dtls13).await.unwrap();
	assert_eq!(second.roundtrip("3").await, "N:3");
	let v = wait_for(&h, &path, |v| v["stats"]["total_connections"] == 2 && v["connections"] == 1).await;
	assert_eq!(v["stats"]["tls_failures"], 0, "{v}");
}

/// #442: a dtls13 session ends after `udp_idle_secs` without data either way (as the webrtc
/// engine's), and many clients at once each get their own session
#[tokio::test]
async fn dtls13_sessions_end_when_idle_and_many_clients_are_served() {
	logs::capture();
	let pki = Pki::new("dtls13-idle");
	let cert = pki.server("front", &["media.test"]);
	let h = harness().await;
	let port = free_udp_port();
	let mut body = dtls_rule(port, udp_backend("I:").await, terminate("dtls13", &cert));
	body["udp_idle_secs"] = json!(1);
	let (status, v) = h.post(body).await;
	assert_eq!(status, StatusCode::CREATED, "{v}");
	let path = format!("/rules/udp/127.0.0.1/{port}");

	let mut c = Dimpl::connect(port, Offer::Dtls13).await.unwrap();
	assert_eq!(c.roundtrip("x").await, "I:x");
	let local = c.local().to_string();
	let line = logs::wait_for("conn.close", |v| v["event"] == "conn.close" && v["client"] == local.as_str()).await;
	assert_eq!((line["reason"].as_str(), line["dtls_engine"].as_str()), (Some("idle"), Some("dtls13")), "{line}");
	// the client was told: close_notify
	c.pump(Duration::from_secs(2), |c| c.closed).await.unwrap();
	wait_for(&h, &path, |v| v["connections"] == 0).await;

	let clients = (0..40).map(|i| async move {
		let mut c = Dimpl::connect(port, if i % 2 == 0 { Offer::Dtls13 } else { Offer::Dtls12 }).await.unwrap_or_else(|e| panic!("client {i}: {e}"));
		let msg = format!("m{i}");
		assert_eq!(c.roundtrip(&msg).await, format!("I:{msg}"));
		c
	});
	let clients = futures_util::future::join_all(clients).await;
	let v = wait_for(&h, &path, |v| v["connections"] == 40).await;
	assert_eq!(v["stats"]["total_connections"], 41, "{v}");
	drop(clients);
}

/// A one-client UDP relay in front of `target`: datagrams both ways, each passed to `toward_target`
/// / `toward_client` first, which may hold it back (`Some(delay)`) or drop it (`None`).
async fn relay(
	target: SocketAddr,
	toward_target: impl Fn(&[u8]) -> Option<Duration> + Send + Sync + 'static,
	toward_client: impl Fn(&[u8]) -> Option<Duration> + Send + Sync + 'static,
) -> SocketAddr {
	let front = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
	let back = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
	back.connect(target).await.unwrap();
	let addr = front.local_addr().unwrap();
	let client: Arc<std::sync::Mutex<Option<SocketAddr>>> = Arc::default();
	let (f, b, c) = (front.clone(), back.clone(), client.clone());
	tokio::spawn(async move {
		let mut buf = vec![0u8; 65536];
		while let Ok((n, from)) = f.recv_from(&mut buf).await {
			*c.lock().unwrap() = Some(from);
			let Some(delay) = toward_target(&buf[..n]) else { continue };
			let (b, d) = (b.clone(), buf[..n].to_vec());
			tokio::spawn(async move {
				tokio::time::sleep(delay).await;
				let _ = b.send(&d).await;
			});
		}
	});
	tokio::spawn(async move {
		let mut buf = vec![0u8; 65536];
		while let Ok(n) = back.recv(&mut buf).await {
			let Some(to) = *client.lock().unwrap() else { continue };
			let Some(delay) = toward_client(&buf[..n]) else { continue };
			let (f, d) = (front.clone(), buf[..n].to_vec());
			tokio::spawn(async move {
				tokio::time::sleep(delay).await;
				let _ = f.send_to(&d, to).await;
			});
		}
	});
	addr
}

/// #442: what a dtls13 client sends while its session connects to the backend waits in the session,
/// but only as much as the session's queue would hold (`SESSION_QUEUE_BYTES`, 2 MiB): the rest is
/// dropped and counted. Before, it was kept whole, and a client that kept sending while a DTLS
/// backend did not answer (up to 10 s) grew rproxy's memory without a bound (4 clients: about 1 GB).
#[tokio::test]
async fn dtls13_bounds_what_waits_for_the_backend() {
	for up in UPSTREAM_ENGINES {
		bounds_what_waits_for_the_backend(up).await;
	}
}

async fn bounds_what_waits_for_the_backend(up: &str) {
	let pki = Pki::new(&format!("dtls13-early-bound-{up}"));
	let front = pki.server("front", &["front.test"]);
	let back = pki.server("back", &["back.test"]);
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
				while conn.recv(&mut buf).await.is_ok() {}
			});
		}
	});
	// the backend answers rproxy only 4 s after its first datagram
	let first: Arc<std::sync::OnceLock<std::time::Instant>> = Arc::default();
	let slow_backend = relay(backend, |_| Some(Duration::ZERO), move |_| {
		let first = *first.get_or_init(std::time::Instant::now);
		Some((first + Duration::from_secs(4)).saturating_duration_since(std::time::Instant::now()))
	})
	.await;
	let h = harness().await;
	let port = free_udp_port();
	let tls = json!({
		"mode": "terminate",
		"certificates": [{"cert_file": front.cert_file, "key_file": front.key_file}],
		"upstream": dtls_upstream(up, &pki),
	});
	let (status, v) = h.post(dtls_rule(port, slow_backend, tls)).await;
	assert_eq!(status, StatusCode::CREATED, "{v}");
	let mut c = Dimpl::connect(port, Offer::Dtls13).await.unwrap();
	// 3 MiB while the backend connects, paced so that the session's queue never overflows
	let chunk = vec![0x55u8; 1024];
	for i in 0..3 * 1024 {
		c.dtls.send_application_data(&chunk).unwrap();
		c.flush().await.unwrap();
		if i % 64 == 63 {
			tokio::time::sleep(Duration::from_millis(5)).await;
		}
	}
	tokio::time::sleep(Duration::from_secs(5)).await;
	let path = format!("/rules/udp/127.0.0.1/{port}");
	let v = wait_for(&h, &path, |v| v["stats"]["total_connections"] == 1 && v["stats"]["rx_bytes"].as_u64() > Some(0)).await;
	let (rx, dropped) = (v["stats"]["rx_bytes"].as_u64().unwrap(), v["stats"]["dropped"].as_u64().unwrap());
	assert!(rx <= 2 << 20, "{up}: at most the queue's 2 MiB went on: {v}");
	assert!(rx >= 1 << 20, "{up}: what was kept went on: {v}");
	assert!(dropped >= 512, "{up}: the rest was dropped and counted: {v}");
}

/// #442: while a dtls13 session connects to its backend (DTLS towards it can take seconds), it
/// still answers the client: a DTLS 1.2 client whose server's last flight (ChangeCipherSpec and
/// Finished) was lost sends its own again, and the session sends that flight again then
#[tokio::test]
async fn dtls13_answers_the_client_while_the_backend_connects() {
	for up in UPSTREAM_ENGINES {
		answers_the_client_while_the_backend_connects(up).await;
	}
}

async fn answers_the_client_while_the_backend_connects(up: &str) {
	let pki = Pki::new(&format!("dtls13-slow-backend-{up}"));
	let front = pki.server("front", &["front.test"]);
	let back = pki.server("back", &["back.test"]);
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
	// the backend answers rproxy only 6 s after its first datagram: its DTLS handshake takes longer
	// than the client waits for its own (5 s)
	let first: Arc<std::sync::OnceLock<std::time::Instant>> = Arc::default();
	let slow_backend = relay(backend, |_| Some(Duration::ZERO), move |_| {
		let first = *first.get_or_init(std::time::Instant::now);
		Some((first + Duration::from_secs(6)).saturating_duration_since(std::time::Instant::now()))
	})
	.await;
	let h = harness().await;
	let port = free_udp_port();
	let tls = on(
		"dtls13",
		json!({
			"mode": "terminate",
			"certificates": [{"cert_file": front.cert_file, "key_file": front.key_file}],
			"upstream": dtls_upstream(up, &pki),
		}),
	);
	let (status, v) = h.post(dtls_rule(port, slow_backend, tls)).await;
	assert_eq!(status, StatusCode::CREATED, "{v}");
	// the client's side: rproxy's first datagram with a ChangeCipherSpec record (flight 6) is lost
	let lost = Arc::new(std::sync::atomic::AtomicBool::new(false));
	let lossy = relay(SocketAddr::from(([127, 0, 0, 1], port)), |_| Some(Duration::ZERO), move |d| {
		let ccs = d.first() == Some(&20);
		(!ccs || lost.swap(true, std::sync::atomic::Ordering::Relaxed)).then_some(Duration::ZERO)
	})
	.await;
	let c = dtls_client(&pki, lossy.port(), "front.test", None).await.expect("the handshake completes despite the lost flight");
	// sent before the backend is up: it waits in the session and goes on once it is
	c.write(b"x", None).await.unwrap();
	let mut buf = vec![0u8; 1500];
	let n = tokio::time::timeout(Duration::from_secs(15), c.read(&mut buf, None)).await.unwrap().unwrap();
	assert_eq!(&buf[..n], b"D:x");
}

// ---------------------------------------------------------------- dtls13 towards the backend (v0.5.2)

/// A udp rule on a free port terminating DTLS (dtls13, the default) for `back.test` with `back`,
/// forwarding to `target`: rproxy as the DTLS backend of another rule. `client_auth` optional.
async fn dtls_backend_rule(h: &Harness, back: &Issued, target: SocketAddr, client_auth: Option<Value>) -> u16 {
	let port = free_udp_port();
	let mut tls = json!({"mode": "terminate", "certificates": [{"cert_file": back.cert_file, "key_file": back.key_file}]});
	if let Some(auth) = client_auth {
		tls["client_auth"] = auth;
	}
	let (status, v) = h.post(dtls_rule(port, target, tls)).await;
	assert_eq!(status, StatusCode::CREATED, "{v}");
	port
}

/// A udp rule on a free port terminating DTLS with `front` and re-encrypting towards `backend` with
/// `upstream`; the answer to its creation.
async fn front_rule(h: &Harness, front: &Issued, backend: u16, upstream: Value) -> (u16, StatusCode, Value) {
	let port = free_udp_port();
	let tls = json!({"mode": "terminate", "certificates": [{"cert_file": front.cert_file, "key_file": front.key_file}], "upstream": upstream});
	let (status, v) = h.post(dtls_rule(port, SocketAddr::from(([127, 0, 0, 1], backend)), tls)).await;
	(port, status, v)
}

/// A plain UDP echo with `tag` in front, for datagrams of any size.
async fn big_udp_backend(tag: &'static str) -> SocketAddr {
	let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
	let addr = sock.local_addr().unwrap();
	tokio::spawn(async move {
		let mut buf = vec![0u8; 65536];
		while let Ok((n, peer)) = sock.recv_from(&mut buf).await {
			let _ = sock.send_to(&[tag.as_bytes(), &buf[..n]].concat(), peer).await;
		}
	});
	addr
}

/// Whether a dimpl client of `port` gets nothing back for `msg` (the session's backend failed).
async fn no_answer(port: u16, msg: &str) -> bool {
	let Ok(mut c) = Dimpl::connect(port, Offer::Dtls13).await else { return true };
	c.dtls.send_application_data(msg.as_bytes()).unwrap();
	c.pump(Duration::from_secs(2), |c| !c.received.is_empty()).await.is_err()
}

/// v0.5.2: `tls.upstream.dtls_engine` chooses the DTLS implementation towards the backend of a udp
/// `terminate` rule with `upstream.tls`: left out (not shown) webrtc as before
/// (`features.dtls_upstream_engine_default`), `dtls13` written. Not for tcp rules, `routes`, or
/// without `upstream.tls`. Towards rproxy itself (dtls13 terminating): DTLS 1.3 with
/// X25519MLKEM768 (`conn.open`'s `upstream_dtls_*`), X25519 with `key_exchange: classic`, and
/// DTLS 1.2 with webrtc. A PATCH turns a running rule over
#[tokio::test]
async fn upstream_dtls_engine_chooses_the_dtls_towards_the_backend() {
	logs::capture();
	let pki = Pki::new("dtls-up-engine");
	let front = pki.server("front", &["front.test"]);
	let back = pki.server("back", &["back.test"]);
	let h = harness().await;
	let (_, caps) = h.get("/capabilities").await;
	assert_eq!(caps["features"]["dtls_upstream_engines"], json!(["webrtc", "dtls13"]), "{caps}");
	assert_eq!(caps["features"]["dtls_upstream_engine_default"], "webrtc", "{caps}");

	// where it does not apply
	let up = dtls_upstream("dtls13", &pki);
	let mut tcp = rule("tcp", free_port(), tcp_backend("").await);
	tcp["tls"] = json!({"mode": "terminate", "certificates": [{"cert_file": front.cert_file, "key_file": front.key_file}], "upstream": up});
	let (status, v) = h.post(tcp).await;
	assert_eq!((status, v["code"].as_str()), (StatusCode::BAD_REQUEST, Some("tls_config")), "{v}");
	assert!(v["error"].as_str().unwrap().contains("dtls_engine"), "{v}");
	let (_, status, v) = front_rule(&h, &front, 9, json!({"dtls_engine": "dtls13"})).await;
	assert_eq!((status, v["code"].as_str()), (StatusCode::BAD_REQUEST, Some("tls_config")), "without upstream tls: {v}");
	let mut routed = rule("tcp", free_port(), tcp_backend("").await);
	routed["tls"] = json!({"mode": "terminate", "certificates": [{"cert_file": front.cert_file, "key_file": front.key_file}],
		"routes": [{"server_name": "r.test", "remote_addr": "127.0.0.1", "remote_port": 9, "upstream": {"tls": true, "dtls_engine": "dtls13"}}]});
	let (status, v) = h.post(routed).await;
	assert_eq!((status, v["code"].as_str()), (StatusCode::BAD_REQUEST, Some("tls_config")), "{v}");
	let mut unknown = dtls_upstream("dtls13", &pki);
	unknown["dtls_engine"] = json!("openssl");
	let (_, status, v) = front_rule(&h, &front, 9, unknown).await;
	assert_eq!(status, StatusCode::BAD_REQUEST, "{v}");

	// rproxy (dtls13 terminating) as the backend
	let backend = dtls_backend_rule(&h, &back, udp_backend("B:").await, None).await;
	let (port, status, v) = front_rule(&h, &front, backend, dtls_upstream("dtls13", &pki)).await;
	assert_eq!(status, StatusCode::CREATED, "{v}");
	assert_eq!(v["tls"]["upstream"]["dtls_engine"], "dtls13", "{v}");
	let mut c = Dimpl::connect(port, Offer::Dtls13).await.unwrap();
	assert_eq!(c.roundtrip("13").await, "B:13");
	assert_eq!(c.roundtrip("again").await, "B:again");
	let line = opened(c.local()).await;
	assert_eq!((line["upstream_dtls_engine"].as_str(), line["upstream_dtls_version"].as_str()), (Some("dtls13"), Some("1.3")), "{line}");
	assert!(line["upstream_dtls_group"].as_str().unwrap().eq_ignore_ascii_case("X25519MLKEM768"), "{line}");
	c.close().await;

	// classic: no ML-KEM
	let mut classic = dtls_upstream("dtls13", &pki);
	classic["key_exchange"] = json!("classic");
	let (port, status, v) = front_rule(&h, &front, backend, classic).await;
	assert_eq!(status, StatusCode::CREATED, "{v}");
	let mut c = Dimpl::connect(port, Offer::Dtls13).await.unwrap();
	assert_eq!(c.roundtrip("classic").await, "B:classic");
	let line = opened(c.local()).await;
	assert_eq!((line["upstream_dtls_version"].as_str(), line["upstream_dtls_group"].as_str()), (Some("1.3"), Some("x25519")), "{line}");

	// left out: webrtc (DTLS 1.2), not shown; turned over to dtls13 by a PATCH, and back
	let (port, status, v) = front_rule(&h, &front, backend, dtls_upstream("webrtc", &pki)).await;
	assert_eq!(status, StatusCode::CREATED, "{v}");
	assert!(v["tls"]["upstream"].get("dtls_engine").is_none(), "{v}");
	let mut c = Dimpl::connect(port, Offer::Dtls13).await.unwrap();
	assert_eq!(c.roundtrip("w").await, "B:w");
	let line = opened(c.local()).await;
	assert_eq!((line["upstream_dtls_engine"].as_str(), line["upstream_dtls_version"].as_str()), (Some("webrtc"), Some("1.2")), "{line}");
	let path = format!("udp/127.0.0.1/{port}");
	let patch = |up: Value| {
		json!({"remote_addr": "127.0.0.1", "remote_port": backend, "tls": {"mode": "terminate",
			"certificates": [{"cert_file": front.cert_file, "key_file": front.key_file}], "upstream": up}})
	};
	let (status, v) = h.patch(&path, patch(dtls_upstream("dtls13", &pki))).await;
	assert_eq!(status, StatusCode::OK, "{v}");
	let mut c = Dimpl::connect(port, Offer::Dtls13).await.unwrap();
	assert_eq!(c.roundtrip("d").await, "B:d");
	assert_eq!(opened(c.local()).await["upstream_dtls_engine"], "dtls13");
	let mut webrtc = dtls_upstream("dtls13", &pki);
	webrtc["dtls_engine"] = json!("webrtc");
	let (status, v) = h.patch(&path, patch(webrtc)).await;
	assert_eq!(status, StatusCode::OK, "{v}");
	assert_eq!(v["tls"]["upstream"]["dtls_engine"], "webrtc", "written: shown");
	let mut c = Dimpl::connect(port, Offer::Dtls13).await.unwrap();
	assert_eq!(c.roundtrip("w2").await, "B:w2");
	assert_eq!(opened(c.local()).await["upstream_dtls_engine"], "webrtc");

	// a plain backend: the fields are empty
	let (port, status, v) = front_rule(&h, &front, udp_backend("P:").await.port(), json!({})).await;
	assert_eq!(status, StatusCode::CREATED, "{v}");
	let mut c = Dimpl::connect(port, Offer::Dtls13).await.unwrap();
	assert_eq!(c.roundtrip("p").await, "P:p");
	assert_eq!(opened(c.local()).await["upstream_dtls_engine"], "");
}

/// v0.5.2: dtls13 towards the backend checks the backend's chain under `ca_file` for `server_name`
/// (the same verifier as TCP re-encryption): another CA or another name gets no session through;
/// `insecure_skip_verify` takes any chain (the backend still signs with its key)
#[tokio::test]
async fn dtls13_towards_the_backend_checks_its_certificate() {
	let pki = Pki::new("dtls13-up-verify");
	let front = pki.server("front", &["front.test"]);
	let back = pki.server("back", &["back.test"]);
	let other = Pki::new("dtls13-up-verify-other");
	let h = harness().await;
	let backend = dtls_backend_rule(&h, &back, udp_backend("V:").await, None).await;

	let (port, status, v) = front_rule(&h, &front, backend, dtls_upstream("dtls13", &pki)).await;
	assert_eq!(status, StatusCode::CREATED, "{v}");
	let mut c = Dimpl::connect(port, Offer::Dtls13).await.unwrap();
	assert_eq!(c.roundtrip("ok").await, "V:ok");

	let wrong_ca = dtls_upstream("dtls13", &other);
	let mut wrong_name = dtls_upstream("dtls13", &pki);
	wrong_name["server_name"] = json!("elsewhere.test");
	// no server_name: the target's host, 127.0.0.1, which the certificate does not name
	let mut no_name = dtls_upstream("dtls13", &pki);
	no_name.as_object_mut().unwrap().remove("server_name");
	for (case, up) in [("another CA", wrong_ca), ("another name", wrong_name), ("the target's address", no_name)] {
		let (port, status, v) = front_rule(&h, &front, backend, up).await;
		assert_eq!(status, StatusCode::CREATED, "{case}: {v}");
		assert!(no_answer(port, case).await, "{case}: forwarded");
		let (_, v) = h.get(&format!("/rules/udp/127.0.0.1/{port}")).await;
		assert_eq!((v["connections"].as_u64(), v["stats"]["total_connections"].as_u64()), (Some(0), Some(0)), "{case}: {v}");
	}

	let mut skip = dtls_upstream("dtls13", &other);
	skip["insecure_skip_verify"] = json!(true);
	let (port, status, v) = front_rule(&h, &front, backend, skip).await;
	assert_eq!(status, StatusCode::CREATED, "{v}");
	let mut c = Dimpl::connect(port, Offer::Dtls13).await.unwrap();
	assert_eq!(c.roundtrip("skip").await, "V:skip");
}

/// v0.5.2: dtls13 towards the backend presents `cert_file` / `key_file` to a backend that asks
/// (mTLS towards the backend), with P-256, P-384 and Ed25519 keys on both sides; without it a
/// backend that requires one refuses the session
#[tokio::test]
async fn dtls13_towards_the_backend_presents_a_client_certificate() {
	let h = harness().await;
	for (tag, alg) in [
		("p256", &rcgen::PKCS_ECDSA_P256_SHA256),
		("p384", &rcgen::PKCS_ECDSA_P384_SHA384),
		("ed25519", &rcgen::PKCS_ED25519),
	] {
		let pki = Pki::with_alg(&format!("dtls13-up-mtls-{tag}"), alg);
		// the test client (dimpl) takes no Ed25519 server key: the front's key is P-256
		let front_pki = Pki::new(&format!("dtls13-up-mtls-front-{tag}"));
		let front = front_pki.server("front", &["front.test"]);
		let back = pki.server("back", &["back.test"]);
		let me = pki.client("rproxy", "rproxy");
		let auth = json!({"mode": "required", "ca_file": pki.ca_file});
		let backend = dtls_backend_rule(&h, &back, udp_backend("M:").await, Some(auth)).await;

		let mut up = dtls_upstream("dtls13", &pki);
		up["cert_file"] = json!(me.cert_file);
		up["key_file"] = json!(me.key_file);
		let (port, status, v) = front_rule(&h, &front, backend, up).await;
		assert_eq!(status, StatusCode::CREATED, "{tag}: {v}");
		let mut c = Dimpl::connect(port, Offer::Dtls13).await.unwrap_or_else(|e| panic!("{tag}: {e}"));
		assert_eq!(c.roundtrip(tag).await, format!("M:{tag}"));

		let (port, status, v) = front_rule(&h, &front, backend, dtls_upstream("dtls13", &pki)).await;
		assert_eq!(status, StatusCode::CREATED, "{tag}: {v}");
		assert!(no_answer(port, tag).await, "{tag}: forwarded without a client certificate");
	}
}

/// v0.5.2: a datagram larger than the handshake's MTU goes to and comes back from a dtls13 backend
/// whole (one record each way, up to what the protocol allows: 2^14 − 1 bytes in DTLS 1.3 without the
/// backend's record_size_limit; the webrtc engine reads 8 KiB at most); a larger one is dropped alone
#[tokio::test]
async fn dtls13_towards_the_backend_carries_large_datagrams() {
	let pki = Pki::new("dtls13-up-large");
	let front = pki.server("front", &["front.test"]);
	let back = pki.server("back", &["back.test"]);
	let h = harness().await;
	let backend = dtls_backend_rule(&h, &back, big_udp_backend("L:").await, None).await;
	let (port, status, v) = front_rule(&h, &front, backend, dtls_upstream("dtls13", &pki)).await;
	assert_eq!(status, StatusCode::CREATED, "{v}");
	let mut c = Dimpl::connect(port, Offer::Dtls13).await.unwrap();
	// 16,381: the echo (2 bytes more) is the largest record rproxy's dtls13 termination sends back to
	// rproxy's client, which announces no record_size_limit (2^14 − 1)
	for len in [1, 1500, 9000, 12_000, 16_381] {
		let msg: String = std::iter::repeat_n('x', len).collect();
		assert_eq!(c.roundtrip(&msg).await.len(), len + 2, "{len}");
	}
	// one byte more than a DTLS 1.3 record towards a backend without record_size_limit carries: that
	// datagram alone is dropped and counted, the session goes on
	let path = format!("/rules/udp/127.0.0.1/{port}");
	let dropped = h.get(&path).await.1["stats"]["dropped"].as_u64().unwrap();
	c.dtls.send_application_data(&vec![b'y'; 16_384]).unwrap();
	assert!(c.pump(Duration::from_secs(1), |c| !c.received.is_empty()).await.is_err(), "not forwarded");
	wait_for(&h, &path, |v| v["stats"]["dropped"].as_u64() > Some(dropped)).await;
	assert_eq!(c.roundtrip("after").await, "L:after");
}
