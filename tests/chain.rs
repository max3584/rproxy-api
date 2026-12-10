//! Multi-tier PKIs (root → intermediates → leaf): server certificates with
//! `chain_file`, and client certificates for mTLS over TLS and DTLS.

mod common;

use std::sync::Arc;
use std::time::Duration;

use reqwest::StatusCode;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::CertificateDer;
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio_rustls::TlsConnector;
use dtls::config::{Config, ExtendedMasterSecretType};
use dtls::conn::DTLSConn;
use webrtc_util::conn::Conn;

use common::pki::{Issued, Pki};
use common::*;

async fn roundtrip_with(connector: &TlsConnector, port: u16, name: &str) -> std::io::Result<String> {
	let tcp = TcpStream::connect(("127.0.0.1", port)).await?;
	let mut s = connector.connect(name.to_string().try_into().unwrap(), tcp).await?;
	s.write_all(b"x").await?;
	let mut buf = [0u8; 64];
	let n = tokio::time::timeout(Duration::from_secs(3), s.read(&mut buf)).await??;
	if n == 0 {
		return Err(std::io::Error::other("closed"));
	}
	Ok(String::from_utf8_lossy(&buf[..n]).into_owned())
}

fn cert(cert_file: &str, chain_file: Option<&str>, key_file: &str) -> Value {
	json!({"cert_file": cert_file, "chain_file": chain_file, "key_file": key_file})
}

async fn terminate_rule(h: &Harness, tls: Value) -> (StatusCode, Value, u16) {
	let port = free_port();
	let mut body = rule("tcp", port, tcp_backend("OK:").await);
	body["tls"] = tls;
	let (status, v) = h.post(body).await;
	(status, v, port)
}

#[tokio::test]
async fn server_certificates_need_their_intermediates() {
	for tiers in [1, 2] {
		let pki = Pki::tiers(&format!("srv{tiers}"), tiers);
		let leaf = pki.server("front", &["svc.test"]);
		let h = harness().await;
		let client = pki.connector(None); // trusts only the root

		// without the chain the client cannot build a path to its root
		let (status, _, port) =
			terminate_rule(&h, json!({"mode": "terminate", "certificates": [cert(&leaf.cert_file, None, &leaf.key_file)]})).await;
		assert_eq!(status, StatusCode::CREATED);
		assert!(roundtrip_with(&client, port, "svc.test").await.is_err(), "{tiers} intermediates, no chain_file");

		// with chain_file it verifies
		let (status, v, port) = terminate_rule(
			&h,
			json!({"mode": "terminate", "certificates": [cert(&leaf.cert_file, pki.chain_file.as_deref(), &leaf.key_file)]}),
		)
		.await;
		assert_eq!(status, StatusCode::CREATED, "{v}");
		assert_eq!(roundtrip_with(&client, port, "svc.test").await.unwrap(), "OK:x", "{tiers} intermediates");
		assert_eq!(v["tls"]["certificates"][0]["chain_file"], json!(pki.chain_file));
	}
}

#[tokio::test]
async fn a_full_chain_in_cert_file_still_works() {
	let pki = Pki::tiers("fullchain", 2);
	let leaf = pki.server("front", &["svc.test"]);
	let pem = std::fs::read_to_string(&leaf.cert_file).unwrap() + &std::fs::read_to_string(pki.chain_file.as_ref().unwrap()).unwrap();
	let fullchain = pki.write("fullchain.pem", &pem);
	let h = harness().await;
	let (status, v, port) = terminate_rule(&h, json!({"mode": "terminate", "certificates": [cert(&fullchain, None, &leaf.key_file)]})).await;
	assert_eq!(status, StatusCode::CREATED, "{v}");
	assert_eq!(roundtrip_with(&pki.connector(None), port, "svc.test").await.unwrap(), "OK:x");
}

/// The chain a rule presents in the handshake (the client trusts only the root).
async fn presented(pki: &Pki, port: u16, name: &str) -> Vec<CertificateDer<'static>> {
	let tcp = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
	let s = pki.connector(None).connect(name.to_string().try_into().unwrap(), tcp).await.expect("the chain verifies");
	s.get_ref().1.peer_certificates().unwrap().to_vec()
}

fn pem_of(certs: &[&CertificateDer<'_>]) -> String {
	certs.iter().copied().map(pem_block).collect()
}

fn pem_block(c: &CertificateDer<'_>) -> String {
	use base64::Engine;
	let b64 = base64::engine::general_purpose::STANDARD.encode(c.as_ref());
	let lines: Vec<&str> = b64.as_bytes().chunks(64).map(|l| std::str::from_utf8(l).unwrap()).collect();
	format!("-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n", lines.join("\n"))
}

fn root_der(pki: &Pki) -> CertificateDer<'static> {
	let pem = std::fs::read(&pki.ca_file).unwrap();
	CertificateDer::pem_slice_iter(&pem).next().unwrap().unwrap()
}

#[tokio::test]
async fn certificates_in_any_order_are_served_leaf_first() {
	let pki = Pki::tiers("anyorder", 2);
	let leaf = pki.server("front", &["svc.test"]);
	let (l, i2, i1) = (leaf.der(), leaf.intermediates[0].clone(), leaf.intermediates[1].clone());
	let root = root_der(&pki);
	// another CA's root (not the PKI's DN, which would make it a version of the root that goes along)
	let stranger = strangers(1).remove(0);
	let h = harness().await;
	let want = vec![l.clone(), i2.clone(), i1.clone()];
	let with_root = vec![l.clone(), i2.clone(), i1.clone(), root.clone()];
	// (name, cert_file, chain_file, presented chain)
	let cases: Vec<(&str, String, Option<String>, &Vec<CertificateDer<'static>>)> = vec![
		("chain_file root side first", pem_of(&[&l]), Some(pem_of(&[&i1, &i2])), &want),
		("intermediates before the leaf", pem_of(&[&i1, &i2, &l]), None, &want),
		("leaf in the middle", pem_of(&[&i2, &l, &i1]), None, &want),
		("chain_file holding the leaf", pem_of(&[&l]), Some(pem_of(&[&i1, &l, &i2])), &want),
		("leaf only in chain_file", pem_of(&[&i2, &i1]), Some(pem_of(&[&l])), &want),
		("duplicates", pem_of(&[&i2, &l, &i2]), Some(pem_of(&[&i1, &l, &i1])), &want),
		("an unrelated certificate", pem_of(&[&l]), Some(pem_of(&[&stranger, &i1, &i2])), &want),
		("the root, shuffled", pem_of(&[&root, &i1, &l, &i2]), None, &with_root),
	];
	for (i, (what, cert_pem, chain_pem, expect)) in cases.into_iter().enumerate() {
		let cert_file = pki.write(&format!("any{i}.pem"), &cert_pem);
		let chain_file = chain_pem.map(|c| pki.write(&format!("any{i}-chain.pem"), &c));
		let (status, v, port) =
			terminate_rule(&h, json!({"mode": "terminate", "certificates": [cert(&cert_file, chain_file.as_deref(), &leaf.key_file)]}))
				.await;
		assert_eq!(status, StatusCode::CREATED, "{what}: {v}");
		assert_eq!(&presented(&pki, port, "svc.test").await, expect, "{what}");
		assert_eq!(roundtrip_with(&pki.connector(None), port, "svc.test").await.unwrap(), "OK:x", "{what}");
	}
}

#[tokio::test]
async fn ordered_chains_are_served_as_written() {
	let pki = Pki::tiers("ordered", 2);
	let leaf = pki.server("front", &["svc.test"]);
	let (l, i2, i1) = (leaf.der(), leaf.intermediates[0].clone(), leaf.intermediates[1].clone());
	let root = root_der(&pki);
	let h = harness().await;
	for (i, certs) in [vec![&l, &i2, &i1], vec![&l, &i2, &i1, &root]].into_iter().enumerate() {
		let file = pki.write(&format!("ordered{i}.pem"), &pem_of(&certs));
		let (status, v, port) = terminate_rule(&h, json!({"mode": "terminate", "certificates": [cert(&file, None, &leaf.key_file)]})).await;
		assert_eq!(status, StatusCode::CREATED, "{v}");
		let want: Vec<CertificateDer<'static>> = certs.into_iter().cloned().collect();
		assert_eq!(presented(&pki, port, "svc.test").await, want);
	}
	// leaf + chain_file as the PKI writes them
	let (status, _, port) = terminate_rule(
		&h,
		json!({"mode": "terminate", "certificates": [cert(&leaf.cert_file, pki.chain_file.as_deref(), &leaf.key_file)]}),
	)
	.await;
	assert_eq!(status, StatusCode::CREATED);
	assert_eq!(presented(&pki, port, "svc.test").await, vec![l, i2, i1]);
}

#[tokio::test]
async fn a_key_that_belongs_to_no_certificate_is_rejected() {
	let pki = Pki::tiers("order", 2);
	let leaf = pki.server("front", &["svc.test"]);
	let other = pki.server("other", &["other.test"]);
	let h = harness().await;
	// in order or not, a key that belongs to another certificate
	let shuffled = pki.write(
		"wrongkey.pem",
		&(std::fs::read_to_string(pki.chain_file.as_ref().unwrap()).unwrap() + &std::fs::read_to_string(&leaf.cert_file).unwrap()),
	);
	for (cert_file, chain_file) in [(leaf.cert_file.as_str(), pki.chain_file.as_deref()), (shuffled.as_str(), None)] {
		let (status, v, _) =
			terminate_rule(&h, json!({"mode": "terminate", "certificates": [cert(cert_file, chain_file, &other.key_file)]})).await;
		assert_eq!((status, v["code"].as_str()), (StatusCode::BAD_REQUEST, Some("tls_config")), "{v}");
		assert!(v["error"].as_str().unwrap().contains("does not belong to"), "{v}");
	}
}

/// `n` distinct self-signed CA certificates.
fn strangers(n: usize) -> Vec<CertificateDer<'static>> {
	(0..n)
		.map(|i| {
			let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
			let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
			params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
			params.distinguished_name.push(rcgen::DnType::CommonName, format!("stranger {i}"));
			params.self_signed(&key).unwrap().der().clone()
		})
		.collect()
}

#[tokio::test]
async fn a_wrong_ca_or_too_many_certificates_are_refused() {
	let pki = Pki::tiers("wrongca", 2);
	let leaf = pki.server("front", &["svc.test"]);
	let (l, i2, i1) = (leaf.der(), leaf.intermediates[0].clone(), leaf.intermediates[1].clone());
	let others = strangers(64);
	let h = harness().await;
	// chain_file of another CA: the leaf's issuer is missing
	let wrong = pki.write("wrong-ca.pem", &pem_of(&[&others[0], &others[1]]));
	let (status, v, _) = terminate_rule(&h, json!({"mode": "terminate", "certificates": [cert(&leaf.cert_file, Some(&wrong), &leaf.key_file)]})).await;
	assert_eq!((status, v["code"].as_str()), (StatusCode::BAD_REQUEST, Some("tls_config")), "{v}");
	assert!(v["error"].as_str().unwrap().contains("does not hold the issuer of the certificate"), "{v}");
	// the leaf alone is still fine
	let (status, v, _) = terminate_rule(&h, json!({"mode": "terminate", "certificates": [cert(&leaf.cert_file, None, &leaf.key_file)]})).await;
	assert_eq!(status, StatusCode::CREATED, "{v}");
	// 65 distinct certificates: too many; 64 (with duplicates) are fine
	let mut many: Vec<&CertificateDer<'_>> = vec![&l, &i2, &i1];
	many.extend(others[..61].iter());
	let file = pki.write("many.pem", &pem_of(&many));
	let (status, v, _) = terminate_rule(&h, json!({"mode": "terminate", "certificates": [cert(&file, None, &leaf.key_file)]})).await;
	assert_eq!(status, StatusCode::CREATED, "64: {v}");
	many.extend([&others[0], &l, &others[63]]);
	let file = pki.write("too-many.pem", &pem_of(&many));
	let (status, v, _) = terminate_rule(&h, json!({"mode": "terminate", "certificates": [cert(&file, None, &leaf.key_file)]})).await;
	assert_eq!((status, v["code"].as_str()), (StatusCode::BAD_REQUEST, Some("tls_config")), "{v}");
	assert!(v["error"].as_str().unwrap().contains("at most 64"), "{v}");
}

#[tokio::test]
async fn dtls_serves_a_shuffled_chain() {
	let pki = Pki::tiers("dtls-any", 2);
	let server = pki.server("front", &["media.test"]);
	let (l, i2, i1) = (server.der(), server.intermediates[0].clone(), server.intermediates[1].clone());
	let file = pki.write("dtls-any.pem", &pem_of(&[&i1, &l, &i2]));
	let h = harness().await;
	// both DTLS engines (#442)
	for engine in ["webrtc", "dtls13"] {
		let port = free_udp_port();
		let mut body = rule("udp", port, udp_backend("E:").await);
		body["tls"] = json!({"mode": "terminate", "dtls_engine": engine, "certificates": [cert(&file, None, &server.key_file)]});
		assert_eq!(h.post(body).await.0, StatusCode::CREATED);
		// the client trusts only the root: it verifies only with leaf → intermediate 2 → intermediate 1
		let c = dtls_client(&pki, port, None).await.unwrap_or_else(|e| panic!("{engine}: {e}"));
		assert!(dtls_echo(&c).await, "{engine}");
	}
}

async fn mtls_rule(h: &Harness, pki: &Pki, server: &Issued, chain_file: Option<&str>) -> u16 {
	let mut auth = json!({"mode": "required", "ca_file": pki.ca_file});
	if let Some(chain) = chain_file {
		auth["chain_file"] = json!(chain);
	}
	let (status, v, port) = terminate_rule(
		h,
		json!({"mode": "terminate", "certificates": [cert(&server.cert_file, pki.chain_file.as_deref(), &server.key_file)], "client_auth": auth}),
	)
	.await;
	assert_eq!(status, StatusCode::CREATED, "{v}");
	port
}

#[tokio::test]
async fn mtls_with_multi_tier_client_certificates() {
	for tiers in [1, 2] {
		let pki = Pki::tiers(&format!("mtls{tiers}"), tiers);
		let server = pki.server("front", &["api.test"]);
		let alice = pki.client("alice", "alice");
		let h = harness().await;

		// ca_file holds only the root: a client sending its intermediates verifies
		let port = mtls_rule(&h, &pki, &server, None).await;
		assert_eq!(roundtrip_with(&pki.connector(Some(&alice)), port, "api.test").await.unwrap(), "OK:x");
		// a client sending only its own certificate cannot be chained to the root
		assert!(roundtrip_with(&pki.connector_leaf_only(&alice), port, "api.test").await.is_err());

		// client_auth.chain_file lets rproxy fill in the intermediates
		let port = mtls_rule(&h, &pki, &server, pki.chain_file.as_deref()).await;
		assert_eq!(roundtrip_with(&pki.connector_leaf_only(&alice), port, "api.test").await.unwrap(), "OK:x", "{tiers} intermediates");
		assert_eq!(roundtrip_with(&pki.connector(Some(&alice)), port, "api.test").await.unwrap(), "OK:x");

		// a certificate from an unrelated PKI still fails, even with the same shape
		let stranger_pki = Pki::tiers(&format!("stranger{tiers}"), tiers);
		let mallory = stranger_pki.client("mallory", "mallory");
		let with_roots = {
			let config = rustls::ClientConfig::builder_with_provider(Arc::new(rproxy_api::tls::crypto_provider()))
				.with_safe_default_protocol_versions()
				.unwrap()
				.with_root_certificates(pki.roots())
				.with_client_auth_cert(mallory.full_chain(), mallory.key_der())
				.unwrap();
			TlsConnector::from(Arc::new(config))
		};
		assert!(roundtrip_with(&with_roots, port, "api.test").await.is_err());
	}
}

async fn dtls_client(pki: &Pki, port: u16, cert: Option<dtls::crypto::Certificate>) -> Result<DTLSConn, String> {
	let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
	sock.connect(("127.0.0.1", port)).await.unwrap();
	let conn: Arc<dyn Conn + Send + Sync> = Arc::new(sock);
	let config = Config {
		roots_cas: pki.roots(),
		server_name: "media.test".into(),
		certificates: cert.into_iter().collect(),
		extended_master_secret: ExtendedMasterSecretType::Require,
		..Default::default()
	};
	tokio::time::timeout(Duration::from_secs(5), DTLSConn::new(conn, config, true, None))
		.await
		.map_err(|_| "timeout".to_string())?
		.map_err(|e| e.to_string())
}

/// Sends a datagram and reports whether the echo came back (the session is
/// dropped right after the handshake when the chain does not verify).
async fn dtls_echo(c: &DTLSConn) -> bool {
	if c.write(b"ping", None).await.is_err() {
		return false;
	}
	let mut buf = vec![0u8; 64];
	matches!(tokio::time::timeout(Duration::from_millis(800), c.read(&mut buf, None)).await, Ok(Ok(n)) if &buf[..n] == b"E:ping")
}

#[tokio::test]
async fn dtls_mtls_with_multi_tier_client_certificates() {
	let pki = Pki::tiers("dtls-chain", 2);
	let server = pki.server("front", &["media.test"]);
	let alice = pki.client("alice", "alice");
	let h = harness().await;
	// both DTLS engines (#442)
	for engine in ["webrtc", "dtls13"] {
		dtls_mtls_chains(&h, &pki, &server, &alice, engine).await;
	}
}

async fn dtls_mtls_chains(h: &Harness, pki: &Pki, server: &Issued, alice: &Issued, engine: &str) {
	let rule_with = |chain: Option<String>| {
		let mut auth = json!({"mode": "required", "ca_file": pki.ca_file});
		if let Some(c) = chain {
			auth["chain_file"] = json!(c);
		}
		json!({"mode": "terminate", "dtls_engine": engine, "certificates": [cert(&server.cert_file, pki.chain_file.as_deref(), &server.key_file)], "client_auth": auth})
	};
	let backend = udp_backend("E:").await;

	let port = free_udp_port();
	let mut body = rule("udp", port, backend);
	body["tls"] = rule_with(None);
	assert_eq!(h.post(body).await.0, StatusCode::CREATED);
	// the server's own chain lets the client verify it; the client's full chain verifies against the root
	let c = dtls_client(pki, port, Some(alice.dtls())).await.unwrap_or_else(|e| panic!("{engine}: {e}"));
	assert!(dtls_echo(&c).await, "{engine}: full client chain");
	// leaf only: the handshake completes, but rproxy drops the session before forwarding anything
	let leaf_only = dtls::crypto::Certificate {
		certificate: vec![alice.der()],
		private_key: rproxy_api::tls::config::dtls_private_key(&alice.key.serialize_der()).unwrap(),
	};
	if let Ok(c) = dtls_client(pki, port, Some(leaf_only.clone())).await {
		assert!(!dtls_echo(&c).await, "{engine}: leaf only must not be forwarded");
	}

	let port = free_udp_port();
	let mut body = rule("udp", port, backend);
	body["tls"] = rule_with(pki.chain_file.clone());
	assert_eq!(h.post(body).await.0, StatusCode::CREATED);
	let c = dtls_client(pki, port, Some(leaf_only)).await.unwrap_or_else(|e| panic!("{engine}: {e}"));
	assert!(dtls_echo(&c).await, "{engine}: chain_file fills in the intermediates");
	// no certificate: refused in the handshake, or at least never forwarded
	if let Ok(c) = dtls_client(pki, port, None).await {
		assert!(!dtls_echo(&c).await, "{engine}: a client without a certificate must not be forwarded");
	}
}
