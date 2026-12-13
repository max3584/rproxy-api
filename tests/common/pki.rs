//! A throwaway CA with server and client certificates, written to a temp dir.

use std::path::PathBuf;
use std::sync::Arc;

use rcgen::{
	BasicConstraints, Certificate, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair, KeyUsagePurpose,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::RootCertStore;

pub struct Issued {
	pub cert: Certificate,
	pub key: KeyPair,
	pub cert_file: String,
	pub key_file: String,
	/// Intermediate CA certificates between this certificate and the root (3-tier PKI).
	pub intermediates: Vec<CertificateDer<'static>>,
}

impl Issued {
	pub fn der(&self) -> CertificateDer<'static> {
		self.cert.der().clone()
	}

	pub fn key_der(&self) -> PrivateKeyDer<'static> {
		PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(self.key.serialize_der()))
	}

	/// The certificate followed by its intermediates.
	pub fn full_chain(&self) -> Vec<CertificateDer<'static>> {
		[vec![self.der()], self.intermediates.clone()].concat()
	}

	/// The same certificate and key for a dtls13 client or server (`common::dtls`).
	pub fn dtls(&self) -> std::sync::Arc<dtls13::cert::CertifiedKey> {
		let provider = rproxy_api::tls::dtls13::provider();
		let key = self.key.serialize_der();
		std::sync::Arc::new(dtls13::cert::CertifiedKey::from_der(self.full_chain(), dtls13::crypto::PrivateKeyDer::Pkcs8(&key), &*provider).unwrap())
	}
}

pub struct Pki {
	pub dir: PathBuf,
	ca: Certificate,
	ca_key: KeyPair,
	/// The root only.
	pub ca_file: String,
	/// With `tiers`: intermediate CAs from the root downwards; the last one issues leaves.
	intermediates: Vec<(Certificate, KeyPair)>,
	/// The intermediates as a server would send them: nearest to the leaf first.
	pub chain_file: Option<String>,
	/// The key type of the CA, the intermediates and the certificates issued (P-256 unless `with_alg`).
	alg: &'static rcgen::SignatureAlgorithm,
}

impl Pki {
	pub fn new(tag: &str) -> Pki {
		Pki::with_alg(tag, &rcgen::PKCS_ECDSA_P256_SHA256)
	}

	/// A PKI whose keys (CA and certificates) are all of `alg`, e.g. `PKCS_ECDSA_P384_SHA384`.
	pub fn with_alg(tag: &str, alg: &'static rcgen::SignatureAlgorithm) -> Pki {
		rproxy_api::net::files::private_umask();
		let dir = std::env::temp_dir().join(format!("rproxy-pki-{tag}-{}", std::process::id()));
		std::fs::create_dir_all(&dir).unwrap();
		let ca_key = KeyPair::generate_for(alg).unwrap();
		let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
		params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
		params.distinguished_name.push(DnType::CommonName, "rproxy test CA");
		params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::DigitalSignature];
		let ca = params.self_signed(&ca_key).unwrap();
		let ca_file = dir.join("ca.pem").to_string_lossy().into_owned();
		std::fs::write(&ca_file, ca.pem()).unwrap();
		Pki { dir, ca, ca_key, ca_file, intermediates: vec![], chain_file: None, alg }
	}

	/// Root → intermediate → leaf; `ca_file` holds only the root.
	pub fn three_tier(tag: &str) -> Pki {
		Pki::tiers(tag, 1)
	}

	/// Root → `n` intermediates → leaf (`n = 2` is a 4-tier PKI).
	pub fn tiers(tag: &str, n: usize) -> Pki {
		Pki::tiers_with_alg(tag, n, &rcgen::PKCS_ECDSA_P256_SHA256)
	}

	/// Root → `n` intermediates → leaf, every key of `alg`.
	pub fn tiers_with_alg(tag: &str, n: usize, alg: &'static rcgen::SignatureAlgorithm) -> Pki {
		let mut pki = Pki::with_alg(tag, alg);
		for level in 0..n {
			let key = KeyPair::generate_for(pki.alg).unwrap();
			let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
			params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
			params.distinguished_name.push(DnType::CommonName, format!("rproxy test intermediate CA {}", level + 1));
			params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::DigitalSignature];
			let cert = match pki.intermediates.last() {
				Some((parent, parent_key)) => params.signed_by(&key, &Issuer::from_ca_cert_der(parent.der(), parent_key).unwrap()).unwrap(),
				None => params.signed_by(&key, &Issuer::from_ca_cert_der(pki.ca.der(), &pki.ca_key).unwrap()).unwrap(),
			};
			pki.intermediates.push((cert, key));
		}
		if n > 0 {
			let file = pki.dir.join("chain.pem").to_string_lossy().into_owned();
			let pem: String = pki.intermediates.iter().rev().map(|(c, _)| c.pem()).collect();
			std::fs::write(&file, pem).unwrap();
			pki.chain_file = Some(file);
		}
		pki
	}

	/// Writes `pem` to a file in the PKI directory and returns its path.
	pub fn write(&self, name: &str, pem: &str) -> String {
		let file = self.dir.join(name).to_string_lossy().into_owned();
		std::fs::write(&file, pem).unwrap();
		file
	}

	/// Root and intermediate in one file (a CA bundle).
	pub fn bundle_file(&self) -> String {
		let file = self.dir.join("bundle.pem").to_string_lossy().into_owned();
		let mut pem = self.ca.pem();
		for (cert, _) in &self.intermediates {
			pem.push_str(&cert.pem());
		}
		std::fs::write(&file, pem).unwrap();
		file
	}

	fn issue(&self, name: &str, cn: &str, sans: &[&str], client: bool) -> Issued {
		self.issue_until(name, cn, sans, client, None, &[])
	}

	/// `not_after`: Unix seconds the certificate is valid until (it starts a year earlier).
	fn issue_until(&self, name: &str, cn: &str, sans: &[&str], client: bool, not_after: Option<i64>, uris: &[&str]) -> Issued {
		let key = KeyPair::generate_for(self.alg).unwrap();
		let mut params = CertificateParams::new(sans.iter().map(|s| s.to_string()).collect::<Vec<_>>()).unwrap();
		for u in uris {
			params.subject_alt_names.push(rcgen::SanType::URI((*u).try_into().unwrap()));
		}
		if let Some(t) = not_after {
			params.not_after = time::OffsetDateTime::from_unix_timestamp(t).unwrap();
			params.not_before = time::OffsetDateTime::from_unix_timestamp(t - 365 * 86_400).unwrap();
		}
		params.distinguished_name.push(DnType::CommonName, cn);
		params.extended_key_usages =
			vec![if client { ExtendedKeyUsagePurpose::ClientAuth } else { ExtendedKeyUsagePurpose::ServerAuth }];
		let (issuer, issuer_key) = match self.intermediates.last() {
			Some((c, k)) => (c, k),
			None => (&self.ca, &self.ca_key),
		};
		let cert = params.signed_by(&key, &Issuer::from_ca_cert_der(issuer.der(), issuer_key).unwrap()).unwrap();
		let cert_file = self.dir.join(format!("{name}.pem")).to_string_lossy().into_owned();
		let key_file = self.dir.join(format!("{name}.key")).to_string_lossy().into_owned();
		std::fs::write(&cert_file, cert.pem()).unwrap();
		std::fs::write(&key_file, key.serialize_pem()).unwrap();
		let intermediates = self.intermediates.iter().rev().map(|(c, _)| c.der().clone()).collect();
		Issued { cert, key, cert_file, key_file, intermediates }
	}

	pub fn server(&self, name: &str, sans: &[&str]) -> Issued {
		self.issue(name, sans.first().copied().unwrap_or(name), sans, false)
	}

	/// A server certificate valid until `not_after` (Unix seconds; in the past for an expired one).
	pub fn server_until(&self, name: &str, sans: &[&str], not_after: i64) -> Issued {
		self.issue_until(name, sans.first().copied().unwrap_or(name), sans, false, Some(not_after), &[])
	}

	/// A server certificate with URIs (e.g. SPIFFE IDs) in its subjectAltName besides `sans`.
	pub fn server_with_uris(&self, name: &str, sans: &[&str], uris: &[&str]) -> Issued {
		self.issue_until(name, sans.first().copied().unwrap_or(name), sans, false, None, uris)
	}

	/// A self-signed CA certificate valid until `not_after`, written to `name`.pem.
	pub fn ca_until(&self, name: &str, not_after: i64) -> String {
		let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
		let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
		params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
		params.distinguished_name.push(DnType::CommonName, name);
		params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::DigitalSignature];
		params.not_after = time::OffsetDateTime::from_unix_timestamp(not_after).unwrap();
		params.not_before = time::OffsetDateTime::from_unix_timestamp(not_after - 365 * 86_400).unwrap();
		self.write(&format!("{name}.pem"), &params.self_signed(&key).unwrap().pem())
	}

	pub fn client(&self, name: &str, cn: &str) -> Issued {
		self.issue(name, cn, &[], true)
	}

	/// A client certificate with DNS names (subjectAltName).
	pub fn client_with_names(&self, name: &str, cn: &str, sans: &[&str]) -> Issued {
		self.issue(name, cn, sans, true)
	}

	/// The root as DER (dtls13's verifier takes certificates).
	pub fn ca_certs(&self) -> Vec<CertificateDer<'static>> {
		vec![self.ca.der().clone()]
	}

	pub fn roots(&self) -> RootCertStore {
		let mut roots = RootCertStore::empty();
		roots.add(self.ca.der().clone()).unwrap();
		roots
	}

	/// A client presenting only its own certificate, without intermediates.
	pub fn connector_leaf_only(&self, client: &Issued) -> tokio_rustls::TlsConnector {
		let config = rustls::ClientConfig::builder_with_provider(Arc::new(rproxy_api::tls::crypto_provider()))
			.with_safe_default_protocol_versions()
			.unwrap()
			.with_root_certificates(self.roots())
			.with_client_auth_cert(vec![client.der()], client.key_der())
			.unwrap();
		tokio_rustls::TlsConnector::from(Arc::new(config))
	}

	/// A TLS client that trusts this CA, optionally presenting `client`.
	pub fn connector(&self, client: Option<&Issued>) -> tokio_rustls::TlsConnector {
		self.connector_alpn(client, &[])
	}

	/// Like `connector`, offering the given ALPN protocols.
	pub fn connector_alpn(&self, client: Option<&Issued>, alpn: &[&str]) -> tokio_rustls::TlsConnector {
		let builder = rustls::ClientConfig::builder_with_provider(Arc::new(rproxy_api::tls::crypto_provider()))
			.with_safe_default_protocol_versions()
			.unwrap()
			.with_root_certificates(self.roots());
		let mut config = match client {
			Some(c) => builder.with_client_auth_cert(c.full_chain(), c.key_der()).unwrap(),
			None => builder.with_no_client_auth(),
		};
		config.alpn_protocols = alpn.iter().map(|p| p.as_bytes().to_vec()).collect();
		tokio_rustls::TlsConnector::from(Arc::new(config))
	}

	/// A TLS server with `issued` as its certificate.
	pub fn acceptor(&self, issued: &Issued) -> tokio_rustls::TlsAcceptor {
		let config = rustls::ServerConfig::builder_with_provider(Arc::new(rproxy_api::tls::crypto_provider()))
			.with_safe_default_protocol_versions()
			.unwrap()
			.with_no_client_auth()
			.with_single_cert(issued.full_chain(), issued.key_der())
			.unwrap();
		tokio_rustls::TlsAcceptor::from(Arc::new(config))
	}
}

impl Drop for Pki {
	fn drop(&mut self) {
		let _ = std::fs::remove_dir_all(&self.dir);
	}
}
