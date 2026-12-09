//! TLS and SNI: settings and certificates, the certificate store, SNI sniffing, DTLS.

pub mod certstore;
pub mod chain;
pub mod config;
pub mod dtls;
pub mod named;
pub mod sni;
pub mod udp_sni;

/// The key exchange groups, most preferred first (#439): the post-quantum hybrid
/// X25519MLKEM768 (TLS 1.3 only; QUIC is always TLS 1.3), then the classical
/// groups in the order rproxy offered up to v0.4.23 (X25519, P-256, P-384).
/// Written out rather than taken from rustls, whose default order moves between
/// patch releases (0.23.48 put P-384 first).
///
/// As a server, rustls takes the first group in the client's list that is also
/// here, so this order matters only where rproxy is the client (TLS to the
/// targets, ACME, OIDC and the other HTTP calls). A client without ML-KEM gets
/// X25519 / P-256 / P-384 as before. As a client, rustls sends an X25519 key
/// share along with the X25519MLKEM768 one, so a server without ML-KEM still
/// answers without a HelloRetryRequest.
pub static KX_GROUPS: &[&dyn rustls::crypto::SupportedKxGroup] = &[
	rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768,
	rustls::crypto::aws_lc_rs::kx_group::X25519,
	rustls::crypto::aws_lc_rs::kx_group::SECP256R1,
	rustls::crypto::aws_lc_rs::kx_group::SECP384R1,
];

/// The rustls crypto provider (aws-lc-rs, #439): every TLS connection (TCP,
/// HTTP/2, HTTP/3, the control API, the targets, ACME) is built from this one.
/// The cipher suites are the provider's defaults, the same names as with *ring*
/// (`tls.options.cipher_suites` narrows them, `config::server_crypto`).
///
/// The first call also makes it the process default ([`install_default_provider`]).
pub fn crypto_provider() -> rustls::crypto::CryptoProvider {
	install_default_provider();
	provider()
}

fn provider() -> rustls::crypto::CryptoProvider {
	rustls::crypto::CryptoProvider { kx_groups: KX_GROUPS.to_vec(), ..rustls::crypto::aws_lc_rs::default_provider() }
}

/// Installs [`crypto_provider`] as rustls' process default, once. The `dtls`
/// crate builds its certificate verifiers with rustls' default provider, and
/// rustls cannot pick one by itself here: the `dtls` crate turns on rustls'
/// `ring` feature, ours turns on `aws_lc_rs`, and with both rustls panics
/// instead of choosing (found in #196). `main` calls it at start; it also runs
/// on the first [`crypto_provider`] call, before any DTLS rule is built (tests).
pub fn install_default_provider() {
	static ONCE: std::sync::Once = std::sync::Once::new();
	ONCE.call_once(|| {
		// an error means another default is installed already; the dtls crate then uses that
		let _ = provider().install_default();
	});
}

#[cfg(test)]
mod tests {
	use super::*;

	/// The cipher suite names `tls.options.cipher_suites` takes (docs/API.md) are the same as
	/// with *ring*, and the key exchange is X25519MLKEM768 first (#439).
	#[test]
	fn the_provider_keeps_the_suite_names_and_puts_ml_kem_first() {
		let p = crypto_provider();
		let suites: Vec<String> = p.cipher_suites.iter().map(|s| format!("{:?}", s.suite())).collect();
		assert_eq!(
			suites,
			[
				"TLS13_AES_256_GCM_SHA384",
				"TLS13_AES_128_GCM_SHA256",
				"TLS13_CHACHA20_POLY1305_SHA256",
				"TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
				"TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
				"TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256",
				"TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
				"TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
				"TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
			]
		);
		let groups: Vec<rustls::NamedGroup> = p.kx_groups.iter().map(|g| g.name()).collect();
		use rustls::NamedGroup::*;
		assert_eq!(groups, [X25519MLKEM768, X25519, secp256r1, secp384r1]);
		// X25519MLKEM768 is for TLS 1.3 only
		assert!(!p.kx_groups[0].usable_for_version(rustls::ProtocolVersion::TLSv1_2));
		assert!(!p.fips());
	}

	/// The process default is ours, so the dtls crate's verifiers (rustls' default provider)
	/// do not panic over the two providers the build has.
	#[test]
	fn the_process_default_is_installed() {
		install_default_provider();
		let default = rustls::crypto::CryptoProvider::get_default().expect("installed");
		let groups: Vec<rustls::NamedGroup> = default.kx_groups.iter().map(|g| g.name()).collect();
		assert_eq!(groups, crypto_provider().kx_groups.iter().map(|g| g.name()).collect::<Vec<_>>());
		// the dtls crate's way of building a verifier
		let roots = std::sync::Arc::new(rustls::RootCertStore::empty());
		assert!(rustls::client::WebPkiServerVerifier::builder(roots).build().is_err(), "no roots: an error, not a panic");
	}
}
