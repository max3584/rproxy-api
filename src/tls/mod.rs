//! TLS and SNI: settings and certificates, the certificate store, SNI sniffing, DTLS.

pub mod certstore;
pub mod chain;
pub mod config;
pub mod dtls;
pub mod dtls13;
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

/// The key exchange groups of [`KeyExchange::Classic`]: [`KX_GROUPS`] without
/// X25519MLKEM768, so the ClientHello carries only an X25519 key share (about
/// 250 bytes in all, as up to v0.4.24).
pub static CLASSIC_KX_GROUPS: &[&dyn rustls::crypto::SupportedKxGroup] = &[
	rustls::crypto::aws_lc_rs::kx_group::X25519,
	rustls::crypto::aws_lc_rs::kx_group::SECP256R1,
	rustls::crypto::aws_lc_rs::kx_group::SECP384R1,
];

/// The key exchange rproxy offers where it is the TLS client (#439): `key_exchange`
/// of `tls.upstream` (and `tls.routes[].upstream`) and of a service's `tls`, and
/// `global.tls_client.key_exchange` / `RPROXY_TLS_CLIENT_KEY_EXCHANGE` for what
/// they leave out (ACME, OIDC, CrowdSec, the self-update and the targets).
/// As a server rproxy offers every group of [`KX_GROUPS`] and follows the client.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize, clap::ValueEnum)]
#[serde(rename_all = "snake_case")]
pub enum KeyExchange {
	/// X25519MLKEM768 first, then X25519, P-256, P-384 ([`KX_GROUPS`]; the default).
	#[default]
	#[value(name = "post_quantum")]
	PostQuantum,
	/// X25519, P-256, P-384 only ([`CLASSIC_KX_GROUPS`]): for servers, load balancers and
	/// TLS-inspecting boxes that fail on the bigger ClientHello (about 1.4 KB, more
	/// than one TCP segment) of X25519MLKEM768.
	#[value(name = "classic")]
	Classic,
}

impl KeyExchange {
	pub fn groups(self) -> &'static [&'static dyn rustls::crypto::SupportedKxGroup] {
		match self {
			KeyExchange::PostQuantum => KX_GROUPS,
			KeyExchange::Classic => CLASSIC_KX_GROUPS,
		}
	}
}

/// `global.tls_client` (#439): the TLS where rproxy is the client. Read at the start
/// only (`config::global`: restart).
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TlsClientGlobal {
	/// The key exchange of the TLS that does not set its own (`RPROXY_TLS_CLIENT_KEY_EXCHANGE`
	/// when left out; default `post_quantum`).
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub key_exchange: Option<KeyExchange>,
}

static CLIENT_KEY_EXCHANGE: std::sync::OnceLock<KeyExchange> = std::sync::OnceLock::new();

/// Sets the key exchange of the TLS where rproxy is the client and names none of its
/// own, once, at the start (`main`: `global.tls_client.key_exchange`, else
/// `RPROXY_TLS_CLIENT_KEY_EXCHANGE`). False when it was set already (to anything).
pub fn set_client_key_exchange(k: KeyExchange) -> bool {
	CLIENT_KEY_EXCHANGE.set(k).is_ok()
}

/// The process's key exchange for TLS clients: `global.tls_client.key_exchange`, else
/// `RPROXY_TLS_CLIENT_KEY_EXCHANGE`, else `post_quantum`.
pub fn resolve_client_key_exchange(file: Option<&TlsClientGlobal>, env: Option<KeyExchange>) -> KeyExchange {
	file.and_then(|f| f.key_exchange).or(env).unwrap_or_default()
}

/// The key exchange for a TLS client: its own setting, else the process's.
pub fn client_key_exchange(own: Option<KeyExchange>) -> KeyExchange {
	own.or_else(|| CLIENT_KEY_EXCHANGE.get().copied()).unwrap_or_default()
}

/// [`crypto_provider`] for a TLS client offering `k`.
pub fn client_crypto_provider(k: KeyExchange) -> rustls::crypto::CryptoProvider {
	rustls::crypto::CryptoProvider { kx_groups: k.groups().to_vec(), ..crypto_provider() }
}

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

	/// `key_exchange` (#439): `classic` is the list without X25519MLKEM768; the file wins
	/// over the environment; a target's own value over the process's.
	#[test]
	fn key_exchange_lists_and_precedence() {
		use rustls::NamedGroup::*;
		let names = |k: KeyExchange| k.groups().iter().map(|g| g.name()).collect::<Vec<_>>();
		assert_eq!(names(KeyExchange::PostQuantum), [X25519MLKEM768, X25519, secp256r1, secp384r1]);
		assert_eq!(names(KeyExchange::Classic), [X25519, secp256r1, secp384r1]);
		assert_eq!(KeyExchange::default(), KeyExchange::PostQuantum);
		let file = TlsClientGlobal { key_exchange: Some(KeyExchange::PostQuantum) };
		assert_eq!(resolve_client_key_exchange(Some(&file), Some(KeyExchange::Classic)), KeyExchange::PostQuantum);
		assert_eq!(resolve_client_key_exchange(Some(&TlsClientGlobal::default()), Some(KeyExchange::Classic)), KeyExchange::Classic);
		assert_eq!(resolve_client_key_exchange(None, None), KeyExchange::PostQuantum);
		// this test binary sets no process value
		assert_eq!(client_key_exchange(Some(KeyExchange::Classic)), KeyExchange::Classic);
		assert_eq!(serde_json::to_value(KeyExchange::PostQuantum).unwrap(), "post_quantum");
		let bad = serde_json::from_value::<TlsClientGlobal>(serde_json::json!({"key_exchange": "hybrid"})).unwrap_err();
		assert!(bad.to_string().contains("expected `post_quantum` or `classic`"), "{bad}");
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
