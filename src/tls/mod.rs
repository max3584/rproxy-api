//! TLS and SNI: settings and certificates, the certificate store, SNI sniffing, DTLS.

pub mod certstore;
pub mod chain;
pub mod config;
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
/// As a server, rproxy takes the first group in the client's list that is also
/// here ([`follow_client_key_exchange`]), so this order matters only where rproxy
/// is the client (TLS to the targets, ACME, OIDC and the other HTTP calls). A client without ML-KEM gets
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
/// As a server rproxy offers every group of [`KX_GROUPS`] and follows the client
/// ([`follow_client_key_exchange`]).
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
/// rustls' process default is not installed: everything rproxy builds names this
/// provider (`builder_with_provider`). Up to v0.5.2 it was (`install_default_provider`),
/// because the webrtc-rs `dtls` crate built its verifiers with the default and turned on
/// rustls' `ring` feature next to `aws_lc_rs` (#196); that crate is gone (#442).
pub fn crypto_provider() -> rustls::crypto::CryptoProvider {
	rustls::crypto::CryptoProvider { kx_groups: KX_GROUPS.to_vec(), ..rustls::crypto::aws_lc_rs::default_provider() }
}

/// [`crypto_provider`] for rproxy's TLS servers (TCP, HTTP/2, HTTP/3 and the control API):
/// the groups of [`KX_GROUPS`], each made to follow the client ([`follow_client_key_exchange`]).
/// A `ServerConfig` built on it gets [`follow_client_key_exchange`] too.
pub fn server_crypto_provider() -> rustls::crypto::CryptoProvider {
	rustls::crypto::CryptoProvider { kx_groups: SERVER_KX_GROUPS.to_vec(), ..crypto_provider() }
}

/// [`KX_GROUPS`] for a server, as [`FollowClient`]: the same groups, same names, same key exchange.
static SERVER_KX_GROUPS: &[&dyn rustls::crypto::SupportedKxGroup] = &[
	&FollowClient(rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768),
	&FollowClient(rustls::crypto::aws_lc_rs::kx_group::X25519),
	&FollowClient(rustls::crypto::aws_lc_rs::kx_group::SECP256R1),
	&FollowClient(rustls::crypto::aws_lc_rs::kx_group::SECP384R1),
];

/// Makes a TLS server built on [`server_crypto_provider`] take the first group of the client's
/// list that it has and that can be used with the version, as rustls did up to 0.23.48 and as
/// rproxy did up to v0.5.5. rustls 0.23.49 ranks the groups on the server instead
/// (post-quantum, then P-384, then X25519 / P-256, the client's order only among equals): a
/// client offering X25519, P-256 and P-384 with a key share for X25519 only (OpenSSL before
/// 3.5, Go before 1.24, Java, rproxy's own `key_exchange: classic`) would get a
/// HelloRetryRequest for P-384, one more round trip, and a TLS 1.2 client P-384 instead of
/// X25519.
///
/// rustls asks the certificate resolver first and chooses the group next, in the same call on
/// the same thread, and the server's groups ask [`SERVER_KX_CHOICE`] whether they may be used:
/// only the client's first one may. Nothing else of rustls asks a server group that (only the
/// client side does, which never uses these groups).
pub fn follow_client_key_exchange(config: &mut rustls::ServerConfig) {
	config.cert_resolver = std::sync::Arc::new(FollowClientResolver(config.cert_resolver.clone()));
}

thread_local! {
	/// The group the ClientHello being answered on this thread chose, for TLS 1.3 and for TLS
	/// 1.2 (no post-quantum group there), set by [`FollowClientResolver`] just before rustls
	/// chooses (`None` before the first ClientHello of the thread).
	static SERVER_KX_CHOICE: std::cell::Cell<Option<[Option<rustls::NamedGroup>; 2]>> = const { std::cell::Cell::new(None) };
}

/// The first group of `offered` (the client's order) that is in `ours` and can be used with
/// `version`.
fn first_offered(offered: &[rustls::NamedGroup], ours: &[&'static dyn rustls::crypto::SupportedKxGroup], version: rustls::ProtocolVersion) -> Option<rustls::NamedGroup> {
	offered.iter().copied().find(|name| ours.iter().any(|g| g.name() == *name && g.usable_for_version(version)))
}

#[derive(Debug)]
struct FollowClientResolver(std::sync::Arc<dyn rustls::server::ResolvesServerCert>);

impl rustls::server::ResolvesServerCert for FollowClientResolver {
	fn resolve(&self, hello: rustls::server::ClientHello<'_>) -> Option<std::sync::Arc<rustls::sign::CertifiedKey>> {
		let offered = hello.named_groups().unwrap_or_default();
		let choice = [rustls::ProtocolVersion::TLSv1_3, rustls::ProtocolVersion::TLSv1_2].map(|v| first_offered(offered, KX_GROUPS, v));
		SERVER_KX_CHOICE.set(Some(choice));
		self.0.resolve(hello)
	}

	fn only_raw_public_keys(&self) -> bool {
		self.0.only_raw_public_keys()
	}
}

/// A group of [`KX_GROUPS`] that a server may use only when it is the client's first choice
/// ([`follow_client_key_exchange`]).
#[derive(Debug)]
struct FollowClient(&'static dyn rustls::crypto::SupportedKxGroup);

impl rustls::crypto::SupportedKxGroup for FollowClient {
	fn start(&self) -> Result<Box<dyn rustls::crypto::ActiveKeyExchange>, rustls::Error> {
		self.0.start()
	}

	fn start_and_complete(&self, peer_pub_key: &[u8]) -> Result<rustls::crypto::CompletedKeyExchange, rustls::Error> {
		self.0.start_and_complete(peer_pub_key)
	}

	fn ffdhe_group(&self) -> Option<rustls::ffdhe_groups::FfdheGroup<'static>> {
		self.0.ffdhe_group()
	}

	fn name(&self) -> rustls::NamedGroup {
		self.0.name()
	}

	fn fips(&self) -> bool {
		self.0.fips()
	}

	fn usable_for_version(&self, version: rustls::ProtocolVersion) -> bool {
		if !self.0.usable_for_version(version) {
			return false;
		}
		let i = usize::from(version != rustls::ProtocolVersion::TLSv1_3);
		match SERVER_KX_CHOICE.get() {
			Some(choice) => choice[i] == Some(self.0.name()),
			None => true,
		}
	}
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

	/// rustls is built with one provider (aws-lc-rs) only, so a library that uses rustls'
	/// process default gets aws-lc-rs instead of a panic. A dependency that turns on rustls'
	/// `ring` feature again (as the webrtc-rs `dtls` crate did up to v0.5.2, #196) fails here.
	#[test]
	fn rustls_has_one_provider_built_in() {
		// rustls' own way of choosing the default (the one call here that does not name a provider;
		// deprecated since rustls 0.23.49, but libraries built on rustls may still call it)
		#[allow(deprecated)]
		let config = rustls::ClientConfig::builder();
		assert!(config.crypto_provider().cipher_suites.iter().any(|s| format!("{:?}", s.suite()) == "TLS13_AES_256_GCM_SHA384"));
	}
}
