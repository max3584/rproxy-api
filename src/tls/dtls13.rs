//! DTLS termination with dtls13 (#442; the only DTLS implementation from v0.5.3, whatever
//! `tls.dtls_engine` says): the server settings of a rule, its certificates by server name,
//! client certificates checked by the same verifier as TLS, and the stateless acceptor of a
//! receive loop (cookies bound to the client's address and port, #383). The sessions are driven
//! in `l4::udp::dtls13`.
//!
//! Only what rproxy decides is set here; the rest stays at dtls13's defaults (versions DTLS 1.3
//! and 1.2, X25519MLKEM768 first, the suites, timers and limits).
//!
//! The DTLS client towards the backends (`tls.upstream.tls`, v0.5.2; the default from v0.5.3) is set up
//! here too (`client_config`): the backend's chain checked by the same rustls verifier as TCP
//! re-encryption (`tls.upstream.ca_file`, else the Mozilla roots), or by none with
//! `insecure_skip_verify` (the server's signature is still checked); the key exchange of
//! `key_exchange` (as TLS, `tls::KX_GROUPS`); DTLS 1.3 and 1.2. Its sessions are driven in
//! `l4::udp::dtls13_upstream`.

use std::sync::{Arc, LazyLock};
use std::time::{Duration, SystemTime};

use dtls13::cert::pki_types::{CertificateDer, UnixTime};
use dtls13::cert::pki_types::ServerName;
use dtls13::cert::{CertError, CertifiedKey, ClientCertVerified, ClientHelloInfo, DistinguishedNameBuf, OtherError, ResolvesServerCert};
use dtls13::client::{ClientConfig, ServerCertVerified, ServerCertVerifier};
use dtls13::codec::{DtlsVersion, NamedGroup, SignatureScheme};
use dtls13::cookie::{CookieConfig, CookieKeys, CookieSecret};
use dtls13::crypto::{CryptoProvider, SUPPORTED_SCHEMES};
use dtls13::server::{Acceptor, ChooseConfig, CookiePolicy, PoolConfig, ServerConfig, DEFAULT_POOL_BYTES};

use crate::error::ApiError;
use crate::tls::config::{name_matches, ClientAuth, ClientAuthMode, Upstream};
use crate::tls::KeyExchange;

/// The handshake must be through within this (as up to v0.5.2 with the webrtc-rs engine).
pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// The smallest pool of fragmented ClientHellos an acceptor gets when a port range shares
/// `DEFAULT_POOL_BYTES` (`acceptor`).
const MIN_POOL_BYTES: usize = 128 * 1024;

/// dtls13 connections built (`ValidatedHello::build`: the key exchange and the signature) by
/// this process. Only for tests that show a refused client costs no build.
static BUILT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// A connection is being built (`l4::udp::dtls13`).
pub(crate) fn note_built() {
	BUILT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
}

/// The connections built so far (tests).
#[doc(hidden)]
pub fn connections_built() -> u64 {
	BUILT.load(std::sync::atomic::Ordering::Relaxed)
}

/// Fragmented ClientHellos the acceptors of this process hold, waiting for the rest
/// (`l4::udp::dtls13::Front`), as of each acceptor's last tick of its expiry timer (up to 1 s
/// behind; never updated per datagram). Only for tests that show they are given back.
static PENDING: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// An acceptor's pending ClientHellos went from `before` to `now` (`l4::udp::dtls13`).
pub(crate) fn note_pending(before: usize, now: usize) {
	use std::sync::atomic::Ordering::Relaxed;
	if now > before {
		PENDING.fetch_add(now - before, Relaxed);
	} else if before > now {
		PENDING.fetch_sub(before - now, Relaxed);
	}
}

/// The fragmented ClientHellos pending in every acceptor, as of their timers (tests).
#[doc(hidden)]
pub fn pending_hellos() -> usize {
	PENDING.load(std::sync::atomic::Ordering::Relaxed)
}

/// The crypto provider of every dtls13 object (aws-lc-rs, as rustls in rproxy, #439).
pub fn provider() -> Arc<dyn CryptoProvider> {
	static PROVIDER: LazyLock<Arc<dyn CryptoProvider>> = LazyLock::new(dtls13::crypto::aws_lc_rs::provider);
	PROVIDER.clone()
}

/// The seed of the cookie keys, one for the process: every acceptor (each shard of each
/// port) derives the same rotating keys from it, so a client whose datagrams move to another
/// shard (`udp_shards` changing the kernel's choice) still has a valid cookie. Not kept across
/// restarts or handed over (#174): a cookie made before is then invalid. A DTLS 1.2 client that
/// brings one back gets another HelloVerifyRequest, but a DTLS 1.3 client's ClientHello with an
/// invalid cookie is answered with a fatal illegal_parameter alert (RFC 9147 §5.1, MUST): that
/// handshake fails and the client has to start a new one.
static COOKIE_SEED: LazyLock<Option<CookieSecret>> = LazyLock::new(|| CookieSecret::generate(&*provider()).ok());

/// The dtls13 settings of a udp `terminate` rule: `certs` (the names each is for, and the
/// certificate with its key, `KeyedCert::dtls`; unexpired, in the rule's order) chosen by
/// server name, the client certificates of `tls.client_auth` checked in the handshake by
/// `verifier` (the one TLS uses, which the session also runs after the handshake:
/// `TlsRuntime::verify_dtls_client_chain`).
/// `client_cas` are the roots of `client_auth.ca_file`, whose subjects are sent as
/// certificate_authorities (as rustls's verifier does for TCP).
pub fn server_config(
	auth: &ClientAuth,
	verifier: Option<Arc<dyn rustls::server::danger::ClientCertVerifier>>,
	client_cas: &[rustls::pki_types::CertificateDer<'static>],
	keys: Vec<(Vec<String>, Arc<CertifiedKey>)>,
) -> Result<Arc<ServerConfig>, ApiError> {
	let provider = provider();
	let mut builder = ServerConfig::builder_with_provider(provider.clone())
		.with_cert_resolver(Arc::new(ByServerName { keys }))
		.with_handshake_timeout(HANDSHAKE_TIMEOUT);
	if let (true, Some(inner)) = (auth.mode != ClientAuthMode::None, verifier) {
		let hints = client_cas.iter().filter_map(|c| subject(c)).map(DistinguishedNameBuf::new).collect();
		let mandatory = auth.mode == ClientAuthMode::Required;
		builder = builder.with_client_cert_verifier(Arc::new(ClientCerts { inner, mandatory, hints, provider }));
	}
	builder.build().map(Arc::new).map_err(|e| ApiError::tls_config(format!("DTLS (dtls13): {e}")))
}

/// The groups the DTLS client offers a backend (`tls.upstream.tls`), as rproxy's
/// TLS client does (`tls::KX_GROUPS`): X25519MLKEM768 first, then X25519, P-256, P-384. The first
/// ClientHello carries a share of X25519MLKEM768 and of X25519 (dtls13's rule for the first key
/// shares), so a backend without the hybrid group needs no HelloRetryRequest.
pub const CLIENT_GROUPS: &[NamedGroup] = &[NamedGroup::X25519_MLKEM768, NamedGroup::X25519, NamedGroup::SECP256R1, NamedGroup::SECP384R1];

/// `key_exchange: classic` (`tls::CLASSIC_KX_GROUPS`): no X25519MLKEM768, a ClientHello of one
/// datagram (for backends that take a ClientHello in one datagram only, OpenSSL's `DTLSv1_listen`).
pub const CLASSIC_CLIENT_GROUPS: &[NamedGroup] = &[NamedGroup::X25519, NamedGroup::SECP256R1, NamedGroup::SECP384R1];

/// The versions the DTLS client offers a backend: DTLS 1.3, and DTLS 1.2 for a backend that has
/// only that (one ClientHello offers both; a backend that speaks 1.3 chooses it).
pub const CLIENT_VERSIONS: &[DtlsVersion] = &[DtlsVersion::Dtls13, DtlsVersion::Dtls12];

/// The dtls13 client settings towards the backends of a udp `terminate` rule with
/// `tls.upstream.tls` (whatever `upstream.dtls_engine` says, v0.5.3): `roots` (`ca_file`, else the Mozilla roots)
/// checked by rustls's verifier for the connection's name, or nothing with
/// `insecure_skip_verify` (`danger::AcceptAnyServerCert`: the backend still proves it holds the
/// key of the certificate it sends); `cert` (`KeyedCert::dtls` of `cert_file`) presented when
/// the backend asks for one; the key
/// exchange of `up.key_exchange` (else `global.tls_client.key_exchange`); the handshake within
/// `HANDSHAKE_TIMEOUT`. No idle timeout of its own: the session's `udp_idle` ends it.
pub fn client_config(up: &Upstream, roots: rustls::RootCertStore, cert: Option<Arc<CertifiedKey>>) -> Result<Arc<ClientConfig>, ApiError> {
	let provider = provider();
	let verifier: Arc<dyn ServerCertVerifier> = if up.insecure_skip_verify {
		Arc::new(dtls13::client::danger::AcceptAnyServerCert::new(provider.clone()))
	} else {
		let inner = rustls::client::WebPkiServerVerifier::builder_with_provider(Arc::new(roots), Arc::new(crate::tls::crypto_provider()))
			.build()
			.map_err(|e| ApiError::tls_config(format!("upstream ca_file: {e}")))?;
		Arc::new(ServerCerts { inner, provider: provider.clone() })
	};
	let groups = match crate::tls::client_key_exchange(up.key_exchange) {
		KeyExchange::PostQuantum => CLIENT_GROUPS,
		KeyExchange::Classic => CLASSIC_CLIENT_GROUPS,
	};
	let mut builder = ClientConfig::builder_with_provider(provider.clone())
		.with_server_cert_verifier(verifier)
		.with_versions(CLIENT_VERSIONS)
		.with_groups(groups)
		.with_handshake_timeout(HANDSHAKE_TIMEOUT)
		.with_idle_timeout(None);
	if let Some(key) = cert {
		builder = builder.with_client_cert(key);
	}
	builder.build().map(Arc::new).map_err(|e| ApiError::tls_config(format!("upstream DTLS (dtls13): {e}")))
}

/// The name a backend's certificate is checked for (`tls.upstream.server_name`, else the target's
/// host): a DNS name, also sent as server_name, or an IP address, matched against the
/// certificate's IP address names.
pub fn server_name(name: &str) -> Result<ServerName<'static>, String> {
	ServerName::try_from(name.to_string()).map_err(|_| format!("invalid upstream server_name: {name}"))
}

/// The backend's chain checked by the rustls verifier of TCP re-encryption (the same roots, names
/// and policies), its signature (CertificateVerify, DTLS 1.2's ServerKeyExchange) by dtls13.
#[derive(Debug)]
struct ServerCerts {
	inner: Arc<rustls::client::WebPkiServerVerifier>,
	provider: Arc<dyn CryptoProvider>,
}

impl ServerCertVerifier for ServerCerts {
	fn verify_server_cert(
		&self,
		end_entity: &CertificateDer<'_>,
		intermediates: &[CertificateDer<'_>],
		server_name: &ServerName<'_>,
		now: UnixTime,
	) -> Result<ServerCertVerified, CertError> {
		use rustls::client::danger::ServerCertVerifier as _;
		use rustls::CertificateError as E;
		match self.inner.verify_server_cert(end_entity, intermediates, server_name, &[], now) {
			Ok(_) => Ok(ServerCertVerified::assertion()),
			Err(rustls::Error::InvalidCertificate(E::UnknownIssuer)) => Err(CertError::UnknownIssuer),
			Err(rustls::Error::InvalidCertificate(E::Expired | E::ExpiredContext { .. })) => Err(CertError::Expired),
			Err(rustls::Error::InvalidCertificate(E::NotValidYet | E::NotValidYetContext { .. })) => Err(CertError::NotValidYet),
			Err(rustls::Error::InvalidCertificate(E::Revoked)) => Err(CertError::Revoked),
			Err(rustls::Error::InvalidCertificate(E::BadSignature)) => Err(CertError::BadChainSignature),
			Err(rustls::Error::InvalidCertificate(E::NotValidForName | E::NotValidForNameContext { .. })) => Err(CertError::NotValidForName),
			Err(e) => Err(CertError::Other(OtherError(Arc::new(e)))),
		}
	}

	fn verify_signature(
		&self,
		version: DtlsVersion,
		message: &[u8],
		end_entity: &CertificateDer<'_>,
		scheme: SignatureScheme,
		signature: &[u8],
	) -> Result<(), CertError> {
		dtls13::cert::verify_signature(
			self.provider.signature_verifier(),
			version,
			SUPPORTED_SCHEMES,
			end_entity.as_ref(),
			scheme,
			message,
			signature,
		)
	}

	fn supported_schemes(&self) -> &[SignatureScheme] {
		SUPPORTED_SCHEMES
	}
}

/// The subject (DER) of a certificate.
fn subject(cert: &[u8]) -> Option<Vec<u8>> {
	let (_, parsed) = x509_parser::parse_x509_certificate(cert).ok()?;
	Some(parsed.tbs_certificate.subject.as_raw().to_vec())
}

/// A receive loop's acceptor (one per shard of a port, made at its first ClientHello):
/// cookies always (`CookiePolicy::Always`, RFC 9147 §5.1), from the process's seed; the pool
/// of fragmented ClientHellos gets `DEFAULT_POOL_BYTES` per port, shared by a range of `ports`
/// ports (at least `MIN_POOL_BYTES` each), the rest of its settings derived from that. Each
/// shard of each port has its own: a rule holds up to shards × ports × that (docs/API.md, "The
/// DTLS implementation"), before any cookie, so spoofed sources can fill it.
pub fn acceptor(chooser: Arc<dyn ChooseConfig>, ports: u16) -> Result<Acceptor, String> {
	let provider = provider();
	let seed = COOKIE_SEED.as_ref().ok_or("no random seed for the DTLS cookies")?;
	let now = dtls13::cookie::UnixTime::from(SystemTime::now());
	let keys = CookieKeys::with_schedule(provider.clone(), CookieConfig::default(), seed, now).map_err(|e| e.to_string())?;
	Acceptor::new(chooser, CookiePolicy::Always(keys))
		.with_crypto_provider(provider)
		.with_pool_config(pool_config(ports))
		.map_err(|e| e.to_string())
}

fn pool_config(ports: u16) -> PoolConfig {
	let mut pool = PoolConfig::default();
	pool.max_bytes = (DEFAULT_POOL_BYTES / usize::from(ports.max(1))).max(MIN_POOL_BYTES);
	if pool.validate().is_err() {
		return PoolConfig::default();
	}
	pool
}

/// The server's key by server name, as the TCP side picks its certificate (`tls::config`'s
/// resolver): the certificates whose names match the ClientHello's, else all of them; among
/// those, the one that suits the client best (its signature schemes), the earliest on a tie.
#[derive(Debug)]
struct ByServerName {
	keys: Vec<(Vec<String>, Arc<CertifiedKey>)>,
}

impl ResolvesServerCert for ByServerName {
	fn resolve(&self, hello: &ClientHelloInfo<'_>) -> Option<Arc<CertifiedKey>> {
		let named: Vec<Arc<CertifiedKey>> = match hello.server_name {
			Some(name) => {
				self.keys.iter().filter(|(names, _)| names.iter().any(|p| name_matches(p, name))).map(|(_, k)| k.clone()).collect()
			}
			None => vec![],
		};
		let all: Vec<Arc<CertifiedKey>>;
		let keys = if named.is_empty() {
			all = self.keys.iter().map(|(_, k)| k.clone()).collect();
			&all
		} else {
			&named
		};
		dtls13::cert::choose_key(keys, hello).cloned()
	}
}

/// `tls.client_auth` for dtls13: the chain checked by the rule's rustls verifier (the CA of
/// `ca_file`, the intermediates of `chain_file`; anything for `optional_no_verify`), the
/// CertificateVerify by dtls13 with the provider.
#[derive(Debug)]
struct ClientCerts {
	inner: Arc<dyn rustls::server::danger::ClientCertVerifier>,
	mandatory: bool,
	/// The subjects of `ca_file`'s roots, sent as certificate_authorities.
	hints: Vec<DistinguishedNameBuf>,
	provider: Arc<dyn CryptoProvider>,
}

impl dtls13::cert::ClientCertVerifier for ClientCerts {
	fn client_auth_mandatory(&self) -> bool {
		self.mandatory
	}

	fn root_hint_subjects(&self) -> &[DistinguishedNameBuf] {
		&self.hints
	}

	fn verify_client_cert(
		&self,
		end_entity: &CertificateDer<'_>,
		intermediates: &[CertificateDer<'_>],
		now: UnixTime,
	) -> Result<ClientCertVerified, CertError> {
		use rustls::CertificateError as E;
		match self.inner.verify_client_cert(end_entity, intermediates, now) {
			Ok(_) => Ok(ClientCertVerified::assertion()),
			Err(rustls::Error::InvalidCertificate(E::UnknownIssuer)) => Err(CertError::UnknownIssuer),
			Err(rustls::Error::InvalidCertificate(E::Expired | E::ExpiredContext { .. })) => Err(CertError::Expired),
			Err(rustls::Error::InvalidCertificate(E::NotValidYet | E::NotValidYetContext { .. })) => Err(CertError::NotValidYet),
			Err(rustls::Error::InvalidCertificate(E::Revoked)) => Err(CertError::Revoked),
			Err(rustls::Error::InvalidCertificate(E::BadSignature)) => Err(CertError::BadChainSignature),
			Err(e) => Err(CertError::Other(OtherError(Arc::new(e)))),
		}
	}

	fn verify_signature(
		&self,
		version: DtlsVersion,
		message: &[u8],
		end_entity: &CertificateDer<'_>,
		scheme: SignatureScheme,
		signature: &[u8],
	) -> Result<(), CertError> {
		dtls13::cert::verify_signature(
			self.provider.signature_verifier(),
			version,
			SUPPORTED_SCHEMES,
			end_entity.as_ref(),
			scheme,
			message,
			signature,
		)
	}

	fn supported_schemes(&self) -> &[SignatureScheme] {
		SUPPORTED_SCHEMES
	}
}

/// What a failed DTLS handshake most likely means, for the `hint` of its log line (empty when the
/// error says enough). dtls13 has what DTLS needs today and nothing older (docs/API.md, "The webrtc
/// implementation removed (v0.5.3)"): ECDSA P-256 / P-384 and Ed25519 certificates (no RSA, so no
/// ECDHE_RSA either) and AEAD suites only (no CBC). A peer that has only those learns it here from
/// an alert or a certificate the verifier refused; the error alone names neither.
pub fn hint(e: &dtls13::server::Error) -> &'static str {
	use dtls13::cert::CertError;
	use dtls13::codec::AlertDescription;
	use dtls13::server::Error;
	match e {
		Error::AlertReceived(a) if *a == AlertDescription::HANDSHAKE_FAILURE || *a == AlertDescription::INSUFFICIENT_SECURITY => {
			"the peer found nothing in common: DTLS here takes ECDSA P-256 / P-384 and Ed25519 certificates and AEAD cipher suites only (no RSA certificates, no ECDHE_RSA, no CBC)"
		}
		Error::AlertReceived(a) if *a == AlertDescription::UNSUPPORTED_CERTIFICATE => {
			"the peer refused the certificate sent: it may take RSA only, which DTLS here does not have"
		}
		Error::Certificate(CertError::UnsupportedCertificate) | Error::Certificate(CertError::UnsupportedSignatureScheme) => {
			"the peer's certificate key is not ECDSA P-256 / P-384 or Ed25519 (RSA is not taken for DTLS): issue it with one of those"
		}
		Error::Certificate(CertError::InvalidPurpose) => {
			"the peer's certificate does not allow this use (keyUsage without digitalSignature, or an extendedKeyUsage for another purpose)"
		}
		Error::NoCommonParameters { .. } => {
			"nothing in common with the peer: DTLS here offers DTLS 1.3 and 1.2, AEAD cipher suites only (no CBC) and ECDSA / Ed25519 signatures (no RSA)"
		}
		_ => "",
	}
}

/// How a negotiated version is written in the logs.
pub fn version_str(v: DtlsVersion) -> &'static str {
	match v {
		DtlsVersion::Dtls12 => "1.2",
		DtlsVersion::Dtls13 => "1.3",
		_ => "",
	}
}

#[cfg(test)]
mod tests {
	use super::*;

	/// v0.5.3: a failed handshake that most likely comes from what DTLS here does not have (RSA,
	/// ECDHE_RSA, CBC; keyUsage) says so in its log line; other errors get no hint
	#[test]
	fn failed_handshakes_get_a_hint() {
		use dtls13::cert::CertError;
		use dtls13::codec::AlertDescription;
		use dtls13::server::Error;
		for (e, want) in [
			(Error::AlertReceived(AlertDescription::HANDSHAKE_FAILURE), "no RSA certificates, no ECDHE_RSA, no CBC"),
			(Error::AlertReceived(AlertDescription::INSUFFICIENT_SECURITY), "no CBC"),
			(Error::AlertReceived(AlertDescription::UNSUPPORTED_CERTIFICATE), "RSA only"),
			(Error::Certificate(CertError::UnsupportedCertificate), "RSA is not taken"),
			(Error::Certificate(CertError::InvalidPurpose), "digitalSignature"),
		] {
			assert!(hint(&e).contains(want), "{e}: {}", hint(&e));
		}
		assert_eq!(hint(&Error::HandshakeTimeout), "");
		assert_eq!(hint(&Error::Certificate(CertError::UnknownIssuer)), "");
	}

	#[test]
	fn a_range_shares_the_pool_budget() {
		assert_eq!(pool_config(1).max_bytes, DEFAULT_POOL_BYTES);
		assert_eq!(pool_config(4).max_bytes, DEFAULT_POOL_BYTES / 4);
		// a 10 000-port range: each port's acceptor still holds a few hellos
		assert_eq!(pool_config(10_000).max_bytes, MIN_POOL_BYTES);
		assert!(pool_config(10_000).validate().is_ok());
	}

	#[test]
	fn acceptors_share_the_cookie_seed() {
		#[derive(Debug)]
		struct None_;
		impl ChooseConfig for None_ {
			fn choose(&self, _: &ClientHelloInfo<'_>) -> Option<Arc<ServerConfig>> {
				None
			}
		}
		assert!(acceptor(Arc::new(None_), 1).is_ok());
		assert!(acceptor(Arc::new(None_), 10_000).is_ok());
		assert!(COOKIE_SEED.is_some());
	}
}
