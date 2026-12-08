//! TLS and SNI: settings and certificates, the certificate store, SNI sniffing, DTLS.

pub mod certstore;
pub mod chain;
pub mod config;
pub mod dtls;
pub mod named;
pub mod sni;
pub mod udp_sni;

/// The rustls crypto provider (*ring*). rustls 0.23.48 deprecates
/// `ring::default_provider` (no post-quantum key exchange); moving to aws-lc-rs
/// is a change of its own.
#[allow(deprecated)]
pub fn crypto_provider() -> rustls::crypto::CryptoProvider {
	rustls::crypto::ring::default_provider()
}
