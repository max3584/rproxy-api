//! The key exchange of the TLS where rproxy is the client, set for the whole process
//! (#439, `global.tls_client.key_exchange` / `RPROXY_TLS_CLIENT_KEY_EXCHANGE`): a test
//! binary of its own, since the setting is once per process.

mod common;

use bytes::Bytes;

use common::*;

/// With the process set to `classic`, ACME's HTTP client (also the DNS providers' APIs
/// and the self-update) leaves X25519MLKEM768 out of its ClientHello.
#[tokio::test]
async fn the_process_key_exchange_reaches_the_acme_http_client() {
	rproxy_api::tls::set_client_key_exchange(rproxy_api::tls::KeyExchange::Classic);
	assert_eq!(rproxy_api::tls::client_key_exchange(None), rproxy_api::tls::KeyExchange::Classic);
	assert_eq!(rproxy_api::tls::client_key_exchange(Some(rproxy_api::tls::KeyExchange::PostQuantum)), rproxy_api::tls::KeyExchange::PostQuantum);
	let (backend, mut hellos) = client_hello_backend().await;
	let tls = rproxy_api::acme::http::connector(None).unwrap();
	let req = hyper::Request::get(format!("https://127.0.0.1:{}/directory", backend.port())).body(Bytes::new()).unwrap();
	assert!(rproxy_api::acme::http::send(&tls, req).await.is_err(), "the backend only reads the hello");
	let offered = next_hello(&mut hellos).await;
	assert!(!offered.has_ml_kem(), "{offered:?}");
	assert_eq!(offered.key_shares, [X25519], "{offered:?}");
}
