//! HTTP/3 (QUIC) on `http` rules with `http3: true` (#56), with a quinn + h3 client.

mod common;

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use bytes::{Buf, Bytes};
use http_body_util::{BodyExt, Empty};
use hyper_util::rt::TokioIo;
use reqwest::StatusCode;
use rustls::pki_types::ServerName;
use serde_json::{json, Value};
use tokio::net::{TcpListener, TcpStream};

use common::pki::{Issued, Pki};
use common::*;

/// An HTTP backend answering with what it received.
async fn backend(tag: &'static str) -> SocketAddr {
	let app = axum::Router::new().fallback(move |req: axum::extract::Request| async move {
		let (parts, body) = req.into_parts();
		let body = axum::body::to_bytes(body, 1 << 20).await.unwrap_or_default();
		let h = |n: &str| parts.headers.get(n).and_then(|v| v.to_str().ok()).unwrap_or("").to_string();
		axum::Json(json!({
			"tag": tag, "method": parts.method.as_str(), "uri": parts.uri.to_string(), "host": h("host"),
			"proto": h("x-forwarded-proto"), "body": String::from_utf8_lossy(&body),
			"cookies": parts.headers.get_all("cookie").iter().filter_map(|v| v.to_str().ok()).collect::<Vec<_>>(),
		}))
	});
	let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
	let addr = listener.local_addr().unwrap();
	tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
	addr
}

/// A port free for both TCP and UDP.
fn free_tcp_udp_port() -> u16 {
	loop {
		let port = free_port();
		if std::net::UdpSocket::bind(("127.0.0.1", port)).is_ok() {
			return port;
		}
	}
}

fn h3_rule(port: u16, cert: &Issued, to: SocketAddr) -> Value {
	json!({
		"protocol": "tcp", "listen_addr": "127.0.0.1", "listen_port": port,
		"tls": {"mode": "terminate", "certificates": [{"cert_file": cert.cert_file, "key_file": cert.key_file}]},
		"http": {"http3": true, "routes": [{"name": "all", "match": "PathPrefix(`/`)", "to": format!("http://{to}")}]},
	})
}

type H3Send = h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>;

/// Connects over QUIC and HTTP/3, verifying the server as `name`.
async fn h3_connect(pki: &Pki, port: u16, name: &str) -> Result<(H3Send, quinn::Endpoint), String> {
	h3_connect_offering(pki, port, name, &rproxy_api::tls::crypto_provider().kx_groups).await
}

/// [`h3_connect`] with a client offering `groups` (in that order) for the key exchange.
async fn h3_connect_offering(
	pki: &Pki,
	port: u16,
	name: &str,
	groups: &[&'static dyn rustls::crypto::SupportedKxGroup],
) -> Result<(H3Send, quinn::Endpoint), String> {
	let provider = Arc::new(rustls::crypto::CryptoProvider { kx_groups: groups.to_vec(), ..rproxy_api::tls::crypto_provider() });
	let mut tls = rustls::ClientConfig::builder_with_provider(provider)
		.with_protocol_versions(&[&rustls::version::TLS13])
		.unwrap()
		.with_root_certificates(pki.roots())
		.with_no_client_auth();
	tls.alpn_protocols = vec![b"h3".to_vec()];
	let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(tls).unwrap();
	let mut endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
	endpoint.set_default_client_config(quinn::ClientConfig::new(Arc::new(crypto)));
	let connecting = endpoint.connect(SocketAddr::from(([127, 0, 0, 1], port)), name).map_err(|e| e.to_string())?;
	let conn = tokio::time::timeout(Duration::from_secs(5), connecting)
		.await
		.map_err(|_| "QUIC handshake timed out".to_string())?
		.map_err(|e| e.to_string())?;
	let (mut driver, send) = h3::client::new(h3_quinn::Connection::new(conn)).await.map_err(|e| e.to_string())?;
	tokio::spawn(async move { std::future::poll_fn(|cx| driver.poll_close(cx)).await });
	Ok((send, endpoint))
}

/// One HTTP/3 request; the response status and body.
async fn h3_request(send: &mut H3Send, method: &str, url: &str, body: &[u8]) -> (StatusCode, Value) {
	let req = hyper::Request::builder().method(method).uri(url).body(()).unwrap();
	let mut stream = send.send_request(req).await.unwrap();
	if !body.is_empty() {
		stream.send_data(Bytes::copy_from_slice(body)).await.unwrap();
	}
	stream.finish().await.unwrap();
	let resp = stream.recv_response().await.unwrap();
	let mut out = vec![];
	while let Some(mut chunk) = stream.recv_data().await.unwrap() {
		out.extend_from_slice(&chunk.copy_to_bytes(chunk.remaining()));
	}
	let status = StatusCode::from_u16(resp.status().as_u16()).unwrap();
	(status, serde_json::from_slice(&out).unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&out).into())))
}

/// An HTTPS/1.1 request over TCP; the response headers.
async fn https_head(pki: &Pki, port: u16) -> hyper::HeaderMap {
	let tcp = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
	let tls = pki.connector_alpn(None, &["http/1.1"]).connect(ServerName::try_from("a.test").unwrap(), tcp).await.unwrap();
	let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tls)).await.unwrap();
	tokio::spawn(conn);
	let req = hyper::Request::get("/tcp").header("host", "a.test").body(Empty::<Bytes>::new()).unwrap();
	let resp = sender.send_request(req).await.unwrap();
	let headers = resp.headers().clone();
	let _ = resp.into_body().collect().await;
	headers
}

/// QUIC is TLS 1.3, so HTTP/3 gets the hybrid post-quantum key exchange X25519MLKEM768 too
/// (#439). quinn does not show the negotiated group, so a client offering nothing else proves
/// it was chosen; clients without ML-KEM still connect. The X25519MLKEM768 key share makes the
/// ClientHello span more than one Initial packet, which the server reassembles.
#[tokio::test]
async fn http3_negotiates_post_quantum_key_exchange_and_classical_clients_still_connect() {
	use rustls::crypto::aws_lc_rs::kx_group::{SECP256R1, SECP384R1, X25519, X25519MLKEM768};
	let pki = Pki::new("h3pq");
	let cert = pki.server("front", &["a.test"]);
	let a = backend("A").await;
	let h = harness().await;
	let port = free_tcp_udp_port();
	let (status, v) = h.post(h3_rule(port, &cert, a)).await;
	assert_eq!(status, StatusCode::CREATED, "{v}");

	let default_groups = rproxy_api::tls::crypto_provider().kx_groups;
	for (what, groups) in [
		("rproxy's own list (X25519MLKEM768 first)", default_groups.as_slice()),
		("X25519MLKEM768 only", &[X25519MLKEM768][..]),
		("X25519 only", &[X25519][..]),
		("P-256 only", &[SECP256R1][..]),
		("P-384 only", &[SECP384R1][..]),
	] {
		let (mut send, _ep) = h3_connect_offering(&pki, port, "a.test", groups).await.unwrap_or_else(|e| panic!("{what}: {e}"));
		let (status, v) = h3_request(&mut send, "GET", "https://a.test/pq", b"").await;
		assert_eq!((status, v["tag"].as_str(), v["uri"].as_str()), (StatusCode::OK, Some("A"), Some("/pq")), "{what}: {v}");
	}
}

#[tokio::test]
async fn http3_answers_on_the_same_port() {
	let pki = Pki::new("h3");
	let cert = pki.server("front", &["a.test"]);
	let (a, b) = (backend("A").await, backend("B").await);
	let h = harness().await;
	let port = free_tcp_udp_port();
	let (status, v) = h.post(h3_rule(port, &cert, a)).await;
	assert_eq!(status, StatusCode::CREATED, "{v}");
	assert_eq!(v["stats"]["http"]["http3"], json!({"listening": true}), "{v}");

	let (mut send, _ep) = h3_connect(&pki, port, "a.test").await.unwrap();
	let (status, v) = h3_request(&mut send, "GET", "https://a.test/hello?x=1", b"").await;
	assert_eq!(status, StatusCode::OK, "{v}");
	assert_eq!((v["tag"].as_str(), v["uri"].as_str(), v["host"].as_str(), v["proto"].as_str()), (Some("A"), Some("/hello?x=1"), Some("a.test"), Some("https")), "{v}");
	let (status, v) = h3_request(&mut send, "POST", "https://a.test/upload", b"posted over QUIC").await;
	assert_eq!((status, v["method"].as_str(), v["body"].as_str()), (StatusCode::OK, Some("POST"), Some("posted over QUIC")), "{v}");

	// cookie fields split by the client are joined for the HTTP/1.1 backend (RFC 9114 §4.2.1)
	let req = hyper::Request::get("https://a.test/cookies").header("cookie", "a=1").header("cookie", "b=2").body(()).unwrap();
	let mut stream = send.send_request(req).await.unwrap();
	stream.finish().await.unwrap();
	assert_eq!(stream.recv_response().await.unwrap().status().as_u16(), 200);
	let mut out = vec![];
	while let Some(mut chunk) = stream.recv_data().await.unwrap() {
		out.extend_from_slice(&chunk.copy_to_bytes(chunk.remaining()));
	}
	let v: Value = serde_json::from_slice(&out).unwrap();
	assert_eq!(v["cookies"], json!(["a=1; b=2"]), "{v}");

	// HTTP/1.1 and HTTP/2 over TCP are told about HTTP/3
	let headers = https_head(&pki, port).await;
	assert_eq!(headers["alt-svc"], format!("h3=\":{port}\"; ma=86400"));

	// PATCH applies to HTTP/3 too
	let (status, v) = h
		.patch(&format!("tcp/127.0.0.1/{port}"), json!({"http": {"http3": true, "routes": [{"name": "all", "match": "PathPrefix(`/`)", "to": format!("http://{b}")}]}}))
		.await;
	assert_eq!(status, StatusCode::OK, "{v}");
	assert_eq!(h3_request(&mut send, "GET", "https://a.test/", b"").await.1["tag"], "B");

	let (_, v) = h.get(&format!("/rules/tcp/127.0.0.1/{port}")).await;
	assert!(v["stats"]["http"]["requests"].as_u64().unwrap() >= 4, "{v}");

	// turning http3 off closes the QUIC side
	let (status, v) = h
		.patch(&format!("tcp/127.0.0.1/{port}"), json!({"http": {"routes": [{"name": "all", "match": "PathPrefix(`/`)", "to": format!("http://{b}")}]}}))
		.await;
	assert_eq!(status, StatusCode::OK, "{v}");
	assert!(v["stats"]["http"].get("http3").is_none(), "{v}");
	assert!(https_head(&pki, port).await.get("alt-svc").is_none());
	wait_udp_free(port).await;

	// and on again
	let (status, v) = h
		.patch(&format!("tcp/127.0.0.1/{port}"), json!({"http": {"http3": true, "routes": [{"name": "all", "match": "PathPrefix(`/`)", "to": format!("http://{a}")}]}}))
		.await;
	assert_eq!(status, StatusCode::OK, "{v}");
	let (mut send, _ep) = h3_connect(&pki, port, "a.test").await.unwrap();
	assert_eq!(h3_request(&mut send, "GET", "https://a.test/", b"").await.1["tag"], "A");

	// deleting the rule closes the UDP port
	assert_eq!(h.delete(&format!("tcp/127.0.0.1/{port}")).await, StatusCode::NO_CONTENT);
	wait_udp_free(port).await;
}

async fn wait_udp_free(port: u16) {
	for _ in 0..50 {
		if std::net::UdpSocket::bind(("127.0.0.1", port)).is_ok() {
			return;
		}
		tokio::time::sleep(Duration::from_millis(100)).await;
	}
	panic!("udp port {port} is still in use");
}

#[tokio::test]
async fn http3_follows_allow_from_and_renewed_certificates() {
	let pki = Pki::new("h3-renew");
	let cert = pki.server("front", &["old.test"]);
	let a = backend("A").await;
	let h = harness().await;

	// clients outside allow_from are refused before the handshake
	let port = free_tcp_udp_port();
	let mut body = h3_rule(port, &cert, a);
	body["allow_from"] = json!(["10.9.9.9"]);
	assert_eq!(h.post(body).await.0, StatusCode::CREATED);
	assert!(h3_connect(&pki, port, "old.test").await.is_err());
	let (_, v) = h.get(&format!("/rules/tcp/127.0.0.1/{port}")).await;
	assert!(v["stats"]["denied"].as_u64().unwrap() >= 1, "{v}");

	let port = free_tcp_udp_port();
	assert_eq!(h.post(h3_rule(port, &cert, a)).await.0, StatusCode::CREATED);
	let (mut send, _ep) = h3_connect(&pki, port, "old.test").await.unwrap();
	assert_eq!(h3_request(&mut send, "GET", "https://old.test/", b"").await.0, StatusCode::OK);
	assert!(h3_connect(&pki, port, "new.test").await.is_err(), "not in the certificate yet");

	// renewed in place, as certbot would; QUIC picks it up like TCP
	let renewed = pki.server("front", &["new.test"]);
	assert_eq!(renewed.cert_file, cert.cert_file);
	let (ok, _) = h.registry.reload_tls().await;
	assert!(ok >= 1);
	let (mut send, _ep) = h3_connect(&pki, port, "new.test").await.unwrap();
	assert_eq!(h3_request(&mut send, "GET", "https://new.test/", b"").await.0, StatusCode::OK);
}

#[tokio::test]
async fn http3_needs_tls_and_a_free_udp_port() {
	let pki = Pki::new("h3-busy");
	let cert = pki.server("front", &["a.test"]);
	let a = backend("A").await;
	let h = harness().await;

	let mut plain = h3_rule(free_tcp_udp_port(), &cert, a);
	plain.as_object_mut().unwrap().remove("tls");
	let (status, v) = h.post(plain).await;
	assert_eq!((status, v["code"].as_str()), (StatusCode::BAD_REQUEST, Some("tls_config")), "{v}");

	// the UDP port is taken: the rule runs over TCP and says why HTTP/3 does not
	let port = free_tcp_udp_port();
	let _taken = std::net::UdpSocket::bind(("127.0.0.1", port)).unwrap();
	let (status, v) = h.post(h3_rule(port, &cert, a)).await;
	assert_eq!(status, StatusCode::CREATED, "{v}");
	assert_eq!(v["state"], "running");
	assert_eq!(v["stats"]["http"]["http3"]["listening"], false, "{v}");
	assert!(v["stats"]["http"]["http3"]["error"].as_str().unwrap().contains("udp"), "{v}");
	assert!(https_head(&pki, port).await.get("alt-svc").is_none(), "no Alt-Svc while HTTP/3 is not answered");
}

/// The authentication middlewares run for HTTP/3 requests too (the same handler).
#[tokio::test]
async fn http3_requests_go_through_basic_auth() {
	let pki = Pki::new("h3-auth");
	let cert = pki.server("front", &["a.test"]);
	let users = std::path::Path::new(&cert.cert_file).with_file_name("users");
	std::fs::write(&users, format!("alice:{}\n", bcrypt::hash("pw", 4).unwrap())).unwrap();
	let h = harness().await;
	let port = free_tcp_udp_port();
	let mut rule = h3_rule(port, &cert, backend("A").await);
	rule["http"]["routes"][0]["middlewares"] = json!(["auth"]);
	rule["http"]["middlewares"] = json!({"auth": {"basic_auth": {"users_file": users}}});
	let (status, v) = h.post(rule).await;
	assert_eq!(status, StatusCode::CREATED, "{v}");
	let (mut send, _ep) = h3_connect(&pki, port, "a.test").await.unwrap();
	assert_eq!(h3_request(&mut send, "GET", "https://a.test/x", b"").await.0, StatusCode::UNAUTHORIZED);
	let auth = format!("Basic {}", base64::Engine::encode(&base64::engine::general_purpose::STANDARD, "alice:pw"));
	let req = hyper::Request::get("https://a.test/x").header("authorization", auth).body(()).unwrap();
	let mut stream = send.send_request(req).await.unwrap();
	stream.finish().await.unwrap();
	assert_eq!(stream.recv_response().await.unwrap().status().as_u16(), 200);
}

/// `cache` (#340) over HTTP/3: a GET ends its stream with the headers and is kept; one that
/// sends DATA frames (no Content-Length) goes to the backend every time.
#[tokio::test]
async fn http3_gets_are_cached_unless_they_carry_a_body() {
	let pki = Pki::new("h3-cache");
	let cert = pki.server("front", &["a.test"]);
	let a = backend("A").await;
	let h = harness().await;
	let port = free_tcp_udp_port();
	let mut rule = h3_rule(port, &cert, a);
	rule["http"]["routes"][0]["middlewares"] = json!(["micro"]);
	rule["http"]["middlewares"] = json!({"micro": {"cache": {"ttl": "10s"}}});
	let (status, v) = h.post(rule).await;
	assert_eq!(status, StatusCode::CREATED, "{v}");
	let (mut send, _ep) = h3_connect(&pki, port, "a.test").await.unwrap();
	let x_cache = |send: &mut H3Send, body: &'static [u8]| {
		let mut send = send.clone();
		async move {
			let req = hyper::Request::get("https://a.test/state.json").body(()).unwrap();
			let mut stream = send.send_request(req).await.unwrap();
			if !body.is_empty() {
				stream.send_data(Bytes::from_static(body)).await.unwrap();
			}
			stream.finish().await.unwrap();
			let resp = stream.recv_response().await.unwrap();
			while stream.recv_data().await.unwrap().is_some() {}
			resp.headers().get("x-cache").map(|v| v.to_str().unwrap().to_string()).unwrap_or_default()
		}
	};
	assert_eq!(x_cache(&mut send, b"body").await, "BYPASS");
	assert_eq!(x_cache(&mut send, b"").await, "MISS");
	assert_eq!(x_cache(&mut send, b"").await, "HIT");
	assert_eq!(x_cache(&mut send, b"body").await, "BYPASS");
}

/// One request with `content-length: length` and `body`; the status, or None when the stream
/// was reset (the client may also see its own sending fail).
async fn h3_post_length(send: &mut H3Send, length: &str, body: &'static [u8]) -> Option<(u16, Bytes)> {
	let req = hyper::Request::post("https://a.test/upload").header("content-length", length).body(()).unwrap();
	let mut stream = send.send_request(req).await.ok()?;
	let _ = stream.send_data(Bytes::from_static(body)).await;
	let _ = stream.finish().await;
	let resp = tokio::time::timeout(Duration::from_secs(5), stream.recv_response()).await.expect("an answer").ok()?;
	let mut out = vec![];
	while let Ok(Some(mut chunk)) = stream.recv_data().await {
		out.extend_from_slice(&chunk.copy_to_bytes(chunk.remaining()));
	}
	Some((resp.status().as_u16(), out.into()))
}

/// #355: h3 does not compare the DATA frames with Content-Length; the proxy does, and a body
/// longer or shorter than it said does not reach the backend as a complete one.
#[tokio::test]
async fn http3_bodies_must_match_their_content_length() {
	let pki = Pki::new("h3-length");
	let cert = pki.server("front", &["a.test"]);
	let h = harness().await;
	let port = free_tcp_udp_port();
	assert_eq!(h.post(h3_rule(port, &cert, backend("A").await)).await.0, StatusCode::CREATED);
	let (mut send, _ep) = h3_connect(&pki, port, "a.test").await.unwrap();

	let (status, body) = h3_post_length(&mut send, "3", b"abc").await.unwrap();
	let v: Value = serde_json::from_slice(&body).unwrap();
	assert_eq!((status, v["body"].as_str()), (200, Some("abc")), "{v}");
	// leading zeros are still a number (RFC 9110 8.6: 1*DIGIT)
	let (status, body) = h3_post_length(&mut send, "05", b"01234").await.unwrap();
	let v: Value = serde_json::from_slice(&body).unwrap();
	assert_eq!((status, v["body"].as_str()), (200, Some("01234")), "{v}");
	for (length, body) in [("5", &b"0123456789"[..]), ("10", &b"abc"[..])] {
		let answer = h3_post_length(&mut send, length, body).await;
		assert!(answer.as_ref().is_none_or(|(status, _)| *status != 200), "content-length {length}: {answer:?}");
	}
	// not a number: a 400 without asking the backend
	for length in ["x", "01x", "-1"] {
		let answer = h3_post_length(&mut send, length, b"").await;
		assert_eq!(answer.as_ref().map(|(status, _)| *status), Some(400), "content-length {length}: {answer:?}");
	}
	// the connection is still good for the next request
	let (status, _) = h3_post_length(&mut send, "2", b"ok").await.unwrap();
	assert_eq!(status, 200);
}

/// #355: one QUIC connection is one connection of the rule's `limits`, held until it ends.
#[tokio::test]
async fn http3_connections_count_in_limits() {
	let pki = Pki::new("h3-limits");
	let cert = pki.server("front", &["a.test"]);
	let h = harness().await;
	let port = free_tcp_udp_port();
	let mut rule = h3_rule(port, &cert, backend("A").await);
	rule["limits"] = json!({"max_connections": 1});
	assert_eq!(h.post(rule).await.0, StatusCode::CREATED);

	let (mut send, ep) = h3_connect(&pki, port, "a.test").await.unwrap();
	assert_eq!(h3_request(&mut send, "GET", "https://a.test/", b"").await.0, StatusCode::OK);
	assert!(h3_connect(&pki, port, "a.test").await.is_err(), "a second connection is over max_connections");
	let (_, v) = h.get(&format!("/rules/tcp/127.0.0.1/{port}")).await;
	assert!(v["stats"]["limited"].as_u64().unwrap() >= 1, "{v}");

	// the first one ends: its place is free again
	drop(send);
	ep.close(0u32.into(), b"bye");
	let mut free = false;
	for _ in 0..50 {
		if let Ok((mut send, _ep)) = h3_connect(&pki, port, "a.test").await {
			assert_eq!(h3_request(&mut send, "GET", "https://a.test/", b"").await.0, StatusCode::OK);
			free = true;
			break;
		}
		tokio::time::sleep(Duration::from_millis(100)).await;
	}
	assert!(free, "the place was not given back");
}

/// #355: a client whose address is not validated gets a Retry before the handshake; it
/// then connects as usual. The packets go through a relay that looks at them.
#[tokio::test]
async fn http3_validates_addresses_with_retry() {
	let pki = Pki::new("h3-retry");
	let cert = pki.server("front", &["a.test"]);
	let h = harness().await;
	let port = free_tcp_udp_port();
	assert_eq!(h.post(h3_rule(port, &cert, backend("A").await)).await.0, StatusCode::CREATED);

	let relay = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
	let relay_port = relay.local_addr().unwrap().port();
	let upstream = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
	upstream.connect(("127.0.0.1", port)).await.unwrap();
	let retries = Arc::new(std::sync::atomic::AtomicUsize::new(0));
	let seen = retries.clone();
	tokio::spawn(async move {
		let (mut a, mut b) = (vec![0u8; 65536], vec![0u8; 65536]);
		let mut client = None;
		loop {
			tokio::select! {
				r = relay.recv_from(&mut a) => {
					let (n, from) = r.unwrap();
					client = Some(from);
					let _ = upstream.send(&a[..n]).await;
				}
				r = upstream.recv(&mut b) => {
					let n = r.unwrap();
					// QUIC v1 long header, packet type Retry (RFC 9000 17.2.5)
					if n > 5 && b[0] & 0xc0 == 0xc0 && (b[0] >> 4) & 0x3 == 0x3 && b[1..5] == [0, 0, 0, 1] {
						seen.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
					}
					if let Some(c) = client {
						let _ = relay.send_to(&b[..n], c).await;
					}
				}
			}
		}
	});
	let (mut send, _ep) = h3_connect(&pki, relay_port, "a.test").await.unwrap();
	assert_eq!(h3_request(&mut send, "GET", "https://a.test/", b"").await.0, StatusCode::OK);
	assert_eq!(retries.load(std::sync::atomic::Ordering::Relaxed), 1);
}

/// A backend answering a GET with 1 MiB, and a POST with the length of its body.
async fn sized_backend() -> SocketAddr {
	let app = axum::Router::new().fallback(|method: axum::http::Method, body: axum::body::Bytes| async move {
		if method == axum::http::Method::GET { vec![b'x'; 1 << 20] } else { body.len().to_string().into_bytes() }
	});
	let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
	let addr = listener.local_addr().unwrap();
	tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
	addr
}

/// #355: the rule's `bandwidth` paces HTTP/3 bodies too, both ways.
#[tokio::test]
async fn http3_bodies_follow_bandwidth() {
	let pki = Pki::new("h3-bandwidth");
	let cert = pki.server("front", &["a.test"]);
	let h = harness().await;
	let port = free_tcp_udp_port();
	let mut rule = h3_rule(port, &cert, sized_backend().await);
	rule["bandwidth"] = json!({"download": "4Mbps", "upload": "4Mbps"});
	assert_eq!(h.post(rule).await.0, StatusCode::CREATED);
	let (mut send, _ep) = h3_connect(&pki, port, "a.test").await.unwrap();

	// 1 MiB at 500 kB/s
	let started = std::time::Instant::now();
	let req = hyper::Request::get("https://a.test/big").body(()).unwrap();
	let mut stream = send.send_request(req).await.unwrap();
	stream.finish().await.unwrap();
	assert_eq!(stream.recv_response().await.unwrap().status().as_u16(), 200);
	let mut n = 0;
	while let Some(chunk) = stream.recv_data().await.unwrap() {
		n += chunk.remaining();
	}
	let took = started.elapsed();
	assert_eq!(n, 1 << 20);
	assert!(took >= Duration::from_millis(1600), "download {took:?}");

	let started = std::time::Instant::now();
	let req = hyper::Request::post("https://a.test/up").body(()).unwrap();
	let mut stream = send.send_request(req).await.unwrap();
	for _ in 0..16 {
		stream.send_data(Bytes::from(vec![b'y'; 64 << 10])).await.unwrap();
	}
	stream.finish().await.unwrap();
	assert_eq!(stream.recv_response().await.unwrap().status().as_u16(), 200);
	let mut out = vec![];
	while let Some(mut chunk) = stream.recv_data().await.unwrap() {
		out.extend_from_slice(&chunk.copy_to_bytes(chunk.remaining()));
	}
	let took = started.elapsed();
	assert_eq!(out, (1 << 20).to_string().into_bytes());
	assert!(took >= Duration::from_millis(1600), "upload {took:?}");
}

/// #355: a request answered without reading its body (here by basic_auth) tells the client
/// to stop sending it, also when the client sends nothing more for a while.
#[tokio::test]
async fn http3_unread_bodies_are_stopped() {
	let pki = Pki::new("h3-stop");
	let cert = pki.server("front", &["a.test"]);
	let users = std::path::Path::new(&cert.cert_file).with_file_name("users");
	std::fs::write(&users, format!("alice:{}\n", bcrypt::hash("pw", 4).unwrap())).unwrap();
	let h = harness().await;
	let port = free_tcp_udp_port();
	let mut rule = h3_rule(port, &cert, backend("A").await);
	rule["http"]["routes"][0]["middlewares"] = json!(["auth"]);
	rule["http"]["middlewares"] = json!({"auth": {"basic_auth": {"users_file": users}}});
	assert_eq!(h.post(rule).await.0, StatusCode::CREATED);
	let (mut send, _ep) = h3_connect(&pki, port, "a.test").await.unwrap();
	let req = hyper::Request::post("https://a.test/upload").body(()).unwrap();
	let mut stream = send.send_request(req).await.unwrap();
	stream.send_data(Bytes::from_static(b"part")).await.unwrap();
	assert_eq!(stream.recv_response().await.unwrap().status().as_u16(), 401);
	// told as soon as the handler lets the body go, not only once the client sends more
	tokio::time::sleep(Duration::from_millis(500)).await;
	let r = stream.send_data(Bytes::from_static(b"more")).await;
	assert!(r.is_err(), "{r:?}");
}

/// #355: QUIC's idle timeout is not shorter than 30 s, and the proxy PINGs quiet connections:
/// a short `global.http.timeouts.idle` (which counts time without requests) does not cut a
/// request whose backend takes longer than it.
#[tokio::test]
async fn http3_slow_backends_outlast_a_short_idle() {
	let pki = Pki::new("h3-idle");
	let cert = pki.server("front", &["a.test"]);
	let spec: rproxy_api::l7::timeouts::HttpTimeoutsSpec = serde_json::from_value(json!({"idle": "1s"})).unwrap();
	spec.check().unwrap();
	let global = rproxy_api::l7::access::HttpGlobal::default().with_timeouts(spec.resolve());
	let h = harness_with_global(rproxy_api::control::auth::Tokens::disabled(), global).await;
	let app = axum::Router::new().fallback(|| async {
		tokio::time::sleep(Duration::from_secs(3)).await;
		"late"
	});
	let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
	let slow = listener.local_addr().unwrap();
	tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
	let port = free_tcp_udp_port();
	assert_eq!(h.post(h3_rule(port, &cert, slow)).await.0, StatusCode::CREATED);
	let (mut send, _ep) = h3_connect(&pki, port, "a.test").await.unwrap();
	let (status, v) = h3_request(&mut send, "GET", "https://a.test/slow", b"").await;
	assert_eq!((status, v.as_str()), (StatusCode::OK, Some("late")));
}

/// A body that has all of its Content-Length is not stopped when the handler is done with it
/// before the end of the stream arrives: a client whose FIN comes a little later (a lost
/// packet, a busy client) finishes its request without an error.
#[tokio::test]
async fn http3_complete_bodies_wait_for_a_late_end() {
	let pki = Pki::new("h3-late-fin");
	let cert = pki.server("front", &["a.test"]);
	let h = harness().await;
	let port = free_tcp_udp_port();
	assert_eq!(h.post(h3_rule(port, &cert, backend("A").await)).await.0, StatusCode::CREATED);
	let (mut send, _ep) = h3_connect(&pki, port, "a.test").await.unwrap();
	let req = hyper::Request::post("https://a.test/upload").header("content-length", "3").body(()).unwrap();
	let mut stream = send.send_request(req).await.unwrap();
	stream.send_data(Bytes::from_static(b"abc")).await.unwrap();
	// the backend answers once it has the 3 bytes, before the client ends its stream
	let resp = tokio::time::timeout(Duration::from_secs(5), stream.recv_response()).await.expect("an answer").unwrap();
	assert_eq!(resp.status().as_u16(), 200);
	let mut out = vec![];
	while let Some(mut chunk) = stream.recv_data().await.unwrap() {
		out.extend_from_slice(&chunk.copy_to_bytes(chunk.remaining()));
	}
	let v: Value = serde_json::from_slice(&out).unwrap();
	assert_eq!(v["body"].as_str(), Some("abc"), "{v}");
	// the proxy is done with the request; its end comes now
	tokio::time::sleep(Duration::from_millis(300)).await;
	let r = stream.finish().await;
	assert!(r.is_ok(), "{r:?}");
}

/// The wait for the end of a complete body is bounded: a client that never ends its stream is
/// told to stop after 5 s (`BODY_END_GRACE`).
#[tokio::test]
async fn http3_complete_bodies_without_an_end_are_stopped() {
	let pki = Pki::new("h3-no-fin");
	let cert = pki.server("front", &["a.test"]);
	let h = harness().await;
	let port = free_tcp_udp_port();
	assert_eq!(h.post(h3_rule(port, &cert, backend("A").await)).await.0, StatusCode::CREATED);
	let (mut send, _ep) = h3_connect(&pki, port, "a.test").await.unwrap();
	let req = hyper::Request::post("https://a.test/upload").header("content-length", "3").body(()).unwrap();
	let mut stream = send.send_request(req).await.unwrap();
	stream.send_data(Bytes::from_static(b"abc")).await.unwrap();
	let resp = tokio::time::timeout(Duration::from_secs(5), stream.recv_response()).await.expect("an answer").unwrap();
	assert_eq!(resp.status().as_u16(), 200);
	while let Some(_chunk) = stream.recv_data().await.unwrap() {}
	// past the grace the stream is stopped, and ending it now fails
	tokio::time::sleep(Duration::from_secs(7)).await;
	let r = stream.finish().await;
	assert!(r.is_err(), "{r:?}");
}

/// Accepts any server certificate (to see what happens after a handshake rproxy completes with
/// a certificate not made for the name).
#[derive(Debug)]
struct AnyCert;

impl rustls::client::danger::ServerCertVerifier for AnyCert {
	fn verify_server_cert(
		&self,
		_: &rustls::pki_types::CertificateDer<'_>,
		_: &[rustls::pki_types::CertificateDer<'_>],
		_: &ServerName<'_>,
		_: &[u8],
		_: rustls::pki_types::UnixTime,
	) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
		Ok(rustls::client::danger::ServerCertVerified::assertion())
	}
	fn verify_tls12_signature(
		&self,
		_: &[u8],
		_: &rustls::pki_types::CertificateDer<'_>,
		_: &rustls::DigitallySignedStruct,
	) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
		Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
	}
	fn verify_tls13_signature(
		&self,
		_: &[u8],
		_: &rustls::pki_types::CertificateDer<'_>,
		_: &rustls::DigitallySignedStruct,
	) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
		Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
	}
	fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
		rproxy_api::tls::crypto_provider().signature_verification_algorithms.supported_schemes()
	}
}

/// How rproxy ends a QUIC connection for `name` whose handshake it completes (any certificate
/// accepted): the application close's code and reason.
async fn quic_close(port: u16, name: &str) -> (u64, Vec<u8>) {
	let mut tls = rustls::ClientConfig::builder_with_provider(Arc::new(rproxy_api::tls::crypto_provider()))
		.with_protocol_versions(&[&rustls::version::TLS13])
		.unwrap()
		.dangerous()
		.with_custom_certificate_verifier(Arc::new(AnyCert))
		.with_no_client_auth();
	tls.alpn_protocols = vec![b"h3".to_vec()];
	let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(tls).unwrap();
	let mut endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
	endpoint.set_default_client_config(quinn::ClientConfig::new(Arc::new(crypto)));
	let conn = tokio::time::timeout(Duration::from_secs(5), endpoint.connect(SocketAddr::from(([127, 0, 0, 1], port)), name).unwrap())
		.await
		.unwrap()
		.unwrap();
	match tokio::time::timeout(Duration::from_secs(5), conn.closed()).await.unwrap() {
		quinn::ConnectionError::ApplicationClosed(c) => (c.error_code.into_inner(), c.reason.to_vec()),
		e => panic!("{name}: {e}"),
	}
}

/// v0.5.5 (docs/DESIGN-v0.5.md 9.5.1): the passthrough names an overlay adds to a static http
/// rule are TCP only; QUIC for them is closed after the handshake (`passthrough name`). The
/// file's names, under an overlay's wildcard too, are answered over HTTP/3.
#[tokio::test]
async fn http3_closes_quic_for_an_overlays_passthrough_names() {
	let pki = Pki::new("h3-overlay-pt");
	let front = pki.server("front", &["a.test"]);
	let tenant = pki.server("tenant", &["custom.test"]);
	let acceptor = pki.acceptor(&tenant);
	let passed = TcpListener::bind("127.0.0.1:0").await.unwrap();
	let passed_addr = passed.local_addr().unwrap();
	tokio::spawn(async move {
		loop {
			let (s, _) = passed.accept().await.unwrap();
			let acceptor = acceptor.clone();
			tokio::spawn(async move {
				if let Ok(mut s) = acceptor.accept(s).await {
					let _ = tokio::io::AsyncWriteExt::write_all(&mut s, b"P").await;
					let _ = tokio::io::AsyncWriteExt::shutdown(&mut s).await;
				}
			});
		}
	});
	let h = harness().await;
	let port = free_tcp_udp_port();
	let mut file = h3_rule(port, &front, backend("A").await);
	file["http"]["routes"][0]["match"] = json!("Host(`a.test`)");
	h.registry.load_static_labeled(vec![("rule #0".into(), serde_json::from_value(file).unwrap())]).await.unwrap();
	let overlay = |names: &[&str]| {
		json!({"tls": {"routes": [{"server_names": names, "remote_addr": "127.0.0.1", "remote_port": passed_addr.port(), "passthrough": true}]}})
	};
	let put = h.http.put(format!("{}/rules/tcp/127.0.0.1/{port}/overlay", h.base));
	let r = put.json(&overlay(&["custom.test"])).send().await.unwrap();
	assert_eq!(r.status(), StatusCode::CREATED, "{}", r.text().await.unwrap());

	// over TCP the name is passed through, certificate and all
	let tcp = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
	let mut s = pki.connector(None).connect(ServerName::try_from("custom.test").unwrap(), tcp).await.unwrap();
	let mut got = vec![];
	tokio::io::AsyncReadExt::read_to_end(&mut s, &mut got).await.unwrap();
	assert_eq!(got, b"P");
	// over QUIC rproxy has no certificate for it (that would make it the file's), and closes it
	assert!(h3_connect(&pki, port, "custom.test").await.is_err(), "rproxy's certificate is not the tenant's");
	assert_eq!(quic_close(port, "custom.test").await, (0x0100, b"passthrough name".to_vec()));
	let (mut send, _ep) = h3_connect(&pki, port, "a.test").await.unwrap();
	assert_eq!(h3_request(&mut send, "GET", "https://a.test/", b"").await.1["tag"], "A");

	// a wildcard over the file's name: the file's name is still answered over HTTP/3
	let r = h.http.put(format!("{}/rules/tcp/127.0.0.1/{port}/overlay", h.base)).json(&overlay(&["**.test"])).send().await.unwrap();
	assert_eq!(r.status(), StatusCode::OK, "{}", r.text().await.unwrap());
	let (mut send, _ep) = h3_connect(&pki, port, "a.test").await.unwrap();
	assert_eq!(h3_request(&mut send, "GET", "https://a.test/", b"").await.1["tag"], "A");
	assert_eq!(quic_close(port, "other.test").await, (0x0100, b"passthrough name".to_vec()));
}

/// [`h3_connect`], with the QUIC connection too, for request streams written by hand.
async fn h3_connect_raw(pki: &Pki, port: u16) -> (H3Send, quinn::Connection, quinn::Endpoint) {
	let mut tls = rustls::ClientConfig::builder_with_provider(Arc::new(rproxy_api::tls::crypto_provider()))
		.with_protocol_versions(&[&rustls::version::TLS13])
		.unwrap()
		.with_root_certificates(pki.roots())
		.with_no_client_auth();
	tls.alpn_protocols = vec![b"h3".to_vec()];
	let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(tls).unwrap();
	let mut endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
	endpoint.set_default_client_config(quinn::ClientConfig::new(Arc::new(crypto)));
	let conn = endpoint.connect(SocketAddr::from(([127, 0, 0, 1], port)), "a.test").unwrap().await.unwrap();
	// the h3 client sends the control stream and its SETTINGS
	let (mut driver, send) = h3::client::new(h3_quinn::Connection::new(conn.clone())).await.unwrap();
	tokio::spawn(async move { std::future::poll_fn(|cx| driver.poll_close(cx)).await });
	(send, conn, endpoint)
}

/// A HEADERS frame of `fields`, QPACK without the dynamic table: `(Some(i), None)` is the
/// static table's line `i`, `(Some(i), Some(v))` its name `i` with `v`, `(None, ..)` a literal
/// name (`name: value`). Everything shorter than 7 bytes per string.
fn headers_frame(fields: &[(Option<u8>, &str)]) -> Vec<u8> {
	let mut block = vec![0u8, 0];
	for (index, text) in fields {
		match (index, text.split_once(": ")) {
			(Some(i), None) => block.push(0xc0 | i),
			(Some(i), Some((_, v))) => {
				block.push(0x50 | i);
				block.push(v.len() as u8);
				block.extend_from_slice(v.as_bytes());
			}
			(None, Some((n, v))) => {
				block.push(0x20 | n.len() as u8);
				block.extend_from_slice(n.as_bytes());
				block.push(v.len() as u8);
				block.extend_from_slice(v.as_bytes());
			}
			(None, None) => unreachable!(),
		}
	}
	let mut frame = vec![0x01, block.len() as u8];
	frame.extend_from_slice(&block);
	frame
}

/// h3 0.0.9 (#469): a request with two `Host` fields (or a pseudo-header twice) is malformed
/// (RFC 9114 §4.3.1): the stream is reset with H3_MESSAGE_ERROR and nothing reaches the
/// backend. Up to h3 0.0.8 the second `Host` went through unchecked.
#[tokio::test]
async fn http3_refuses_requests_with_two_hosts_or_repeated_pseudo_headers() {
	let pki = Pki::new("h3-hosts");
	let cert = pki.server("front", &["a.test", "b.test"]);
	let (a, mut hits) = counting_backend().await;
	let h = harness().await;
	let port = free_tcp_udp_port();
	assert_eq!(h.post(h3_rule(port, &cert, a)).await.0, StatusCode::CREATED);
	let (_send, conn, _ep) = h3_connect_raw(&pki, port).await;
	const GET: Option<u8> = Some(17);
	const HTTPS: Option<u8> = Some(23);
	const ROOT: Option<u8> = Some(1);
	const AUTHORITY: Option<u8> = Some(0);
	let ask = |fields: Vec<(Option<u8>, &'static str)>| {
		let conn = conn.clone();
		async move {
			let (mut tx, mut rx) = conn.open_bi().await.unwrap();
			tx.write_all(&headers_frame(&fields)).await.unwrap();
			tx.finish().unwrap();
			let mut buf = vec![0u8; 4096];
			let mut got = vec![];
			loop {
				match tokio::time::timeout(Duration::from_secs(5), rx.read(&mut buf)).await.expect("an answer") {
					Ok(Some(n)) => got.extend_from_slice(&buf[..n]),
					Ok(None) => return Ok(got),
					Err(quinn::ReadError::Reset(code)) => return Err(code.into_inner()),
					Err(e) => panic!("{e}"),
				}
			}
		}
	};
	// the same request with one Host is answered
	let ok = ask(vec![(GET, ""), (HTTPS, ""), (ROOT, ""), (AUTHORITY, ":authority: a.test"), (None, "host: a.test")]).await;
	assert!(ok.as_ref().is_ok_and(|b| !b.is_empty()), "{ok:?}");
	assert_eq!(hits.recv().await, Some(()));
	const H3_MESSAGE_ERROR: u64 = 0x10e;
	for (what, fields) in [
		("two Host fields", vec![(GET, ""), (HTTPS, ""), (ROOT, ""), (AUTHORITY, ":authority: a.test"), (None, "host: a.test"), (None, "host: b.test")]),
		("two :path", vec![(GET, ""), (HTTPS, ""), (ROOT, ""), (Some(1), ""), (AUTHORITY, ":authority: a.test")]),
		("a pseudo-header after a field", vec![(GET, ""), (HTTPS, ""), (None, "x-a: b"), (ROOT, ""), (AUTHORITY, ":authority: a.test")]),
	] {
		assert_eq!(ask(fields).await, Err(H3_MESSAGE_ERROR), "{what}");
	}
	assert!(tokio::time::timeout(Duration::from_millis(300), hits.recv()).await.is_err(), "nothing reached the backend");
}

/// A backend that answers 200 and tells each request it got.
async fn counting_backend() -> (SocketAddr, tokio::sync::mpsc::UnboundedReceiver<()>) {
	let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
	let app = axum::Router::new().fallback(move || {
		let tx = tx.clone();
		async move {
			let _ = tx.send(());
			"ok"
		}
	});
	let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
	let addr = listener.local_addr().unwrap();
	tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
	(addr, rx)
}
