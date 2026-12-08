//! `http` rules: L7 routing through real sockets (src/l7/server.rs).

mod common;

use std::net::SocketAddr;
use std::time::Duration;

use bytes::Bytes;
use http_body_util::{BodyExt, Empty};
use hyper_util::rt::{TokioExecutor, TokioIo};
use reqwest::StatusCode;
use rustls::pki_types::ServerName;
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use common::pki::Pki;
use common::*;

/// An HTTP backend answering what it received as JSON; `/slow` takes two seconds.
async fn echo_backend(tag: &'static str) -> SocketAddr {
	let app = axum::Router::new().fallback(move |req: axum::extract::Request| async move {
		if req.uri().path() == "/slow" {
			tokio::time::sleep(Duration::from_secs(2)).await;
		}
		// lossy UTF-8: non-ASCII values (obs-text) are shown, not dropped
		let h = |n: &str| req.headers().get(n).map(|v| String::from_utf8_lossy(v.as_bytes()).into_owned()).unwrap_or_default();
		axum::Json(json!({
			"tag": tag, "uri": req.uri().to_string(), "host": h("host"), "xff": h("x-forwarded-for"),
			"proto": h("x-forwarded-proto"), "xhost": h("x-forwarded-host"), "real": h("x-real-ip"),
			"xport": h("x-forwarded-port"), "secret": h("x-secret"), "prefix": h("x-forwarded-prefix"),
			"replaced": h("x-replaced-path"), "xa": h("x-a"), "xb": h("x-b"),
			// every Cookie line, to see whether HTTP/2 cookie fields were joined
			"cookies": req.headers().get_all("cookie").iter().filter_map(|v| v.to_str().ok()).collect::<Vec<_>>(),
		}))
	});
	let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
	let addr = listener.local_addr().unwrap();
	tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
	addr
}

fn http_rule(port: u16, http: Value) -> Value {
	json!({"protocol": "tcp", "listen_addr": "127.0.0.1", "listen_port": port, "http": http})
}

fn url(addr: SocketAddr) -> String {
	format!("http://{addr}")
}

async fn get(port: u16, host: &str, path: &str) -> (StatusCode, Value) {
	let r = reqwest::Client::new()
		.get(format!("http://127.0.0.1:{port}{path}"))
		.header("Host", host)
		.header("X-Forwarded-For", "203.0.113.9")
		.timeout(Duration::from_secs(10))
		.send()
		.await
		.unwrap();
	let status = r.status();
	let text = r.text().await.unwrap();
	(status, serde_json::from_str(&text).unwrap_or(Value::String(text)))
}

#[tokio::test]
async fn routes_by_host_path_and_priority() {
	let h = harness().await;
	let (a, b, c) = (echo_backend("A").await, echo_backend("B").await, echo_backend("C").await);
	let port = free_port();
	let (status, v) = h
		.post(http_rule(
			port,
			json!({
				"routes": [
					{"name": "site", "match": "Host(`a.test`)", "to": url(a)},
					{"name": "api", "match": "Host(`a.test`) && PathPrefix(`/api/`)", "to": url(b)},
					{"name": "forced", "match": "Path(`/api/pinned`) || Query(`pin`)", "priority": 1000, "to": url(c)},
				],
			}),
		))
		.await;
	assert_eq!(status, StatusCode::CREATED, "{v}");
	assert_eq!(v["remote_addr"], "", "{v}");

	assert_eq!(get(port, "a.test", "/").await.1["tag"], "A");
	assert_eq!(get(port, "A.test:8080", "/x").await.1["tag"], "A", "host is compared without port, ignoring case");
	assert_eq!(get(port, "a.test", "/api/v4/users?x=1").await.1["uri"], "/api/v4/users?x=1");
	assert_eq!(get(port, "a.test", "/api/v4").await.1["tag"], "B");
	assert_eq!(get(port, "a.test", "/api/pinned").await.1["tag"], "C");
	assert_eq!(get(port, "b.test", "/?pin").await.1["tag"], "C");
	let (status, _) = get(port, "b.test", "/").await;
	assert_eq!(status, StatusCode::NOT_FOUND, "no route and no default");

	// changes apply to the next request
	let (status, v) = h
		.patch(
			&format!("tcp/127.0.0.1/{port}"),
			json!({"http": {"routes": [{"name": "all", "match": "PathPrefix(`/`)", "to": url(c)}], "default": {"status": 421}}}),
		)
		.await;
	assert_eq!(status, StatusCode::OK, "{v}");
	assert_eq!(get(port, "a.test", "/").await.1["tag"], "C");

	let (_, rules) = h.get("/rules").await;
	let r = &rules.as_array().unwrap()[0];
	assert!(r["stats"]["total_connections"].as_u64().unwrap() >= 1, "{r}");
	assert!(r["stats"]["rx_bytes"].as_u64().unwrap() > 0, "{r}");
}

#[tokio::test]
async fn services_weights_and_defaults() {
	let h = harness().await;
	let (a, b, d) = (echo_backend("A").await, echo_backend("B").await, echo_backend("D").await);
	let port = free_port();
	let (status, v) = h
		.post(http_rule(
			port,
			json!({
				"routes": [{"name": "app", "match": "Host(`app.test`)", "service": "app"}],
				"services": {
					"app": {"servers": [{"url": url(a), "weight": 2}, {"url": url(b)}]},
					"fallback": {"servers": [{"url": format!("{}/base/", url(d))}]},
				},
				"default": {"service": "fallback"},
			}),
		))
		.await;
	assert_eq!(status, StatusCode::CREATED, "{v}");
	let mut tags = vec![];
	for _ in 0..6 {
		tags.push(get(port, "app.test", "/").await.1["tag"].as_str().unwrap().to_string());
	}
	assert_eq!(tags.iter().filter(|t| *t == "A").count(), 4, "{tags:?}");
	assert_eq!(tags.iter().filter(|t| *t == "B").count(), 2, "{tags:?}");
	let (_, v) = get(port, "other.test", "/p?q=1").await;
	assert_eq!((v["tag"].as_str(), v["uri"].as_str()), (Some("D"), Some("/base/p?q=1")), "the server's path is a prefix: {v}");
}

#[tokio::test]
async fn forwarded_headers_and_host() {
	let h = harness().await;
	let a = echo_backend("A").await;
	let port = free_port();
	let (status, v) = h
		.post(http_rule(
			port,
			json!({
				"routes": [
					{"name": "keep", "match": "Host(`keep.test`)", "to": url(a)},
					{"name": "backend", "match": "Host(`own.test`)", "service": "own"},
				],
				"services": {"own": {"servers": [{"url": url(a)}], "pass_host_header": false}},
			}),
		))
		.await;
	assert_eq!(status, StatusCode::CREATED, "{v}");
	let (_, v) = get(port, "keep.test", "/").await;
	assert_eq!(v["host"], "keep.test", "{v}");
	assert_eq!(v["xff"], "127.0.0.1", "the client's own X-Forwarded-For is replaced: {v}");
	assert_eq!(v["real"], "127.0.0.1", "{v}");
	assert_eq!(v["proto"], "http", "{v}");
	assert_eq!(v["xhost"], "keep.test", "{v}");
	assert_eq!(v["xport"], port.to_string(), "{v}");
	let (_, v) = get(port, "own.test", "/").await;
	assert_eq!(v["host"], a.to_string(), "pass_host_header: false sends the backend's host: {v}");
	assert_eq!(v["xhost"], "own.test", "{v}");

	// headers named in Connection are hop-by-hop
	let mut s = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
	s.write_all(b"GET / HTTP/1.1\r\nHost: keep.test\r\nConnection: close, x-secret\r\nX-Secret: 1\r\n\r\n").await.unwrap();
	let mut out = String::new();
	s.read_to_string(&mut out).await.unwrap();
	assert!(out.contains(r#""secret":"""#), "{out}");
}

#[tokio::test]
async fn backend_failures_are_502_and_504() {
	let h = harness().await;
	let a = echo_backend("A").await;
	// a port bound but not listening: connections are refused, and no other test's
	// listener can take it meanwhile (a port that was just free could be)
	let reserved = tokio::net::TcpSocket::new_v4().unwrap();
	reserved.bind("127.0.0.1:0".parse().unwrap()).unwrap();
	let dead = reserved.local_addr().unwrap();
	let port = free_port();
	let (status, v) = h
		.post(http_rule(
			port,
			json!({
				"routes": [
					{"name": "dead", "match": "Host(`dead.test`)", "to": url(dead)},
					{"name": "slow", "match": "Host(`slow.test`)", "service": "slow"},
				],
				"services": {"slow": {"servers": [{"url": url(a)}], "timeouts": {"response": "300ms"}}},
			}),
		))
		.await;
	assert_eq!(status, StatusCode::CREATED, "{v}");
	assert_eq!(get(port, "dead.test", "/").await.0, StatusCode::BAD_GATEWAY);
	assert_eq!(get(port, "slow.test", "/slow").await.0, StatusCode::GATEWAY_TIMEOUT);
	assert_eq!(get(port, "slow.test", "/").await.1["tag"], "A");
}

/// A backend that accepts a WebSocket-style upgrade and then echoes with a prefix.
async fn upgrade_backend() -> SocketAddr {
	let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
	let addr = listener.local_addr().unwrap();
	tokio::spawn(async move {
		loop {
			let (mut s, _) = listener.accept().await.unwrap();
			tokio::spawn(async move {
				let mut head = vec![];
				let mut b = [0u8; 1];
				while !head.ends_with(b"\r\n\r\n") {
					if s.read(&mut b).await.unwrap_or(0) == 0 {
						return;
					}
					head.push(b[0]);
				}
				let head = String::from_utf8_lossy(&head).to_ascii_lowercase();
				if !head.contains("upgrade: websocket") || !head.contains("connection: upgrade") {
					let _ = s.write_all(b"HTTP/1.1 400 Bad Request\r\ncontent-length: 0\r\n\r\n").await;
					return;
				}
				s.write_all(b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n").await.unwrap();
				let mut buf = [0u8; 256];
				while let Ok(n) = s.read(&mut buf).await {
					if n == 0 || s.write_all(&[b"WS:", &buf[..n]].concat()).await.is_err() {
						break;
					}
				}
			});
		}
	});
	addr
}

#[tokio::test]
async fn upgrades_pass_through() {
	let h = harness().await;
	let ws = upgrade_backend().await;
	let port = free_port();
	let (status, v) =
		h.post(http_rule(port, json!({"routes": [{"name": "ws", "match": "Path(`/ws`)", "to": url(ws)}]}))).await;
	assert_eq!(status, StatusCode::CREATED, "{v}");
	let mut s = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
	s.write_all(b"GET /ws HTTP/1.1\r\nHost: ws.test\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n").await.unwrap();
	let mut head = vec![];
	let mut b = [0u8; 1];
	while !head.ends_with(b"\r\n\r\n") {
		assert_eq!(s.read(&mut b).await.unwrap(), 1, "{}", String::from_utf8_lossy(&head));
		head.push(b[0]);
	}
	assert!(head.starts_with(b"HTTP/1.1 101"), "{}", String::from_utf8_lossy(&head));
	s.write_all(b"ping").await.unwrap();
	let mut buf = [0u8; 16];
	let n = tokio::time::timeout(Duration::from_secs(5), s.read(&mut buf)).await.unwrap().unwrap();
	assert_eq!(&buf[..n], b"WS:ping");

	// #333: h2c among the protocols is dropped, websocket still goes through (with other
	// names listed in Connection, which are removed at the start of the request)
	let mut s2 = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
	s2.write_all(b"GET /ws HTTP/1.1\r\nHost: ws.test\r\nConnection: keep-alive, Upgrade, X-Drop\r\nX-Drop: 1\r\nUpgrade: h2c, websocket\r\n\r\n").await.unwrap();
	let mut head = vec![];
	while !head.ends_with(b"\r\n\r\n") {
		assert_eq!(s2.read(&mut b).await.unwrap(), 1, "{}", String::from_utf8_lossy(&head));
		head.push(b[0]);
	}
	assert!(head.starts_with(b"HTTP/1.1 101"), "{}", String::from_utf8_lossy(&head));
	s2.write_all(b"pong").await.unwrap();
	let n = tokio::time::timeout(Duration::from_secs(5), s2.read(&mut buf)).await.unwrap().unwrap();
	assert_eq!(&buf[..n], b"WS:pong");

	// deleting the rule closes upgraded connections too
	assert_eq!(h.delete(&format!("tcp/127.0.0.1/{port}")).await, StatusCode::NO_CONTENT);
	let n = tokio::time::timeout(Duration::from_secs(5), s.read(&mut buf)).await.unwrap().unwrap_or(0);
	assert_eq!(n, 0);
}

/// An HTTPS backend with a certificate from `pki`, answering with a fixed body.
async fn https_backend(pki: &Pki) -> SocketAddr {
	let acceptor = pki.acceptor(&pki.server("back", &["back.test"]));
	let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
	let addr = listener.local_addr().unwrap();
	tokio::spawn(async move {
		loop {
			let (s, _) = listener.accept().await.unwrap();
			let acceptor = acceptor.clone();
			tokio::spawn(async move {
				let Ok(mut s) = acceptor.accept(s).await else { return };
				let mut head = vec![];
				let mut b = [0u8; 1];
				while !head.ends_with(b"\r\n\r\n") {
					if s.read(&mut b).await.unwrap_or(0) == 0 {
						return;
					}
					head.push(b[0]);
				}
				let _ = s.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 6\r\nconnection: close\r\n\r\nsecure").await;
				let _ = s.shutdown().await;
			});
		}
	});
	addr
}

#[tokio::test]
async fn tls_terminate_with_http2_and_https_backends() {
	let pki = Pki::new("l7");
	let front = pki.server("front", &["a.test"]);
	let a = echo_backend("A").await;
	let secure = https_backend(&pki).await;
	let h = harness().await;
	let port = free_port();
	let mut body = http_rule(
		port,
		json!({
			"routes": [
				// as long as the other match: the order decides
				{"name": "secure", "match": "Path(`/secure`)", "to": format!("https://{secure}")},
				{"name": "plain", "match": "PathPrefix(`/`)", "to": url(a)},
			],
		}),
	);
	body["tls"] = json!({
		"mode": "terminate",
		"certificates": [{"cert_file": front.cert_file, "key_file": front.key_file}],
		"upstream": {"server_name": "back.test", "ca_file": pki.ca_file},
	});
	let (status, v) = h.post(body).await;
	assert_eq!(status, StatusCode::CREATED, "{v}");
	assert!(v["tls"]["alpn"].as_array().is_none_or(|a| a.is_empty()), "the settings stay as given: {v}");

	let tcp = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
	let tls = pki.connector_alpn(None, &["h2", "http/1.1"]).connect(ServerName::try_from("a.test").unwrap(), tcp).await.unwrap();
	assert_eq!(tls.get_ref().1.alpn_protocol(), Some(&b"h2"[..]), "HTTP/2 is offered to http rules");
	let (mut sender, conn) = hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(tls)).await.unwrap();
	tokio::spawn(conn);
	let mut send = |path: &str| {
		let req = hyper::Request::get(format!("https://a.test{path}")).body(Empty::<Bytes>::new()).unwrap();
		sender.send_request(req)
	};
	let resp = send("/h2?x").await.unwrap();
	assert_eq!(resp.status(), StatusCode::OK);
	let v: Value = serde_json::from_slice(&resp.into_body().collect().await.unwrap().to_bytes()).unwrap();
	assert_eq!((v["tag"].as_str(), v["uri"].as_str(), v["proto"].as_str()), (Some("A"), Some("/h2?x"), Some("https")), "{v}");
	assert_eq!(v["host"], "a.test", "HTTP/2 :authority becomes Host: {v}");

	let resp = send("/secure").await.unwrap();
	assert_eq!(resp.status(), StatusCode::OK);
	assert_eq!(&resp.into_body().collect().await.unwrap().to_bytes()[..], b"secure", "https:// backend verified with tls.upstream.ca_file");

	// browsers (Chrome) send each cookie as its own HTTP/2 field; an HTTP/1.1 backend
	// must get them joined into one Cookie line (RFC 9113 §8.2.3), or it loses the session
	let req = hyper::Request::get("https://a.test/cookies")
		.header("cookie", "a=1")
		.header("cookie", "_gitlab_session=xyz")
		.header("cookie", "b=2")
		.body(Empty::<Bytes>::new())
		.unwrap();
	let resp = sender.send_request(req).await.unwrap();
	assert_eq!(resp.status(), StatusCode::OK);
	let v: Value = serde_json::from_slice(&resp.into_body().collect().await.unwrap().to_bytes()).unwrap();
	assert_eq!(v["cookies"], json!(["a=1; _gitlab_session=xyz; b=2"]), "{v}");
}

#[tokio::test]
async fn http_rules_refuse_what_does_not_fit() {
	let h = harness().await;
	let routes = json!({"routes": [{"name": "a", "match": "PathPrefix(`/`)", "to": "http://127.0.0.1:1"}]});
	let mut body = http_rule(free_port(), routes.clone());
	body["tls"] = json!({"mode": "sni", "routes": [{"server_name": "a.test", "remote_addr": "127.0.0.1", "remote_port": 1}]});
	assert_eq!(h.post(body).await.0, StatusCode::BAD_REQUEST);
	let mut body = http_rule(free_port(), routes.clone());
	body["protocol"] = json!("udp");
	assert_eq!(h.post(body).await.0, StatusCode::BAD_REQUEST);

	// an L4 rule does not become an http rule
	let a = echo_backend("A").await;
	let port = free_port();
	assert_eq!(h.post(rule("tcp", port, a)).await.0, StatusCode::CREATED);
	let (status, v) = h.patch(&format!("tcp/127.0.0.1/{port}"), json!({"http": routes})).await;
	assert_eq!((status, v["code"].as_str()), (StatusCode::BAD_REQUEST, Some("unsupported")), "{v}");
}

/// URLs with a port, host or characters that another parser reads otherwise are
/// refused with the field, not connected to 80 / 443 (#324): create, PATCH, rule sets.
#[tokio::test]
async fn http_rules_refuse_urls_read_otherwise() {
	let h = harness().await;
	let good = json!({"routes": [{"name": "a", "match": "PathPrefix(`/`)", "to": "http://127.0.0.1:1"}]});
	let route = |to: &str| json!({"routes": [{"name": "a", "match": "PathPrefix(`/`)", "to": to}]});
	for (http, want) in [
		(route("http://127.0.0.1:8a/"), "route a: to"),
		(route("http://169.254.169.254:65536/"), "port"),
		(route("http://127.0.0.1:/"), "port"),
		(route("http://[fe80::1%25eth0]/"), "zone"),
		(route("http://user@127.0.0.1/"), "user"),
		(route("http://127.0.0.1\\@evil/"), "visible ASCII"),
		(route("http://127.1/"), "IPv4"),
		(
			json!({"routes": [{"name": "a", "match": "PathPrefix(`/`)", "service": "s"}],
				"services": {"s": {"servers": [{"url": "http://127.0.0.1:1"}, {"url": "https://b.test:99999"}]}}}),
			"service s: servers[1].url",
		),
		(
			json!({"routes": [{"name": "a", "match": "PathPrefix(`/`)", "to": "http://127.0.0.1:1", "middlewares": ["fa"]}],
				"middlewares": {"fa": {"forward_auth": {"address": "http://127.0.0.1:8a/auth"}}}}),
			"middleware fa: address",
		),
		(
			json!({"routes": [{"name": "a", "match": "PathPrefix(`/`)", "to": "http://127.0.0.1:1", "middlewares": ["sso"]}],
				"middlewares": {"sso": {"oidc": {"issuer": "https://id.test:0", "client_id": "c", "client_secret_file": "/nonexistent/c",
					"cookie_secret_file": "/nonexistent/k"}}}}),
			"middleware sso: issuer",
		),
		(
			json!({"routes": [{"name": "a", "match": "PathPrefix(`/`)", "to": "http://127.0.0.1:1", "middlewares": ["sso"]}],
				"middlewares": {"sso": {"oidc": {"issuer": "https://id.test/realms/x?a=1", "client_id": "c", "client_secret_file": "/nonexistent/c",
					"cookie_secret_file": "/nonexistent/k"}}}}),
			"query",
		),
		(route("http://a..b/"), "label"),
	] {
		let (status, v) = h.post(http_rule(free_port(), http.clone())).await;
		assert_eq!((status, v["code"].as_str()), (StatusCode::BAD_REQUEST, Some("invalid")), "{http}: {v}");
		assert!(v["error"].as_str().unwrap_or("").contains(want), "{want}: {v}");
	}

	// PATCH of a working rule
	let port = free_port();
	assert_eq!(h.post(http_rule(port, good.clone())).await.0, StatusCode::CREATED);
	let (status, v) = h.patch(&format!("tcp/127.0.0.1/{port}"), json!({"http": route("http://127.0.0.1:8a/")})).await;
	assert_eq!((status, v["code"].as_str()), (StatusCode::BAD_REQUEST, Some("invalid")), "{v}");
	let (_, rule) = h.get(&format!("/rules/tcp/127.0.0.1/{port}")).await;
	assert_eq!(rule["http"]["routes"][0]["to"], "http://127.0.0.1:1", "unchanged: {rule}");

	// a rule set
	let r = h
		.http
		.put(format!("{}/rulesets/url-check", h.base))
		.json(&json!({"generation": 1, "rules": [http_rule(free_port(), route("http://127.0.0.1:65536/"))]}))
		.send()
		.await
		.unwrap();
	assert_eq!(r.status(), StatusCode::BAD_REQUEST);
	let v: Value = r.json().await.unwrap();
	assert!(v["error"].as_str().unwrap_or("").contains("route a: to"), "{v}");
}

/// A request without following redirects; returns the response.
async fn raw(port: u16, method: reqwest::Method, host: &str, path: &str, headers: &[(&str, &str)]) -> reqwest::Response {
	let client = reqwest::Client::builder().redirect(reqwest::redirect::Policy::none()).build().unwrap();
	let mut req = client.request(method, format!("http://127.0.0.1:{port}{path}")).header("Host", host);
	for (k, v) in headers {
		// bytes, not &str: http 1.6 refuses non-ASCII in a &str value
		req = req.header(*k, v.as_bytes());
	}
	req.timeout(Duration::from_secs(10)).send().await.unwrap()
}

#[tokio::test]
async fn non_ascii_header_values_are_kept() {
	// header values with bytes 0x80 and above (UTF-8 text) have always been accepted in the
	// `headers` middleware and passed on from clients; http 1.6 refuses them in from_str (#431)
	let h = harness().await;
	let a = echo_backend("A").await;
	let port = free_port();
	let (status, v) = h
		.post(http_rule(
			port,
			json!({
				"routes": [{"name": "r", "match": "PathPrefix(`/`)", "to": url(a), "middlewares": ["jp"]}],
				"middlewares": {"jp": {"headers": {
					"request": {"set": {"X-A": "日本語の値"}},
					"response": {"set": {"X-Served-By": "東京"}},
				}}},
			}),
		))
		.await;
	assert_eq!(status, StatusCode::CREATED, "{v}");
	let r = raw(port, reqwest::Method::GET, "x.test", "/p", &[("x-b", "クライアントの値")]).await;
	assert_eq!(r.status(), StatusCode::OK);
	assert_eq!(r.headers()["x-served-by"].as_bytes(), "東京".as_bytes());
	let v: Value = r.json().await.unwrap();
	assert_eq!((v["xa"].as_str(), v["xb"].as_str()), (Some("日本語の値"), Some("クライアントの値")), "{v}");

	// a PATCH with the same value is accepted as well
	let key = format!("tcp/127.0.0.1/{port}");
	let (status, v) = h
		.patch(
			&key,
			json!({"http": {
				"routes": [{"name": "r", "match": "PathPrefix(`/`)", "to": url(a), "middlewares": ["jp"]}],
				"middlewares": {"jp": {"headers": {"request": {"add": {"X-A": "追加"}}}}},
			}}),
		)
		.await;
	assert_eq!(status, StatusCode::OK, "{v}");
	let (_, v) = get(port, "x.test", "/p").await;
	assert_eq!(v["xa"].as_str(), Some("追加"), "{v}");
}

#[tokio::test]
async fn redirects_and_fixed_answers() {
	let h = harness().await;
	let cdn = echo_backend("CDN").await;
	let port = free_port();
	let (status, v) = h
		.post(http_rule(
			port,
			json!({
				"routes": [
					{"name": "www", "match": "HostRegexp(`^www\\.`)", "middlewares": ["no-www"]},
					{"name": "to-https", "match": "Host(`secure.test`)", "middlewares": ["to-https"]},
					{"name": "cdn-allowed", "match": "Host(`cdn.test`) && PathPrefix(`/file/`)", "to": url(cdn)},
					{"name": "cdn-block", "match": "Host(`cdn.test`)", "middlewares": ["forbidden"]},
				],
				"middlewares": {
					"no-www": {"redirect_regex": {"regex": "^http://www\\.([^/]+)(.*)$", "replacement": "https://$1$2", "permanent": true}},
					"to-https": {"redirect_scheme": {"scheme": "https"}},
					"forbidden": {"respond": {"status": 403, "body": "blocked"}},
				},
			}),
		))
		.await;
	assert_eq!(status, StatusCode::CREATED, "{v}");

	let r = raw(port, reqwest::Method::GET, "secure.test:8080", "/a?b=1", &[]).await;
	assert_eq!((r.status(), r.headers()["location"].to_str().unwrap()), (StatusCode::FOUND, "https://secure.test/a?b=1"));
	let r = raw(port, reqwest::Method::POST, "secure.test", "/", &[]).await;
	assert_eq!(r.status(), StatusCode::TEMPORARY_REDIRECT, "other methods keep method and body");
	let r = raw(port, reqwest::Method::GET, "www.site.test", "/p?q", &[]).await;
	assert_eq!((r.status(), r.headers()["location"].to_str().unwrap()), (StatusCode::MOVED_PERMANENTLY, "https://site.test/p?q"));

	assert_eq!(get(port, "cdn.test", "/file/x").await.1["tag"], "CDN");
	let r = raw(port, reqwest::Method::GET, "cdn.test", "/admin", &[]).await;
	assert_eq!(r.status(), StatusCode::FORBIDDEN);
	assert_eq!(r.text().await.unwrap(), "blocked");
}

#[tokio::test]
async fn ip_allow_headers_and_paths() {
	logs::capture();
	let h = harness().await;
	let a = echo_backend("A").await;
	let port = free_port();
	let (status, v) = h
		.post(http_rule(
			port,
			json!({
				"routes": [
					{"name": "internal", "match": "PathPrefix(`/internal`)", "to": url(a), "middlewares": ["lan"]},
					{"name": "api", "match": "PathPrefix(`/api/`)", "to": url(a), "middlewares": ["sec", "strip"]},
					{"name": "files", "match": "PathPrefix(`/files/`)", "to": url(a), "middlewares": ["rewrite"]},
				],
				"middlewares": {
					"lan": {"ip_allow": {"source_range": ["10.0.0.0/8"]}},
					"sec": {"headers": {
						"request": {"set": {"X-A": "1"}, "remove": ["X-B"]},
						"response": {"set": {"X-Served-By": "rproxy"}},
						"hsts": {"max_age": 31536000},
						"frame_deny": true,
						"cors": {"allow_origins": ["https://app.test"], "allow_methods": ["GET", "POST"], "max_age": 60},
					}},
					"strip": {"strip_prefix": {"prefixes": ["/api"]}},
					"rewrite": {"replace_path_regex": {"regex": "^/files/(.*)$", "replacement": "/storage/$1"}},
				},
			}),
		))
		.await;
	assert_eq!(status, StatusCode::CREATED, "{v}");

	let (status, _) = get(port, "x.test", "/internal/x").await;
	assert_eq!(status, StatusCode::FORBIDDEN, "127.0.0.1 is outside 10.0.0.0/8");
	let v = access_line(port, "/internal/x", 403).await;
	assert_eq!((v["refused_by"].as_str(), v["middleware"].as_str()), (Some("ip_allow"), Some("lan")), "{v}");

	let r = raw(port, reqwest::Method::GET, "x.test", "/api/users?id=1", &[("x-b", "drop me"), ("origin", "https://app.test")]).await;
	assert_eq!(r.headers()["x-served-by"], "rproxy");
	assert_eq!(r.headers()["x-frame-options"], "DENY");
	assert_eq!(r.headers()["access-control-allow-origin"], "https://app.test");
	assert!(r.headers().get("strict-transport-security").is_none(), "HSTS only over https");
	let v: Value = r.json().await.unwrap();
	assert_eq!((v["uri"].as_str(), v["prefix"].as_str()), (Some("/users?id=1"), Some("/api")), "{v}");
	assert_eq!((v["xa"].as_str(), v["xb"].as_str()), (Some("1"), Some("")), "{v}");

	// CORS preflight from an allowed origin is answered by rproxy
	let r = raw(
		port,
		reqwest::Method::OPTIONS,
		"x.test",
		"/api/users",
		&[("origin", "https://app.test"), ("access-control-request-method", "POST")],
	)
	.await;
	assert_eq!(r.status(), StatusCode::NO_CONTENT);
	assert_eq!(r.headers()["access-control-allow-methods"], "GET, POST");
	assert_eq!(r.headers()["access-control-allow-origin"], "https://app.test");
	assert_eq!(r.headers()["access-control-max-age"], "60");

	let (_, v) = get(port, "x.test", "/files/a/b.iso").await;
	assert_eq!((v["uri"].as_str(), v["replaced"].as_str()), (Some("/storage/a/b.iso"), Some("/files/a/b.iso")), "{v}");
}

#[tokio::test]
async fn hsts_over_https() {
	let pki = Pki::new("hsts");
	let front = pki.server("front", &["a.test"]);
	let a = echo_backend("A").await;
	let h = harness().await;
	let port = free_port();
	let mut body = http_rule(
		port,
		json!({
			"routes": [{"name": "all", "match": "PathPrefix(`/`)", "to": url(a), "middlewares": ["hsts"]}],
			"middlewares": {"hsts": {"headers": {"hsts": {"max_age": 60, "include_subdomains": true, "preload": true}}}},
		}),
	);
	body["tls"] = json!({"mode": "terminate", "certificates": [{"cert_file": front.cert_file, "key_file": front.key_file}]});
	let (status, v) = h.post(body).await;
	assert_eq!(status, StatusCode::CREATED, "{v}");

	let tcp = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
	let tls = pki.connector_alpn(None, &["http/1.1"]).connect(ServerName::try_from("a.test").unwrap(), tcp).await.unwrap();
	let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tls)).await.unwrap();
	tokio::spawn(conn);
	let req = hyper::Request::get("/").header("host", "a.test").body(Empty::<Bytes>::new()).unwrap();
	let resp = sender.send_request(req).await.unwrap();
	assert_eq!(resp.headers()["strict-transport-security"], "max-age=60; includeSubDomains; preload");
}

async fn get_with(port: u16, host: &str, path: &str, headers: &[(&str, &str)]) -> (StatusCode, Value) {
	let mut r = reqwest::Client::new().get(format!("http://127.0.0.1:{port}{path}")).header("Host", host);
	for (k, v) in headers {
		r = r.header(*k, *v);
	}
	let r = r.timeout(Duration::from_secs(10)).send().await.unwrap();
	let status = r.status();
	let text = r.text().await.unwrap();
	(status, serde_json::from_str(&text).unwrap_or(Value::String(text)))
}

#[tokio::test]
async fn trusted_proxies_pass_the_client_on() {
	use rproxy_api::control::auth::Tokens;
	use rproxy_api::l7::access::HttpGlobal;
	// the test client connects from 127.0.0.1, which is trusted here
	let h = harness_with_global(Tokens::disabled(), HttpGlobal::without_file(&["127.0.0.0/8".to_string()])).await;
	let a = echo_backend("A").await;
	let port = free_port();
	let (status, v) = h
		.post(http_rule(
			port,
			json!({
				"routes": [
					{"name": "office", "match": "ClientIP(`198.51.100.0/24`)", "to": url(a)},
					{"name": "guarded", "match": "Host(`g.test`)", "to": url(a), "middlewares": ["only-office"]},
				],
				"middlewares": {"only-office": {"ip_allow": {"source_range": ["198.51.100.0/24"]}}},
			}),
		))
		.await;
	assert_eq!(status, StatusCode::CREATED, "{v}");

	let office = [("X-Forwarded-For", "198.51.100.7"), ("X-Forwarded-Proto", "https")];
	let (status, v) = get_with(port, "x.test", "/", &office).await;
	assert_eq!(status, StatusCode::OK, "ClientIP sees the forwarded client: {v}");
	assert_eq!(v["xff"], "198.51.100.7, 127.0.0.1", "the chain is extended: {v}");
	assert_eq!(v["real"], "198.51.100.7", "{v}");
	assert_eq!(v["proto"], "https", "a trusted proxy's X-Forwarded-Proto is kept: {v}");
	// the rightmost untrusted hop counts; what the client put further left does not
	let forged = [("X-Forwarded-For", "198.51.100.7, 203.0.113.9")];
	assert_eq!(get_with(port, "x.test", "/", &forged).await.0, StatusCode::NOT_FOUND);
	assert_eq!(get_with(port, "g.test", "/", &office).await.0, StatusCode::OK);
	assert_eq!(get_with(port, "g.test", "/", &forged).await.0, StatusCode::FORBIDDEN);
	assert_eq!(get_with(port, "g.test", "/", &[]).await.0, StatusCode::FORBIDDEN, "the proxy itself is not in the range");
}

#[tokio::test]
async fn untrusted_clients_cannot_claim_an_address() {
	let h = harness().await;
	let a = echo_backend("A").await;
	let port = free_port();
	let rule = http_rule(port, json!({"routes": [{"name": "office", "match": "ClientIP(`198.51.100.0/24`)", "to": url(a)}]}));
	assert_eq!(h.post(rule).await.0, StatusCode::CREATED);
	let (status, _) = get_with(port, "x.test", "/", &[("X-Forwarded-For", "198.51.100.7")]).await;
	assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn requests_are_counted_by_route_and_status() {
	let h = harness().await;
	let a = echo_backend("A").await;
	let port = free_port();
	let rule = http_rule(
		port,
		json!({
			"routes": [
				{"name": "site", "match": "Host(`a.test`)", "to": url(a)},
				{"name": "gone", "match": "Host(`gone.test`)", "middlewares": ["410"]},
			],
			"middlewares": {"410": {"respond": {"status": 410}}},
		}),
	);
	let (status, v) = h.post(rule).await;
	assert_eq!(status, StatusCode::CREATED, "{v}");
	for _ in 0..3 {
		assert_eq!(get(port, "a.test", "/").await.0, StatusCode::OK);
	}
	assert_eq!(get(port, "gone.test", "/").await.0, StatusCode::GONE);
	assert_eq!(get(port, "nowhere.test", "/").await.0, StatusCode::NOT_FOUND);

	// counted when the response body has been sent; allow the server a moment
	let path = format!("/rules/tcp/127.0.0.1/{port}");
	let mut stats = Value::Null;
	for _ in 0..50 {
		stats = h.get(&path).await.1["stats"]["http"].clone();
		if stats["requests"] == 5 {
			break;
		}
		tokio::time::sleep(Duration::from_millis(20)).await;
	}
	assert_eq!(stats["requests"], 5, "{stats}");
	assert_eq!(stats["by_status"], json!({"2xx": 3, "4xx": 2}), "{stats}");
	assert_eq!(stats["routes"]["site"], json!({"requests": 3, "by_status": {"2xx": 3}}), "{stats}");
	assert_eq!(stats["routes"]["gone"]["by_status"], json!({"4xx": 1}), "{stats}");
	assert_eq!(stats["routes"]["(none)"]["requests"], 1, "{stats}");

	let text = h.http.get(format!("{}/metrics", h.base)).send().await.unwrap().text().await.unwrap();
	let labels = format!("protocol=\"tcp\",listen=\"127.0.0.1:{port}\",route=\"site\"");
	assert!(text.contains(&format!("rproxy_http_requests_total{{{labels},code=\"2xx\"}} 3")), "{text}");
	assert!(text.contains(&format!("rproxy_http_request_duration_seconds_count{{{labels}}} 3")), "{text}");
	assert!(text.contains(&format!("rproxy_http_request_duration_seconds_bucket{{{labels},le=\"+Inf\"}} 3")), "{text}");
	assert!(text.contains("# TYPE rproxy_http_request_duration_seconds histogram"), "{text}");
}

/// The access line of `path` on the rule at `port` with `status`.
async fn access_line(port: u16, path: &str, status: u16) -> Value {
	let rule = format!("tcp/127.0.0.1:{port}");
	logs::wait_for(&format!("http.access {path} {status}"), |v| {
		v["event"] == "http.access" && v["rule"] == rule.as_str() && v["path"] == path && v["status"] == status
	})
	.await
}

#[tokio::test]
async fn rate_limits_and_in_flight() {
	logs::capture();
	let h = harness().await;
	let a = echo_backend("A").await;
	let port = free_port();
	let rule = http_rule(
		port,
		json!({
			"routes": [
				{"name": "login", "match": "Path(`/login`)", "to": url(a), "middlewares": ["per-ip"]},
				{"name": "api", "match": "PathPrefix(`/api/`)", "to": url(a), "middlewares": ["per-key"]},
				{"name": "slow", "match": "Path(`/slow`)", "to": url(a), "middlewares": ["one-at-a-time"]},
			],
			"middlewares": {
				"per-ip": {"rate_limit": {"average": 1, "period": "1m", "burst": 2}},
				"per-key": {"rate_limit": {"average": 1, "period": "1m", "source": "header:X-Api-Key"}},
				"one-at-a-time": {"in_flight": {"amount": 1}},
			},
		}),
	);
	let (status, v) = h.post(rule).await;
	assert_eq!(status, StatusCode::CREATED, "{v}");

	// the burst, then 429 with Retry-After (a token every 60 s)
	for _ in 0..2 {
		assert_eq!(get(port, "a.test", "/login").await.0, StatusCode::OK);
	}
	let r = raw(port, reqwest::Method::GET, "a.test", "/login", &[]).await;
	assert_eq!(r.status(), StatusCode::TOO_MANY_REQUESTS);
	let retry: u64 = r.headers()["retry-after"].to_str().unwrap().parse().unwrap();
	assert!((1..=60).contains(&retry), "{retry}");

	// each key has its own bucket (no burst: one request)
	for key in ["k1", "k2"] {
		assert_eq!(raw(port, reqwest::Method::GET, "a.test", "/api/x", &[("X-Api-Key", key)]).await.status(), StatusCode::OK);
	}
	let r = raw(port, reqwest::Method::GET, "a.test", "/api/x", &[("X-Api-Key", "k1")]).await;
	assert_eq!(r.status(), StatusCode::TOO_MANY_REQUESTS);

	// in_flight: a second request while the first (2 s) runs is refused; the place comes back after
	let first = tokio::spawn(async move { get(port, "a.test", "/slow").await.0 });
	tokio::time::sleep(Duration::from_millis(500)).await;
	assert_eq!(get(port, "a.test", "/slow").await.0, StatusCode::TOO_MANY_REQUESTS);
	assert_eq!(first.await.unwrap(), StatusCode::OK);
	let mut again = StatusCode::TOO_MANY_REQUESTS;
	for _ in 0..50 {
		again = get(port, "a.test", "/slow").await.0;
		if again == StatusCode::OK {
			break;
		}
		tokio::time::sleep(Duration::from_millis(20)).await;
	}
	assert_eq!(again, StatusCode::OK, "the place is freed when the response has been sent");
	// the access log says which middleware refused
	let v = access_line(port, "/login", 429).await;
	assert_eq!((v["refused_by"].as_str(), v["middleware"].as_str()), (Some("rate_limit"), Some("per-ip")), "{v}");
	let v = access_line(port, "/slow", 429).await;
	assert_eq!((v["refused_by"].as_str(), v["middleware"].as_str()), (Some("in_flight"), Some("one-at-a-time")), "{v}");

	let (_, v) = h.get(&format!("/rules/tcp/127.0.0.1/{port}")).await;
	let stats = &v["stats"]["http"];
	assert_eq!(stats["limited"], 3, "{stats}");
	assert_eq!(stats["routes"]["login"]["limited"], json!({"per-ip": 1}), "{stats}");
	assert_eq!(stats["routes"]["slow"]["limited"], json!({"one-at-a-time": 1}), "{stats}");
	let text = h.http.get(format!("{}/metrics", h.base)).send().await.unwrap().text().await.unwrap();
	let labels = format!("protocol=\"tcp\",listen=\"127.0.0.1:{port}\",route=\"api\",middleware=\"per-key\"");
	assert!(text.contains(&format!("rproxy_http_limited_total{{{labels}}} 1")), "{text}");

	// bad settings are refused when the rule is written
	let mut bad = http_rule(
		free_port(),
		json!({
			"routes": [{"name": "x", "match": "PathPrefix(`/`)", "to": url(a), "middlewares": ["l"]}],
			"middlewares": {"l": {"rate_limit": {"average": 1, "source": "header:bad name"}}},
		}),
	);
	let (status, v) = h.post(bad.clone()).await;
	assert_eq!((status, v["code"].as_str()), (StatusCode::BAD_REQUEST, Some("invalid")), "{v}");
	bad["http"]["middlewares"]["l"] = json!({"in_flight": {"amount": 0}});
	assert_eq!(h.post(bad).await.0, StatusCode::BAD_REQUEST);
}

/// `csp` and `referrer_policy` of `headers`, and the matchers that look at the
/// method, the path by regex, headers and query parameters, through real requests.
#[tokio::test]
async fn security_headers_and_matchers_by_method_header_and_query() {
	let h = harness().await;
	let (a, b, c, d, e) = (echo_backend("A").await, echo_backend("B").await, echo_backend("C").await, echo_backend("D").await, echo_backend("E").await);
	let port = free_port();
	let (status, v) = h
		.post(http_rule(
			port,
			json!({
				"routes": [
					{"name": "staging", "match": "HeaderRegexp(`X-Env`, `^stag(e|ing)$`)", "to": url(b), "priority": 50},
					{"name": "versioned", "match": "QueryRegexp(`v`, `^[0-9]+$`)", "to": url(c), "priority": 40},
					{"name": "writes", "match": "Method(`POST`, `PUT`)", "to": url(d), "priority": 30},
					{"name": "regex", "match": "PathRegexp(`^/re/[a-z]+$`)", "to": url(e), "priority": 20},
					{"name": "all", "match": "PathPrefix(`/`)", "to": url(a), "middlewares": ["sec"], "priority": 1},
				],
				"middlewares": {"sec": {"headers": {"csp": "default-src 'self'", "referrer_policy": "no-referrer", "content_type_nosniff": true}}},
			}),
		))
		.await;
	assert_eq!(status, StatusCode::CREATED, "{v}");
	let tag = |r: reqwest::Response| async move { r.json::<Value>().await.unwrap()["tag"].as_str().unwrap_or("").to_string() };

	let r = raw(port, reqwest::Method::GET, "m.test", "/page", &[]).await;
	assert_eq!(r.headers()["content-security-policy"], "default-src 'self'");
	assert_eq!(r.headers()["referrer-policy"], "no-referrer");
	assert_eq!(r.headers()["x-content-type-options"], "nosniff");
	assert_eq!(tag(r).await, "A");

	assert_eq!(tag(raw(port, reqwest::Method::GET, "m.test", "/", &[("X-Env", "staging")]).await).await, "B");
	assert_eq!(tag(raw(port, reqwest::Method::GET, "m.test", "/", &[("X-Env", "stage")]).await).await, "B");
	assert_eq!(tag(raw(port, reqwest::Method::GET, "m.test", "/", &[("X-Env", "production")]).await).await, "A");
	assert_eq!(tag(raw(port, reqwest::Method::GET, "m.test", "/x?v=12", &[]).await).await, "C");
	assert_eq!(tag(raw(port, reqwest::Method::GET, "m.test", "/x?v=1a", &[]).await).await, "A", "the value must match");
	assert_eq!(tag(raw(port, reqwest::Method::POST, "m.test", "/x", &[]).await).await, "D");
	assert_eq!(tag(raw(port, reqwest::Method::PUT, "m.test", "/x", &[]).await).await, "D");
	assert_eq!(tag(raw(port, reqwest::Method::DELETE, "m.test", "/x", &[]).await).await, "A");
	assert_eq!(tag(raw(port, reqwest::Method::GET, "m.test", "/re/abc", &[]).await).await, "E");
	assert_eq!(tag(raw(port, reqwest::Method::GET, "m.test", "/re/abc1", &[]).await).await, "A");
	let r = raw(port, reqwest::Method::GET, "m.test", "/re/abc", &[]).await;
	assert!(r.headers().get("content-security-policy").is_none(), "only on routes with the middleware");
}

/// `tls.upstream.insecure_skip_verify` accepts an https backend whose
/// certificate cannot be verified; without it such a backend is a 502.
#[tokio::test]
async fn upstream_insecure_skip_verify() {
	let pki = Pki::new("l7-insecure");
	let front = pki.server("front", &["front.test"]);
	let secure = https_backend(&pki).await;
	let h = harness().await;
	let port = free_port();
	let tls = |upstream: Value| {
		json!({"mode": "terminate", "certificates": [{"cert_file": front.cert_file, "key_file": front.key_file}], "upstream": upstream})
	};
	let http = json!({"routes": [{"name": "all", "match": "PathPrefix(`/`)", "to": format!("https://{secure}")}]});
	let mut body = http_rule(port, http.clone());
	body["tls"] = tls(json!({"insecure_skip_verify": true}));
	let (status, v) = h.post(body).await;
	assert_eq!(status, StatusCode::CREATED, "{v}");
	assert_eq!(v["tls"]["upstream"]["insecure_skip_verify"], true, "{v}");

	let get = || async {
		let tcp = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
		let tls = pki.connector(None).connect(ServerName::try_from("front.test").unwrap(), tcp).await.unwrap();
		let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tls)).await.unwrap();
		tokio::spawn(conn);
		let req = hyper::Request::get("/").header("host", "front.test").body(Empty::<Bytes>::new()).unwrap();
		let resp = sender.send_request(req).await.unwrap();
		let status = resp.status();
		(status, resp.into_body().collect().await.unwrap().to_bytes())
	};
	let (status, body) = get().await;
	assert_eq!((status, &body[..]), (StatusCode::OK, &b"secure"[..]), "the test CA is not trusted, but verification is off");

	// verified again (Mozilla's roots, which do not know the test CA): refused
	let (status, v) = h.patch(&format!("tcp/127.0.0.1/{port}"), json!({"http": http, "tls": tls(json!({}))})).await;
	assert_eq!(status, StatusCode::OK, "{v}");
	assert_eq!(get().await.0, StatusCode::BAD_GATEWAY);
}
