//! End-to-end tests of the control API: rule lifecycle, errors, auth, restore.

mod common;

use std::time::{Duration, Instant};

use reqwest::StatusCode;
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};

use common::*;
use rproxy_api::control::auth::Tokens;

#[tokio::test]
async fn tcp_lifecycle_stops_immediately_and_port_is_reusable() {
	let h = harness().await;
	let backend = tcp_backend("A:").await;
	let port = free_port();

	let (status, view) = h.post(rule("TCP", port, backend)).await;
	assert_eq!(status, StatusCode::CREATED, "{view}");
	assert_eq!(view["protocol"], "tcp");
	assert_eq!(view["state"], "running");
	assert_eq!(view["udp_idle_secs"], 30);

	let mut conn = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
	assert_eq!(roundtrip(&mut conn, "hi").await, "A:hi");
	wait_for(&h, &format!("/rules/tcp/127.0.0.1/{port}"), |v| v["connections"] == 1).await;

	let started = Instant::now();
	assert_eq!(h.delete(&format!("tcp/127.0.0.1/{port}")).await, StatusCode::NO_CONTENT);
	assert!(started.elapsed() < Duration::from_secs(1), "STOP took {:?}", started.elapsed());

	// the established connection is closed too
	let mut buf = [0u8; 16];
	let n = tokio::time::timeout(Duration::from_secs(1), conn.read(&mut buf)).await.unwrap().unwrap_or(0);
	assert_eq!(n, 0);
	assert!(TcpStream::connect(("127.0.0.1", port)).await.is_err());

	let (status, _) = h.post(rule("tcp", port, backend)).await;
	assert_eq!(status, StatusCode::CREATED);
}

#[tokio::test]
async fn update_retargets_new_tcp_connections_at_once() {
	let h = harness().await;
	let (a, b) = (tcp_backend("A:").await, tcp_backend("B:").await);
	let port = free_port();
	h.post(rule("tcp", port, a)).await;

	let mut old = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
	assert_eq!(roundtrip(&mut old, "1").await, "A:1");

	let (status, view) = h
		.patch(&format!("tcp/127.0.0.1/{port}"), json!({"remote_addr": "127.0.0.1", "remote_port": b.port()}))
		.await;
	assert_eq!(status, StatusCode::OK, "{view}");
	assert_eq!(view["resolved"][0], b.to_string());

	let mut new = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
	assert_eq!(roundtrip(&mut new, "2").await, "B:2");
	assert_eq!(roundtrip(&mut old, "3").await, "A:3", "existing connections keep their backend");
}

#[tokio::test]
async fn errors_use_the_api_format() {
	let h = harness().await;
	let backend = tcp_backend("A:").await;
	let port = free_port();
	h.post(rule("tcp", port, backend)).await;

	let (status, v) = h.post(rule("tcp", port, backend)).await;
	assert_eq!((status, v["code"].as_str()), (StatusCode::CONFLICT, Some("already_exists")));

	let held = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
	let busy = held.local_addr().unwrap().port();
	let (status, v) = h.post(rule("tcp", busy, backend)).await;
	assert_eq!((status, v["code"].as_str()), (StatusCode::CONFLICT, Some("bind_failed")));
	let (_, rules) = h.get("/rules").await;
	assert_eq!(rules.as_array().unwrap().len(), 1, "a failed create leaves nothing behind");

	let (status, v) = h.post(json!({"protocol": "tcp"})).await;
	assert_eq!((status, v["code"].as_str()), (StatusCode::BAD_REQUEST, Some("invalid")));

	// PROXY protocol v1 is text over tcp (udp takes proxy_v2)
	let mut udp_v1 = rule("udp", free_udp_port(), backend);
	udp_v1["source_ip"] = json!("proxy_v1");
	let (status, v) = h.post(udp_v1).await;
	assert_eq!((status, v["code"].as_str()), (StatusCode::BAD_REQUEST, Some("unsupported")));

	let mut unresolvable = rule("tcp", free_port(), backend);
	unresolvable["remote_addr"] = json!("nowhere.invalid");
	let (status, v) = h.post(unresolvable).await;
	assert_eq!((status, v["code"].as_str()), (StatusCode::BAD_GATEWAY, Some("resolve_failed")));

	assert_eq!(h.delete("tcp/127.0.0.1/1").await, StatusCode::NOT_FOUND);
	let (status, v) = h.get("/nope").await;
	assert_eq!((status, v["code"].as_str()), (StatusCode::NOT_FOUND, Some("not_found")));
}

#[tokio::test]
async fn bearer_token_is_required_when_configured() {
	let dir = std::env::temp_dir().join(format!("rproxy-it-{}", std::process::id()));
	std::fs::create_dir_all(&dir).unwrap();
	let file = dir.join("tokens");
	std::fs::write(&file, "secret\n").unwrap();
	let h = harness_with(Tokens::from_file(file).unwrap()).await;

	let (status, v) = h.get("/rules").await;
	assert_eq!((status, v["code"].as_str()), (StatusCode::UNAUTHORIZED, Some("unauthorized")));
	let r = h.http.get(format!("{}/rules", h.base)).bearer_auth("secret").send().await.unwrap();
	assert_eq!(r.status(), StatusCode::OK);
	let r = h.http.get(format!("{}/healthz", h.base)).send().await.unwrap();
	assert_eq!(r.status(), StatusCode::OK);
	std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn token_scopes_and_ports_are_enforced() {
	use sha2::{Digest, Sha256};
	let hex = |t: &str| Sha256::digest(t.as_bytes()).iter().map(|b| format!("{b:02x}")).collect::<String>();
	let dir = std::env::temp_dir().join(format!("rproxy-it-scopes-{}", std::process::id()));
	std::fs::create_dir_all(&dir).unwrap();
	let file = dir.join("tokens.yaml");
	let (mine, other) = (free_port(), free_port());
	std::fs::write(
		&file,
		format!(
			"tokens:\n  - {{name: reader, sha256: {}, scopes: [rules:read]}}\n  - {{name: deploy, sha256: {}, scopes: [rules:write], allow_listen_ports: '{mine}'}}\n  - {{name: root, sha256: {}, scopes: [admin]}}\n",
			hex("r"),
			hex("d"),
			hex("a")
		),
	)
	.unwrap();
	let h = harness_with(Tokens::from_file(file).unwrap()).await;
	let backend = tcp_backend("S:").await;
	let call = |method: reqwest::Method, path: &str, token: &str, body: Option<serde_json::Value>| {
		let mut r = h.http.request(method, format!("{}{path}", h.base)).bearer_auth(token);
		if let Some(b) = body {
			r = r.json(&b);
		}
		async move {
			let r = r.send().await.unwrap();
			let status = r.status();
			(status, r.json::<serde_json::Value>().await.unwrap_or_default())
		}
	};
	use reqwest::Method as M;

	assert_eq!(call(M::GET, "/rules", "r", None).await.0, StatusCode::OK);
	assert_eq!(call(M::GET, "/capabilities", "d", None).await.0, StatusCode::OK, "any token reads capabilities");
	let (status, v) = call(M::POST, "/rules", "r", Some(rule("tcp", mine, backend))).await;
	assert_eq!((status, v["code"].as_str()), (StatusCode::FORBIDDEN, Some("forbidden")), "{v}");
	assert!(v["error"].as_str().unwrap().contains("rules:write"), "{v}");
	assert_eq!(call(M::GET, "/metrics", "r", None).await.0, StatusCode::FORBIDDEN);
	assert_eq!(call(M::GET, "/rules", "d", None).await.0, StatusCode::FORBIDDEN, "write does not include read");

	let (status, v) = call(M::POST, "/rules", "d", Some(rule("tcp", other, backend))).await;
	assert_eq!((status, v["code"].as_str()), (StatusCode::FORBIDDEN, Some("forbidden")), "outside allow_listen_ports: {v}");
	let (status, v) = call(M::POST, "/rules", "d", Some(rule("tcp", mine, backend))).await;
	assert_eq!(status, StatusCode::CREATED, "{v}");
	let (status, _) = call(M::POST, "/rules", "a", Some(rule("tcp", other, backend))).await;
	assert_eq!(status, StatusCode::CREATED);
	let (status, _) = call(M::DELETE, &format!("/rules/tcp/127.0.0.1/{other}"), "d", None).await;
	assert_eq!(status, StatusCode::FORBIDDEN, "cannot delete another port's rule");
	let (status, _) = call(M::DELETE, &format!("/rules/tcp/127.0.0.1/{mine}"), "d", None).await;
	assert_eq!(status, StatusCode::NO_CONTENT);
	assert_eq!(call(M::GET, "/metrics", "a", None).await.0, StatusCode::OK);
	std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn udp_sessions_follow_updates_and_port_is_reusable() {
	let h = harness().await;
	let (a, b) = (udp_backend("A:").await, udp_backend("B:").await);
	let port = free_udp_port();

	let (status, v) = h.post(rule("udp", port, a)).await;
	assert_eq!(status, StatusCode::CREATED, "{v}");
	let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
	client.connect(("127.0.0.1", port)).await.unwrap();
	assert_eq!(udp_roundtrip(&client, "1").await, "A:1");

	h.patch(&format!("udp/127.0.0.1/{port}"), json!({"remote_addr": "127.0.0.1", "remote_port": b.port()})).await;
	// the live session switches too, once the session task sees the change
	poll_until("the session to answer from B", Duration::from_secs(3), || async { udp_roundtrip(&client, "2").await == "B:2" }).await;

	let started = Instant::now();
	assert_eq!(h.delete(&format!("udp/127.0.0.1/{port}")).await, StatusCode::NO_CONTENT);
	assert!(started.elapsed() < Duration::from_secs(1));

	// the socket is released, so the same port can be opened again right away
	let (status, v) = h.post(rule("udp", port, a)).await;
	assert_eq!(status, StatusCode::CREATED, "{v}");
	assert_eq!(udp_roundtrip(&client, "3").await, "A:3");
}

#[tokio::test]
async fn udp_sessions_expire_after_idle_timeout() {
	let h = harness().await;
	let backend = udp_backend("A:").await;
	let port = free_udp_port();
	let mut body = rule("udp", port, backend);
	body["udp_idle_secs"] = json!(1);
	h.post(body).await;

	let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
	client.connect(("127.0.0.1", port)).await.unwrap();
	udp_roundtrip(&client, "x").await;
	let path = format!("/rules/udp/127.0.0.1/{port}");
	wait_for(&h, &path, |v| v["connections"] == 1).await;
	wait_for(&h, &path, |v| v["connections"] == 0).await;
}

#[tokio::test]
async fn proxy_protocol_v2_header_carries_the_client() {
	let h = harness().await;
	let backend = TcpListener::bind("127.0.0.1:0").await.unwrap();
	let target = backend.local_addr().unwrap();
	let port = free_port();
	let mut body = rule("tcp", port, target);
	body["source_ip"] = json!("proxy_v2");
	h.post(body).await;

	let mut client = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
	let client_port = client.local_addr().unwrap().port();
	client.write_all(b"payload").await.unwrap();

	let (mut upstream, _) = backend.accept().await.unwrap();
	let mut header = [0u8; 28];
	upstream.read_exact(&mut header).await.unwrap();
	assert_eq!(&header[..12], b"\r\n\r\n\0\r\nQUIT\n");
	assert_eq!(&header[12..16], &[0x21, 0x11, 0, 12]);
	assert_eq!(&header[16..20], &[127, 0, 0, 1]);
	assert_eq!(u16::from_be_bytes([header[24], header[25]]), client_port);
	assert_eq!(u16::from_be_bytes([header[26], header[27]]), port);
	let mut payload = [0u8; 7];
	upstream.read_exact(&mut payload).await.unwrap();
	assert_eq!(&payload, b"payload");
}

#[tokio::test]
async fn drain_waits_for_connections_to_finish() {
	let h = harness().await;
	let backend = tcp_backend("A:").await;
	let port = free_port();
	h.post(rule("tcp", port, backend)).await;
	let mut conn = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
	roundtrip(&mut conn, "x").await;

	let path = format!("tcp/127.0.0.1/{port}?drain_secs=5");
	let delete = tokio::spawn({
		let url = format!("{}/rules/{path}", h.base);
		let http = h.http.clone();
		async move { http.delete(url).send().await.unwrap().status() }
	});
	tokio::time::sleep(Duration::from_millis(200)).await;
	assert!(!delete.is_finished(), "delete should wait while the connection is open");
	assert_eq!(roundtrip(&mut conn, "y").await, "A:y", "draining connections keep working");
	drop(conn);
	let status = tokio::time::timeout(Duration::from_secs(2), delete).await.unwrap().unwrap();
	assert_eq!(status, StatusCode::NO_CONTENT);
}

#[tokio::test]
async fn restore_retries_rules_whose_target_does_not_resolve_yet() {
	let h = harness().await;
	let backend = tcp_backend("A:").await;
	let port = free_port();
	let rules = serde_json::from_value(json!([{
		"protocol": "tcp", "listen_addr": "127.0.0.1", "listen_port": port,
		"remote_addr": "backend.test", "remote_port": backend.port(),
	}]))
	.unwrap();
	h.registry.restore(rules).await;

	let path = format!("/rules/tcp/127.0.0.1/{port}");
	let (_, v) = h.get(&path).await;
	assert_eq!(v["state"], "failed");
	assert!(v["error"].as_str().unwrap().contains("backend.test"));

	h.names.lock().unwrap().insert("backend.test".into(), vec![backend]);
	wait_for(&h, &path, |v| v["state"] == "running").await;
	let mut conn = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
	assert_eq!(roundtrip(&mut conn, "ok").await, "A:ok");
}

#[tokio::test]
async fn dns_outage_keeps_forwarding_to_cached_address() {
	let h = harness().await;
	let backend = tcp_backend("A:").await;
	h.names.lock().unwrap().insert("svc.test".into(), vec![backend]);
	let port = free_port();
	let mut body = rule("tcp", port, backend);
	body["remote_addr"] = json!("svc.test");
	let (status, _) = h.post(body).await;
	assert_eq!(status, StatusCode::CREATED);

	h.names.lock().unwrap().clear();
	tokio::time::sleep(Duration::from_millis(300)).await; // several failed refreshes
	let mut conn = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
	assert_eq!(roundtrip(&mut conn, "still").await, "A:still");
}

#[tokio::test]
async fn metrics_and_capabilities() {
	let h = harness().await;
	let backend = tcp_backend("A:").await;
	let port = free_port();
	h.post(rule("tcp", port, backend)).await;
	let mut conn = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
	roundtrip(&mut conn, "abc").await;
	drop(conn);
	wait_for(&h, &format!("/rules/tcp/127.0.0.1/{port}"), |v| v["connections"] == 0).await;

	let text = h.http.get(format!("{}/metrics", h.base)).send().await.unwrap().text().await.unwrap();
	let labels = format!("protocol=\"tcp\",listen=\"127.0.0.1:{port}\"");
	assert!(text.contains(&format!("rproxy_rule_up{{{labels}}} 1")), "{text}");
	assert!(text.contains(&format!("rproxy_connections_total{{{labels}}} 1")), "{text}");
	assert!(text.contains(&format!("rproxy_bytes_total{{{labels},direction=\"rx\"}} 3")), "{text}");

	let (_, v) = h.get(&format!("/rules/tcp/127.0.0.1/{port}")).await;
	assert_eq!(v["stats"]["total_connections"], 1);
	assert_eq!(v["stats"]["rx_bytes"], 3);
	assert_eq!(v["stats"]["tx_bytes"], 5);
	assert!(v["started_at"].as_u64().unwrap() > 1_700_000_000);

	let (_, caps) = h.get("/capabilities").await;
	assert_eq!(caps["version"], env!("CARGO_PKG_VERSION"));
	assert_eq!(caps["transparent"], false);
	assert_eq!(caps["transparent_ipv6"], false);
	assert_eq!(caps["source_ip"], json!(["proxy", "proxy_v1", "proxy_v2"]));
}

#[tokio::test]
async fn interfaces_and_reserved_addresses() {
	let h = harness().await;
	let (status, v) = h.get("/interfaces").await;
	assert_eq!(status, StatusCode::OK, "{v}");
	let list = v["interfaces"].as_array().unwrap();
	assert!(list.iter().any(|i| i["addr"] == "127.0.0.1" && i["loopback"] == true), "{v}");
	assert!(list.iter().all(|i| i["name"].is_string() && (i["family"] == "ipv4" || i["family"] == "ipv6")));
	assert_eq!(v["reserved"][0]["port"], 1);

	// the harness reserves 127.0.0.1:1 as if the control API listened there
	let backend = tcp_backend("A:").await;
	let mut clash = rule("tcp", 1, backend);
	clash["listen_addr"] = json!("0.0.0.0");
	let (status, v) = h.post(clash).await;
	assert_eq!((status, v["code"].as_str()), (StatusCode::CONFLICT, Some("reserved")), "{v}");
	// a range that covers the port clashes too; udp on the same port does not
	let mut range = rule("tcp", 1, backend);
	range["listen_port_end"] = json!(3);
	assert_eq!(h.post(range).await.1["code"], "reserved");
	let (_, v) = h.post(rule("udp", 1, backend)).await;
	assert_ne!(v["code"], "reserved", "{v}");
}

/// v0.3 settings: the shape is checked, and `features` says what this build
/// runs (everything, now that ACME is built in).
#[tokio::test]
async fn v0_3_settings_are_validated() {
	let h = harness().await;
	let backend = tcp_backend("H:").await;
	let (_, caps) = h.get("/capabilities").await;
	assert_eq!(caps["features"]["http"], true, "{caps}");
	let kinds = caps["features"]["middlewares"].as_array().unwrap();
	for kind in ["compress", "oidc", "forward_auth", "basic_auth"] {
		assert!(kinds.contains(&json!(kind)), "every middleware kind works now: {caps}");
	}
	assert_eq!(caps["features"]["services"], json!(["health_check", "sticky", "balance", "outlier_detection", "protocol", "tls"]), "{caps}");

	let mut body = rule("tcp", free_port(), backend);
	body["http"] = json!({"routes": [{"name": "all", "match": "PathPrefix(`/`)", "to": "http://127.0.0.1:1"}]});
	let (status, v) = h.post(body.clone()).await;
	assert_eq!((status, v["code"].as_str()), (StatusCode::BAD_REQUEST, Some("invalid")), "{v}");
	assert!(v["error"].as_str().unwrap().contains("http.services"), "remote_addr is not for http rules: {v}");

	let obj = body.as_object_mut().unwrap();
	obj.remove("remote_addr");
	obj.remove("remote_port");

	// secret files that do not exist are a mistake in the settings
	let mut missing = body.clone();
	missing["http"]["middlewares"] = json!({"sso": {"oidc": {"issuer": "https://id.example", "client_id": "rproxy",
		"client_secret_file": "/nonexistent/oidc.secret", "cookie_secret_file": "/nonexistent/oidc.cookie"}}});
	missing["http"]["routes"][0]["middlewares"] = json!(["sso"]);
	let (status, v) = h.post(missing).await;
	assert_eq!((status, v["code"].as_str()), (StatusCode::BAD_REQUEST, Some("invalid")), "{v}");
	assert!(v["error"].as_str().unwrap().contains("client_secret_file"), "{v}");
	let mut later = body.clone();
	later["source_ip"] = json!("proxy_v2");
	assert_eq!(h.post(later).await.0, StatusCode::BAD_REQUEST, "PROXY headers are not for http rules");

	body["http"]["routes"][0]["match"] = json!("Hots(`x`)");
	let (status, v) = h.post(body.clone()).await;
	assert_eq!((status, v["code"].as_str()), (StatusCode::BAD_REQUEST, Some("invalid")), "{v}");
	assert!(v["error"].as_str().unwrap().contains("unknown matcher"), "{v}");

	body["http"] = json!({"routes": [], "teleport": true});
	assert_eq!(h.post(body).await.0, StatusCode::BAD_REQUEST, "unknown fields are refused");

	// acme certificates need global.acme in the settings file (tests/acme.rs)
	assert_eq!(caps["features"]["acme"], true, "{caps}");
	let mut acme = rule("tcp", free_port(), backend);
	acme["tls"] = json!({"mode": "terminate", "certificates": [{"acme": "le", "domains": ["a.example.com"]}]});
	let (status, v) = h.post(acme).await;
	assert_eq!((status, v["code"].as_str()), (StatusCode::BAD_REQUEST, Some("invalid")), "{v}");
	assert!(v["error"].as_str().unwrap().contains("global.acme is not configured"), "{v}");
}

/// Refused requests are in the audit log with the client and why (never the
/// token), at most 20 at once per client; changes carry the client too.
#[tokio::test]
async fn refusals_and_changes_are_audited_with_the_client() {
	logs::capture();
	let dir = std::env::temp_dir().join(format!("rproxy-it-audit-{}", std::process::id()));
	std::fs::create_dir_all(&dir).unwrap();
	let file = dir.join("tokens.yaml");
	use sha2::{Digest, Sha256};
	let hex = |t: &str| Sha256::digest(t.as_bytes()).iter().map(|b| format!("{b:02x}")).collect::<String>();
	std::fs::write(
		&file,
		format!(
			"tokens:\n  - {{name: reader, sha256: {}, scopes: [rules:read]}}\n  - {{name: root, sha256: {}, scopes: [admin]}}\n",
			hex("read-secret"),
			hex("root-secret")
		),
	)
	.unwrap();
	// the lockout (#167) is off here: the flood below is about the log
	let off = rproxy_api::control::hardening::LockoutConfig { failures: 0, ..Default::default() };
	let h = harness_with(Tokens::from_file(file).unwrap().with_lockout(off)).await;
	let port = free_port();
	let path = format!("/rules/tcp/127.0.0.1/{port}");
	let send = |method: reqwest::Method, token: Option<&str>| {
		let mut r = h.http.request(method, format!("{}{path}", h.base));
		if let Some(t) = token {
			r = r.bearer_auth(t);
		}
		async move { r.send().await.unwrap().status() }
	};
	let audit = |outcome: &'static str| {
		let path = path.clone();
		move |v: &serde_json::Value| v["event"] == "audit" && v["outcome"] == outcome && v["path"] == path.as_str()
	};

	assert_eq!(send(reqwest::Method::GET, None).await, StatusCode::UNAUTHORIZED);
	let v = logs::wait_for("401 without a token", audit("unauthorized")).await;
	assert_eq!((v["client"].as_str(), v["reason"].as_str(), v["method"].as_str()), (Some("127.0.0.1"), Some("missing"), Some("GET")), "{v}");
	assert_eq!(send(reqwest::Method::GET, Some("wrong-secret")).await, StatusCode::UNAUTHORIZED);
	let v = logs::wait_for("401 with a bad token", |v| audit("unauthorized")(v) && v["reason"] == "invalid").await;
	assert!(!v.to_string().contains("wrong-secret"), "the token is never logged: {v}");

	assert_eq!(send(reqwest::Method::DELETE, Some("read-secret")).await, StatusCode::FORBIDDEN);
	let v = logs::wait_for("403", audit("forbidden")).await;
	assert_eq!((v["client"].as_str(), v["token"].as_str(), v["scope"].as_str()), (Some("127.0.0.1"), Some("reader"), Some("rules:write")), "{v}");
	assert!(!v.to_string().contains("read-secret"), "{v}");

	// a change: who (token) and from where (client)
	let backend = tcp_backend("A:").await;
	let r = h.http.post(format!("{}/rules", h.base)).bearer_auth("root-secret").json(&rule("tcp", port, backend)).send().await.unwrap();
	assert_eq!(r.status(), StatusCode::CREATED);
	let rule_key = format!("tcp/127.0.0.1:{port}");
	let v = logs::wait_for("the create audit", |v| v["event"] == "audit" && v["action"] == "create" && v["rule"] == rule_key.as_str()).await;
	assert_eq!((v["client"].as_str(), v["token"].as_str(), v["outcome"].as_str()), (Some("127.0.0.1"), Some("root"), Some("ok")), "{v}");

	// a flood of bad tokens: 20 lines at once (minus those above), then the next says how many were left out
	for _ in 0..30 {
		assert_eq!(send(reqwest::Method::GET, Some("flood")).await, StatusCode::UNAUTHORIZED);
	}
	let logged = logs::lines(|v| audit("unauthorized")(v) || audit("forbidden")(v)).len();
	assert!((20..=28).contains(&logged), "{logged} lines");
	tokio::time::sleep(Duration::from_millis(1100)).await;
	assert_eq!(send(reqwest::Method::GET, Some("flood")).await, StatusCode::UNAUTHORIZED);
	let v = logs::wait_for("the line after the flood", |v| audit("unauthorized")(v) && v["suppressed"].as_u64() > Some(0)).await;
	assert!(v["suppressed"].as_u64().unwrap() >= 3, "{v}");
	let text = h.http.get(format!("{}/metrics", h.base)).bearer_auth("root-secret").send().await.unwrap().text().await.unwrap();
	let n: u64 = text.lines().find_map(|l| l.strip_prefix("rproxy_log_suppressed_total ")).unwrap().parse().unwrap();
	assert!(n >= 3, "{text}");
	assert!(text.lines().any(|l| l.starts_with("rproxy_log_dropped_total ")), "lines the writer dropped (#357): {text}");
	std::fs::remove_dir_all(dir).unwrap();
}
