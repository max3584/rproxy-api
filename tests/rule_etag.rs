//! A rule's `ETag` and `If-Match` (v0.5.5, `features.rule_etag`, docs/DESIGN-v0.5.md 9.3, 9.4):
//! the view's `etag` (the rule's settings only) and the `ETag` of `GET /rules/{key}`, `POST` and
//! `PATCH`; `If-Match` on `PATCH` / `DELETE` (dry runs too), `412 precondition_failed` when it
//! does not match or there is no rule, after the owner and again under the rules lock;
//! `If-None-Match` is `400`; `updated_by` / `updated_at` in the view.

mod common;

use std::path::PathBuf;

use reqwest::{Method, StatusCode};
use serde_json::{json, Value};

use common::*;
use rproxy_api::control::auth::Tokens;
use rproxy_api::core::registry::ChangeCheck;
use rproxy_api::core::rule::{Key, Protocol, RuleRequest, UpdateRequest};

fn sha(s: &str) -> String {
	use sha2::Digest;
	sha2::Sha256::digest(s.as_bytes()).iter().map(|b| format!("{b:02x}")).collect()
}

/// `a` and `b` without `admin`, `root` with it.
async fn with_tokens(tag: &str) -> (Harness, PathBuf) {
	let dir = std::env::temp_dir().join(format!("rproxy-it-etag-{tag}-{}", std::process::id()));
	let _ = std::fs::remove_dir_all(&dir);
	std::fs::create_dir_all(&dir).unwrap();
	let file = dir.join("tokens.yaml");
	std::fs::write(
		&file,
		format!(
			"tokens:\n  - {{name: a, sha256: {}, scopes: [rules:read, rules:write]}}\n  - {{name: b, sha256: {}, scopes: [rules:read, rules:write]}}\n  - {{name: root, sha256: {}, scopes: [admin]}}\n",
			sha("a"),
			sha("b"),
			sha("root")
		),
	)
	.unwrap();
	(harness_with(Tokens::from_file(file).unwrap()).await, dir)
}

/// (status, ETag header, body).
async fn send(
	h: &Harness,
	method: Method,
	path: &str,
	token: &str,
	headers: &[(&str, &str)],
	body: Option<Value>,
) -> (StatusCode, Option<String>, Value) {
	let mut r = h.http.request(method, format!("{}{path}", h.base)).bearer_auth(token);
	for (k, v) in headers {
		r = r.header(*k, *v);
	}
	if let Some(b) = body {
		r = r.json(&b);
	}
	let r = r.send().await.unwrap();
	let status = r.status();
	let etag = r.headers().get("etag").map(|v| v.to_str().unwrap().to_string());
	(status, etag, r.json().await.unwrap_or(Value::Null))
}

fn path(port: u16) -> String {
	format!("/rules/tcp/127.0.0.1/{port}")
}

fn targets(port: u16) -> Value {
	json!({"remote_addr": "127.0.0.1", "remote_port": port})
}

fn precondition_failed((status, _, v): (StatusCode, Option<String>, Value), what: &str) {
	assert_eq!((status, v["code"].as_str()), (StatusCode::PRECONDITION_FAILED, Some("precondition_failed")), "{what}: {v}");
}

#[tokio::test]
async fn rules_have_an_etag_of_their_settings() {
	let (h, dir) = with_tokens("view").await;
	let backend = tcp_backend("E:").await;
	let port = free_port();
	let (status, created, v) = send(&h, Method::POST, "/rules", "a", &[], Some(rule("tcp", port, backend))).await;
	assert_eq!(status, StatusCode::CREATED, "{v}");
	let etag = v["etag"].as_str().unwrap().to_string();
	assert!(etag.starts_with("r-") && etag.len() == 18, "{etag}");
	assert_eq!(created.as_deref(), Some(format!("\"{etag}\"").as_str()));
	let (status, header, v) = send(&h, Method::GET, &path(port), "b", &[], None).await;
	assert_eq!(
		(status, header.as_deref(), v["etag"].as_str()),
		(StatusCode::OK, Some(format!("\"{etag}\"").as_str()), Some(etag.as_str()))
	);
	let (_, _, list) = send(&h, Method::GET, "/rules", "b", &[], None).await;
	assert!(list.as_array().unwrap().iter().any(|r| r["etag"] == etag.as_str()), "{list}");
	let first = v.clone();
	// a dynamic rule made by a token: who made and changed it
	assert_eq!((&v["created_by"], &v["updated_by"]), (&json!("a"), &json!("a")), "{v}");

	// another setting, another etag; back to the same settings, the same etag (A -> B -> A)
	let (status, patched, v) = send(
		&h,
		Method::PATCH,
		&path(port),
		"root",
		&[],
		Some(json!({"remote_addr": "127.0.0.1", "remote_port": backend.port(), "udp_idle_secs": 50})),
	)
	.await;
	assert_eq!(status, StatusCode::OK, "{v}");
	let other = v["etag"].as_str().unwrap().to_string();
	assert_ne!(other, etag);
	assert_eq!(patched.as_deref(), Some(format!("\"{other}\"").as_str()));
	assert_eq!((&v["created_by"], &v["updated_by"]), (&json!("a"), &json!("root")), "{v}");
	let mut back = targets(backend.port());
	back["udp_idle_secs"] = first["udp_idle_secs"].clone();
	let (_, _, v) = send(&h, Method::PATCH, &path(port), "a", &[], Some(back)).await;
	assert_eq!(v["etag"], etag.as_str(), "A -> B -> A: {v}");
	// the state does not change it
	assert_eq!(send(&h, Method::GET, &path(port), "a", &[], None).await.2["etag"], etag.as_str());
	std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn if_match_on_patch_and_delete() {
	let (h, dir) = with_tokens("if-match").await;
	let backend = tcp_backend("I:").await;
	let port = free_port();
	let (_, header, v) = send(&h, Method::POST, "/rules", "a", &[], Some(rule("tcp", port, backend))).await;
	let (header, etag) = (header.unwrap(), v["etag"].as_str().unwrap().to_string());
	let stale = "\"r-0000000000000000\"";

	// a mismatch: 412, dry runs too, and nothing changes
	for p in [path(port), format!("{}?dry_run=true", path(port))] {
		precondition_failed(send(&h, Method::PATCH, &p, "a", &[("if-match", stale)], Some(targets(9))).await, "PATCH");
		precondition_failed(send(&h, Method::DELETE, &p, "a", &[("if-match", stale)], None).await, "DELETE");
	}
	assert_eq!(send(&h, Method::GET, &path(port), "a", &[], None).await.2["remote_port"], backend.port());
	// another token's rule: not_owner first (it does not learn whether the etag matches)
	let (status, _, v) = send(&h, Method::PATCH, &path(port), "b", &[("if-match", stale)], Some(targets(9))).await;
	assert_eq!((status, v["code"].as_str()), (StatusCode::FORBIDDEN, Some("not_owner")), "{v}");
	// If-None-Match has no use here
	for method in [Method::PATCH, Method::DELETE] {
		let body = (method == Method::PATCH).then(|| targets(9));
		let (status, _, v) = send(&h, method, &path(port), "a", &[("if-none-match", "*")], body).await;
		assert_eq!((status, v["code"].as_str()), (StatusCode::BAD_REQUEST, Some("invalid")), "{v}");
	}

	// matching: the header's quoted value, the body's value, W/ and a list, *
	let (status, _, v) =
		send(&h, Method::PATCH, &format!("{}?dry_run=true", path(port)), "a", &[("if-match", &header)], Some(targets(9))).await;
	assert_eq!(status, StatusCode::OK, "{v}");
	let (status, _, v) = send(&h, Method::PATCH, &path(port), "a", &[("if-match", &etag)], Some(targets(backend.port()))).await;
	assert_eq!(status, StatusCode::OK, "{v}");
	let weak_list = format!("{stale}, W/{header}");
	let (status, _, v) = send(&h, Method::PATCH, &path(port), "a", &[("if-match", &weak_list)], Some(targets(backend.port()))).await;
	assert_eq!(status, StatusCode::OK, "{v}");
	let (status, _, v) = send(&h, Method::PATCH, &path(port), "root", &[("if-match", "*")], Some(targets(backend.port()))).await;
	assert_eq!(status, StatusCode::OK, "{v}");
	// a change makes the old etag stale for the next one
	let (_, _, v) = send(
		&h,
		Method::PATCH,
		&path(port),
		"a",
		&[],
		Some(json!({"remote_addr": "127.0.0.1", "remote_port": backend.port(), "udp_idle_secs": 45})),
	)
	.await;
	assert_ne!(v["etag"], etag.as_str());
	precondition_failed(send(&h, Method::DELETE, &path(port), "a", &[("if-match", &header)], None).await, "the etag before the change");
	let now = format!("\"{}\"", v["etag"].as_str().unwrap());
	assert_eq!(send(&h, Method::DELETE, &path(port), "a", &[("if-match", &now)], None).await.0, StatusCode::NO_CONTENT);

	// no rule: 412 with If-Match (* too), 404 without
	precondition_failed(send(&h, Method::DELETE, &path(port), "a", &[("if-match", "*")], None).await, "no rule, *");
	precondition_failed(send(&h, Method::PATCH, &path(port), "a", &[("if-match", &now)], Some(targets(9))).await, "no rule");
	precondition_failed(
		send(&h, Method::PATCH, &format!("{}?dry_run=true", path(port)), "a", &[("if-match", "*")], Some(targets(9))).await,
		"no rule, dry run",
	);
	assert_eq!(send(&h, Method::DELETE, &path(port), "a", &[], None).await.0, StatusCode::NOT_FOUND);
	std::fs::remove_dir_all(dir).unwrap();
}

/// Static rules have an etag too; a PATCH / DELETE of one is `409 static` with `If-Match` as
/// without; rules of sets `409 owned`.
#[tokio::test]
async fn static_rules_and_rules_of_sets_answer_as_before() {
	let (h, dir) = with_tokens("static").await;
	let backend = tcp_backend("T:").await;
	let port = free_port();
	let req: RuleRequest = serde_json::from_value(rule("tcp", port, backend)).unwrap();
	h.registry.load_static(vec![req]).await.unwrap();
	let (status, header, v) = send(&h, Method::GET, &path(port), "a", &[], None).await;
	assert!(status == StatusCode::OK && header.is_some() && v["etag"].is_string(), "{v}");
	assert!(v.get("created_by").is_none() && v.get("updated_by").is_none(), "{v}");
	for tag in ["\"r-0000000000000000\"", header.as_deref().unwrap()] {
		let (status, _, v) = send(&h, Method::PATCH, &path(port), "root", &[("if-match", tag)], Some(targets(9))).await;
		assert_eq!((status, v["code"].as_str()), (StatusCode::CONFLICT, Some("static")), "{v}");
		let (status, _, v) = send(&h, Method::DELETE, &format!("{}?dry_run=true", path(port)), "root", &[("if-match", tag)], None).await;
		assert_eq!((status, v["code"].as_str()), (StatusCode::CONFLICT, Some("static")), "{v}");
	}
	let set_port = free_port();
	let (status, _, v) =
		send(&h, Method::PUT, "/rulesets/s", "a", &[], Some(json!({"generation": 1, "rules": [rule("tcp", set_port, backend)]}))).await;
	assert_eq!(status, StatusCode::OK, "{v}");
	let (_, _, v) = send(&h, Method::GET, &path(set_port), "a", &[], None).await;
	assert!(v["etag"].is_string() && v.get("updated_by").is_none(), "a set's rule: {v}");
	let (status, _, v) = send(&h, Method::DELETE, &path(set_port), "a", &[("if-match", "\"r-0000000000000000\"")], None).await;
	assert_eq!((status, v["code"].as_str()), (StatusCode::CONFLICT, Some("owned")), "{v}");
	// the rule's etag is not in the set's: the set's etag stays as it was
	let (_, _, before) = send(&h, Method::GET, "/rulesets/s", "a", &[], None).await;
	assert!(before["etag"].as_str().unwrap().starts_with("g1-"), "{before}");
	std::fs::remove_dir_all(dir).unwrap();
}

/// `If-Match` is compared again where the change takes the rules lock: a change made between
/// the API's first check and the lock is not overwritten. Deterministic: the registry is called
/// as the handler calls it after its first check passed.
#[tokio::test]
async fn if_match_is_checked_again_under_the_rules_lock() {
	let (h, dir) = with_tokens("lock").await;
	let backend = tcp_backend("L:").await;
	let port = free_port();
	let key = Key { protocol: Protocol::Tcp, listen: format!("127.0.0.1:{port}").parse().unwrap() };
	let (_, _, v) = send(&h, Method::POST, "/rules", "a", &[], Some(rule("tcp", port, backend))).await;
	let read = v["etag"].as_str().unwrap().to_string();
	// another change after the client read the rule
	let (status, _, _) = send(
		&h,
		Method::PATCH,
		&path(port),
		"a",
		&[],
		Some(json!({"remote_addr": "127.0.0.1", "remote_port": backend.port(), "udp_idle_secs": 61})),
	)
	.await;
	assert_eq!(status, StatusCode::OK);
	let req: UpdateRequest = serde_json::from_value(targets(9)).unwrap();
	let check = ChangeCheck { if_match: Some(&read), by: Some("b"), ..ChangeCheck::default() };
	assert_eq!(h.registry.update_checked(&key, req.clone(), check).await.expect_err("refused").code, "precondition_failed");
	assert_eq!(h.registry.take_checked(&key, check).await.err().expect("refused").code, "precondition_failed");
	let (_, _, v) = send(&h, Method::GET, &path(port), "a", &[], None).await;
	assert_eq!(
		(&v["remote_port"], &v["udp_idle_secs"], &v["updated_by"]),
		(&json!(backend.port()), &json!(61), &json!("a")),
		"unchanged: {v}"
	);
	// with the current etag both go through
	let now = v["etag"].as_str().unwrap().to_string();
	let check = ChangeCheck { if_match: Some(&now), by: Some("b"), ..ChangeCheck::default() };
	let view = h.registry.update_checked(&key, req, check).await.unwrap();
	assert_eq!(view.updated_by.as_deref(), Some("b"));
	let check = ChangeCheck { if_match: view.etag.as_deref(), by: Some("b"), ..ChangeCheck::default() };
	h.registry.stop_taken(h.registry.take_checked(&key, check).await.unwrap(), None).await;
	// the key is free now: If-Match is 412
	let check = ChangeCheck { if_match: Some("*"), ..ChangeCheck::default() };
	assert_eq!(h.registry.take_checked(&key, check).await.err().expect("refused").code, "precondition_failed");
	std::fs::remove_dir_all(dir).unwrap();
}
