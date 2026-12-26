//! A removal left half done (a kill or a failed delete) is finished at the next write, not
//! only at the next start (#240). A binary of its own: the store's directory is process-wide
//! and every write of any test (`PUT /certs`) clears the `.removing-*` leftovers, so next to
//! the other tests of `cert_api.rs` the leftover made here could be cleared by another
//! test's write before this one's own (the test failed at the `fs::write` of the leftover).

mod common;

use std::fs;
use std::path::PathBuf;
use std::sync::OnceLock;

use reqwest::StatusCode;
use serde_json::{json, Value};

use common::pki::{Issued, Pki};
use common::*;

/// The store of this test binary (one per process: the store's directory is process-wide).
fn store() -> PathBuf {
	static DIR: OnceLock<PathBuf> = OnceLock::new();
	DIR.get_or_init(|| {
		rproxy_api::net::files::private_umask();
		let dir = std::env::temp_dir().join(format!("rproxy-certs-leftovers-{}", std::process::id()));
		let _ = fs::remove_dir_all(&dir);
		rproxy_api::tls::named::set_dir(dir.clone());
		rproxy_api::tls::named::prepare().unwrap();
		dir
	})
	.clone()
}

fn body(issued: &Issued) -> Value {
	json!({"cert": issued.cert.pem(), "key": issued.key.serialize_pem()})
}

async fn put(h: &Harness, name: &str, body: &Value) -> StatusCode {
	h.http.put(format!("{}/certs/{name}", h.base)).json(body).send().await.unwrap().status()
}

/// A removal left half done (a kill or a failed delete) is finished at the next write,
/// not only at the next start.
#[tokio::test]
async fn leftovers_of_a_removal_are_cleaned_at_the_next_write() {
	let store = store();
	let h = harness().await;
	let pki = Pki::new("certs-clean");
	let leftover = store.join(".removing-gone-1");
	fs::create_dir_all(leftover.join("0123456789abcdef")).unwrap();
	fs::write(leftover.join("0123456789abcdef").join("tls.key"), "half").unwrap();
	let status = put(&h, "site-clean", &body(&pki.server("clean.pem", &["clean.test"]))).await;
	assert_eq!(status, StatusCode::CREATED);
	assert!(!leftover.exists(), "the leftover is still there");
	assert_eq!(h.http.delete(format!("{}/certs/site-clean", h.base)).send().await.unwrap().status(), StatusCode::NO_CONTENT);
	let rest: Vec<_> = fs::read_dir(&store).unwrap().flatten().map(|e| e.file_name()).filter(|n| n.to_string_lossy().starts_with(".removing-")).collect();
	assert!(rest.is_empty(), "{rest:?}");
}
