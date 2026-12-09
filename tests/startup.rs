//! Starting the real binary: configuration mistakes stop it, problems in the
//! environment (permissions, a busy port) leave it running in a restricted
//! mode that recovers once the problem is gone.

mod common;

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use serde_json::json;

use common::pki::Pki;
use common::*;

struct Rproxy {
	child: Child,
	out: PathBuf,
}

impl Drop for Rproxy {
	fn drop(&mut self) {
		let _ = self.child.kill();
		let _ = self.child.wait();
	}
}

impl Rproxy {
	fn start(dir: &Path, api_port: u16, env: &[(&str, &str)]) -> Rproxy {
		let out = dir.join("stdout.log");
		let child = Command::new(env!("CARGO_BIN_EXE_rproxy-api"))
			.current_dir(dir) // no .env from the repository
			.env_clear()
			.env("RPROXY_API_PORT", api_port.to_string())
			.env("RPROXY_API_RETRY_SECS", "1")
			.envs(env.iter().copied())
			.stdout(fs::File::create(&out).unwrap())
			.stderr(Stdio::piped())
			.spawn()
			.unwrap();
		Rproxy { child, out }
	}

	fn log(&self) -> String {
		fs::read_to_string(&self.out).unwrap_or_default()
	}

	/// Waits for the process to exit and returns (success, stderr + stdout).
	fn exited(mut self) -> (bool, String) {
		let deadline = Instant::now() + Duration::from_secs(10);
		loop {
			if let Some(status) = self.child.try_wait().unwrap() {
				let mut err = String::new();
				use std::io::Read;
				self.child.stderr.take().unwrap().read_to_string(&mut err).unwrap();
				return (status.success(), err + &self.log());
			}
			assert!(Instant::now() < deadline, "still running:\n{}", self.log());
			std::thread::sleep(Duration::from_millis(50));
		}
	}

	fn hup(&self) {
		// SAFETY: sending a signal to our own child
		unsafe { libc::kill(self.child.id() as i32, libc::SIGHUP) };
	}
}

fn workdir(tag: &str) -> PathBuf {
	// keys and secrets written here must pass the owner check (net::files)
	rproxy_api::net::files::private_umask();
	let dir = std::env::temp_dir().join(format!("rproxy-startup-{tag}-{}", std::process::id()));
	let _ = fs::remove_dir_all(&dir);
	fs::create_dir_all(&dir).unwrap();
	dir
}

fn chmod(path: &Path, mode: u32) {
	fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
}

/// Permission tests mean nothing as root.
fn as_root() -> bool {
	// SAFETY: plain syscall
	unsafe { libc::geteuid() == 0 }
}

/// GET /rules status, or None while nothing listens.
async fn api_status(port: u16, token: Option<&str>) -> Option<u16> {
	let mut req = reqwest::Client::new().get(format!("http://127.0.0.1:{port}/rules"));
	if let Some(t) = token {
		req = req.bearer_auth(t);
	}
	req.timeout(Duration::from_secs(2)).send().await.ok().map(|r| r.status().as_u16())
}

async fn wait_for<F, Fut>(what: &str, rp: &Rproxy, mut check: F)
where
	F: FnMut() -> Fut,
	Fut: std::future::Future<Output = bool>,
{
	let deadline = Instant::now() + Duration::from_secs(15);
	while !check().await {
		assert!(Instant::now() < deadline, "timed out waiting for {what}; log:\n{}", rp.log());
		tokio::time::sleep(Duration::from_millis(100)).await;
	}
}

#[tokio::test]
async fn configuration_mistakes_stop_the_startup() {
	let dir = workdir("config");
	// (what, environment, expected in the error)
	type Case<'a> = (&'a str, Vec<(&'a str, String)>, &'a str);
	let cases: Vec<Case> = vec![
		("log level", vec![("RPROXY_LOG_LEVEL", "no-such=level=x".into())], "log level"),
		("log directory", vec![("RPROXY_LOG_FILE", dir.join("missing/rproxy.log").display().to_string())], "does not exist"),
		("token file path", vec![("RPROXY_TOKEN_FILE", dir.join("missing-tokens").display().to_string())], "token file"),
		("static rules path", vec![("RPROXY_STATIC_RULES", dir.join("missing.json").display().to_string())], "settings file"),
		("config path", vec![("RPROXY_CONFIG", dir.join("missing.yaml").display().to_string())], "settings file"),
		(
			"config and static rules together",
			vec![("RPROXY_CONFIG", "/a.yaml".into()), ("RPROXY_STATIC_RULES", "/b.json".into())],
			"not both",
		),
	];
	for (name, env, expect) in cases {
		let env: Vec<(&str, &str)> = env.iter().map(|(k, v)| (*k, v.as_str())).collect();
		let (ok, out) = Rproxy::start(&dir, free_port(), &env).exited();
		assert!(!ok, "{name}: started anyway");
		assert!(out.contains(expect), "{name}: {out}");
	}

	// a token file without tokens and a static file that is not JSON are mistakes too
	let empty = dir.join("empty-tokens");
	fs::write(&empty, "# nothing\n").unwrap();
	let bad = dir.join("bad.json");
	fs::write(&bad, "{not json").unwrap();
	for (key, path) in [("RPROXY_TOKEN_FILE", &empty), ("RPROXY_STATIC_RULES", &bad)] {
		let (ok, out) = Rproxy::start(&dir, free_port(), &[(key, path.to_str().unwrap())]).exited();
		assert!(!ok, "{key}: started anyway: {out}");
	}
}

#[tokio::test]
async fn an_unwritable_log_directory_falls_back_to_stdout() {
	if as_root() {
		return;
	}
	let dir = workdir("log");
	let logs = dir.join("logs");
	fs::create_dir(&logs).unwrap();
	chmod(&logs, 0o555);
	let port = free_port();
	let log_file = logs.join("rproxy.log");
	let rp = Rproxy::start(&dir, port, &[("RPROXY_LOG_FILE", log_file.to_str().unwrap())]);
	wait_for("the API", &rp, || async { api_status(port, None).await == Some(200) }).await;
	wait_for("the degraded log line", &rp, || async { rp.log().contains(r#""part":"log""#) }).await;
	chmod(&logs, 0o755);
}

#[tokio::test]
async fn an_unreadable_token_file_locks_the_api_until_sighup() {
	if as_root() {
		return;
	}
	let dir = workdir("tokens");
	let tokens = dir.join("tokens");
	fs::write(&tokens, "secret-token\n").unwrap();
	chmod(&tokens, 0o000);
	let port = free_port();
	let rp = Rproxy::start(&dir, port, &[("RPROXY_TOKEN_FILE", tokens.to_str().unwrap())]);
	wait_for("the locked API", &rp, || async { api_status(port, Some("secret-token")).await == Some(401) }).await;
	wait_for("the degraded log line", &rp, || async { rp.log().contains(r#""part":"tokens""#) }).await;

	chmod(&tokens, 0o600);
	rp.hup();
	wait_for("the token after SIGHUP", &rp, || async { api_status(port, Some("secret-token")).await == Some(200) }).await;
	assert_eq!(api_status(port, Some("wrong")).await, Some(401));
}

#[tokio::test]
async fn unreadable_static_rules_are_skipped() {
	if as_root() {
		return;
	}
	let dir = workdir("static");
	let rules = dir.join("rules.json");
	fs::write(&rules, "[]").unwrap();
	chmod(&rules, 0o000);
	let port = free_port();
	let rp = Rproxy::start(&dir, port, &[("RPROXY_STATIC_RULES", rules.to_str().unwrap())]);
	wait_for("the API", &rp, || async { api_status(port, None).await == Some(200) }).await;
	wait_for("the degraded log line", &rp, || async { rp.log().contains(r#""part":"static_rules""#) }).await;
}

/// `GET /readyz` (#28): ready once the startup restore is done, without a token.
#[tokio::test]
async fn readyz_answers_once_started() {
	let dir = workdir("readyz");
	let port = free_port();
	let rp = Rproxy::start(&dir, port, &[]);
	wait_for("the API", &rp, || async { api_status(port, None).await == Some(200) }).await;
	assert_eq!(get_json(port, "/readyz").await, (200, serde_json::json!({"ready": true})));
}

#[tokio::test]
async fn a_busy_api_port_keeps_the_rules_running_and_is_retried() {
	let dir = workdir("busy");
	let port = free_port();
	let blocker = std::net::TcpListener::bind(("127.0.0.1", port)).unwrap();
	let backend = tcp_backend("S:").await;
	let listen = free_port();
	let rules = dir.join("rules.json");
	fs::write(&rules, json!([{"protocol": "tcp", "listen_addr": "127.0.0.1", "listen_port": listen,
		"remote_addr": "127.0.0.1", "remote_port": backend.port()}]).to_string()).unwrap();
	let mut rp = Rproxy::start(&dir, port, &[("RPROXY_STATIC_RULES", rules.to_str().unwrap())]);

	wait_for("the static rule", &rp, || async {
		tokio::net::TcpStream::connect(("127.0.0.1", listen)).await.is_ok()
	})
	.await;
	// the rules start before the API; the log is written asynchronously
	wait_for("the degraded log line", &rp, || async { rp.log().contains(r#""part":"api""#) }).await;
	assert!(rp.child.try_wait().unwrap().is_none(), "exited: {}", rp.log());

	drop(blocker);
	wait_for("the API after the port is freed", &rp, || async { api_status(port, None).await == Some(200) }).await;
	let (_, v) = get_json(port, &format!("/rules/tcp/127.0.0.1/{listen}")).await;
	assert_eq!(v["state"], "running");
}

#[tokio::test]
async fn an_unreadable_api_certificate_is_retried() {
	if as_root() {
		return;
	}
	let dir = workdir("apitls");
	let pki = Pki::new("startup-api");
	let cert = pki.server("api", &["localhost"]);
	chmod(Path::new(&cert.key_file), 0o000);
	let port = free_port();
	let rp = Rproxy::start(&dir, port, &[("RPROXY_TLS_CERT", &cert.cert_file), ("RPROXY_TLS_KEY", &cert.key_file)]);
	wait_for("the degraded log line", &rp, || async { rp.log().contains(r#""part":"api_tls""#) }).await;
	assert!(tokio::net::TcpStream::connect(("127.0.0.1", port)).await.is_err(), "listening without its certificate");

	chmod(Path::new(&cert.key_file), 0o600);
	wait_for("the TLS listener", &rp, || async { tokio::net::TcpStream::connect(("127.0.0.1", port)).await.is_ok() }).await;

	// a file that is not a key is a mistake
	let not_pem = dir.join("key.pem");
	fs::write(&not_pem, "not a key").unwrap();
	let (ok, out) = Rproxy::start(&dir, free_port(), &[("RPROXY_TLS_CERT", &cert.cert_file), ("RPROXY_TLS_KEY", not_pem.to_str().unwrap())])
		.exited();
	assert!(!ok && out.contains("TLS"), "{out}");
}

async fn get_json(port: u16, path: &str) -> (u16, serde_json::Value) {
	let r = reqwest::get(format!("http://127.0.0.1:{port}{path}")).await.unwrap();
	(r.status().as_u16(), r.json().await.unwrap_or_default())
}

/// GET over TLS to the control API: (status, DER of the certificate the server presented).
async fn https_get(pki: &Pki, port: u16, path: &str, token: &str) -> Option<(u16, Vec<u8>)> {
	use tokio::io::{AsyncReadExt, AsyncWriteExt};
	let tcp = tokio::net::TcpStream::connect(("127.0.0.1", port)).await.ok()?;
	let mut tls = pki.connector(None).connect("localhost".try_into().unwrap(), tcp).await.ok()?;
	let served = tls.get_ref().1.peer_certificates()?.first()?.as_ref().to_vec();
	let req = format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {token}\r\nConnection: close\r\n\r\n");
	tls.write_all(req.as_bytes()).await.ok()?;
	let mut resp = Vec::new();
	let _ = tokio::time::timeout(Duration::from_secs(3), tls.read_to_end(&mut resp)).await;
	let status = String::from_utf8_lossy(&resp).split_whitespace().nth(1)?.parse().ok()?;
	Some((status, served))
}

#[tokio::test]
async fn sighup_reloads_tokens_and_the_api_certificate_and_keeps_them_on_bad_files() {
	let dir = workdir("reload");
	let pki = Pki::new("startup-reload");
	let (first, second) = (pki.server("api-1", &["localhost"]), pki.server("api-2", &["localhost"]));
	let (cert, key, tokens) = (dir.join("api.pem"), dir.join("api.key"), dir.join("tokens"));
	fs::copy(&first.cert_file, &cert).unwrap();
	fs::copy(&first.key_file, &key).unwrap();
	fs::write(&tokens, "old-token\n").unwrap();
	let port = free_port();
	let rp = Rproxy::start(
		&dir,
		port,
		&[
			("RPROXY_TLS_CERT", cert.to_str().unwrap()),
			("RPROXY_TLS_KEY", key.to_str().unwrap()),
			("RPROXY_TOKEN_FILE", tokens.to_str().unwrap()),
		],
	);
	let first_der = first.der().as_ref().to_vec();
	let second_der = second.der().as_ref().to_vec();

	// HTTPS with the first certificate and the old token
	wait_for("the HTTPS API", &rp, || async { https_get(&pki, port, "/rules", "old-token").await.map(|r| r.0) == Some(200) }).await;
	assert_eq!(https_get(&pki, port, "/rules", "old-token").await, Some((200, first_der.clone())));
	assert_eq!(https_get(&pki, port, "/rules", "new-token").await.map(|r| r.0), Some(401));

	// rotate the token and renew the certificate in place, then SIGHUP
	fs::write(&tokens, "new-token\n").unwrap();
	fs::copy(&second.cert_file, &cert).unwrap();
	fs::copy(&second.key_file, &key).unwrap();
	rp.hup();
	wait_for("the new token and certificate", &rp, || async {
		https_get(&pki, port, "/rules", "new-token").await == Some((200, second_der.clone()))
	})
	.await;
	assert_eq!(https_get(&pki, port, "/rules", "old-token").await.map(|r| r.0), Some(401), "the old token is gone");

	// broken files: the current token and certificate stay in effect
	fs::write(&tokens, "# no tokens\n").unwrap();
	fs::write(&cert, "not a certificate").unwrap();
	rp.hup();
	wait_for("the reload warnings", &rp, || async {
		let log = rp.log();
		log.contains(r#""event":"reload.tokens""#) && log.contains("keeping current tokens")
			&& log.contains(r#""event":"reload.tls""#) && log.contains("keeping current certificate")
	})
	.await;
	assert_eq!(https_get(&pki, port, "/rules", "new-token").await, Some((200, second_der)));
}

#[tokio::test]
async fn the_access_log_goes_to_its_own_file() {
	let dir = workdir("access");
	let l7 = free_port();
	let cfg = dir.join("rproxy.yaml");
	let settings = |log: &str| {
		format!(
			"version: 1\nglobal:\n  access_log: {log}\nrules:\n  - protocol: tcp\n    listen_addr: 127.0.0.1\n    listen_port: {l7}\n    http:\n      routes:\n        - {{name: hello, match: 'PathPrefix(`/`)', middlewares: [hi]}}\n      middlewares:\n        hi: {{respond: {{status: 200, body: hello}}}}\n"
		)
	};
	fs::write(&cfg, settings(dir.join("logs/access.log").to_str().unwrap())).unwrap();
	let (ok, log) = Rproxy::start(&dir, free_port(), &[("RPROXY_CONFIG", cfg.to_str().unwrap())]).exited();
	assert!(!ok && log.contains("access log directory"), "a missing directory is a mistake: {log}");

	fs::create_dir_all(dir.join("logs")).unwrap();
	let port = free_port();
	let rp = Rproxy::start(&dir, port, &[("RPROXY_CONFIG", cfg.to_str().unwrap())]);
	wait_for("the API", &rp, || async { api_status(port, None).await == Some(200) }).await;
	let r = reqwest::Client::new()
		.get(format!("http://127.0.0.1:{l7}/a/b?secret=1"))
		.header("Host", "site.test")
		.header("User-Agent", "rproxy-test")
		.send()
		.await
		.unwrap();
	assert_eq!(r.text().await.unwrap(), "hello");
	let read = || {
		fs::read_dir(dir.join("logs"))
			.unwrap()
			.filter_map(|e| fs::read_to_string(e.unwrap().path()).ok())
			.collect::<String>()
	};
	wait_for("the access log line", &rp, || async { read().contains("http.access") }).await;
	let line: serde_json::Value = serde_json::from_str(read().lines().next().unwrap()).unwrap();
	assert_eq!(
		(&line["route"], &line["host"], &line["path"], &line["status"], &line["user_agent"], &line["bytes_out"]),
		(&json!("hello"), &json!("site.test"), &json!("/a/b"), &json!(200), &json!("rproxy-test"), &json!(5)),
		"{line}"
	);
	assert_eq!(line["client"], "127.0.0.1", "{line}");
	assert!(!rp.log().contains("http.access"), "not in the main log:\n{}", rp.log());
}

#[tokio::test]
async fn a_yaml_settings_file_starts_with_global_settings_and_acme() {
	let dir = workdir("yaml");
	let backend = tcp_backend("Y:").await;
	let (plain, l7) = (free_port(), free_port());
	let cfg = dir.join("rproxy.yaml");
	fs::write(
		&cfg,
		format!(
			r#"
# comments are fine in YAML
version: 1
global:
  trusted_proxies: [10.0.0.0/8]
  acme: {{storage: {storage}, accounts: {{le: {{directory: 'https://127.0.0.1:1/dir', allowed_names: [a.example.com]}}}}, resolvers: {{le: {{account: le, challenge: tls-alpn-01}}}}}}
rules:
  - protocol: tcp
    listen_addr: 127.0.0.1
    listen_port: {plain}
    remote_addr: 127.0.0.1
    remote_port: {bp}
  - protocol: tcp
    listen_addr: 127.0.0.1
    listen_port: {l7}
    tls: {{mode: terminate, certificates: [{{acme: le, domains: [a.example.com]}}]}}
    http:
      routes:
        - name: all
          match: PathPrefix(`/`)
          to: http://127.0.0.1:{bp}
"#,
			bp = backend.port(),
			storage = dir.join("acme").display()
		),
	)
	.unwrap();
	let port = free_port();
	let rp = Rproxy::start(&dir, port, &[("RPROXY_CONFIG", cfg.to_str().unwrap())]);
	wait_for("the API", &rp, || async { api_status(port, None).await == Some(200) }).await;
	let (_, v) = get_json(port, &format!("/rules/tcp/127.0.0.1/{plain}")).await;
	assert_eq!((v["state"].as_str(), v["origin"].as_str()), (Some("running"), Some("static")), "{v}");
	// the CA cannot be reached: the rule runs with a self-signed stand-in, and the error is shown
	let (_, v) = get_json(port, &format!("/rules/tcp/127.0.0.1/{l7}")).await;
	assert_eq!(v["state"], "running", "{v}");
	assert_eq!(v["acme"][0]["domains"], serde_json::json!(["a.example.com"]), "{v}");
	assert_eq!(v["http"]["routes"][0]["name"], "all", "the settings are kept and shown: {v}");
	wait_for("the failed order", &rp, || async { rp.log().contains(r#""event":"acme.error""#) }).await;
	let (_, v) = get_json(port, &format!("/rules/tcp/127.0.0.1/{l7}")).await;
	assert_eq!(v["acme"][0]["state"], "error", "{v}");
	assert!(v["acme"][0]["next_attempt"].is_string(), "{v}");
	assert!(!rp.log().contains(r#""event":"degraded""#), "nothing is degraded:\n{}", rp.log());
	let (_, caps) = get_json(port, "/capabilities").await;
	let kinds = caps["features"]["middlewares"].as_array().unwrap();
	assert!(kinds.contains(&serde_json::json!("oidc")), "{caps}");
	assert_eq!(caps["features"]["acme"], true, "{caps}");

	// an unknown version is a mistake
	fs::write(&cfg, "version: 9\n").unwrap();
	let (ok, out) = Rproxy::start(&dir, free_port(), &[("RPROXY_CONFIG", cfg.to_str().unwrap())]).exited();
	assert!(!ok && out.contains("version 9"), "{out}");
}

/// One HTTP/1.1 request over a Unix socket; returns the whole response.
async fn unix_get(socket: &Path, path: &str, token: Option<&str>) -> Option<String> {
	use tokio::io::{AsyncReadExt, AsyncWriteExt};
	let mut s = tokio::net::UnixStream::connect(socket).await.ok()?;
	let auth = token.map(|t| format!("Authorization: Bearer {t}\r\n")).unwrap_or_default();
	s.write_all(format!("GET {path} HTTP/1.1\r\nHost: rproxy\r\n{auth}Connection: close\r\n\r\n").as_bytes()).await.ok()?;
	let mut out = String::new();
	s.read_to_string(&mut out).await.ok()?;
	Some(out)
}

#[tokio::test]
async fn the_api_on_a_unix_socket() {
	let dir = workdir("socket");
	let socket = dir.join("api.sock");
	fs::write(dir.join("tokens"), "sock-secret\n").unwrap();
	// a stale socket from an earlier run is replaced
	drop(std::os::unix::net::UnixListener::bind(&socket).unwrap());
	let rp = Rproxy::start(
		&dir,
		0,
		&[
			("RPROXY_API_SOCKET", socket.to_str().unwrap()),
			("RPROXY_API_SOCKET_MODE", "600"),
			("RPROXY_TOKEN_FILE", dir.join("tokens").to_str().unwrap()),
		],
	);
	wait_for("the socket", &rp, || async { unix_get(&socket, "/healthz", None).await.is_some_and(|r| r.ends_with("ok")) }).await;
	assert_eq!(fs::metadata(&socket).unwrap().permissions().mode() & 0o777, 0o600);
	let r = unix_get(&socket, "/rules", None).await.unwrap();
	assert!(r.starts_with("HTTP/1.1 401"), "tokens apply on the socket too: {r}");
	let r = unix_get(&socket, "/rules", Some("sock-secret")).await.unwrap();
	assert!(r.starts_with("HTTP/1.1 200") && r.ends_with("[]"), "{r}");
	assert!(!rp.log().contains(r#""event":"api.listening","addr""#), "--api-port 0 means no TCP listener:\n{}", rp.log());

	// SIGTERM removes the socket file
	// SAFETY: signalling our own child
	unsafe { libc::kill(rp.child.id() as i32, libc::SIGTERM) };
	let (ok, log) = rp.exited();
	assert!(ok, "{log}");
	assert!(!socket.exists(), "{log}");
}

#[tokio::test]
async fn unix_socket_mistakes_stop_the_startup() {
	let dir = workdir("socket-bad");
	fs::write(dir.join("plain"), "").unwrap();
	let plain = dir.join("plain");
	let missing = dir.join("nope/api.sock");
	for (env, want) in [
		(vec![], "give --api-socket"),
		(vec![("RPROXY_API_SOCKET", plain.to_str().unwrap())], "not a socket"),
		(vec![("RPROXY_API_SOCKET", missing.to_str().unwrap())], "does not exist"),
		(vec![("RPROXY_API_SOCKET", "s.sock"), ("RPROXY_API_SOCKET_MODE", "999")], "octal"),
		(vec![("RPROXY_API_SOCKET", "s.sock"), ("RPROXY_API_SOCKET_GROUP", "no-such-group-rproxy")], "no such group"),
	] {
		let (ok, log) = Rproxy::start(&dir, 0, &env).exited();
		assert!(!ok && log.contains(want), "{env:?}: {log}");
	}
}

/// Rewrites a file so its size or modification time changes for the watcher.
fn rewrite(path: &Path, text: &str) {
	fs::write(path, text).unwrap();
}

fn static_rule(port: u16, backend: u16, extra: &str) -> String {
	format!("  - {{protocol: tcp, listen_addr: 127.0.0.1, listen_port: {port}, remote_addr: 127.0.0.1, remote_port: {backend}{extra}}}\n")
}

async fn roundtrip_port(port: u16, msg: &str) -> Option<String> {
	use tokio::io::{AsyncReadExt, AsyncWriteExt};
	let mut s = tokio::net::TcpStream::connect(("127.0.0.1", port)).await.ok()?;
	s.write_all(msg.as_bytes()).await.ok()?;
	let mut buf = vec![0; 64];
	let n = tokio::time::timeout(Duration::from_secs(2), s.read(&mut buf)).await.ok()?.ok()?;
	Some(String::from_utf8_lossy(&buf[..n]).into_owned())
}

#[tokio::test]
async fn the_settings_file_is_applied_again_when_it_changes() {
	let dir = workdir("config-reload");
	let (a, b) = (tcp_backend("A:").await, tcp_backend("B:").await);
	let (keep, change, remove, add) = (free_port(), free_port(), free_port(), free_port());
	let cfg = dir.join("rproxy.yaml");
	rewrite(&cfg, &format!("version: 1\nrules:\n{}{}{}", static_rule(keep, a.port(), ""), static_rule(change, a.port(), ""), static_rule(remove, a.port(), "")));
	let port = free_port();
	let rp = Rproxy::start(&dir, port, &[("RPROXY_CONFIG", cfg.to_str().unwrap()), ("RPROXY_CONFIG_CHECK_SECS", "1")]);
	wait_for("the API", &rp, || async { api_status(port, None).await == Some(200) }).await;
	let (_, status) = get_json(port, "/config").await;
	assert_eq!((status["configured"].as_bool(), status["rules"].as_u64()), (Some(true), Some(3)), "{status}");

	// a connection on the unchanged rule must survive the reload
	use tokio::io::{AsyncReadExt, AsyncWriteExt};
	let mut held = tokio::net::TcpStream::connect(("127.0.0.1", keep)).await.unwrap();
	held.write_all(b"1").await.unwrap();
	let mut buf = [0u8; 16];
	let n = held.read(&mut buf).await.unwrap();
	assert_eq!(&buf[..n], b"A:1");

	rewrite(&cfg, &format!(
		"version: 1\nrules:\n{}{}{}",
		static_rule(keep, a.port(), ""),
		static_rule(change, b.port(), ", allow_from: [127.0.0.1]"),
		static_rule(add, b.port(), "")
	));
	wait_for("the reload", &rp, || async { rp.log().contains(r#""event":"config.reload""#) }).await;
	assert!(rp.log().contains(r#""added":1,"removed":1,"changed":1,"unchanged":1"#), "{}", rp.log());
	assert_eq!(roundtrip_port(change, "2").await.as_deref(), Some("B:2"), "changed in place");
	assert_eq!(roundtrip_port(add, "3").await.as_deref(), Some("B:3"), "added");
	assert_eq!(roundtrip_port(remove, "4").await, None, "removed");
	held.write_all(b"5").await.unwrap();
	let n = held.read(&mut buf).await.unwrap();
	assert_eq!(&buf[..n], b"A:5", "the unchanged rule kept its connection");
	let (_, v) = get_json(port, &format!("/rules/tcp/127.0.0.1/{change}")).await;
	assert_eq!((v["origin"].as_str(), v["remote_port"].as_u64()), (Some("static"), Some(u64::from(b.port()))), "{v}");

	// a broken version changes nothing and is reported
	rewrite(&cfg, &format!("version: 1\nrules:\n{}{}", static_rule(keep, a.port(), ""), static_rule(keep, b.port(), "")));
	wait_for("the error", &rp, || async { rp.log().contains(r#""event":"config.error""#) }).await;
	let (_, status) = get_json(port, "/config").await;
	assert!(status["error"].as_str().unwrap().contains("both listen on"), "{status}");
	assert_eq!(roundtrip_port(add, "6").await.as_deref(), Some("B:6"), "the last good rules keep running");

	// a changed start-only global item is reported as needing a restart; a live one is
	// put in force by the reload (#342)
	rewrite(&cfg, &format!("version: 1\nglobal: {{trusted_proxies: [10.0.0.0/8], files: {{owner_check: strict}}}}\nrules:\n{}", static_rule(keep, a.port(), "")));
	wait_for("the second reload", &rp, || async { rp.log().contains("restart_needed") }).await;
	let (_, status) = get_json(port, "/config").await;
	assert_eq!(status["error"].as_str(), None, "{status}");
	assert_eq!(status["restart_needed"], serde_json::json!(["global.files"]), "{status}");
	assert!(rp.log().contains(r#""event":"config.global""#), "the live item applied: {}", rp.log());
	assert_eq!(roundtrip_port(add, "7").await, None);
}

#[tokio::test]
async fn a_settings_directory_follows_a_swapped_link_and_sighup() {
	let dir = workdir("reload-dir");
	let a = tcp_backend("D:").await;
	let (one, two) = (free_port(), free_port());
	// like a mounted Kubernetes ConfigMap: files are links into a directory that gets swapped
	let conf = dir.join("conf");
	let v1 = dir.join("v1");
	let v2 = dir.join("v2");
	fs::create_dir_all(&conf).unwrap();
	fs::create_dir_all(&v1).unwrap();
	fs::create_dir_all(&v2).unwrap();
	rewrite(&v1.join("rules.yaml"), &format!("version: 1\nrules:\n{}", static_rule(one, a.port(), "")));
	rewrite(&v2.join("rules.yaml"), &format!("version: 1\nrules:\n{}", static_rule(two, a.port(), "")));
	std::os::unix::fs::symlink(&v1, conf.join("..data")).unwrap();
	std::os::unix::fs::symlink("..data/rules.yaml", conf.join("rules.yaml")).unwrap();
	let port = free_port();
	// checks off: only SIGHUP applies the change
	let rp = Rproxy::start(&dir, port, &[("RPROXY_CONFIG", conf.to_str().unwrap()), ("RPROXY_CONFIG_CHECK_SECS", "0")]);
	wait_for("the API", &rp, || async { api_status(port, None).await == Some(200) }).await;
	assert_eq!(roundtrip_port(one, "1").await.as_deref(), Some("D:1"));

	let tmp = conf.join("..data_tmp");
	std::os::unix::fs::symlink(&v2, &tmp).unwrap();
	fs::rename(&tmp, conf.join("..data")).unwrap();
	tokio::time::sleep(Duration::from_millis(300)).await;
	assert_eq!(roundtrip_port(one, "2").await.as_deref(), Some("D:2"), "not before SIGHUP");
	rp.hup();
	wait_for("the reload", &rp, || async { rp.log().contains(r#""event":"config.reload""#) }).await;
	assert_eq!(roundtrip_port(two, "3").await.as_deref(), Some("D:3"));
	assert_eq!(roundtrip_port(one, "4").await, None);
	let (_, status) = get_json(port, "/config").await;
	assert!(status["files"][0].as_str().unwrap().ends_with("rules.yaml"), "{status}");
}

/// One HTTP/1.1 request with any method over a Unix socket; (status, body).
async fn unix_request(socket: &Path, method: &str, path: &str, token: Option<&str>) -> (u16, serde_json::Value) {
	use tokio::io::{AsyncReadExt, AsyncWriteExt};
	let mut s = tokio::net::UnixStream::connect(socket).await.unwrap();
	let auth = token.map(|t| format!("Authorization: Bearer {t}\r\n")).unwrap_or_default();
	s.write_all(format!("{method} {path} HTTP/1.1\r\nHost: rproxy\r\n{auth}Content-Length: 0\r\nConnection: close\r\n\r\n").as_bytes())
		.await
		.unwrap();
	let mut out = String::new();
	s.read_to_string(&mut out).await.unwrap();
	let status = out.get(9..12).and_then(|c| c.parse().ok()).unwrap_or(0);
	let body = out.split_once("\r\n\r\n").map(|(_, b)| b).unwrap_or("");
	(status, serde_json::from_str(body).unwrap_or_default())
}

async fn tcp_post(port: u16, path: &str, token: &str) -> (u16, serde_json::Value) {
	let r = reqwest::Client::new().post(format!("http://127.0.0.1:{port}{path}")).bearer_auth(token).send().await.unwrap();
	let status = r.status().as_u16();
	(status, r.json().await.unwrap_or_default())
}

fn token_yaml(dir: &Path) -> PathBuf {
	use sha2::{Digest, Sha256};
	let hex = |t: &str| Sha256::digest(t.as_bytes()).iter().map(|b| format!("{b:02x}")).collect::<String>();
	let file = dir.join("tokens.yaml");
	fs::write(
		&file,
		format!(
			"tokens:\n  - {{name: root, sha256: {}, scopes: [admin]}}\n  - {{name: ui, sha256: {}, scopes: [rules:read, rules:write]}}\n",
			hex("root-secret"),
			hex("ui-secret")
		),
	)
	.unwrap();
	file
}

#[tokio::test]
async fn post_config_reload_applies_now_and_answers() {
	let dir = workdir("reload-api");
	let socket = dir.join("api.sock");
	let tokens = token_yaml(&dir);
	let (a, b) = (tcp_backend("A:").await, tcp_backend("B:").await);
	let (keep, change, add) = (free_port(), free_port(), free_port());
	let cfg = dir.join("rproxy.yaml");
	rewrite(&cfg, &format!("version: 1\nrules:\n{}{}", static_rule(keep, a.port(), ""), static_rule(change, a.port(), "")));
	let port = free_port();
	// no background checks: only the API applies changes here
	let rp = Rproxy::start(
		&dir,
		port,
		&[
			("RPROXY_CONFIG", cfg.to_str().unwrap()),
			("RPROXY_CONFIG_CHECK_SECS", "0"),
			("RPROXY_API_SOCKET", socket.to_str().unwrap()),
			("RPROXY_TOKEN_FILE", tokens.to_str().unwrap()),
		],
	);
	wait_for("the socket", &rp, || async { unix_get(&socket, "/healthz", None).await.is_some_and(|r| r.ends_with("ok")) }).await;

	rewrite(&cfg, &format!("version: 1\nrules:\n{}{}{}", static_rule(keep, a.port(), ""), static_rule(change, b.port(), ""), static_rule(add, b.port(), "")));
	// by default only over the Unix socket
	let (status, v) = tcp_post(port, "/config/reload", "root-secret").await;
	assert_eq!((status, v["code"].as_str()), (403, Some("forbidden")), "{v}");
	assert!(v["error"].as_str().unwrap().contains("Unix socket"), "{v}");
	// rules:write is not enough
	let (status, v) = unix_request(&socket, "POST", "/config/reload", Some("ui-secret")).await;
	assert_eq!((status, v["code"].as_str()), (403, Some("forbidden")), "{v}");
	assert_eq!(roundtrip_port(add, "x").await, None, "nothing applied yet");

	let (status, v) = unix_request(&socket, "POST", "/config/reload", Some("root-secret")).await;
	assert_eq!(status, 200, "{v}");
	assert_eq!((v["added"].as_u64(), v["changed"].as_u64(), v["removed"].as_u64(), v["unchanged"].as_u64()), (Some(1), Some(1), Some(0), Some(1)), "{v}");
	assert_eq!(v["restart_needed"], serde_json::json!([]), "{v}");
	assert_eq!(roundtrip_port(change, "1").await.as_deref(), Some("B:1"));
	assert_eq!(roundtrip_port(add, "2").await.as_deref(), Some("B:2"));
	wait_for("the audit line", &rp, || async { rp.log().contains(r#""action":"config.reload""#) && rp.log().contains(r#""outcome":"ok""#) }).await;

	// a mistake: 400 with every finding, the rules stay as they are
	rewrite(&cfg, &format!("version: 1\nrules:\n{}{}", static_rule(keep, a.port(), ""), static_rule(keep, b.port(), "")));
	let (status, v) = unix_request(&socket, "POST", "/config/reload", Some("root-secret")).await;
	assert_eq!((status, v["code"].as_str()), (400, Some("invalid")), "{v}");
	assert!(!v["errors"].as_array().unwrap().is_empty(), "{v}");
	assert_eq!(roundtrip_port(add, "3").await.as_deref(), Some("B:3"), "the last good rules keep running");
	let (_, status) = get_json_unix(&socket, "root-secret").await;
	assert!(status["error"].as_str().is_some_and(|e| !e.is_empty()), "{status}");
}

async fn get_json_unix(socket: &Path, token: &str) -> (u16, serde_json::Value) {
	unix_request(socket, "GET", "/config", Some(token)).await
}

#[tokio::test]
async fn post_config_reload_over_tcp_when_allowed_and_without_a_settings_file() {
	let dir = workdir("reload-api-tcp");
	let tokens = token_yaml(&dir);
	let backend = tcp_backend("T:").await;
	let rule = free_port();
	let cfg = dir.join("rproxy.yaml");
	rewrite(&cfg, "version: 1\nrules: []\n");
	let port = free_port();
	let rp = Rproxy::start(
		&dir,
		port,
		&[
			("RPROXY_CONFIG", cfg.to_str().unwrap()),
			("RPROXY_CONFIG_CHECK_SECS", "0"),
			("RPROXY_TOKEN_FILE", tokens.to_str().unwrap()),
			("RPROXY_API_RELOAD_UNIX_ONLY", "false"),
		],
	);
	wait_for("the API", &rp, || async { api_status(port, Some("root-secret")).await == Some(200) }).await;
	rewrite(&cfg, &format!("version: 1\nrules:\n{}", static_rule(rule, backend.port(), "")));
	let (status, v) = tcp_post(port, "/config/reload", "root-secret").await;
	assert_eq!((status, v["added"].as_u64()), (200, Some(1)), "{v}");
	assert_eq!(roundtrip_port(rule, "x").await.as_deref(), Some("T:x"));
	drop(rp);

	// no settings file at all
	let dir = workdir("reload-api-none");
	let tokens = token_yaml(&dir);
	let port = free_port();
	let rp = Rproxy::start(&dir, port, &[("RPROXY_TOKEN_FILE", tokens.to_str().unwrap()), ("RPROXY_API_RELOAD_UNIX_ONLY", "false")]);
	wait_for("the API", &rp, || async { api_status(port, Some("root-secret")).await == Some(200) }).await;
	let (status, v) = tcp_post(port, "/config/reload", "root-secret").await;
	assert_eq!((status, v["code"].as_str()), (409, Some("no_config")), "{v}");
}

/// Opens one TLS connection to `port` as `kx.test` and sends a byte, so the rule dials its backend.
async fn poke_tls(pki: &Pki, port: u16) {
	let tcp = tokio::net::TcpStream::connect(("127.0.0.1", port)).await.unwrap();
	let mut s = pki.connector(None).connect("kx.test".try_into().unwrap(), tcp).await.unwrap();
	use tokio::io::{AsyncReadExt, AsyncWriteExt};
	let _ = s.write_all(b"x").await;
	let mut buf = [0u8; 16];
	let _ = tokio::time::timeout(Duration::from_secs(3), s.read(&mut buf)).await;
}

/// `RPROXY_TLS_CLIENT_KEY_EXCHANGE` and `global.tls_client.key_exchange` (#439): the key
/// exchange of the TLS where rproxy is the client and the target names none. The file wins
/// over the environment, a target's own `key_exchange` over both, and a bad value stops
/// the start. `GET /config/global` shows the item (restart only).
#[tokio::test]
async fn the_process_key_exchange_for_tls_clients_comes_from_the_file_or_the_environment() {
	let dir = workdir("kx");
	let pki = Pki::new("kx-start");
	let cert = pki.server("front", &["kx.test"]);
	let (backend, mut hellos) = client_hello_backend().await;
	let (left_out, own) = (free_port(), free_port());
	let cfg = dir.join("rproxy.yaml");
	let write = |global: &str| {
		let rule = |port: u16, extra: &str| {
			format!(
				"  - {{protocol: tcp, listen_addr: 127.0.0.1, listen_port: {port}, remote_addr: 127.0.0.1, remote_port: {bp},\n     tls: {{mode: terminate, certificates: [{{cert_file: {c}, key_file: {k}}}], upstream: {{tls: true, server_name: b.test{extra}}}}}}}\n",
				bp = backend.port(),
				c = cert.cert_file,
				k = cert.key_file
			)
		};
		fs::write(&cfg, format!("version: 1\n{global}rules:\n{}{}", rule(left_out, ""), rule(own, ", key_exchange: post_quantum"))).unwrap();
	};
	let env = [("RPROXY_CONFIG", cfg.to_str().unwrap()), ("RPROXY_TLS_CLIENT_KEY_EXCHANGE", "classic")];

	// the environment: classic where the target names none
	write("");
	let port = free_port();
	let rp = Rproxy::start(&dir, port, &env);
	wait_for("the API", &rp, || async { api_status(port, None).await == Some(200) }).await;
	poke_tls(&pki, left_out).await;
	let offered = next_hello(&mut hellos).await;
	assert!(!offered.has_ml_kem() && offered.key_shares == [X25519], "{offered:?}");
	poke_tls(&pki, own).await;
	assert!(next_hello(&mut hellos).await.has_ml_kem(), "the target's own post_quantum");
	let (_, v) = get_json(port, "/config/global").await;
	let item = &v["items"]["tls_client"];
	assert_eq!(item["apply"], "restart", "{v}");
	assert_eq!((item["source"].as_str(), item["value"]["key_exchange"].as_str()), (Some("env"), Some("classic")), "{v}");
	drop(rp);

	// the file wins over the environment
	write("global:\n  tls_client: {key_exchange: post_quantum}\n");
	let port = free_port();
	let rp = Rproxy::start(&dir, port, &env);
	wait_for("the API", &rp, || async { api_status(port, None).await == Some(200) }).await;
	poke_tls(&pki, left_out).await;
	assert!(next_hello(&mut hellos).await.has_ml_kem(), "global.tls_client wins");
	drop(rp);

	// mistakes stop the start
	write("");
	let (ok, out) =
		Rproxy::start(&dir, free_port(), &[("RPROXY_CONFIG", cfg.to_str().unwrap()), ("RPROXY_TLS_CLIENT_KEY_EXCHANGE", "pq")]).exited();
	assert!(!ok && out.contains("post_quantum"), "{out}");
	write("global:\n  tls_client: {key_exchange: hybrid}\n");
	let (ok, out) = Rproxy::start(&dir, free_port(), &[("RPROXY_CONFIG", cfg.to_str().unwrap())]).exited();
	assert!(!ok && out.contains("hybrid"), "{out}");
}
