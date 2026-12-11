//! Shared test harness: a real control API on loopback plus echo backends.
#![allow(dead_code)]

pub mod dimpl_client;
pub mod logs;
pub mod mmdb;
pub mod pki;

use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use reqwest::StatusCode;
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};

use rproxy_api::control::api::{router, AppState};
use rproxy_api::control::auth::Tokens;
use rproxy_api::core::registry::{Config, Registry};
use rproxy_api::core::resolve::Lookup;

/// Name → addresses served by the fake resolver (several entries = several A records).
pub type Names = Arc<Mutex<HashMap<String, Vec<SocketAddr>>>>;

pub struct Harness {
	pub base: String,
	pub http: reqwest::Client,
	pub registry: Arc<Registry>,
	pub names: Names,
	/// The control API's tokens (`Tokens::reload` after rewriting the file).
	pub tokens: Arc<Tokens>,
}

/// Resolves IP literals directly and other hosts from `names`; unknown names fail like a DNS outage.
pub fn fake_lookup(names: Names) -> Lookup {
	Arc::new(move |target: String| {
		let names = names.clone();
		Box::pin(async move {
			if let Ok(addr) = target.parse::<SocketAddr>() {
				return Ok(vec![addr]);
			}
			let host = target.rsplit_once(':').map(|(h, _)| h).unwrap_or(&target);
			// a name that takes long to fail, like a resolver that does not answer
			if host.ends_with(".slow.test") {
				tokio::time::sleep(std::time::Duration::from_secs(20)).await;
				return Err(io::Error::other("timed out"));
			}
			names
				.lock()
				.unwrap()
				.get(host)
				.cloned()
				.ok_or_else(|| io::Error::other("no such host"))
		})
	})
}

pub async fn harness_with(tokens: Tokens) -> Harness {
	harness_with_global(tokens, Default::default()).await
}

/// With `global` settings of `http` rules (trusted proxies, access log).
/// Kernel offload for the in-process tests (#260): with `RPROXY_XDP_MODE` set
/// (the CI offload job), the startup probe runs once and its result is
/// published, so the data plane in these tests uses the fast path.
/// `RPROXY_TEST_REQUIRE_OFFLOAD` makes it fail when the fast path does not work.
pub fn offload_from_env() {
	static ONCE: std::sync::Once = std::sync::Once::new();
	ONCE.call_once(|| {
		use rproxy_api::config::performance::{allowed_cpus, parallelism, resolve, EnvKnobs};
		use rproxy_api::net::offload::probe;
		if std::env::var("RPROXY_XDP_MODE").is_err() {
			return;
		}
		let perf = resolve(None, &EnvKnobs::from_env(None, None, None), &allowed_cpus(), parallelism());
		let report = probe::run(&perf, probe::Scope::Requested);
		if std::env::var("RPROXY_TEST_REQUIRE_OFFLOAD").is_ok() {
			assert!(report.ok(), "the kernel fast path must work here: {report:?}");
		}
		probe::publish(report.features);
	});
}

/// In `offload-verify` builds (tests only), no fast-path mismatch may have been
/// found so far in this test process.
pub fn assert_offload_verified() {
	#[cfg(all(feature = "offload-verify", target_os = "linux"))]
	assert_eq!(rproxy_api::net::offload::verify::failures(), 0, "offload-verify found mismatches (see the offload.verify lines)");
}

pub async fn harness_with_global(tokens: Tokens, http: rproxy_api::l7::access::HttpGlobal) -> Harness {
	// keys and secrets written by tests must pass the owner check (net::files)
	rproxy_api::net::files::private_umask();
	// as `main` does, before anything reads the descriptor budget (#373: TCP takes from it too)
	rproxy_api::core::budget::raise_nofile_limit();
	// as `main` does: the dtls crate's verifiers use rustls' default provider (tls/mod.rs)
	rproxy_api::tls::install_default_provider();
	offload_from_env();
	let names: Names = Arc::default();
	let registry = Registry::new(Config {
		dns_interval: Duration::from_millis(100),
		lookup: fake_lookup(names.clone()),
		transparent: false,
		transparent_ipv6: false,
		max_range_ports: rproxy_api::core::rule::DEFAULT_MAX_RANGE_PORTS,
		reserved: vec!["127.0.0.1:1".parse().unwrap()],
		http: Arc::new(http),
	});
	let tokens = Arc::new(tokens);
	let app = router(Arc::new(AppState { registry: registry.clone(), tokens: tokens.clone(), reloader: None, reload_unix_only: true }));
	let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
	let base = format!("http://{}", listener.local_addr().unwrap());
	tokio::spawn(async move { axum::serve(listener, app.into_make_service_with_connect_info::<SocketAddr>()).await.unwrap() });
	Harness { base, http: reqwest::Client::new(), registry, names, tokens }
}

pub async fn harness() -> Harness {
	harness_with(Tokens::disabled()).await
}

/// Ports for listeners under test. Asking the OS for port 0 hands out
/// ephemeral ports, which outgoing connections of other parallel tests can grab
/// before the rule binds them; take ports below the ephemeral range instead
/// (Linux: 32768-60999), each at most once per test binary.
fn next_ports(n: u16, bindable: fn(u16) -> bool) -> u16 {
	use std::sync::atomic::{AtomicU32, Ordering};
	static NEXT: AtomicU32 = AtomicU32::new(0);
	let base = 20_000 + (std::process::id() % 40) * 300;
	loop {
		// reserve n numbers at once so no other test is handed any of them
		let first = NEXT.fetch_add(u32::from(n), Ordering::Relaxed) % 12_000;
		if first + u32::from(n) > 12_000 {
			continue;
		}
		let port = (base + first) as u16;
		if (0..n).all(|i| bindable(port + i)) {
			return port;
		}
	}
}

fn next_port(bindable: fn(u16) -> bool) -> u16 {
	next_ports(1, bindable)
}

/// The first of `n` consecutive TCP ports that no other test will be given.
pub fn free_tcp_block(n: u16) -> u16 {
	// keys and secrets written by tests must pass the owner check (net::files)
	rproxy_api::net::files::private_umask();
	next_ports(n, |p| std::net::TcpListener::bind(("127.0.0.1", p)).is_ok())
}

/// The first of `n` consecutive UDP ports that no other test will be given.
pub fn free_udp_block(n: u16) -> u16 {
	next_ports(n, |p| std::net::UdpSocket::bind(("127.0.0.1", p)).is_ok())
}

pub fn free_port() -> u16 {
	// keys and secrets written by tests must pass the owner check (net::files)
	rproxy_api::net::files::private_umask();
	next_port(|p| std::net::TcpListener::bind(("127.0.0.1", p)).is_ok())
}

pub fn free_udp_port() -> u16 {
	// keys and secrets written by tests must pass the owner check (net::files)
	rproxy_api::net::files::private_umask();
	next_port(|p| std::net::UdpSocket::bind(("127.0.0.1", p)).is_ok())
}

/// A TCP port that refuses connections while the guard lives: the socket is bound
/// but does not listen, so a connection gets a reset at once, and neither another
/// test nor an outgoing connection can take the port. Binding a listener on port 0
/// and dropping it gives the port back at once: another test can listen there, and
/// the "dead" target answers (#429, #440). Keep the guard for as long as the port
/// must refuse (`let dead = refused_port();`, not `refused_port().addr()`).
pub struct RefusedPort {
	socket: tokio::net::TcpSocket,
	addr: SocketAddr,
}

impl RefusedPort {
	pub fn addr(&self) -> SocketAddr {
		self.addr
	}

	pub fn port(&self) -> u16 {
		self.addr.port()
	}

	/// The same port, listening from now on (a target that comes back), with no
	/// moment in which another socket could take it. Needs a tokio runtime.
	pub fn listen(self) -> TcpListener {
		self.socket.listen(1024).unwrap()
	}
}

/// A bound, not listening TCP port on 127.0.0.1 (see `RefusedPort`).
pub fn refused_port() -> RefusedPort {
	let socket = tokio::net::TcpSocket::new_v4().unwrap();
	socket.bind(SocketAddr::from(([127, 0, 0, 1], 0))).unwrap();
	let addr = socket.local_addr().unwrap();
	RefusedPort { socket, addr }
}

/// TCP backend that answers every read with `tag` + the bytes read.
pub async fn tcp_backend(tag: &'static str) -> SocketAddr {
	// keys and secrets written by tests must pass the owner check (net::files)
	rproxy_api::net::files::private_umask();
	let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
	let addr = listener.local_addr().unwrap();
	tokio::spawn(async move {
		loop {
			let (mut s, _) = listener.accept().await.unwrap();
			tokio::spawn(async move {
				let mut buf = [0u8; 1024];
				while let Ok(n) = s.read(&mut buf).await {
					if n == 0 {
						break;
					}
					let mut out = tag.as_bytes().to_vec();
					out.extend_from_slice(&buf[..n]);
					if s.write_all(&out).await.is_err() {
						break;
					}
				}
			});
		}
	});
	addr
}

/// UDP backend that answers every datagram with `tag` + the datagram.
pub async fn udp_backend(tag: &'static str) -> SocketAddr {
	let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
	let addr = sock.local_addr().unwrap();
	tokio::spawn(async move {
		let mut buf = [0u8; 1024];
		loop {
			let (n, peer) = sock.recv_from(&mut buf).await.unwrap();
			let mut out = tag.as_bytes().to_vec();
			out.extend_from_slice(&buf[..n]);
			let _ = sock.send_to(&out, peer).await;
		}
	});
	addr
}

pub fn rule(protocol: &str, port: u16, target: SocketAddr) -> Value {
	json!({
		"protocol": protocol,
		"listen_addr": "127.0.0.1",
		"listen_port": port,
		"remote_addr": target.ip().to_string(),
		"remote_port": target.port(),
	})
}

impl Harness {
	pub async fn post(&self, body: Value) -> (StatusCode, Value) {
		let r = self.http.post(format!("{}/rules", self.base)).json(&body).send().await.unwrap();
		let status = r.status();
		(status, r.json().await.unwrap_or(Value::Null))
	}

	pub async fn patch(&self, path: &str, body: Value) -> (StatusCode, Value) {
		let r = self.http.patch(format!("{}/rules/{path}", self.base)).json(&body).send().await.unwrap();
		let status = r.status();
		(status, r.json().await.unwrap_or(Value::Null))
	}

	pub async fn delete(&self, path: &str) -> StatusCode {
		self.http.delete(format!("{}/rules/{path}", self.base)).send().await.unwrap().status()
	}

	pub async fn get(&self, path: &str) -> (StatusCode, Value) {
		let r = self.http.get(format!("{}{path}", self.base)).send().await.unwrap();
		let status = r.status();
		(status, r.json().await.unwrap_or(Value::Null))
	}
}

pub async fn roundtrip(stream: &mut TcpStream, msg: &str) -> String {
	stream.write_all(msg.as_bytes()).await.unwrap();
	let mut buf = [0u8; 1024];
	let n = tokio::time::timeout(Duration::from_secs(2), stream.read(&mut buf)).await.unwrap().unwrap();
	String::from_utf8_lossy(&buf[..n]).into_owned()
}

pub async fn udp_roundtrip(sock: &UdpSocket, msg: &str) -> String {
	sock.send(msg.as_bytes()).await.unwrap();
	let mut buf = [0u8; 1024];
	let n = tokio::time::timeout(Duration::from_secs(2), sock.recv(&mut buf)).await.unwrap().unwrap();
	String::from_utf8_lossy(&buf[..n]).into_owned()
}

pub async fn wait_for<F: Fn(&Value) -> bool>(h: &Harness, path: &str, cond: F) -> Value {
	let deadline = Instant::now() + Duration::from_secs(3);
	loop {
		let (_, v) = h.get(path).await;
		if cond(&v) {
			return v;
		}
		assert!(Instant::now() < deadline, "condition not met, last: {v}");
		tokio::time::sleep(Duration::from_millis(20)).await;
	}
}


/// Polls `check` until it holds, for up to `timeout`; for conditions that are not a
/// rule's view (`wait_for`) or a log line (`logs::wait_for`, `logs::wait_for_log`).
/// Use it instead of a `sleep` before an assertion: a fixed sleep is too short on a
/// slow machine and too long on a fast one.
pub async fn poll_until<F, Fut>(what: &str, timeout: Duration, mut check: F)
where
	F: FnMut() -> Fut,
	Fut: std::future::Future<Output = bool>,
{
	let deadline = Instant::now() + timeout;
	while !check().await {
		assert!(Instant::now() < deadline, "timed out after {timeout:?} waiting for {what}");
		tokio::time::sleep(Duration::from_millis(20)).await;
	}
}

/// What a TLS client offered for the key exchange (#439): the `supported_groups`
/// and the groups of its `key_share` entries (IANA code points).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OfferedGroups {
	pub supported: Vec<u16>,
	pub key_shares: Vec<u16>,
}

/// The code point of X25519MLKEM768.
pub const X25519MLKEM768: u16 = 0x11ec;
/// The code point of X25519.
pub const X25519: u16 = 0x001d;

impl OfferedGroups {
	pub fn has_ml_kem(&self) -> bool {
		self.supported.contains(&X25519MLKEM768) || self.key_shares.contains(&X25519MLKEM768)
	}
}

/// A TCP backend that reads the first ClientHello of each connection, sends what it
/// offered for the key exchange, and closes (no handshake).
pub async fn client_hello_backend() -> (SocketAddr, tokio::sync::mpsc::UnboundedReceiver<OfferedGroups>) {
	let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
	let addr = listener.local_addr().unwrap();
	let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
	tokio::spawn(async move {
		while let Ok((mut s, _)) = listener.accept().await {
			let tx = tx.clone();
			tokio::spawn(async move {
				if let Ok(Ok(Some(offered))) = tokio::time::timeout(Duration::from_secs(5), read_offered_groups(&mut s)).await {
					let _ = tx.send(offered);
				}
			});
		}
	});
	(addr, rx)
}

/// The next ClientHello `client_hello_backend` saw.
pub async fn next_hello(rx: &mut tokio::sync::mpsc::UnboundedReceiver<OfferedGroups>) -> OfferedGroups {
	tokio::time::timeout(Duration::from_secs(10), rx.recv()).await.expect("no ClientHello within 10 s").expect("backend gone")
}

/// Reads TLS records until one whole ClientHello is in, and picks out its groups.
async fn read_offered_groups(s: &mut TcpStream) -> io::Result<Option<OfferedGroups>> {
	let mut hs = vec![];
	loop {
		let mut header = [0u8; 5];
		s.read_exact(&mut header).await?;
		if header[0] != 22 {
			return Ok(None);
		}
		let mut body = vec![0u8; u16::from_be_bytes([header[3], header[4]]) as usize];
		s.read_exact(&mut body).await?;
		hs.extend_from_slice(&body);
		if hs.len() >= 4 {
			let len = u32::from_be_bytes([0, hs[1], hs[2], hs[3]]) as usize;
			if hs.len() >= 4 + len {
				return Ok(parse_offered_groups(&hs[4..4 + len]));
			}
		}
	}
}

/// The groups of a ClientHello body (after the handshake header).
pub fn parse_offered_groups(b: &[u8]) -> Option<OfferedGroups> {
	let u16_at = |i: usize| -> Option<usize> { Some(u16::from_be_bytes([*b.get(i)?, *b.get(i + 1)?]) as usize) };
	let mut i = 2 + 32;
	i += 1 + *b.get(i)? as usize; // session id
	i += 2 + u16_at(i)?; // cipher suites
	i += 1 + *b.get(i)? as usize; // compression
	let end = i + 2 + u16_at(i)?;
	i += 2;
	let mut out = OfferedGroups { supported: vec![], key_shares: vec![] };
	while i + 4 <= end {
		let (ty, len) = (u16_at(i)?, u16_at(i + 2)?);
		let data = b.get(i + 4..i + 4 + len)?;
		match ty {
			0x000a => out.supported = data.get(2..)?.as_chunks::<2>().0.iter().map(|c| u16::from_be_bytes(*c)).collect(),
			0x0033 => {
				let mut j = 2;
				while j + 4 <= data.len() {
					out.key_shares.push(u16::from_be_bytes([data[j], data[j + 1]]));
					j += 4 + u16::from_be_bytes([data[j + 2], data[j + 3]]) as usize;
				}
			}
			_ => {}
		}
		i += 4 + len;
	}
	Some(out)
}
