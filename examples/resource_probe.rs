//! Resource probe (.github/workflows/bench.yml): CPU time and memory of rproxy-api
//! as its own process, for several builds side by side (the merge base and the PR).
//!
//! Every workload starts a fresh `rproxy-api` (no configuration file, the rules come
//! through the API on 127.0.0.1), drives a fixed amount of traffic over loopback and
//! reads the process from /proc: CPU time (utime + stime of /proc/<pid>/stat, all
//! threads), VmRSS / VmHWM of /proc/<pid>/status and the open FDs. No namespaces, no
//! root: it runs in the bench job's unprivileged container.
//!
//! - `udp`: `--sessions` sockets, one session each (memory = RSS after them − RSS
//!   before, per session), then `--datagrams` 64-byte round trips per session
//!   through an echo backend (CPU per round trip)
//! - `udp-pp`: the same with `proxy_protocol` on the rule: every datagram from a
//!   socket carries a PROXY v2 DGRAM header naming its own client (198.18.0.0/15,
//!   the benchmarking range), so each socket is a session of its header client.
//!   Skipped for builds whose `/capabilities` lacks `features.proxy_protocol_in_udp`
//! - `udp-mtu`: the same as `udp` with 1200-byte datagrams (near the size of a full
//!   QUIC / DTLS datagram), to see what the copying of a full datagram costs
//! - `tcp`: `--conns` idle connections (memory per connection), `--churn`
//!   connections that echo 1 KiB and close (CPU per connection), and `--mib` MiB
//!   uploaded over 4 connections to a discarding backend (CPU per MiB)
//!
//! The builds take turns (A, B, B, A, ...) for `--rounds` rounds; the tables show the
//! median. Prints a Markdown table (and writes it to `--markdown`), the raw numbers
//! to `--json`, and a GitHub Actions `::warning::` line for every figure of the last
//! build that is worse than the first by more than the threshold (`--cpu-threshold`,
//! `--mem-threshold`, `--lat-threshold` in %): a regression is a warning, as for the
//! criterion benchmarks. A build that does not carry the stated amount (a lost
//! datagram beyond 0.1 %, a reply of the wrong size, a connection that fails, a
//! short upload) fails the run (exit 1): the figures per unit mean nothing then.
//! A workload whose window of CPU time is under a second is reported as too light to
//! compare (/proc counts in 10 ms ticks).
//!
//!     cargo build --release --bin rproxy-api --example resource_probe
//!     target/release/examples/resource_probe --rproxy base=/path/to/old --rproxy pr=target/release/rproxy-api

use std::collections::BTreeMap;
use std::io::{Read, Write as _};
use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::Semaphore;
use tokio::task::JoinSet;

/// The small datagram (a DNS query, a game tick, a metric), and one near the size of a full QUIC / DTLS datagram.
const PAYLOAD: usize = 64;
const PAYLOAD_MTU: usize = 1200;
/// A window of CPU time shorter than this is too short for the 10 ms ticks of /proc (1 % per tick).
const MIN_WINDOW_MS: f64 = 1000.0;
/// Integrity of 99.99999 %: at most 1e-7 of the datagrams (1e-5 %) may be lost on loopback before the workload counts
/// as failed. With under 10 million datagrams a single loss is already over that, so it means none. Bytes of a TCP
/// stream may not be lost or changed at all.
const MAX_LOSS_PCT: f64 = 0.00001;
/// UDP sessions that do their round trips at the same time.
const UDP_PARALLEL: usize = 64;
const CHURN_WORKERS: usize = 16;
const UPLOAD_STREAMS: usize = 4;
/// The period of the byte pattern of the uploads (prime, so no buffer size lines up with it).
const PERIOD: usize = 251;
/// Sizes of the writes of an upload, in turn: one byte, a few, under and over a segment, around the 32 KiB buffers of
/// the relay and over its 4 full reads before splice: the data reaches rproxy split at every kind of boundary.
const SPLITS: [usize; 7] = [1, 7, 1460, 4093, 32767, 32769, 65537];
/// Where the first write of an echo is cut (the rest follows as a segment of its own).
const ECHO_CUT: usize = 301;
/// How long the interrupted workload runs (the process is stopped 20 ms in every 100 ms).
const INTERRUPT_SECS: u64 = 6;

/// The bytes of datagram / message number `seq`: the number, then a pattern that depends on it (so a reply that is
/// the echo of another datagram, a shorter or a changed one, is found by comparing).
fn fill(seq: u64, buf: &mut [u8]) {
	let n = buf.len().min(8);
	buf[..n].copy_from_slice(&seq.to_le_bytes()[..n]);
	for (i, b) in buf.iter_mut().enumerate().skip(8) {
		*b = (seq as u8).wrapping_add((i as u8).wrapping_mul(7));
	}
}

/// The pattern of the uploads (byte `i` of the stream is `i % PERIOD`), long enough to cut any write out of it.
fn pattern() -> Arc<Vec<u8>> {
	Arc::new((0..PERIOD + (256 << 10)).map(|i| (i % PERIOD) as u8).collect())
}

struct Args {
	builds: Vec<(String, String)>,
	rounds: usize,
	sessions: usize,
	datagrams: usize,
	conns: usize,
	churn: usize,
	mib: usize,
	cpu_threshold: f64,
	mem_threshold: f64,
	lat_threshold: f64,
	markdown: Option<String>,
	json: Option<String>,
}

fn args() -> Args {
	let mut a = Args {
		builds: Vec::new(),
		rounds: 5,
		sessions: 1000,
		datagrams: 100,
		conns: 1000,
		churn: 10000,
		mib: 4096,
		cpu_threshold: 15.0,
		mem_threshold: 15.0,
		lat_threshold: 50.0,
		markdown: None,
		json: None,
	};
	let mut it = std::env::args().skip(1);
	while let Some(k) = it.next() {
		let v = it.next().unwrap_or_else(|| panic!("{k} needs a value"));
		let num = |v: &str| v.parse::<usize>().unwrap_or_else(|_| panic!("bad {k} {v}"));
		match k.as_str() {
			"--rproxy" => {
				let (label, path) = v.split_once('=').unwrap_or_else(|| panic!("--rproxy label=path, not {v}"));
				// absolute: each rproxy runs in a directory of its own
				let path = std::fs::canonicalize(path).unwrap_or_else(|e| panic!("{path}: {e}"));
				a.builds.push((label.to_string(), path.display().to_string()));
			}
			"--rounds" => a.rounds = num(&v).max(1),
			"--sessions" => a.sessions = num(&v).max(1),
			"--datagrams" => a.datagrams = num(&v).max(1),
			"--conns" => a.conns = num(&v).max(1),
			"--churn" => a.churn = num(&v).max(1),
			"--mib" => a.mib = num(&v).max(1),
			"--cpu-threshold" => a.cpu_threshold = v.parse().unwrap(),
			"--mem-threshold" => a.mem_threshold = v.parse().unwrap(),
			"--lat-threshold" => a.lat_threshold = v.parse().unwrap(),
			"--markdown" => a.markdown = Some(v),
			"--json" => a.json = Some(v),
			other => panic!("unknown option {other}"),
		}
	}
	assert!(!a.builds.is_empty(), "give at least one --rproxy label=path");
	a
}

// ---------------------------------------------------------------- /proc

fn clk_tck() -> f64 {
	// SAFETY: sysconf has no preconditions
	(unsafe { libc::sysconf(libc::_SC_CLK_TCK) }) as f64
}

/// CPU time of the whole process (user + system, all threads), µs.
fn cpu_us(pid: u32) -> f64 {
	let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).expect("read /proc/<pid>/stat");
	let fields: Vec<&str> = stat.rsplit_once(')').expect("stat").1.split_whitespace().collect();
	let ticks: u64 = fields[11].parse::<u64>().unwrap() + fields[12].parse::<u64>().unwrap();
	ticks as f64 * 1e6 / clk_tck()
}

/// A line of /proc/<pid>/status in KiB (VmRSS, VmHWM).
fn status_kib(pid: u32, key: &str) -> f64 {
	let status = std::fs::read_to_string(format!("/proc/{pid}/status")).expect("read /proc/<pid>/status");
	status
		.lines()
		.find_map(|l| l.strip_prefix(key).and_then(|r| r.trim_start_matches(':').split_whitespace().next()))
		.and_then(|v| v.parse().ok())
		.unwrap_or(0.0)
}

fn fds(pid: u32) -> f64 {
	std::fs::read_dir(format!("/proc/{pid}/fd")).map(|d| d.count() as f64).unwrap_or(0.0)
}

/// RSS (KiB) and FDs after the process has had a moment to settle.
async fn settled(pid: u32) -> (f64, f64) {
	tokio::time::sleep(Duration::from_millis(700)).await;
	(status_kib(pid, "VmRSS"), fds(pid))
}

fn raise_nofile() {
	// SAFETY: plain getrlimit / setrlimit on a local struct
	unsafe {
		let mut r = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
		if libc::getrlimit(libc::RLIMIT_NOFILE, &mut r) == 0 && r.rlim_cur < r.rlim_max {
			r.rlim_cur = r.rlim_max;
			libc::setrlimit(libc::RLIMIT_NOFILE, &r);
		}
	}
}

// ---------------------------------------------------------------- rproxy as its own process

struct Rproxy {
	child: Child,
	pid: u32,
	api: u16,
	_dir: TempDir,
}

struct TempDir(PathBuf);

impl Drop for TempDir {
	fn drop(&mut self) {
		let _ = std::fs::remove_dir_all(&self.0);
	}
}

impl Drop for Rproxy {
	fn drop(&mut self) {
		let _ = self.child.kill();
		let _ = self.child.wait();
	}
}

fn free_port() -> u16 {
	std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
}

fn free_udp_port() -> u16 {
	std::net::UdpSocket::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
}

impl Rproxy {
	async fn start(binary: &str) -> Rproxy {
		static SEQ: AtomicU64 = AtomicU64::new(0);
		let dir = std::env::temp_dir().join(format!("resource-probe-{}-{}", std::process::id(), SEQ.fetch_add(1, Ordering::Relaxed)));
		std::fs::create_dir_all(&dir).unwrap();
		let api = free_port();
		let child = Command::new(binary)
			.env_clear()
			.env("PATH", std::env::var("PATH").unwrap_or_default())
			.env("RPROXY_API_ADDR", "127.0.0.1")
			.env("RPROXY_API_PORT", api.to_string())
			.env("RPROXY_LOG_LEVEL", "error")
			.current_dir(&dir)
			.stdout(Stdio::null())
			.spawn()
			.unwrap_or_else(|e| panic!("start {binary}: {e}"));
		let pid = child.id();
		let rp = Rproxy { child, pid, api, _dir: TempDir(dir) };
		for _ in 0..100 {
			if rp.call("GET", "/healthz", None).map(|(s, _)| s == 200).unwrap_or(false) {
				return rp;
			}
			tokio::time::sleep(Duration::from_millis(100)).await;
		}
		panic!("{binary} did not answer /healthz on 127.0.0.1:{api}");
	}

	/// A small HTTP/1.1 request to the control API (Connection: close).
	fn call(&self, method: &str, path: &str, body: Option<&Value>) -> std::io::Result<(u16, Value)> {
		let mut s = std::net::TcpStream::connect(("127.0.0.1", self.api))?;
		s.set_read_timeout(Some(Duration::from_secs(30)))?;
		let body = body.map(|b| b.to_string()).unwrap_or_default();
		write!(
			s,
			"{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
			body.len()
		)?;
		let mut raw = Vec::new();
		s.read_to_end(&mut raw)?;
		let text = String::from_utf8_lossy(&raw);
		let (head, rest) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
		let status = head.split_whitespace().nth(1).and_then(|c| c.parse().ok()).unwrap_or(0);
		let body = if head.to_ascii_lowercase().contains("transfer-encoding: chunked") { dechunk(rest) } else { rest.to_string() };
		Ok((status, serde_json::from_str(&body).unwrap_or(Value::String(body))))
	}

	fn add(&self, rule: Value) {
		let (status, v) = self.call("POST", "/rules", Some(&rule)).expect("POST /rules");
		assert!((200..300).contains(&status), "POST /rules {rule}: {status} {v}");
	}

	fn feature(&self, name: &str) -> bool {
		let (_, v) = self.call("GET", "/capabilities", None).expect("GET /capabilities");
		v["features"][name].as_bool().unwrap_or(false)
	}

	fn cpu_us(&self) -> f64 {
		cpu_us(self.pid)
	}
}

fn dechunk(mut s: &str) -> String {
	let mut out = String::new();
	while let Some((size, rest)) = s.split_once("\r\n") {
		let n = usize::from_str_radix(size.trim(), 16).unwrap_or(0);
		if n == 0 || rest.len() < n {
			break;
		}
		out.push_str(&rest[..n]);
		s = rest[n..].trim_start_matches("\r\n");
	}
	out
}

// ---------------------------------------------------------------- backends (in this process)

async fn udp_echo() -> SocketAddr {
	let s = UdpSocket::bind("127.0.0.1:0").await.unwrap();
	let addr = s.local_addr().unwrap();
	tokio::spawn(async move {
		let mut buf = vec![0u8; 65536];
		loop {
			if let Ok((n, from)) = s.recv_from(&mut buf).await {
				let _ = s.send_to(&buf[..n], from).await;
			}
		}
	});
	addr
}

async fn tcp_echo() -> SocketAddr {
	let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
	let addr = l.local_addr().unwrap();
	tokio::spawn(async move {
		while let Ok((mut c, _)) = l.accept().await {
			tokio::spawn(async move {
				let (mut r, mut w) = c.split();
				let _ = tokio::io::copy(&mut r, &mut w).await;
			});
		}
	});
	addr
}

/// Reads until EOF, then answers with the number of bytes it got (u64 LE).
/// Reads a stream to its end, compares it with the pattern, and answers (bytes read, bytes that differ) as 2 u64.
async fn tcp_discard() -> SocketAddr {
	let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
	let addr = l.local_addr().unwrap();
	let pat = pattern();
	tokio::spawn(async move {
		while let Ok((mut c, _)) = l.accept().await {
			let pat = pat.clone();
			tokio::spawn(async move {
				let mut buf = vec![0u8; 256 << 10];
				let (mut n, mut bad, mut phase) = (0u64, 0u64, 0usize);
				while let Ok(k) = c.read(&mut buf).await {
					if k == 0 {
						break;
					}
					if buf[..k] != pat[phase..phase + k] {
						bad += buf[..k].iter().zip(&pat[phase..phase + k]).filter(|(x, y)| x != y).count() as u64;
					}
					phase = (phase + k) % PERIOD;
					n += k as u64;
				}
				let mut reply = [0u8; 16];
				reply[..8].copy_from_slice(&n.to_le_bytes());
				reply[8..].copy_from_slice(&bad.to_le_bytes());
				let _ = c.write_all(&reply).await;
			});
		}
	});
	addr
}

struct Backends {
	uecho: SocketAddr,
	echo: SocketAddr,
	discard: SocketAddr,
}

// ---------------------------------------------------------------- workloads

type Metrics = BTreeMap<&'static str, f64>;

/// A PROXY v2 header (PROXY, UDP over IPv4) naming client `i` (198.18.0.0/15 + i) and the rule's address.
fn proxy_v2_dgram(i: usize, dst: SocketAddr) -> Vec<u8> {
	let mut h = b"\r\n\r\n\0\r\nQUIT\n".to_vec();
	h.extend_from_slice(&[0x21, 0x12, 0, 12]);
	h.extend_from_slice(&(u32::from(Ipv4Addr::new(198, 18, 0, 0)) + i as u32).to_be_bytes());
	let SocketAddr::V4(dst) = dst else { panic!("IPv4 only") };
	h.extend_from_slice(&dst.ip().octets());
	h.extend_from_slice(&(1024 + (i % 60000) as u16).to_be_bytes());
	h.extend_from_slice(&dst.port().to_be_bytes());
	h
}

/// Sends `msg` and waits for its echo, which must be `expect` byte for byte (with proxy_protocol rproxy has to
/// strip the header); `None` when nothing came back in time. A reply that differs is counted in `bad`.
async fn ping(s: &UdpSocket, msg: &[u8], expect: &[u8], buf: &mut [u8], wait: Duration, bad: &AtomicU64) -> Option<Duration> {
	let t = Instant::now();
	if s.send(msg).await.is_err() {
		return None;
	}
	match tokio::time::timeout(wait, s.recv(buf)).await {
		Ok(Ok(n)) => {
			if &buf[..n] != expect {
				bad.fetch_add(1, Ordering::Relaxed);
			}
			Some(t.elapsed())
		}
		_ => None,
	}
}

async fn udp(binary: &str, b: &Backends, a: &Args, pp: bool, size: usize) -> Metrics {
	let rp = Rproxy::start(binary).await;
	let port = free_udp_port();
	let listen: SocketAddr = ([127, 0, 0, 1], port).into();
	let mut rule = json!({"protocol": "udp", "listen_addr": "127.0.0.1", "listen_port": port,
		"remote_addr": "127.0.0.1", "remote_port": b.uecho.port(), "udp_idle_secs": 600});
	if pp {
		rule["proxy_protocol"] = json!({"from": ["127.0.0.1/32"], "required": true});
	}
	rp.add(rule);
	let (rss0, fd0) = settled(rp.pid).await;

	// one socket per session; with proxy_protocol each has a header of its own client
	let mut socks = Vec::with_capacity(a.sessions);
	for i in 0..a.sessions {
		let s = UdpSocket::bind("127.0.0.1:0").await.unwrap();
		s.connect(listen).await.unwrap();
		let mut msg = if pp { proxy_v2_dgram(i, listen) } else { Vec::new() };
		msg.extend_from_slice(&vec![0x5a; size]);
		socks.push((Arc::new(s), Arc::new(msg)));
	}
	let bad = Arc::new(AtomicU64::new(0));
	let mut up = 0usize;
	for chunk in socks.chunks(100) {
		let mut set = JoinSet::new();
		for (s, msg) in chunk {
			let (s, msg, bad) = (s.clone(), msg.clone(), bad.clone());
			set.spawn(async move {
				let mut buf = [0u8; 2048];
				for _ in 0..5 {
					if ping(&s, &msg, &msg[msg.len() - size..], &mut buf, Duration::from_millis(500), &bad).await.is_some() {
						return true;
					}
				}
				false
			});
		}
		up += set.join_all().await.into_iter().filter(|ok| *ok).count();
	}
	let (rss1, fd1) = settled(rp.pid).await;

	// round trips: UDP_PARALLEL sessions at a time, each --datagrams in turn
	let sem = Arc::new(Semaphore::new(UDP_PARALLEL));
	let lost = Arc::new(AtomicU64::new(0));
	let cpu0 = rp.cpu_us();
	let t0 = Instant::now();
	let mut set = JoinSet::new();
	for (i, (s, msg)) in socks.iter().enumerate() {
		let (s, msg, sem, lost, bad, n) = (s.clone(), msg.clone(), sem.clone(), lost.clone(), bad.clone(), a.datagrams);
		set.spawn(async move {
			let _permit = sem.acquire().await.unwrap();
			let mut buf = [0u8; 2048];
			// every datagram has its own bytes (the header of proxy_protocol first, then `size` bytes)
			let (mut m, head) = ((*msg).clone(), msg.len() - size);
			// the round trip times in µs, and the sum of |difference of two replies in a row| (jitter)
			let (mut rtts, mut diffs, mut prev) = (Vec::with_capacity(n), 0.0f64, None::<f64>);
			for k in 0..n {
				fill(((i as u64) << 32) | k as u64, &mut m[head..]);
				match ping(&s, &m, &m[head..], &mut buf, Duration::from_millis(200), &bad).await {
					Some(d) => {
						let us = d.as_secs_f64() * 1e6;
						if let Some(p) = prev {
							diffs += (us - p).abs();
						}
						prev = Some(us);
						rtts.push(us);
					}
					None => {
						lost.fetch_add(1, Ordering::Relaxed);
						prev = None;
					}
				}
			}
			(rtts, diffs)
		});
	}
	let (mut rtts, mut diffs) = (Vec::new(), 0.0);
	for (r, d) in set.join_all().await {
		rtts.extend(r);
		diffs += d;
	}
	let secs = t0.elapsed().as_secs_f64();
	let cpu = rp.cpu_us() - cpu0;
	let total = (a.sessions * a.datagrams) as f64;
	let lost = lost.load(Ordering::Relaxed) as f64;
	let done = (total - lost).max(1.0);
	let n = up.max(1) as f64;
	let pairs = rtts.len().saturating_sub(a.sessions).max(1) as f64;
	let [p50, p99, p999] = [0.5, 0.99, 0.999].map(|q| percentile(&mut rtts, q));
	BTreeMap::from([
		("rtt_p50_us", p50),
		("rtt_p99_us", p99),
		("rtt_p999_us", p999),
		("jitter_us", diffs / pairs),
		("sessions", up as f64),
		("sessions_missing", (a.sessions - up.min(a.sessions)) as f64),
		("window_ms", cpu / 1000.0),
		("kib_per_session", (rss1 - rss0) / n),
		("fds_per_session", (fd1 - fd0) / n),
		("cpu_us_per_rt", cpu / done),
		("rt_per_s", done / secs),
		("loss_pct", 100.0 * lost / total),
		("bad_replies", bad.load(Ordering::Relaxed) as f64),
		("rss_idle_mib", rss0 / 1024.0),
		("rss_hwm_mib", status_kib(rp.pid, "VmHWM") / 1024.0),
	])
}

async fn tcp(binary: &str, b: &Backends, a: &Args) -> Metrics {
	let rp = Rproxy::start(binary).await;
	let (echo_port, sink_port) = (free_port(), free_port());
	for (port, to) in [(echo_port, b.echo), (sink_port, b.discard)] {
		rp.add(json!({"protocol": "tcp", "listen_addr": "127.0.0.1", "listen_port": port,
			"remote_addr": "127.0.0.1", "remote_port": to.port()}));
	}
	let echo: SocketAddr = ([127, 0, 0, 1], echo_port).into();
	let sink: SocketAddr = ([127, 0, 0, 1], sink_port).into();
	let (rss0, fd0) = settled(rp.pid).await;

	// idle connections, each proven through to the backend with a 1-byte echo
	let mut held = Vec::with_capacity(a.conns);
	for _ in 0..a.conns.div_ceil(100) {
		let mut set = JoinSet::new();
		for _ in 0..100.min(a.conns - held.len()) {
			set.spawn(async move {
				let mut c = TcpStream::connect(echo).await.ok()?;
				c.write_all(b"x").await.ok()?;
				let mut one = [0u8; 1];
				tokio::time::timeout(Duration::from_secs(5), c.read_exact(&mut one)).await.ok()?.ok()?;
				(one[0] == b'x').then_some(c)
			});
		}
		held.extend(set.join_all().await.into_iter().flatten());
	}
	let (rss1, fd1) = settled(rp.pid).await;
	let conns = held.len().max(1) as f64;
	drop(held);
	tokio::time::sleep(Duration::from_millis(300)).await;

	// churn: connect, echo 1 KiB, close
	let failed = Arc::new(AtomicU64::new(0));
	let corrupt = Arc::new(AtomicU64::new(0));
	let next = Arc::new(AtomicU64::new(0));
	let cpu0 = rp.cpu_us();
	let t0 = Instant::now();
	let mut set = JoinSet::new();
	for _ in 0..CHURN_WORKERS {
		let (failed, corrupt, next, total) = (failed.clone(), corrupt.clone(), next.clone(), a.churn as u64);
		set.spawn(async move {
			let mut times = Vec::new();
			loop {
				let id = next.fetch_add(1, Ordering::Relaxed);
				if id >= total {
					break;
				}
				let t = Instant::now();
				// connect + first echo, in µs
				match echo_once(echo, id).await {
					Some(true) => times.push(t.elapsed().as_secs_f64() * 1e6),
					Some(false) => {
						corrupt.fetch_add(1, Ordering::Relaxed);
					}
					None => {
						failed.fetch_add(1, Ordering::Relaxed);
					}
				}
			}
			times
		});
	}
	let mut conn_times: Vec<f64> = set.join_all().await.into_iter().flatten().collect();
	let churn_secs = t0.elapsed().as_secs_f64();
	let churn_cpu = rp.cpu_us() - cpu0;
	let churned = (a.churn as f64 - failed.load(Ordering::Relaxed) as f64).max(1.0);

	// upload to the discarding backend
	let per = (a.mib << 20) / UPLOAD_STREAMS;
	let cpu0 = rp.cpu_us();
	let t0 = Instant::now();
	let pat = pattern();
	let mut set = JoinSet::new();
	for _ in 0..UPLOAD_STREAMS {
		set.spawn(upload(sink, per, pat.clone()));
	}
	let (mut got, mut upload_bad) = (0u64, 0u64);
	for r in set.join_all().await {
		let (n, bad) = r.unwrap_or((0, 0));
		got += n;
		upload_bad += bad;
	}
	let up_secs = t0.elapsed().as_secs_f64();
	let up_cpu = rp.cpu_us() - cpu0;
	let mib = got as f64 / (1 << 20) as f64;
	let [c50, c99] = [0.5, 0.99].map(|q| percentile(&mut conn_times, q));
	BTreeMap::from([
		("conn_p50_us", c50),
		("conn_p99_us", c99),
		("conns", conns),
		("conns_missing", a.conns as f64 - conns.min(a.conns as f64)),
		("window_ms", churn_cpu / 1000.0),
		("upload_window_ms", up_cpu / 1000.0),
		("kib_per_conn", (rss1 - rss0) / conns),
		("fds_per_conn", (fd1 - fd0) / conns),
		("cpu_us_per_conn", churn_cpu / churned),
		("conns_per_s", churned / churn_secs),
		("churn_failed", failed.load(Ordering::Relaxed) as f64),
		("cpu_us_per_mib", if mib > 0.0 { up_cpu / mib } else { f64::NAN }),
		("gbps", got as f64 * 8.0 / 1e9 / up_secs),
		("upload_short_bytes", (per * UPLOAD_STREAMS) as f64 - got as f64),
		("upload_corrupt", upload_bad as f64),
		("echo_corrupt", corrupt.load(Ordering::Relaxed) as f64),
		("rss_idle_mib", rss0 / 1024.0),
		("rss_hwm_mib", status_kib(rp.pid, "VmHWM") / 1024.0),
	])
}

/// Correctness under interruption (no figures are compared): while the process is stopped (SIGSTOP) for 20 ms in every
/// 100 ms and continued, UDP round trips, split echoes and an upload of the pattern go through it. The stops leave
/// reads short, writes partial and the socket buffers full, and rproxy has to carry every byte unchanged all the same.
async fn interrupted(binary: &str, b: &Backends) -> Metrics {
	let rp = Rproxy::start(binary).await;
	let (uport, tport) = (free_udp_port(), free_port());
	rp.add(json!({"protocol": "udp", "listen_addr": "127.0.0.1", "listen_port": uport,
		"remote_addr": "127.0.0.1", "remote_port": b.uecho.port(), "udp_idle_secs": 600}));
	rp.add(json!({"protocol": "tcp", "listen_addr": "127.0.0.1", "listen_port": tport,
		"remote_addr": "127.0.0.1", "remote_port": b.discard.port()}));
	let echo_port = free_port();
	rp.add(json!({"protocol": "tcp", "listen_addr": "127.0.0.1", "listen_port": echo_port,
		"remote_addr": "127.0.0.1", "remote_port": b.echo.port()}));
	let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
	let pulses = Arc::new(AtomicU64::new(0));
	let pulser = {
		let (stop, pulses, pid) = (stop.clone(), pulses.clone(), rp.pid as libc::pid_t);
		tokio::spawn(async move {
			while !stop.load(Ordering::Relaxed) {
				tokio::time::sleep(Duration::from_millis(80)).await;
				unsafe { libc::kill(pid, libc::SIGSTOP) };
				tokio::time::sleep(Duration::from_millis(20)).await;
				// always continued again, also when the run ends
				unsafe { libc::kill(pid, libc::SIGCONT) };
				pulses.fetch_add(1, Ordering::Relaxed);
			}
		})
	};

	// all three at the same time until the deadline, so the stops fall in the middle of every kind of transfer
	let deadline = Instant::now() + Duration::from_secs(INTERRUPT_SECS);
	let listen: SocketAddr = ([127, 0, 0, 1], uport).into();
	let echo: SocketAddr = ([127, 0, 0, 1], echo_port).into();
	let sink: SocketAddr = ([127, 0, 0, 1], tport).into();
	let (sent, lost, bad) = (Arc::new(AtomicU64::new(0)), Arc::new(AtomicU64::new(0)), Arc::new(AtomicU64::new(0)));
	let (failed, corrupt) = (Arc::new(AtomicU64::new(0)), Arc::new(AtomicU64::new(0)));
	let (expected, got, upload_bad) = (Arc::new(AtomicU64::new(0)), Arc::new(AtomicU64::new(0)), Arc::new(AtomicU64::new(0)));
	let mut set = JoinSet::new();
	// UDP: every datagram has its own bytes; a reply may be late by a stop but must come
	for i in 0..20u64 {
		let (sent, lost, bad) = (sent.clone(), lost.clone(), bad.clone());
		set.spawn(async move {
			let s = UdpSocket::bind("127.0.0.1:0").await.unwrap();
			s.connect(listen).await.unwrap();
			let (mut m, mut buf) = ([0u8; PAYLOAD_MTU], [0u8; 2048]);
			let mut k = 0u64;
			while Instant::now() < deadline {
				fill((i << 32) | k, &mut m);
				k += 1;
				sent.fetch_add(1, Ordering::Relaxed);
				if ping(&s, &m, &m, &mut buf, Duration::from_secs(2), &bad).await.is_none() {
					lost.fetch_add(1, Ordering::Relaxed);
				}
			}
		});
	}
	// TCP echoes cut in two
	for w in 0..8u64 {
		let (failed, corrupt) = (failed.clone(), corrupt.clone());
		set.spawn(async move {
			let mut k = 0u64;
			while Instant::now() < deadline {
				match echo_once(echo, (w << 32) | k).await {
					Some(true) => {}
					Some(false) => {
						corrupt.fetch_add(1, Ordering::Relaxed);
					}
					None => {
						failed.fetch_add(1, Ordering::Relaxed);
					}
				}
				k += 1;
			}
		});
	}
	// uploads cut at every kind of boundary, 64 MiB at a time
	let (per, pat) = (64usize << 20, pattern());
	for _ in 0..UPLOAD_STREAMS {
		let (expected, got, upload_bad, pat) = (expected.clone(), got.clone(), upload_bad.clone(), pat.clone());
		set.spawn(async move {
			while Instant::now() < deadline {
				expected.fetch_add(per as u64, Ordering::Relaxed);
				let (n, d) = upload(sink, per, pat.clone()).await.unwrap_or((0, 0));
				got.fetch_add(n, Ordering::Relaxed);
				upload_bad.fetch_add(d, Ordering::Relaxed);
			}
		});
	}
	set.join_all().await;
	stop.store(true, Ordering::Relaxed);
	let _ = pulser.await;
	unsafe { libc::kill(rp.pid as libc::pid_t, libc::SIGCONT) };
	BTreeMap::from([
		("loss_pct", 100.0 * lost.load(Ordering::Relaxed) as f64 / sent.load(Ordering::Relaxed).max(1) as f64),
		("bad_replies", bad.load(Ordering::Relaxed) as f64),
		("churn_failed", failed.load(Ordering::Relaxed) as f64),
		("echo_corrupt", corrupt.load(Ordering::Relaxed) as f64),
		("upload_short_bytes", expected.load(Ordering::Relaxed) as f64 - got.load(Ordering::Relaxed) as f64),
		("upload_corrupt", upload_bad.load(Ordering::Relaxed) as f64),
		("datagrams", sent.load(Ordering::Relaxed) as f64),
		("upload_mib", got.load(Ordering::Relaxed) as f64 / (1 << 20) as f64),
		("stops", pulses.load(Ordering::Relaxed) as f64),
	])
}

// ---------------------------------------------------------------- report

/// (metric, label, format precision, kind): kind "cpu" / "mem" are compared with their threshold
/// (lower is better), "lat" (latency, jitter) with `--lat-threshold` (tails are noisy on a shared runner, so a wider one), "info" is shown without a verdict.
type Shown = (&'static str, &'static str, usize, &'static str);

/// (workload, title, metrics)
const SHOWN: &[(&str, &str, &[Shown])] = &[
	(
		"udp",
		"UDP (plain)",
		&[
			("cpu_us_per_rt", "CPU µs / round trip (2 datagrams)", 2, "cpu"),
			("kib_per_session", "KiB / session", 2, "mem"),
			("fds_per_session", "FDs / session", 2, "info"),
			("rss_hwm_mib", "peak RSS MiB", 1, "mem"),
			("rtt_p50_us", "round trip p50 µs", 0, "lat"),
			("rtt_p99_us", "round trip p99 µs", 0, "lat"),
			("rtt_p999_us", "round trip p99.9 µs", 0, "lat"),
			("jitter_us", "jitter µs (mean change between replies in a row)", 1, "lat"),
			("rt_per_s", "round trips / s", 0, "info"),
			("loss_pct", "loss %", 3, "info"),
		],
	),
	(
		"udp-mtu",
		"UDP (plain, 1200-byte datagrams)",
		&[
			("cpu_us_per_rt", "CPU µs / round trip (2 datagrams)", 2, "cpu"),
			("kib_per_session", "KiB / session", 2, "mem"),
			("fds_per_session", "FDs / session", 2, "info"),
			("rss_hwm_mib", "peak RSS MiB", 1, "mem"),
			("rtt_p50_us", "round trip p50 µs", 0, "lat"),
			("rtt_p99_us", "round trip p99 µs", 0, "lat"),
			("rtt_p999_us", "round trip p99.9 µs", 0, "lat"),
			("jitter_us", "jitter µs (mean change between replies in a row)", 1, "lat"),
			("rt_per_s", "round trips / s", 0, "info"),
			("loss_pct", "loss %", 3, "info"),
		],
	),
	(
		"udp-pp",
		"UDP with proxy_protocol (PROXY v2 header on every datagram)",
		&[
			("cpu_us_per_rt", "CPU µs / round trip (2 datagrams)", 2, "cpu"),
			("kib_per_session", "KiB / session", 2, "mem"),
			("fds_per_session", "FDs / session", 2, "info"),
			("rss_hwm_mib", "peak RSS MiB", 1, "mem"),
			("rtt_p50_us", "round trip p50 µs", 0, "lat"),
			("rtt_p99_us", "round trip p99 µs", 0, "lat"),
			("rtt_p999_us", "round trip p99.9 µs", 0, "lat"),
			("jitter_us", "jitter µs (mean change between replies in a row)", 1, "lat"),
			("rt_per_s", "round trips / s", 0, "info"),
			("loss_pct", "loss %", 3, "info"),
		],
	),
	(
		"tcp",
		"TCP",
		&[
			("cpu_us_per_conn", "CPU µs / connection (connect, 1 KiB echo, close)", 1, "cpu"),
			("cpu_us_per_mib", "CPU µs / MiB uploaded", 1, "cpu"),
			("kib_per_conn", "KiB / idle connection", 2, "mem"),
			("fds_per_conn", "FDs / connection", 2, "info"),
			("rss_hwm_mib", "peak RSS MiB", 1, "mem"),
			("conn_p50_us", "connect + 1 KiB echo p50 µs", 0, "lat"),
			("conn_p99_us", "connect + 1 KiB echo p99 µs", 0, "lat"),
			("conns_per_s", "connections / s", 0, "info"),
			("gbps", "upload Gbit/s", 2, "info"),
		],
	),
];

/// Connects, sends message `id` in two pieces (cut at `ECHO_CUT`, the second as a segment of its own) and
/// compares the echo: `None` when the connection or the echo failed, `Some(false)` when the echo differs.
async fn echo_once(addr: SocketAddr, id: u64) -> Option<bool> {
	let mut msg = [0u8; 1024];
	fill(id, &mut msg);
	let mut back = [0u8; 1024];
	let mut c = TcpStream::connect(addr).await.ok()?;
	c.set_nodelay(true).ok()?;
	c.write_all(&msg[..ECHO_CUT]).await.ok()?;
	tokio::task::yield_now().await;
	c.write_all(&msg[ECHO_CUT..]).await.ok()?;
	tokio::time::timeout(Duration::from_secs(10), c.read_exact(&mut back)).await.ok()?.ok()?;
	Some(back == msg)
}

/// Uploads `per` bytes of the pattern in writes of the sizes of `SPLITS` and returns what the sink counted
/// (bytes, bytes that differ); `None` when the stream failed.
async fn upload(sink: SocketAddr, per: usize, pat: Arc<Vec<u8>>) -> Option<(u64, u64)> {
	let mut c = TcpStream::connect(sink).await.ok()?;
	c.set_nodelay(true).ok()?;
	let (mut left, mut phase, mut i) = (per, 0usize, 0usize);
	while left > 0 {
		let k = left.min(SPLITS[i % SPLITS.len()]);
		c.write_all(&pat[phase..phase + k]).await.ok()?;
		phase = (phase + k) % PERIOD;
		left -= k;
		i += 1;
	}
	c.shutdown().await.ok()?;
	let mut r = [0u8; 16];
	c.read_exact(&mut r).await.ok()?;
	Some((u64::from_le_bytes(r[..8].try_into().unwrap()), u64::from_le_bytes(r[8..].try_into().unwrap())))
}

/// The `q` quantile (nearest rank) of the values, NaN for none. Sorts in place.
fn percentile(v: &mut [f64], q: f64) -> f64 {
	if v.is_empty() {
		return f64::NAN;
	}
	v.sort_by(|a, b| a.partial_cmp(b).unwrap());
	v[((v.len() as f64 * q).ceil() as usize).clamp(1, v.len()) - 1]
}

fn median(mut v: Vec<f64>) -> Option<f64> {
	v.retain(|x| x.is_finite());
	if v.is_empty() {
		return None;
	}
	v.sort_by(|a, b| a.partial_cmp(b).unwrap());
	let m = v.len() / 2;
	Some(if v.len() % 2 == 1 { v[m] } else { (v[m - 1] + v[m]) / 2.0 })
}

#[tokio::main]
async fn main() {
	let a = args();
	raise_nofile();
	let b = Backends { uecho: udp_echo().await, echo: tcp_echo().await, discard: tcp_discard().await };

	// which builds read proxy_protocol on udp rules
	let mut pp_ok = Vec::new();
	for (label, path) in &a.builds {
		let rp = Rproxy::start(path).await;
		let ok = rp.feature("proxy_protocol_in_udp");
		eprintln!("{label}: {path}, proxy_protocol_in_udp {ok}");
		pp_ok.push(ok);
	}

	// raw[workload][build] = one Metrics per round
	let mut raw: BTreeMap<&str, Vec<Vec<Metrics>>> = BTreeMap::new();
	let started = Instant::now();
	for round in 0..a.rounds {
		let mut order: Vec<usize> = (0..a.builds.len()).collect();
		if round % 2 == 1 {
			order.reverse();
		}
		for (workload, _, _) in SHOWN {
			for &i in &order {
				let path = &a.builds[i].1;
				let m = match *workload {
					"udp" => udp(path, &b, &a, false, PAYLOAD).await,
					"udp-mtu" => udp(path, &b, &a, false, PAYLOAD_MTU).await,
					"udp-pp" if pp_ok[i] => udp(path, &b, &a, true, PAYLOAD).await,
					"udp-pp" => continue,
					_ => tcp(path, &b, &a).await,
				};
				eprintln!("round {} {workload} {}: {m:?}", round + 1, a.builds[i].0);
				raw.entry(workload).or_insert_with(|| vec![Vec::new(); a.builds.len()])[i].push(m);
			}
		}
		for &i in &order {
			let m = interrupted(&a.builds[i].1, &b).await;
			eprintln!("round {} interrupted {}: {m:?}", round + 1, a.builds[i].0);
			raw.entry("interrupted").or_insert_with(|| vec![Vec::new(); a.builds.len()])[i].push(m);
		}
	}
	let secs = started.elapsed().as_secs_f64();

	let med = |w: &str, i: usize, k: &str| -> Option<f64> {
		raw.get(w).and_then(|per| median(per[i].iter().filter_map(|m| m.get(k).copied()).collect()))
	};
	let labels: Vec<&str> = a.builds.iter().map(|(l, _)| l.as_str()).collect();
	let last = labels.len() - 1;
	let mut warnings = Vec::new();
	let mut out = vec![
		format!("## Resource usage ({})", labels.join(" → ")),
		String::new(),
		format!(
			"rproxy-api as its own process on loopback, a fresh process per workload; median of {} rounds (the builds take turns). \
			 CPU = utime + stime of the process, memory = VmRSS after the sessions / connections − before, per one; peak RSS = VmHWM. \
			 Lower is better; ⚠️ marks a figure worse than `{}` by more than {} % (CPU) / {} % (memory) / {} % (latency, jitter). \
			 {} UDP sessions × {} round trips of {PAYLOAD} B ({UDP_PARALLEL} sessions at a time), {} idle TCP connections, \
			 {} TCP connections churned ({CHURN_WORKERS} workers), {} MiB uploaded over {UPLOAD_STREAMS} connections. {:.0} s in all.",
			a.rounds, labels[0], a.cpu_threshold, a.mem_threshold, a.lat_threshold, a.sessions, a.datagrams, a.conns, a.churn, a.mib, secs
		),
		String::new(),
		format!(
			"| workload | metric | {} |{}",
			labels.iter().map(|l| format!("`{l}`")).collect::<Vec<_>>().join(" | "),
			if last > 0 { " change | |" } else { "" }
		),
		format!("|---|---|{}", "---|".repeat(labels.len() + if last > 0 { 2 } else { 0 })),
	];
	for (w, title, metrics) in SHOWN {
		for (k, label, prec, kind) in *metrics {
			let vals: Vec<Option<f64>> = (0..labels.len()).map(|i| med(w, i, k)).collect();
			let cells: Vec<String> = vals.iter().map(|v| v.map(|x| format!("{x:.prec$}")).unwrap_or_else(|| "—".into())).collect();
			let mut row = format!("| {title} | {label} | {} |", cells.join(" | "));
			if last > 0 {
				let (change, mark) = match (vals[0], vals[last]) {
					(Some(base), Some(new)) if base.abs() > 1e-9 => {
						let pct = (new - base) / base.abs() * 100.0;
						let limit = match *kind {
							"cpu" => Some(a.cpu_threshold),
							"mem" => Some(a.mem_threshold),
							"lat" => Some(a.lat_threshold),
							_ => None,
						};
						let mark = match limit {
							Some(l) if pct > l => {
								warnings.push(format!("{title}: {label} {pct:+.1} % against {}", labels[0]));
								"⚠️ worse"
							}
							Some(l) if pct < -l => "better",
							_ => "",
						};
						(format!("{pct:+.1} %"), mark)
					}
					(None, Some(_)) => ("new".into(), ""),
					_ => ("".into(), ""),
				};
				row += &format!(" {change} | {mark} |");
			}
			out.push(row);
		}
	}
	// the cost of proxy_protocol itself, within the last build
	if let (Some(plain), Some(pp)) = (med("udp", last, "cpu_us_per_rt"), med("udp-pp", last, "cpu_us_per_rt")) {
		let mem = match (med("udp", last, "kib_per_session"), med("udp-pp", last, "kib_per_session")) {
			(Some(m0), Some(m1)) => format!(", memory per session {:+.2} KiB", m1 - m0),
			_ => String::new(),
		};
		out.push(String::new());
		out.push(format!(
			"proxy_protocol on UDP in `{}`: CPU per round trip {:+.1} % against plain UDP{mem}.",
			labels[last],
			(pp - plain) / plain * 100.0
		));
	}
	// A build that does not carry the stated amount fails the run: its CPU and memory per unit mean nothing then.
	let mut failures = Vec::new();
	for (w, per) in &raw {
		for (i, rounds) in per.iter().enumerate() {
			for (round, m) in rounds.iter().enumerate() {
				let get = |k: &str| m.get(k).copied().unwrap_or(0.0);
				let checks = [
					(get("bad_replies") > 0.0, format!("{} replies of the wrong size", get("bad_replies"))),
					(get("loss_pct") > MAX_LOSS_PCT, format!("{:.3} % of the datagrams lost (at most {MAX_LOSS_PCT} %)", get("loss_pct"))),
					(get("sessions_missing") > 0.0, format!("{} UDP sessions never answered", get("sessions_missing"))),
					(get("conns_missing") > 0.0, format!("{} idle connections not established", get("conns_missing"))),
					(get("churn_failed") > 0.0, format!("{} connections failed", get("churn_failed"))),
					(get("upload_short_bytes") > 0.0, format!("{} bytes of the upload missing", get("upload_short_bytes"))),
					(get("upload_corrupt") > 0.0, format!("{} bytes of the upload changed", get("upload_corrupt"))),
					(get("echo_corrupt") > 0.0, format!("{} echoes that differ", get("echo_corrupt"))),
				];
				for (bad, what) in checks {
					if bad {
						failures.push(format!("{w} `{}` round {}: {what}", labels[i], round + 1));
					}
				}
			}
		}
	}
	if !failures.is_empty() {
		out.push(String::new());
		out.push("**Failed: the stated amount was not carried** (the figures above do not count):".into());
		out.extend(failures.iter().map(|x| format!("- {x}")));
	}
	// A window of CPU time under MIN_WINDOW_MS is under 100 ticks of 10 ms: a change below a few % cannot show.
	let mut short = Vec::new();
	for (w, per) in &raw {
		for key in ["window_ms", "upload_window_ms"] {
			let least = per.iter().flatten().filter_map(|m| m.get(key)).copied().fold(f64::INFINITY, f64::min);
			if least < MIN_WINDOW_MS {
				short.push(format!("{w} {key}: {least:.0} ms"));
			}
		}
	}
	if !short.is_empty() {
		out.push(String::new());
		out.push(format!(
			"Too light to compare (under {MIN_WINDOW_MS:.0} ms of CPU in the window; raise the amount): {}.",
			short.join(", ")
		));
	}
	if raw.get("udp-pp").is_some_and(|per| per.iter().any(Vec::is_empty)) {
		out.push(String::new());
		out.push("`udp-pp` is left out for builds without `features.proxy_protocol_in_udp`.".into());
	}
	let md = out.join("\n");
	println!("{md}");
	if let Some(path) = &a.markdown {
		std::fs::write(path, format!("{md}\n")).expect("write --markdown");
	}
	if let Some(path) = &a.json {
		let builds: Vec<Value> = a.builds.iter().map(|(l, p)| json!({"label": l, "path": p})).collect();
		let results: BTreeMap<&str, Vec<&Vec<Metrics>>> = raw.iter().map(|(w, per)| (*w, per.iter().collect())).collect();
		let doc = json!({"builds": builds, "rounds": a.rounds, "results": results});
		std::fs::write(path, serde_json::to_string_pretty(&doc).unwrap()).expect("write --json");
	}
	for w in warnings {
		eprintln!("::warning title=Resource usage::{w}");
	}
	for x in &short {
		eprintln!("::warning title=Resource usage (too light)::{x}");
	}
	if !failures.is_empty() {
		for f in &failures {
			eprintln!("::error title=Resource usage (not carried)::{f}");
		}
		std::process::exit(1);
	}
}
