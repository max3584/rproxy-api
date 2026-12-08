//! CrowdSec bouncer (#55): the decisions of the Local API (LAPI), pulled in
//! stream mode by one task for the whole process (`global.crowdsec`), and the
//! AppSec component asked per request by the `crowdsec` middleware.

use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::header::{self, HeaderMap, HeaderName, HeaderValue};
use hyper::http::request::Parts;
use hyper::{Method, Request, StatusCode, Uri};
use hyper_util::rt::TokioIo;
use rustls::pki_types::ServerName;
use serde::{Deserialize, Serialize};
use tokio_util::sync::CancellationToken;
use tracing::{info, warn};

use crate::l7::server::Body;
use crate::l7::{HttpSpec, MiddlewareSpec};
use crate::net::cidr::Cidr;
use crate::config::CrowdsecGlobal;
use crate::core::registry::NEEDS_CROWDSEC;
use crate::error::ApiError;

/// Default of `update_interval`, as in the CrowdSec bouncers.
const DEFAULT_INTERVAL: Duration = Duration::from_secs(10);
/// Longest wait between attempts while the LAPI cannot be reached.
const MAX_BACKOFF: Duration = Duration::from_secs(300);
const LAPI_TIMEOUT: Duration = Duration::from_secs(10);
const APPSEC_TIMEOUT: Duration = Duration::from_secs(3);
/// Request bodies up to this size (by Content-Length) are sent to AppSec;
/// larger ones, and those without a length, are checked by their headers only.
pub const APPSEC_MAX_BODY: u64 = 1024 * 1024;
/// How long reading the request body for AppSec may take in all (#355): at least this, and
/// more for a larger body (`APPSEC_BODY_RATE`), so that a client cannot hold the buffer for
/// ever with a body that trickles in. A client that stops sending is ended sooner by the
/// body's own `global.http.timeouts.request_body_idle` (the silence between two reads).
const APPSEC_BODY_TIMEOUT: Duration = Duration::from_secs(30);
/// The slowest upload the total time allows: 8 KiB/s (1 MiB in 128 s).
const APPSEC_BODY_RATE: u64 = 8 * 1024;

/// The time `check_appsec` may take to read a body of `n` bytes.
fn appsec_body_timeout(n: u64) -> Duration {
	APPSEC_BODY_TIMEOUT.max(Duration::from_secs(n.div_ceil(APPSEC_BODY_RATE)))
}

/// Why the bouncer cannot be set up.
#[derive(Debug)]
pub enum CrowdsecError {
	/// A mistake in the settings (bad URL, missing or empty key file): stop the startup.
	Config(String),
}

/// One decision of the stream.
#[derive(Debug, Deserialize)]
struct Decision {
	#[serde(default)]
	id: Option<i64>,
	#[serde(default)]
	scope: String,
	#[serde(default)]
	value: String,
	#[serde(default, rename = "type")]
	kind: String,
}

#[derive(Debug, Default, Deserialize)]
struct Stream {
	#[serde(default)]
	new: Option<Vec<Decision>>,
	#[serde(default)]
	deleted: Option<Vec<Decision>>,
}

/// What a decision blocks.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
enum Target {
	Ip(IpAddr),
	Range(Cidr),
}

fn canonical(ip: IpAddr) -> IpAddr {
	crate::l7::access::canonical(ip)
}

impl Target {
	/// Scopes `Ip` and `Range`; others (Country, AS, …) are not handled.
	fn of(d: &Decision) -> Option<Target> {
		let value = d.value.trim();
		match d.scope.to_ascii_lowercase().as_str() {
			"ip" => value.parse().ok().map(|ip| Target::Ip(canonical(ip))),
			"range" => value.parse().ok().map(Target::Range),
			_ => None,
		}
	}
}

/// Blocking decisions: `ban`, and `captcha`, which rproxy cannot serve, is treated as a ban.
fn blocks(d: &Decision) -> bool {
	matches!(d.kind.to_ascii_lowercase().as_str(), "ban" | "captcha")
}

/// The decisions in force: each target with the ids of the decisions on it, so
/// that one expiring does not lift another on the same address.
#[derive(Debug, Default)]
pub struct Decisions {
	ips: HashMap<IpAddr, HashSet<i64>>,
	ranges: HashMap<Cidr, HashSet<i64>>,
}

impl Decisions {
	fn ids(&mut self, t: &Target) -> &mut HashSet<i64> {
		match t {
			Target::Ip(ip) => self.ips.entry(*ip).or_default(),
			Target::Range(c) => self.ranges.entry(*c).or_default(),
		}
	}

	fn add(&mut self, d: &Decision) {
		if !blocks(d) {
			return;
		}
		if let Some(t) = Target::of(d) {
			// decisions without an id count as one
			self.ids(&t).insert(d.id.unwrap_or(0));
		}
	}

	fn remove(&mut self, d: &Decision) {
		let Some(t) = Target::of(d) else { return };
		let empty = {
			let ids = self.ids(&t);
			match d.id {
				Some(id) => {
					ids.remove(&id);
				}
				None => ids.clear(),
			}
			ids.is_empty()
		};
		if empty {
			match t {
				Target::Ip(ip) => self.ips.remove(&ip),
				Target::Range(c) => self.ranges.remove(&c),
			};
		}
	}

	pub fn blocked(&self, ip: IpAddr) -> bool {
		let ip = canonical(ip);
		self.ips.contains_key(&ip) || self.ranges.keys().any(|c| c.contains(ip))
	}

	/// Targets (addresses and ranges) blocked.
	pub fn len(&self) -> usize {
		self.ips.len() + self.ranges.len()
	}

	pub fn is_empty(&self) -> bool {
		self.len() == 0
	}
}

/// What the `crowdsec` middleware decided.
#[derive(Debug, PartialEq, Eq)]
pub enum Verdict {
	Allow,
	Block,
	/// The LAPI has never answered, or AppSec could not be asked: `on_error` decides.
	Error(String),
}

/// How the last pulls from the LAPI went.
#[derive(Debug, Default)]
struct Link {
	/// Unix seconds of the last successful pull.
	last_success: Option<u64>,
	/// The last failure and when (Unix seconds).
	last_error: Option<(u64, String)>,
	/// Failures in a row since the last success.
	failures: u32,
}

/// The LAPI connection as shown in `GET /config` (`crowdsec`).
#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct LapiStatus {
	/// The last pull succeeded.
	pub connected: bool,
	/// The decisions have been pulled at least once.
	pub synced: bool,
	/// Unix seconds of the last successful pull.
	pub last_success: Option<u64>,
	pub last_error: Option<String>,
	/// Unix seconds of `last_error`.
	pub last_error_at: Option<u64>,
	/// Failed pulls in a row.
	pub failures: u32,
	/// Addresses and ranges blocked now.
	pub decisions: usize,
}

/// The process-wide bouncer.
pub struct Bouncer {
	lapi: Uri,
	appsec: Option<Uri>,
	key_file: PathBuf,
	key: RwLock<String>,
	interval: Duration,
	decisions: RwLock<Decisions>,
	synced: AtomicBool,
	/// Successful pulls, for tests and logs.
	pulls: AtomicU64,
	/// The LAPI as last asked (#115): `GET /config` `crowdsec`, `/metrics`.
	link: RwLock<Link>,
	tls: tokio_rustls::TlsConnector,
	stop: CancellationToken,
}

impl std::fmt::Debug for Bouncer {
	fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
		f.debug_struct("Bouncer").field("lapi", &self.lapi).field("appsec", &self.appsec).finish_non_exhaustive()
	}
}

fn parse_url(url: &str, what: &str) -> Result<Uri, CrowdsecError> {
	crate::net::url::parse_base(url.trim()).map(|u| u.uri).map_err(|e| CrowdsecError::Config(format!("{what}: {url:?} {e}")))
}

/// Reads the API key; a missing or empty file is a configuration error.
fn read_key(path: &PathBuf) -> Result<String, std::io::Error> {
	let key = crate::net::files::read_to_string(path, crate::net::files::Kind::Secret)?.trim().to_string();
	if key.is_empty() {
		return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "the key file is empty"));
	}
	Ok(key)
}

impl Bouncer {
	/// Sets up the bouncer. An unreadable key file (permissions) is not fatal:
	/// the bouncer waits for SIGHUP and `on_error` decides meanwhile.
	pub fn new(g: &CrowdsecGlobal) -> Result<Arc<Bouncer>, CrowdsecError> {
		let lapi = parse_url(&g.lapi_url, "global.crowdsec.lapi_url")?;
		let appsec = g.appsec_url.as_deref().map(|u| parse_url(u, "global.crowdsec.appsec_url")).transpose()?;
		let interval = match &g.update_interval {
			Some(i) => crate::l7::parse_duration(i).map_err(|e| CrowdsecError::Config(format!("global.crowdsec.update_interval: {e}")))?,
			None => DEFAULT_INTERVAL,
		}
		.max(Duration::from_secs(1));
		let key_file = PathBuf::from(&g.api_key_file);
		let key = match read_key(&key_file) {
			Ok(k) => k,
			Err(e) if e.kind() == std::io::ErrorKind::NotFound || e.kind() == std::io::ErrorKind::InvalidData || crate::net::files::is_refused(&e) => {
				return Err(CrowdsecError::Config(format!("global.crowdsec.api_key_file {}: {e}", key_file.display())));
			}
			Err(e) => {
				warn!(event = "degraded", part = "global.crowdsec", error = %format!("{}: {e}", key_file.display()),
					"CrowdSec is not asked until the key file can be read (SIGHUP)");
				String::new()
			}
		};
		let tls = crate::tls::config::client_config(&Default::default())
			.map_err(|e| CrowdsecError::Config(format!("global.crowdsec: {}", e.message)))?;
		Ok(Arc::new(Bouncer {
			lapi,
			appsec,
			key_file,
			key: RwLock::new(key),
			interval,
			decisions: RwLock::default(),
			synced: AtomicBool::new(false),
			pulls: AtomicU64::new(0),
			link: RwLock::default(),
			tls: tokio_rustls::TlsConnector::from(tls),
			stop: CancellationToken::new(),
		}))
	}

	/// `api_key_file` (#319: rules from the API may not name it).
	pub fn key_file(&self) -> &std::path::Path {
		&self.key_file
	}

	pub fn has_appsec(&self) -> bool {
		self.appsec.is_some()
	}

	/// Re-reads the API key (SIGHUP); on error the current key stays.
	pub fn reload_key(&self) -> Result<(), String> {
		let key = read_key(&self.key_file).map_err(|e| format!("{}: {e}", self.key_file.display()))?;
		*self.key.write().unwrap() = key;
		Ok(())
	}

	fn key(&self) -> String {
		self.key.read().unwrap().clone()
	}

	/// Number of blocked addresses and ranges (`rproxy_crowdsec_decisions`).
	pub fn decision_count(&self) -> usize {
		self.decisions.read().unwrap().len()
	}

	pub fn synced(&self) -> bool {
		self.synced.load(Ordering::Relaxed)
	}

	pub fn pulls(&self) -> u64 {
		self.pulls.load(Ordering::Relaxed)
	}

	/// The connection to the LAPI now (#115).
	pub fn status(&self) -> LapiStatus {
		let link = self.link.read().unwrap();
		LapiStatus {
			connected: link.last_success.is_some() && link.failures == 0,
			synced: self.synced(),
			last_success: link.last_success,
			last_error: link.last_error.as_ref().map(|(_, e)| e.clone()),
			last_error_at: link.last_error.as_ref().map(|(at, _)| *at),
			failures: link.failures,
			decisions: self.decision_count(),
		}
	}

	/// Starts pulling decisions until `stop`.
	pub fn spawn(self: &Arc<Self>) {
		let me = self.clone();
		tokio::spawn(async move { me.run().await });
	}

	pub fn stop(&self) {
		self.stop.cancel();
	}

	async fn run(self: Arc<Self>) {
		let mut startup = true;
		let mut failures: u32 = 0;
		loop {
			let pulled = self.pull(startup).await;
			{
				let mut link = self.link.write().unwrap();
				match &pulled {
					Ok(_) => {
						link.last_success = Some(crate::tls::config::unix_now().max(0) as u64);
						link.failures = 0;
					}
					Err(e) => {
						link.last_error = Some((crate::tls::config::unix_now().max(0) as u64, e.clone()));
						link.failures = link.failures.saturating_add(1);
					}
				}
			}
			let wait = match pulled {
				Ok((added, deleted)) => {
					if startup || added > 0 || deleted > 0 {
						info!(event = "crowdsec.sync", startup, added, deleted, decisions = self.decision_count());
					}
					startup = false;
					failures = 0;
					self.interval
				}
				Err(e) => {
					failures = failures.saturating_add(1);
					// what the LAPI took from a failed pull is unknown: start over with a full list
					startup = true;
					let wait = self.interval.saturating_mul(2u32.saturating_pow(failures.min(16))).min(MAX_BACKOFF);
					warn!(event = "crowdsec.error", error = %e, failures, retry_secs = wait.as_secs(),
						synced = self.synced(), "keeping the current decisions");
					wait
				}
			};
			tokio::select! {
				_ = self.stop.cancelled() => return,
				_ = tokio::time::sleep(wait) => {}
			}
		}
	}

	/// One pull of the stream; returns the numbers of new and deleted decisions.
	async fn pull(&self, startup: bool) -> Result<(usize, usize), String> {
		let key = self.key();
		if key.is_empty() {
			return Err(format!("no API key ({} could not be read)", self.key_file.display()));
		}
		let base = self.lapi.to_string();
		let url = format!("{}/v1/decisions/stream?startup={startup}", base.trim_end_matches('/'));
		let mut headers = HeaderMap::new();
		headers.insert(HeaderName::from_static("x-api-key"), crate::l7::header_value(&key).map_err(|e| e.to_string())?);
		let (status, body) = call(&self.tls, Method::GET, &url, headers, Bytes::new(), LAPI_TIMEOUT).await?;
		if status != StatusCode::OK {
			return Err(format!("LAPI answered {status}"));
		}
		let stream: Stream = serde_json::from_slice(&body).map_err(|e| format!("LAPI answer: {e}"))?;
		let (new, deleted) = (stream.new.unwrap_or_default(), stream.deleted.unwrap_or_default());
		let mut d = self.decisions.write().unwrap();
		if startup {
			*d = Decisions::default();
		}
		for x in &deleted {
			d.remove(x);
		}
		for x in &new {
			d.add(x);
		}
		drop(d);
		self.synced.store(true, Ordering::Relaxed);
		self.pulls.fetch_add(1, Ordering::Relaxed);
		Ok((new.len(), deleted.len()))
	}

	/// Whether the LAPI's decisions block `client`.
	pub fn check_ip(&self, client: IpAddr) -> Verdict {
		if !self.synced() {
			return Verdict::Error("no decisions from the LAPI yet".into());
		}
		if self.decisions.read().unwrap().blocked(client) {
			Verdict::Block
		} else {
			Verdict::Allow
		}
	}

	/// Asks AppSec about a request. The body is read (and put back) when it has
	/// a Content-Length of at most `APPSEC_MAX_BODY`: never more than that length, and for
	/// at most `appsec_body_timeout` (#355). When it cannot be read, the body put back
	/// fails too, so a request let through on the error does not go on with a body cut short.
	pub async fn check_appsec(&self, parts: &Parts, body: &mut Body, client: IpAddr, host: &str) -> Verdict {
		let Some(appsec) = &self.appsec else { return Verdict::Error("no global.crowdsec.appsec_url".into()) };
		let key = self.key();
		if key.is_empty() {
			return Verdict::Error(format!("no API key ({} could not be read)", self.key_file.display()));
		}
		let length: Option<u64> = parts.headers.get(header::CONTENT_LENGTH).and_then(|v| v.to_str().ok()).and_then(|v| v.parse().ok());
		let mut sent = Bytes::new();
		if let Some(n) = length.filter(|n| *n > 0 && *n <= APPSEC_MAX_BODY) {
			let taken = std::mem::replace(body, empty());
			// a body longer than its Content-Length is an error, not a bigger buffer
			let read = http_body_util::Limited::new(taken, n as usize).collect();
			let limit = appsec_body_timeout(n);
			let error = match tokio::time::timeout(limit, read).await {
				Ok(Ok(collected)) => {
					sent = collected.to_bytes();
					*body = Full::new(sent.clone()).map_err(|never| match never {}).boxed();
					None
				}
				Ok(Err(e)) => Some(e.to_string()),
				Err(_) => Some(format!("timed out after {}s", limit.as_secs())),
			};
			if let Some(e) = error {
				let e = format!("reading the request body ({n} bytes): {e}");
				*body = Failed(e.clone()).boxed();
				return Verdict::Error(e);
			}
		}
		let mut headers = HeaderMap::new();
		for (name, value) in parts.headers.iter() {
			if name != header::CONTENT_LENGTH && name != header::TRANSFER_ENCODING && name != header::CONNECTION && name != header::HOST {
				headers.append(name.clone(), value.clone());
			}
		}
		let mut set = |name: &'static str, value: &str| {
			if let Ok(v) = crate::l7::header_value(value) {
				headers.insert(HeaderName::from_static(name), v);
			}
		};
		set("x-crowdsec-appsec-ip", &canonical(client).to_string());
		set("x-crowdsec-appsec-uri", parts.uri.path_and_query().map(|p| p.as_str()).unwrap_or("/"));
		set("x-crowdsec-appsec-host", host);
		set("x-crowdsec-appsec-verb", parts.method.as_str());
		set("x-crowdsec-appsec-api-key", &key);
		let ua = parts.headers.get(header::USER_AGENT).and_then(|v| v.to_str().ok()).unwrap_or("").to_string();
		set("x-crowdsec-appsec-user-agent", &ua);
		let version = match parts.version {
			hyper::Version::HTTP_10 => "10",
			hyper::Version::HTTP_2 => "20",
			hyper::Version::HTTP_3 => "30",
			_ => "11",
		};
		set("x-crowdsec-appsec-http-version", version);
		let method = if sent.is_empty() { Method::GET } else { Method::POST };
		match call(&self.tls, method, &appsec.to_string(), headers, sent, APPSEC_TIMEOUT).await {
			Ok((StatusCode::OK, _)) => Verdict::Allow,
			Ok((StatusCode::FORBIDDEN, _)) => Verdict::Block,
			Ok((status, _)) => Verdict::Error(format!("AppSec answered {status}")),
			Err(e) => Verdict::Error(e),
		}
	}
}

/// The `crowdsec` middlewares of a rule need `global.crowdsec` (and its
/// `appsec_url` for `appsec: true`).
pub fn check_refs(spec: &HttpSpec, bouncer: Option<&Arc<Bouncer>>) -> Result<(), ApiError> {
	for (name, m) in &spec.middlewares {
		let MiddlewareSpec::Crowdsec { appsec, .. } = m else { continue };
		match bouncer {
			None => {
				return Err(ApiError::needs_crowdsec(format!(
					"middleware {name}: crowdsec {NEEDS_CROWDSEC} (the settings file or PATCH /config/global)"
				)))
			}
			Some(b) if *appsec && !b.has_appsec() => {
				return Err(ApiError::needs_crowdsec(format!("middleware {name}: appsec {NEEDS_CROWDSEC}.appsec_url")))
			}
			_ => {}
		}
	}
	Ok(())
}

fn empty() -> Body {
	Full::new(Bytes::new()).map_err(|never| match never {}).boxed()
}

/// A request body that could not be read: its error, in place of the rest. It stays failed
/// (never a clean end, however often it is asked).
struct Failed(String);

impl hyper::body::Body for Failed {
	type Data = Bytes;
	type Error = crate::l7::server::BoxError;

	fn poll_frame(
		self: std::pin::Pin<&mut Self>,
		_: &mut std::task::Context<'_>,
	) -> std::task::Poll<Option<Result<hyper::body::Frame<Bytes>, Self::Error>>> {
		std::task::Poll::Ready(Some(Err(crate::l7::server::BoxError::new(std::io::Error::other(self.0.clone())))))
	}

	fn is_end_stream(&self) -> bool {
		false
	}
}

trait Stream2: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send {}
impl<T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send> Stream2 for T {}

/// The most `call` reads of an answer (#356): the LAPI's first decisions stream can be large
/// (blocklists of millions of addresses are some hundred MiB of JSON).
pub(super) const MAX_ANSWER: usize = 512 << 20;

/// One HTTP/1.1 request to the LAPI or AppSec; returns the status and body.
pub(super) async fn call(
	tls: &tokio_rustls::TlsConnector,
	method: Method,
	url: &str,
	headers: HeaderMap,
	body: Bytes,
	timeout: Duration,
) -> Result<(StatusCode, Bytes), String> {
	call_max(tls, method, url, headers, body, timeout, MAX_ANSWER).await
}

/// `call` reading at most `max` bytes of the answer (the OIDC provider's are small).
pub(super) async fn call_max(
	tls: &tokio_rustls::TlsConnector,
	method: Method,
	url: &str,
	headers: HeaderMap,
	body: Bytes,
	timeout: Duration,
	max: usize,
) -> Result<(StatusCode, Bytes), String> {
	let crate::net::url::HttpUrl { uri, https, host, port } = crate::net::url::parse(url).map_err(|e| format!("{url}: {e}"))?;
	let authority = uri.authority().ok_or("no host")?.clone();
	let work = async {
		let tcp = tokio::net::TcpStream::connect((host.as_str(), port)).await.map_err(|e| format!("{authority}: {e}"))?;
		crate::net::source::nodelay(&tcp);
		let stream: Box<dyn Stream2> = if https {
			let name = ServerName::try_from(host.clone()).map_err(|e| e.to_string())?;
			Box::new(tls.connect(name, tcp).await.map_err(|e| format!("{authority}: TLS: {e}"))?)
		} else {
			Box::new(tcp)
		};
		let (mut sender, conn) = hyper::client::conn::http1::handshake::<_, Full<Bytes>>(TokioIo::new(stream))
			.await
			.map_err(|e| e.to_string())?;
		tokio::spawn(conn);
		let path = uri.path_and_query().map(|p| p.as_str()).unwrap_or("/");
		let mut req = Request::builder().method(method).uri(path);
		let h = req.headers_mut().expect("builder without errors");
		*h = headers;
		h.insert(header::HOST, crate::l7::header_value(authority.as_str()).map_err(|e| e.to_string())?);
		h.insert(header::USER_AGENT, HeaderValue::from_static(concat!("rproxy-api/", env!("CARGO_PKG_VERSION"))));
		let req = req.body(Full::new(body)).map_err(|e| e.to_string())?;
		let resp = sender.send_request(req).await.map_err(|e| e.to_string())?;
		let status = resp.status();
		let bytes = crate::l7::resilience::read(resp.into_body().map_err(crate::l7::server::BoxError::new).boxed(), max).await.map_err(|e| match e {
			Some(e) => e.to_string(),
			None => format!("{authority}: the answer is larger than {max} bytes"),
		})?;
		Ok::<_, String>((status, bytes))
	};
	tokio::time::timeout(timeout, work).await.map_err(|_| format!("{authority}: timed out"))?
}

#[cfg(test)]
mod tests {
	use super::*;

	fn d(id: i64, scope: &str, value: &str, kind: &str) -> Decision {
		Decision { id: Some(id), scope: scope.into(), value: value.into(), kind: kind.into() }
	}

	fn ip(s: &str) -> IpAddr {
		s.parse().unwrap()
	}

	#[test]
	fn lapi_and_appsec_urls_are_bases_read_strictly() {
		assert!(parse_url(" http://127.0.0.1:8080/ ", "lapi_url").is_ok());
		for (url, want) in [("http://127.0.0.1:8080/?x=1", "query"), ("http://127.0.0.1:8a", "port"), ("http://a..b:8080", "label")] {
			let e = format!("{:?}", parse_url(url, "global.crowdsec.lapi_url").unwrap_err());
			assert!(e.contains("global.crowdsec.lapi_url") && e.contains(want), "{url}: {e}");
		}
	}

	#[test]
	fn decisions_by_address_and_range() {
		crate::net::files::private_umask();
		let mut set = Decisions::default();
		set.add(&d(1, "Ip", "192.0.2.1", "ban"));
		set.add(&d(2, "Range", "198.51.100.0/24", "ban"));
		set.add(&d(3, "ip", "2001:db8::7", "captcha"));
		set.add(&d(4, "Country", "JP", "ban"));
		set.add(&d(5, "Ip", "192.0.2.9", "throttle"));
		assert!(set.blocked(ip("192.0.2.1")));
		assert!(set.blocked(ip("::ffff:192.0.2.1")), "IPv4-mapped");
		assert!(set.blocked(ip("198.51.100.200")));
		assert!(set.blocked(ip("2001:db8::7")), "captcha counts as a ban");
		assert!(!set.blocked(ip("192.0.2.9")), "other types are ignored");
		assert!(!set.blocked(ip("192.0.2.2")));
		assert_eq!(set.len(), 3);
	}

	#[test]
	fn one_decision_expiring_does_not_lift_another() {
		crate::net::files::private_umask();
		let mut set = Decisions::default();
		set.add(&d(1, "Ip", "192.0.2.1", "ban"));
		set.add(&d(2, "Ip", "192.0.2.1", "ban"));
		set.remove(&d(1, "Ip", "192.0.2.1", "ban"));
		assert!(set.blocked(ip("192.0.2.1")));
		set.remove(&d(2, "Ip", "192.0.2.1", "ban"));
		assert!(!set.blocked(ip("192.0.2.1")));
		assert!(set.is_empty());
		// deletions without an id lift every decision on the target
		set.add(&d(3, "Range", "10.0.0.0/8", "ban"));
		set.add(&d(4, "Range", "10.0.0.0/8", "ban"));
		set.remove(&Decision { id: None, scope: "Range".into(), value: "10.0.0.0/8".into(), kind: "ban".into() });
		assert!(set.is_empty());
	}

	#[test]
	fn settings() {
		crate::net::files::private_umask();
		let g = |lapi: &str, key: &str| CrowdsecGlobal {
			lapi_url: lapi.into(),
			api_key_file: key.into(),
			appsec_url: None,
			update_interval: None,
		};
		let e = |r: Result<Arc<Bouncer>, CrowdsecError>| match r {
			Err(CrowdsecError::Config(e)) => e,
			Ok(_) => panic!("accepted"),
		};
		assert!(e(Bouncer::new(&g("ftp://x", "/nonexistent"))).contains("http://"));
		assert!(e(Bouncer::new(&g("http://127.0.0.1:8080", "/nonexistent/key"))).contains("api_key_file"));
		let dir = std::env::temp_dir().join(format!("rproxy-cs-{}", std::process::id()));
		std::fs::create_dir_all(&dir).unwrap();
		let key = dir.join("key");
		std::fs::write(&key, "\n").unwrap();
		assert!(e(Bouncer::new(&g("http://127.0.0.1:8080", key.to_str().unwrap()))).contains("empty"));
		std::fs::write(&key, "secret\n").unwrap();
		let b = Bouncer::new(&g("http://127.0.0.1:8080/", key.to_str().unwrap())).unwrap();
		assert_eq!(b.key(), "secret");
		assert_eq!(b.check_ip(ip("192.0.2.1")), Verdict::Error("no decisions from the LAPI yet".into()));
		std::fs::write(&key, "other").unwrap();
		b.reload_key().unwrap();
		assert_eq!(b.key(), "other");
		std::fs::remove_dir_all(dir).unwrap();
	}

	/// A Bouncer whose AppSec is at `appsec` (nothing needs to answer for these tests).
	fn appsec_bouncer(tag: &str) -> Arc<Bouncer> {
		crate::net::files::private_umask();
		let dir = std::env::temp_dir().join(format!("rproxy-cs-unit-{tag}-{}", std::process::id()));
		std::fs::create_dir_all(&dir).unwrap();
		let key = dir.join("key");
		std::fs::write(&key, "k").unwrap();
		Bouncer::new(&CrowdsecGlobal {
			lapi_url: "http://127.0.0.1:9".into(),
			api_key_file: key.to_str().unwrap().into(),
			appsec_url: Some("http://127.0.0.1:9".into()),
			update_interval: None,
		})
		.unwrap()
	}

	fn post(length: &str) -> Parts {
		Request::post("/x").header(header::CONTENT_LENGTH, length).body(()).unwrap().into_parts().0
	}

	/// #355: the body is read no further than its Content-Length, and a body that cannot be
	/// read is put back as one that fails (not as an empty or shortened one).
	#[tokio::test]
	async fn appsec_reads_no_more_than_the_content_length() {
		let b = appsec_bouncer("limited");
		let mut body: Body = Full::new(Bytes::from_static(b"0123456789")).map_err(|never| match never {}).boxed();
		let Verdict::Error(e) = b.check_appsec(&post("5"), &mut body, ip("192.0.2.1"), "a.test").await else { panic!("not an error") };
		assert!(e.contains("reading the request body (5 bytes)"), "{e}");
		assert!(body.collect().await.is_err(), "the body put back fails");
	}

	#[tokio::test(start_paused = true)]
	async fn appsec_gives_up_on_a_slow_body() {
		let b = appsec_bouncer("slow");
		let mut body: Body = Silent.boxed();
		let Verdict::Error(e) = b.check_appsec(&post("100"), &mut body, ip("192.0.2.1"), "a.test").await else { panic!("not an error") };
		assert!(e.contains("timed out after 30s"), "{e}");
		assert!(body.frame().await.unwrap().is_err(), "the body put back fails");
		assert!(body.frame().await.unwrap().is_err(), "and stays failed");
	}

	#[test]
	fn appsec_body_time_grows_with_the_body() {
		assert_eq!(appsec_body_timeout(1), APPSEC_BODY_TIMEOUT);
		assert_eq!(appsec_body_timeout(APPSEC_MAX_BODY), Duration::from_secs(128));
	}

	/// A body whose client sends nothing more.
	struct Silent;

	impl hyper::body::Body for Silent {
		type Data = Bytes;
		type Error = crate::l7::server::BoxError;

		fn poll_frame(
			self: std::pin::Pin<&mut Self>,
			_: &mut std::task::Context<'_>,
		) -> std::task::Poll<Option<Result<hyper::body::Frame<Bytes>, Self::Error>>> {
			std::task::Poll::Pending
		}
	}
}
