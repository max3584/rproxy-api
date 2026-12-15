use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use tokio::sync::watch;
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;

use crate::core::balance::{Lease, Member, Pool, TargetFull};
use crate::net::cidr::{self, Cidr};
use crate::core::rule::{Key, SourceIp};
use crate::tls::config::{best_match, TlsRuntime, Unmatched};

#[derive(Default)]
pub struct Stats {
	/// Open connections (TCP) or sessions (UDP).
	pub active: AtomicU64,
	pub total: AtomicU64,
	/// Bytes from clients to the backend.
	pub rx_bytes: AtomicU64,
	/// Bytes from the backend to clients.
	pub tx_bytes: AtomicU64,
	/// TLS / DTLS handshakes (or STARTTLS dialogues) that failed.
	pub tls_failures: AtomicU64,
	/// Refused by allow_from or `unmatched: reject`.
	pub denied: AtomicU64,
	/// UDP datagrams rproxy could not pass on: a session's queue was full, or
	/// sending failed (the kernel's own socket-buffer drops are not seen here).
	pub dropped: AtomicU64,
	/// Refused by `limits` (#165), by `limits::Reason` (not `TargetFull`: `target_full`).
	pub limited: [AtomicU64; 4],
	/// UDP datagrams dropped over `bandwidth` (#166; also in `dropped`).
	pub bandwidth_dropped: AtomicU64,
	/// UDP sessions now, from the first datagram (also while their server name is
	/// read): for the default cap of `l4::udp` (#332). Not shown.
	pub udp_sessions: AtomicU64,
	/// Refused because every target was full (#341, `limits::Reason::TargetFull`). Last, so
	/// the counters of before keep their places.
	pub target_full: AtomicU64,
	/// Refused because the process's descriptor budget was full (#373,
	/// `limits::Reason::FdBudget`). After `target_full` for the same reason.
	pub fd_budget: AtomicU64,
}

impl Stats {
	pub fn opened(&self) {
		self.active.fetch_add(1, Ordering::Relaxed);
		self.total.fetch_add(1, Ordering::Relaxed);
	}

	pub fn closed(&self) {
		self.active.fetch_sub(1, Ordering::Relaxed);
	}

	/// Bytes are counted as they flow, so dashboards see long-lived
	/// connections and UDP sessions before they end.
	pub fn add_rx(&self, n: u64) {
		self.rx_bytes.fetch_add(n, Ordering::Relaxed);
	}

	pub fn add_tx(&self, n: u64) {
		self.tx_bytes.fetch_add(n, Ordering::Relaxed);
	}

	pub fn dropped(&self) {
		self.dropped.fetch_add(1, Ordering::Relaxed);
	}

	pub fn limited(&self, reason: crate::core::limits::Reason) {
		self.limited_counter(reason).fetch_add(1, Ordering::Relaxed);
	}

	/// The counter of `reason` (`target_full` and `fd_budget` apart from `limited`).
	pub fn limited_counter(&self, reason: crate::core::limits::Reason) -> &AtomicU64 {
		match reason {
			crate::core::limits::Reason::TargetFull => &self.target_full,
			crate::core::limits::Reason::FdBudget => &self.fd_budget,
			r => &self.limited[r.index()],
		}
	}

	pub fn limited_total(&self) -> u64 {
		self.limited.iter().map(|n| n.load(Ordering::Relaxed)).sum::<u64>()
			+ self.target_full.load(Ordering::Relaxed)
			+ self.fd_budget.load(Ordering::Relaxed)
	}

	/// A UDP datagram over `bandwidth`.
	pub fn bandwidth_dropped(&self) {
		self.dropped.fetch_add(1, Ordering::Relaxed);
		self.bandwidth_dropped.fetch_add(1, Ordering::Relaxed);
	}

	pub fn denied(&self) {
		self.denied.fetch_add(1, Ordering::Relaxed);
	}

	pub fn tls_failed(&self) {
		self.tls_failures.fetch_add(1, Ordering::Relaxed);
	}
}

/// A backend chosen by server name (TLS `sni` / `terminate` routes).
pub struct RouteTarget {
	/// Lower-cased names (`server_name` or `server_names`).
	pub patterns: Vec<String>,
	/// Relay without terminating TLS (`passthrough: true` in a `terminate` rule).
	pub passthrough: bool,
	/// Its own `source_ip` (#297), instead of the rule's.
	pub source_ip: Option<SourceIp>,
	/// Its targets (`remote_addr` / `remote_port` as one, or `targets`, #234).
	pub pool: Arc<Pool>,
	/// Added by the overlay of a static rule (#397): after every route of the file, looked at
	/// only for names none of those match.
	pub overlay: bool,
}

/// A rule's run-time `tls.routes` (`Runtime.routes`, derefs to them) and, on an http rule with
/// an overlay's passthrough `tls.routes` (v0.5.5, docs/DESIGN-v0.5.md 9.5.1), the names the
/// settings file serves (`Host(...)`, ACME domains; with the names of the certificates,
/// `TlsRuntime::names`), which an overlay's route never takes (`Runtime::select`). One value,
/// replaced as a whole: `select` never sees an overlay's routes without the names that guard
/// them (an overlay removed, or not applying any more, takes both away at once).
#[derive(Default)]
pub struct Routes {
	pub list: Vec<RouteTarget>,
	pub file_names: Option<Arc<Vec<String>>>,
}

impl std::ops::Deref for Routes {
	type Target = [RouteTarget];
	fn deref(&self) -> &[RouteTarget] {
		&self.list
	}
}

/// One backend a connection may go to.
pub struct Candidate {
	/// The target in its pool (the rule's, or a `tls.routes` one).
	pub member: Option<Arc<Member>>,
	pub addrs: Vec<SocketAddr>,
	/// Host name as configured, for verifying the backend's certificate.
	pub host: String,
}

impl Candidate {
	/// Counts the connection on its target while the lease lives (None: not a
	/// target of a pool). Err: the target is at its `max_connections` (#341).
	pub fn lease(&self) -> Result<Option<Lease>, TargetFull> {
		match &self.member {
			Some(m) => Lease::take(m.clone()).map(Some).ok_or(TargetFull),
			None => Ok(None),
		}
	}
}

/// Where one connection goes: the backends to try, best first.
pub struct Target {
	pub candidates: Vec<Candidate>,
	/// The targets chosen from, for marking one that refuses: the rule's, or the route's.
	pub pool: Option<Arc<Pool>>,
	/// A `passthrough` route: relay the TLS bytes as they are.
	pub passthrough: bool,
	/// Chosen by a `tls.routes` name (not the rule's own targets).
	pub from_route: bool,
	/// That route's place in `tls.routes` (its own `upstream`, `TlsRuntime::upstream_for`).
	pub route: Option<usize>,
	/// That route's own `source_ip` (#297); `None` uses the rule's.
	pub source_ip: Option<SourceIp>,
}

/// Everything a listener and its connections need at run time.
pub struct Runtime {
	pub key: Key,
	pub source_ip: SourceIp,
	/// The rule's backends (`remote_addr` or `targets`) and how to choose among them.
	pub pool: RwLock<Arc<Pool>>,
	/// Bumped when a target goes up or down or the pool is replaced.
	pub pool_events: Arc<watch::Sender<u64>>,
	/// The `tls.routes` with the names they never take from the settings file, swapped as one
	/// (`Routes`).
	pub routes: RwLock<Arc<Routes>>,
	pub tls: RwLock<Arc<TlsRuntime>>,
	pub allow_from: RwLock<Arc<Vec<Cidr>>>,
	/// The rule's `proxy_protocol` (#296, udp #312): whose PROXY headers are read; PATCH
	/// replaces it for the next connection (udp: the next batch of datagrams).
	pub proxy_protocol: crate::net::proxy_in::Slot,
	/// The rule's `crowdsec`: refuse clients blocked by the CrowdSec decisions.
	pub crowdsec: std::sync::atomic::AtomicBool,
	/// The rule's `geoip` (#168): country / ASN lists checked right after `allow_from`.
	pub geoip: RwLock<Option<Arc<crate::net::geoip::Policy>>>,
	/// L7 routing of an `http` rule; replaced as a whole on changes.
	pub http: RwLock<Option<Arc<crate::l7::server::Router>>>,
	/// `global` settings of `http` rules (trusted proxies, access log).
	pub global: Arc<crate::l7::access::HttpGlobal>,
	/// Requests of an `http` rule by route.
	pub http_stats: crate::l7::access::HttpStats,
	/// HTTP/3 of an `http` rule with `http3` (QUIC over UDP on the same address and port).
	pub h3: crate::l7::h3::H3State,
	/// The addresses the rule listens on (`listen_addr`, then `extra_listen_addrs`).
	pub listen: RwLock<Vec<std::net::IpAddr>>,
	/// The rule's `listen_freebind`: its sockets bind addresses not on the host (yet).
	pub listen_freebind: bool,
	/// The rule's `connect_timeout` in ms (0: none); PATCH changes it for the next connection.
	pub connect_timeout_ms: std::sync::atomic::AtomicU64,
	/// The relay deadline of a tcp connection in ms (`idle_timeout`, #353; 0: none), read when
	/// the connection starts; PATCH changes it for the next connection.
	pub idle_timeout_ms: std::sync::atomic::AtomicU64,
	/// `half_close_timeout` in ms, as `idle_timeout_ms` (0: none).
	pub half_close_timeout_ms: std::sync::atomic::AtomicU64,
	pub udp_idle: watch::Receiver<Duration>,
	/// UDP sessions not replied to yet, evicted first at the caps (#354).
	pub udp_unreplied: crate::l4::udp::Unreplied,
	pub stats: Stats,
	/// `conn.denied` lines of UDP datagrams, by client address: a flood of refused
	/// datagrams (whose sources may be spoofed) must not flood the log.
	pub denied_log: crate::logging::Throttle<std::net::IpAddr>,
	/// `limits` (#165): connection / datagram limits, whole rule and per source.
	pub limits: crate::core::limits::Limits,
	/// `conn.limited` lines, by client address (as `denied_log`).
	pub limited_log: crate::logging::Throttle<std::net::IpAddr>,
	/// `bandwidth` (#166).
	pub bandwidth: crate::core::bandwidth::Bandwidth,
	/// Stops accepting new connections.
	pub stop: CancellationToken,
	/// Closes established connections. `stop` is its child, so this stops everything.
	pub kill: CancellationToken,
	/// The rule's sockets went to the process that took over (a live upgrade, #174), set before
	/// `stop`: the shards' receive loops end, and the DTLS sessions they terminate end with
	/// close_notify (the client's datagrams reach the new process now, `l4::udp::serve`).
	pub handed_over: std::sync::atomic::AtomicBool,
	pub tracker: TaskTracker,
}

/// `addr` moved up by `offset` ports (port ranges map one to one).
pub fn shifted(addr: SocketAddr, offset: u16) -> SocketAddr {
	SocketAddr::new(addr.ip(), addr.port().wrapping_add(offset))
}

/// `connect_timeout` as kept in `Runtime::connect_timeout_ms` (0: none).
pub fn timeout_ms(d: Option<Duration>) -> u64 {
	d.map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX).max(1))
}

/// `idle_timeout` / `half_close_timeout` as kept in `Runtime`: left out is `default`,
/// zero is no limit (0).
pub fn relay_timeout_ms(d: Option<Duration>, default: Duration) -> u64 {
	let d = d.unwrap_or(default);
	if d.is_zero() { 0 } else { timeout_ms(Some(d)) }
}

impl Runtime {
	/// The rule's `connect_timeout`, if it has one.
	pub fn connect_timeout(&self) -> Option<Duration> {
		match self.connect_timeout_ms.load(std::sync::atomic::Ordering::Relaxed) {
			0 => None,
			ms => Some(Duration::from_millis(ms)),
		}
	}

	pub fn set_connect_timeout(&self, d: Option<Duration>) {
		self.connect_timeout_ms.store(timeout_ms(d), std::sync::atomic::Ordering::Relaxed);
	}

	/// The deadlines of a relayed tcp connection starting now (`idle_timeout`,
	/// `half_close_timeout`; `None`: no limit).
	pub fn relay_deadlines(&self) -> crate::l4::idle::Deadlines {
		let get = |ms: &std::sync::atomic::AtomicU64| match ms.load(std::sync::atomic::Ordering::Relaxed) {
			0 => None,
			ms => Some(Duration::from_millis(ms)),
		};
		crate::l4::idle::Deadlines { idle: get(&self.idle_timeout_ms), half_close: get(&self.half_close_timeout_ms) }
	}

	/// The rule's `idle_timeout` and `half_close_timeout` (`None`: the default, zero: no limit).
	pub fn set_relay_timeouts(&self, idle: Option<Duration>, half_close: Option<Duration>) {
		use crate::l4::idle::{DEFAULT_HALF_CLOSE_TIMEOUT, DEFAULT_IDLE_TIMEOUT};
		self.idle_timeout_ms.store(relay_timeout_ms(idle, DEFAULT_IDLE_TIMEOUT), std::sync::atomic::Ordering::Relaxed);
		self.half_close_timeout_ms.store(relay_timeout_ms(half_close, DEFAULT_HALF_CLOSE_TIMEOUT), std::sync::atomic::Ordering::Relaxed);
	}

	pub fn bind_as(&self, client: SocketAddr) -> Option<SocketAddr> {
		(self.source_ip == SourceIp::Transparent).then_some(client)
	}

	/// How the client's address is passed on to `target`'s backends: its route's
	/// `source_ip` (#297), else the rule's.
	pub fn source_ip_for(&self, target: &Target) -> SourceIp {
		target.source_ip.unwrap_or(self.source_ip)
	}

	/// `bind_as` for `target`: a route with its own `source_ip` connects from rproxy's address.
	pub fn bind_as_for(&self, target: &Target, client: SocketAddr) -> Option<SocketAddr> {
		(self.source_ip_for(target) == SourceIp::Transparent).then_some(client)
	}

	pub fn http_router(&self) -> Option<Arc<crate::l7::server::Router>> {
		self.http.read().unwrap().clone()
	}

	pub fn pool(&self) -> Arc<Pool> {
		self.pool.read().unwrap().clone()
	}

	pub fn tls(&self) -> Arc<TlsRuntime> {
		self.tls.read().unwrap().clone()
	}

	/// The rule's `proxy_protocol`, if it has one.
	pub fn proxy_protocol(&self) -> crate::net::proxy_in::Shared {
		self.proxy_protocol.get()
	}

	/// Whether `allow_from` lets this client in.
	pub fn allowed(&self, client: std::net::IpAddr) -> bool {
		cidr::allows(&self.allow_from.read().unwrap(), client)
	}

	/// Whether the CrowdSec decisions refuse this client (rules with `crowdsec`).
	/// Until the LAPI has answered once, clients pass.
	pub fn crowdsec_blocks(&self, client: std::net::IpAddr) -> bool {
		self.crowdsec.load(Ordering::Relaxed)
			&& self.global.crowdsec().is_some_and(|b| b.check_ip(client) == crate::l7::middleware::crowdsec::Verdict::Block)
	}

	/// The rule's `geoip` against `global.geoip`: Err with what is known of the
	/// client when it is refused; Ok with it (for the logs) otherwise.
	pub fn geoip_check(&self, client: std::net::IpAddr) -> Result<Option<crate::net::geoip::Info>, crate::net::geoip::Info> {
		let policy = self.geoip.read().unwrap_or_else(|e| e.into_inner());
		match policy.as_deref() {
			Some(p) => crate::net::geoip::check(p, self.global.geoip().as_deref(), client).map(Some),
			None => Ok(None),
		}
	}

	/// A client refused by the rule's `geoip`: counted in `stats.denied`, logged as
	/// `conn.denied` with `reason: geoip` and what is known of it, through `denied_log`
	/// (#357: TCP too; `throttled` is the UDP form of the line, with `sni`).
	pub fn geoip_denied(&self, client: SocketAddr, info: &crate::net::geoip::Info, transport: Option<&str>, throttled: bool) {
		self.stats.denied();
		let (country, asn) = (info.country_str(), info.asn);
		if !throttled {
			// HTTP/3: a QUIC Initial's source may be spoofed, so not under the TCP rule's bound
			let log = if transport == Some("quic") { crate::logging::quic_denied() } else { &self.denied_log };
			crate::logging::throttled!(log, client.ip(), info, event = "conn.denied", rule = %self.key, client = %client, reason = "geoip",
				country, asn, transport, proxy_peer = crate::net::proxy_in::peer_field());
			return;
		}
		match self.denied_log.check(&client.ip()) {
			Some(suppressed) => tracing::info!(event = "conn.denied", rule = %self.key, client = %client, reason = "geoip", country, asn, sni = "", suppressed,
				proxy_peer = crate::net::proxy_in::peer_field()),
			None => tracing::debug!(event = "conn.denied", rule = %self.key, client = %client, reason = "geoip", country, asn, throttled = true),
		}
	}

	/// The client's country (and ASN) for `conn.open` with `global.geoip.log_country`;
	/// `known` is what `geoip_check` already looked up.
	pub fn geo_for_log(&self, client: std::net::IpAddr, known: Option<crate::net::geoip::Info>) -> Option<crate::net::geoip::Info> {
		if !self.global.logs_country() {
			return None;
		}
		known.or_else(|| self.global.geo_for_log(client))
	}

	/// Whether some `tls.routes` relay without terminating (`passthrough`).
	pub fn has_passthrough(&self) -> bool {
		self.routes.read().unwrap().iter().any(|r| r.passthrough)
	}

	/// Whether the settings file serves `name` on an http rule with an overlay's passthrough
	/// routes (`Routes.file_names` of the same snapshot as the routes, the certificates' names):
	/// it goes to http, as if no route matched.
	fn file_serves(&self, routes: &Routes, name: &str) -> bool {
		let Some(names) = &routes.file_names else { return false };
		let tls = self.tls();
		best_match([names.as_slice(), tls.names.as_slice()], name).is_some()
	}

	/// The backend for a connection, by server name when routes are configured.
	/// None when the name matches no route and the rule rejects unmatched names.
	pub fn select(&self, server_name: Option<&str>, offset: u16) -> Option<Target> {
		let routes = self.routes.read().unwrap().clone();
		if let Some(name) = server_name {
			// the file's routes first, an overlay's (after them, #397) for the names left
			let file = routes.partition_point(|r| !r.overlay);
			let found = best_match(routes[..file].iter().map(|r| r.patterns.as_slice()), name).or_else(|| {
				best_match(routes[file..].iter().map(|r| r.patterns.as_slice()), name).map(|i| i + file).filter(|_| !self.file_serves(&routes, name))
			});
			if let Some(i) = found {
				let route = &routes[i];
				let candidates = route
					.pool
					.order()
					.into_iter()
					.map(|m| Candidate { addrs: m.addrs(offset), host: m.spec.addr.clone(), member: Some(m) })
					.collect();
				return Some(Target { candidates, pool: Some(route.pool.clone()), passthrough: route.passthrough, from_route: true, route: Some(i),
					source_ip: route.source_ip });
			}
		}
		if !routes.is_empty() && self.tls().spec.unmatched == Unmatched::Reject {
			return None;
		}
		let pool = self.pool();
		let candidates = pool
			.order()
			.into_iter()
			.map(|m| Candidate { addrs: m.addrs(offset), host: m.spec.addr.clone(), member: Some(m) })
			.collect();
		Some(Target { candidates, pool: Some(pool), passthrough: false, from_route: false, route: None, source_ip: None })
	}
}

/// Counts bytes read through a stream into this connection's total and a
/// rule-wide counter. Writes pass through untouched.
pub struct Counted<'a, S: ?Sized> {
	inner: &'a mut S,
	pub count: u64,
	global: &'a AtomicU64,
}

impl<'a, S: ?Sized> Counted<'a, S> {
	pub fn new(inner: &'a mut S, global: &'a AtomicU64) -> Self {
		Counted { inner, count: 0, global }
	}
}

impl<S: tokio::io::AsyncRead + Unpin + ?Sized> tokio::io::AsyncRead for Counted<'_, S> {
	fn poll_read(
		self: std::pin::Pin<&mut Self>,
		cx: &mut std::task::Context<'_>,
		buf: &mut tokio::io::ReadBuf<'_>,
	) -> std::task::Poll<std::io::Result<()>> {
		let this = self.get_mut();
		let before = buf.filled().len();
		let poll = std::pin::Pin::new(&mut *this.inner).poll_read(cx, buf);
		let n = (buf.filled().len() - before) as u64;
		if n > 0 {
			this.count += n;
			this.global.fetch_add(n, Ordering::Relaxed);
		}
		poll
	}
}

impl<S: tokio::io::AsyncWrite + Unpin + ?Sized> tokio::io::AsyncWrite for Counted<'_, S> {
	fn poll_write(
		self: std::pin::Pin<&mut Self>,
		cx: &mut std::task::Context<'_>,
		buf: &[u8],
	) -> std::task::Poll<std::io::Result<usize>> {
		std::pin::Pin::new(&mut *self.get_mut().inner).poll_write(cx, buf)
	}

	fn poll_flush(self: std::pin::Pin<&mut Self>, cx: &mut std::task::Context<'_>) -> std::task::Poll<std::io::Result<()>> {
		std::pin::Pin::new(&mut *self.get_mut().inner).poll_flush(cx)
	}

	fn poll_shutdown(
		self: std::pin::Pin<&mut Self>,
		cx: &mut std::task::Context<'_>,
	) -> std::task::Poll<std::io::Result<()>> {
		std::pin::Pin::new(&mut *self.get_mut().inner).poll_shutdown(cx)
	}
}
