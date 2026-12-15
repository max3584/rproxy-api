//! The single owner of every running listener.

use std::collections::{HashMap, HashSet};
use std::fmt::Write as _;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock, Weak};
use std::time::Duration;

use tokio::sync::{mpsc, watch, Mutex};
use tokio::task::{JoinHandle, JoinSet};
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;
use tracing::{error, info, warn};

use crate::core::balance::{self, Member, Pool, TargetSpec};
use crate::tls::certstore::{self, CertStore, Source};
use crate::error::ApiError;
use crate::core::proxy::{RouteTarget, Runtime, Stats};
use crate::core::resolve::{self, Lookup};
use crate::core::rule::{
	check_transparent_families, validate_backends, validate_extra_listen, validate_udp_idle, Caps, Key, Origin, Protocol,
	RuleRequest, RuleSpec, RuleStats, RuleView, SourceIp, State, UpdateRequest,
};
use crate::tls::config::{self as tlsconf, Route, TlsMode, TlsRuntime};
use crate::l4::{tcp, udp};

pub struct Config {
	pub dns_interval: Duration,
	pub lookup: Lookup,
	/// Whether `source_ip: transparent` may be used.
	pub transparent: bool,
	/// Whether it may be used with IPv6 clients (IPV6_TRANSPARENT).
	pub transparent_ipv6: bool,
	/// Largest port range one rule may open.
	pub max_range_ports: u16,
	/// Addresses rproxy itself listens on (the control API); rules may not take them.
	pub reserved: Vec<SocketAddr>,
	/// `global` settings of `http` rules (trusted proxies, access log).
	pub http: Arc<crate::l7::access::HttpGlobal>,
}

type Resolver = (CancellationToken, JoinHandle<()>);

/// `Registry::usage`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Usage {
	pub rules: usize,
	pub sockets: usize,
	/// The token's rules.
	pub owned: usize,
}

/// The cause in `conditions` of a restored rule that does not validate (#327).
pub(crate) const INVALID: &str = "restore_invalid";

/// One listening socket's task; true when it stopped because its address was
/// taken off the rule (or the rule stopped), false when it ended on its own.
type ListenerTask = std::pin::Pin<Box<dyn std::future::Future<Output = bool> + Send>>;

/// The sockets of one listening address, one per port of the rule (UDP: one
/// group of `SO_REUSEPORT` shards per port).
enum Bound {
	Tcp(Vec<tokio::net::TcpListener>),
	Udp(Vec<Vec<tokio::net::UdpSocket>>),
	/// A UDP rule on an address of a DPDK port (#261): forwarded by the lcores.
	#[cfg(feature = "dpdk")]
	Dpdk(crate::l4::dpdk::Claim),
}

/// Sockets per UDP port of a rule (#194). One by default: batching
/// (`recvmmsg` / `sendmmsg`) gave most of the gain, while more sockets cost CPU
/// and only moved the bottleneck to the sessions in the load test. More are
/// opt-in through `RPROXY_UDP_SHARDS` (an experiment's tunable; the setting's
/// shape is for v0.4.0). A range of ports gets fewer, to keep the sockets of
/// one address within `UDP_SHARD_SOCKETS`.
/// Decided when the sockets are opened only: a group that changes size makes
/// the kernel send clients to other sockets, where their sessions are not.
fn udp_shards(ports: u16) -> usize {
	const UDP_SHARD_SOCKETS: usize = 64;
	static FROM_ENV: std::sync::OnceLock<Option<usize>> = std::sync::OnceLock::new();
	let forced = match FORCED_UDP_SHARDS.load(Ordering::Relaxed) {
		0 => *FROM_ENV.get_or_init(|| std::env::var("RPROXY_UDP_SHARDS").ok().and_then(|v| v.trim().parse().ok())),
		n => Some(n),
	};
	forced.unwrap_or(1).min(UDP_SHARD_SOCKETS / usize::from(ports.max(1))).clamp(1, UDP_SHARD_SOCKETS)
}

static FORCED_UDP_SHARDS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// Sets the number of UDP shards for rules created from now on, over
/// `RPROXY_UDP_SHARDS` (tests; 0 goes back to the environment).
#[doc(hidden)]
pub fn force_udp_shards(n: usize) {
	FORCED_UDP_SHARDS.store(n, Ordering::Relaxed);
}

pub(super) struct Running {
	generation: u64,
	started_at: u64,
	spec: RuleSpec,
	rt: Arc<Runtime>,
	/// Stops the listeners of each address (`listen_addr` and `extra_listen_addrs`).
	listeners: HashMap<IpAddr, CancellationToken>,
	/// Hands listeners of addresses added later to the task that watches them all.
	add_listeners: mpsc::UnboundedSender<ListenerTask>,
	idle_tx: watch::Sender<Duration>,
	/// Name resolution of the targets, and their health checks.
	backends: Backends,
	route_resolvers: Vec<Resolver>,
	supervisor: JoinHandle<()>,
}

/// Background tasks of a rule's targets; replaced with the targets.
#[derive(Default)]
struct Backends {
	resolvers: Vec<Resolver>,
	health: Option<CancellationToken>,
}

impl Backends {
	fn stop(&mut self) -> Vec<JoinHandle<()>> {
		if let Some(h) = self.health.take() {
			h.cancel();
		}
		self.resolvers
			.drain(..)
			.map(|(cancel, task)| {
				cancel.cancel();
				task
			})
			.collect()
	}
}

impl Running {
	fn stop_resolver(&mut self) -> Vec<JoinHandle<()>> {
		self.backends.stop()
	}

	fn stop_route_resolvers(&mut self) {
		for (cancel, _) in self.route_resolvers.drain(..) {
			cancel.cancel();
		}
	}
}

pub(super) struct Failed {
	generation: u64,
	spec: RuleSpec,
	error: String,
	/// The `code` of the error (`bind_failed`, `resolve_failed`, `tls_config`,
	/// `unsupported`, ...; `failed` for a listener that died), for `conditions`.
	code: &'static str,
	/// What it waits for, from the error (#347).
	reason: Option<crate::error::Reason>,
	retry: Option<JoinHandle<()>>,
}

impl Failed {
	/// (code, retrying name resolution) for `conditions`.
	pub(super) fn cause(&self) -> (&'static str, bool) {
		(self.code, self.retry.is_some())
	}
}

/// A rule taken out of the table, still to be stopped (`Registry::take`,
/// `stop_taken`). Dropped without that (a panic in between), it stops the rule
/// at once, so no listener runs outside the table.
pub struct Taken {
	key: Key,
	entry: Option<Entry>,
}

impl Drop for Taken {
	fn drop(&mut self) {
		if let Some(entry) = &mut self.entry {
			entry.abandon();
		}
	}
}

pub(super) enum Entry {
	Running(Running),
	Failed(Failed),
}

impl Entry {
	/// Stops accepting (the listeners close, the port is free); the
	/// connections go on until `kill`.
	pub(super) fn stop_accepting(&self) {
		if let Entry::Running(r) = self {
			r.rt.stop.cancel();
		}
	}

	/// Stops everything at once without waiting (an entry out of the table that
	/// is not stopped the usual way).
	pub(super) fn abandon(&mut self) {
		match self {
			Entry::Running(r) => {
				r.rt.stop.cancel();
				r.rt.tracker.close();
				r.rt.kill.cancel();
				drop(r.stop_resolver());
				r.stop_route_resolvers();
			}
			Entry::Failed(f) => {
				if let Some(retry) = f.retry.take() {
					retry.abort();
				}
			}
		}
	}

	pub(super) fn spec(&self) -> &RuleSpec {
		match self {
			Entry::Running(r) => &r.spec,
			Entry::Failed(f) => &f.spec,
		}
	}

	fn view(&self) -> RuleView {
		match self {
			Entry::Running(r) => {
				let s = &r.rt.stats;
				let pool = r.rt.pool();
				let resolved: Vec<SocketAddr> = pool.members.iter().flat_map(|m| m.addrs.borrow().clone()).collect();
				let mut view = RuleView::new(&r.spec, State::Running, None, &resolved, s.active.load(Ordering::Relaxed));
				view.stats = RuleStats {
					total_connections: s.total.load(Ordering::Relaxed),
					rx_bytes: s.rx_bytes.load(Ordering::Relaxed),
					tx_bytes: s.tx_bytes.load(Ordering::Relaxed),
					tls_failures: s.tls_failures.load(Ordering::Relaxed),
					denied: s.denied.load(Ordering::Relaxed),
					dropped: s.dropped.load(Ordering::Relaxed),
					limited: Some(s.limited_total()),
					counters_since: Some(r.started_at),
					http: r.spec.http.is_some().then(|| {
						let mut v = crate::l7::access::HttpStatsView::from_stats(&r.rt.http_stats);
						v.services = r.rt.http_router().map(|router| router.health()).unwrap_or_default();
						v.http3 = r.spec.http.as_ref().is_some_and(|h| h.http3).then(|| r.rt.h3.view());
						v
					}),
					targets: if pool.shown() { pool.status() } else { vec![] },
					tls_routes: r
						.rt
						.routes
						.read()
						.unwrap()
						.iter()
						.filter(|t| t.pool.members.len() > 1 || t.pool.capped())
						.map(|t| crate::core::rule::RouteTargetsStatus { server_names: t.patterns.clone(), targets: t.pool.status() })
						.collect(),
				};
				view.all_targets_down = pool.all_down();
				if let Some(http) = &view.stats.http {
					view.down_services = down_services(&http.services);
				}
				view.started_at = Some(r.started_at);
				view
			}
			Entry::Failed(f) => RuleView::new(&f.spec, State::Failed, Some(f.error.clone()), &[], 0),
		}
	}
}

/// Services with health checks that have no server up.
fn down_services(health: &std::collections::BTreeMap<String, Vec<crate::l7::backend::ServerHealth>>) -> Vec<String> {
	health.iter().filter(|(_, servers)| !servers.iter().any(|s| s.up)).map(|(name, _)| name.clone()).collect()
}

/// Targets with their addresses (empty for one that could not be resolved yet).
type Resolved = Vec<(TargetSpec, Vec<SocketAddr>)>;

/// What a rule needs before it can listen: resolved targets and TLS settings.
struct Prepared {
	/// The targets with their addresses (empty for one that could not be resolved yet).
	members: Vec<(TargetSpec, Vec<SocketAddr>)>,
	/// `tls.routes` with their targets' addresses.
	routes: Vec<(Route, Resolved)>,
	tls: Arc<TlsRuntime>,
	http: Option<Arc<crate::l7::server::Router>>,
	/// The `global.acme` `tls` was built with (#345): checked against the one in force
	/// when the rule goes into the table (`acme_gate`).
	acme: Option<Arc<crate::acme::Acme>>,
	/// The `http` the router was compiled from (with a static rule's overlay, #397).
	http_spec: Option<crate::l7::HttpSpec>,
	/// Where an overlay's `tls.routes` start in `routes` (#397; `usize::MAX` without).
	tls_from: usize,
	/// Whether a static rule's overlay is in it (#397), recorded once the rule takes it.
	overlay: Option<crate::core::overlay::Status>,
	/// The names the settings file serves, with an overlay's passthrough routes on an http rule
	/// (v0.5.5, `Runtime.file_names`).
	file_names: Option<Arc<Vec<String>>>,
}

/// What `Registry::check_rules` found: (label, message) per problem.
#[derive(Debug, Default)]
pub struct RulesCheck {
	/// Rules that would start.
	pub ok: usize,
	pub errors: Vec<(String, String)>,
	pub warnings: Vec<(String, String)>,
	/// Certificate, chain, key and CA files the rules use.
	pub files: Vec<String>,
}

/// What a reload of the settings file did.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, serde::Serialize)]
pub struct ReloadCounts {
	pub added: usize,
	pub removed: usize,
	pub changed: usize,
	pub unchanged: usize,
	/// Of the added and changed rules: those registered as failed.
	pub failed: usize,
}

/// The settings file as last read (`GET /config`).
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize)]
pub struct ConfigStatus {
	/// The file or directory.
	pub path: String,
	/// Files read, in order.
	pub files: Vec<String>,
	/// Unix seconds of the last successful read.
	pub loaded_at: Option<u64>,
	pub rules: usize,
	pub last_reload: Option<ReloadCounts>,
	/// Why the latest version could not be applied (the previous one stays in effect).
	pub error: Option<String>,
	/// `global` settings changed in the file that take effect only after a restart.
	pub restart_needed: Vec<String>,
}

pub struct Registry {
	cfg: Config,
	pub(super) rules: Mutex<HashMap<Key, Entry>>,
	next_generation: AtomicU64,
	config_status: RwLock<Option<ConfigStatus>>,
	/// Every certificate the rules use, loaded once and shared.
	certs: CertStore,
	/// `global.acme`: certificates of `tls.certificates[].acme`; swapped by `set_acme`
	/// (`PATCH /config/global`, a reload of the settings file, #345).
	acme: std::sync::RwLock<Option<Arc<crate::acme::Acme>>>,
	/// `rproxy_rules`: rules of `persist: true` tokens (#144; set once at startup).
	persist: std::sync::OnceLock<Arc<crate::config::persist::Store>>,
	/// Rule sets (`PUT /rulesets/{name}`, #28); in memory only.
	pub(super) rulesets: crate::core::ruleset::Rulesets,
	/// When each rule's `conditions` last changed (#28).
	conditions: crate::core::ruleset::ConditionLog,
	/// `GET /readyz` (#28).
	readiness: crate::core::ruleset::Readiness,
	/// The token that created each rule made through the API (#323); a rule of a set
	/// is its set's owner's, an `api` rule restored from the database its row's
	/// `created_by` (`Registry::owner_of`). With when, and who changed it last (v0.5.5, the
	/// view of `dynamic` rules; `api` rules show their row's).
	owners: std::sync::Mutex<HashMap<Key, Made>>,
	/// Rules restored from the database (or a live upgrade) that did not validate
	/// (#327): shown as failed with the reason, deletable, fixed by a PATCH. They
	/// hold their key (not their ports).
	invalid: std::sync::Mutex<HashMap<Key, Invalid>>,
	/// Rules of different owners naming the same key or secret file, said once (#323).
	shared_warned: std::sync::Mutex<HashSet<(String, String, String, String)>>,
	/// `global`: the file's, the environment's and the API's items (#342).
	global: crate::config::global::Settings,
	/// What the API added on static rules' listeners (#397), by the static rule's key; kept
	/// while the rule is gone (`not_applied`).
	overlays: std::sync::Mutex<HashMap<Key, crate::core::overlay::Overlay>>,
	/// Reloads of the settings file and overlay changes take turns (#397): neither puts back
	/// what the other replaced.
	static_turn: Mutex<()>,
}

/// Whether a token may change or delete a rule of this owner (#401): called by `take_as`,
/// `update_as` with the rule's owner while the rules lock is held, so the rule it looks at is
/// the one changed (none other can take the key in between).
pub type OwnerCheck<'a> = &'a (dyn Fn(&crate::net::protected::Owner) -> Result<(), ApiError> + Sync);

/// Whether an overlay a token puts is stored (`persist: true` of the token file; #397, v0.5.5).
#[derive(Clone, Copy, Debug)]
pub enum Storing {
	/// A token without `admin`, with its `persist`: another token's overlay (its group's) keeps
	/// whether it is stored.
	Token(bool),
	/// An `admin` token, with its `persist`: as before v0.5.5 (a `persist: true` one stores it).
	Admin(bool),
}

/// Whether the token changing an overlay may change one made by the token named (#401, v0.5.5):
/// its own, of its group, or any for `admin`.
pub type MayChange<'a> = &'a (dyn Fn(&str) -> bool + Sync);

/// What a change of a rule through the API checks under the rules lock (`take_checked`,
/// `update_checked`): the owner (#401), then `If-Match` (v0.5.5, `features.rule_etag`) against
/// the rule's etag as it is then (`412 precondition_failed`; also when the key holds no rule).
#[derive(Clone, Copy, Default)]
pub struct ChangeCheck<'a> {
	pub owner: Option<OwnerCheck<'a>>,
	/// The `If-Match` header.
	pub if_match: Option<&'a str>,
	/// The token that changes the rule (`updated_by` of a `dynamic` rule's view), recorded
	/// under the rules lock with the change.
	pub by: Option<&'a str>,
	/// The etag of the rule the change was made from (read before the lock; set by
	/// `update_checked`): with `If-Match`, a rule that is no longer that one under the lock is
	/// `412` even when its etag matches `If-Match` again (A → B → A in between: the change was
	/// made from B and would put B back).
	pub base: Option<&'a str>,
}

impl ChangeCheck<'_> {
	fn owner(owner: Option<OwnerCheck<'_>>) -> ChangeCheck<'_> {
		ChangeCheck { owner, ..ChangeCheck::default() }
	}

	/// The checks on the rule as it is under the lock; `etag`: its etag, made only for `If-Match`.
	fn run(&self, key: &Key, owner: &crate::net::protected::Owner, etag: impl FnOnce() -> String) -> Result<(), ApiError> {
		if let Some(check) = self.owner {
			check(owner)?;
		}
		let Some(header) = self.if_match else { return Ok(()) };
		let etag = etag();
		if_match(key, header, Some(&etag))?;
		match self.base {
			Some(base) if base != etag => {
				Err(ApiError::precondition_failed(format!("{key}: the rule changed while the PATCH was made from it; read it again")))
			}
			_ => Ok(()),
		}
	}

	/// The answer for a key without a rule: `412` with `If-Match`, else `404`.
	fn missing(&self, key: &Key) -> ApiError {
		match self.if_match {
			Some(header) => if_match(key, header, None).err().unwrap_or_else(|| ApiError::not_found(key.to_string())),
			None => ApiError::not_found(key.to_string()),
		}
	}
}

/// `If-Match` of a rule's `PATCH` / `DELETE` (v0.5.5): `*` or one of the etags (quoted or not,
/// `W/`), as rule sets read it; None: there is no rule.
pub fn if_match(key: &Key, header: &str, etag: Option<&str>) -> Result<(), ApiError> {
	match etag {
		Some(etag) if crate::core::ruleset::if_match(header, etag) => Ok(()),
		Some(etag) => Err(ApiError::precondition_failed(format!("{key}: the rule changed (If-Match {header} does not match its etag \"{etag}\")"))),
		None => Err(ApiError::precondition_failed(format!("{key}: If-Match {header}, but there is no such rule"))),
	}
}

/// Who made a rule through the API and when, and who changed it last (Unix seconds; v0.5.5).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Made {
	pub created_by: String,
	pub created_at: u64,
	/// Empty and 0 when not known (from an older process).
	pub updated_by: String,
	pub updated_at: u64,
}

impl Made {
	/// What the view of a `dynamic` rule shows (what is not known is left out).
	fn decorate(&self, view: &mut RuleView) {
		view.created_by = Some(self.created_by.clone());
		view.created_at = (self.created_at > 0).then_some(self.created_at);
		view.updated_by = (!self.updated_by.is_empty()).then(|| self.updated_by.clone());
		view.updated_at = (self.updated_at > 0).then_some(self.updated_at);
	}
}

/// A rule restored from the database (`forward_rules`, `rproxy_rules`) or a live upgrade
/// that did not validate (#327): its body as stored and why.
#[derive(Clone, Debug)]
pub struct Invalid {
	pub request: RuleRequest,
	pub origin: Origin,
	pub error: String,
}

/// How a rebuild relates to a static rule's overlay (#397).
#[derive(Clone, Copy)]
enum Overlaying<'a> {
	/// Any other change: the overlay held, if any; one that cannot apply is `not_applied`.
	No,
	/// `PUT`: this overlay (not held yet), which must apply; unchanged state is taken over.
	Put(&'a crate::core::overlay::OverlaySpec),
	/// `DELETE` (or a restore): the overlay held, if any; unchanged state is taken over.
	Change,
}

/// What `Registry::apply_certs` does with one rule.
enum CertAction {
	Nothing,
	/// Its certificates could not be reloaded; the current ones stay.
	Failed,
	/// New TLS settings were installed.
	Rebuilt,
	/// Every server certificate has expired: take the rule out of service.
	Expired(String),
	/// Stopped for expired certificates, and a certificate it uses changed.
	Restart(Box<RuleSpec>, u64),
}

fn bind_error(addr: SocketAddr, e: std::io::Error) -> ApiError {
	if e.kind() == std::io::ErrorKind::PermissionDenied && addr.port() < 1024 {
		return ApiError::bind_failed(format!(
			"{addr}: {e}; ports below 1024 need CAP_NET_BIND_SERVICE (setcap cap_net_bind_service=+ep on the binary, or AmbientCapabilities in systemd)"
		));
	}
	ApiError::bind_failed(format!("{addr}: {e}"))
}

/// Binds every port of the rule on one address; all or nothing.
fn bind_all(spec: &RuleSpec, ip: IpAddr) -> Result<Bound, ApiError> {
	let opts = crate::net::listen::Opts { v6only: spec.v6only(), freebind: spec.listen_freebind };
	let addrs = (0..spec.port_count).map(|offset| SocketAddr::new(ip, spec.key.listen.port() + offset));
	let bound = match spec.key.protocol {
		Protocol::Tcp => Bound::Tcp(
			addrs
				.map(|addr| crate::net::listen::tcp(addr, opts).and_then(tokio::net::TcpListener::from_std).map_err(|e| bind_error(addr, e)))
				.collect::<Result<_, _>>()?,
		),
		#[cfg(feature = "dpdk")]
		Protocol::Udp if crate::l4::dpdk::claim(spec, ip).is_some() => {
			Bound::Dpdk(crate::l4::dpdk::claim(spec, ip).expect("checked")?)
		}
		Protocol::Udp => {
			let shards = udp_shards(spec.port_count);
			Bound::Udp(
				addrs
					.map(|addr| {
						crate::net::listen::udp_shards(addr, opts, shards)
							.and_then(|group| group.into_iter().map(tokio::net::UdpSocket::from_std).collect())
							.map_err(|e| bind_error(addr, e))
					})
					.collect::<Result<_, _>>()?,
			)
		}
	};
	Ok(bound)
}

/// The serving tasks of one address's sockets, stopped by `stop`.
fn listener_tasks(bound: Bound, rt: &Arc<Runtime>, stop: &CancellationToken) -> Vec<ListenerTask> {
	let mut tasks: Vec<ListenerTask> = vec![];
	match bound {
		Bound::Tcp(listeners) => {
			for (offset, l) in listeners.into_iter().enumerate() {
				let (rt, stop) = (rt.clone(), stop.clone());
				tasks.push(Box::pin(async move {
					tcp::serve(l, rt, offset as u16, stop.clone()).await;
					stop.is_cancelled()
				}));
			}
		}
		#[cfg(feature = "dpdk")]
		Bound::Dpdk(claim) => {
			let (rt, stop) = (rt.clone(), stop.clone());
			tasks.push(Box::pin(crate::l4::dpdk::serve(claim, rt, stop)));
		}
		Bound::Udp(sockets) => {
			let ports = u16::try_from(sockets.len()).unwrap_or(u16::MAX);
			for (offset, group) in sockets.into_iter().enumerate() {
				let port = Arc::new(udp::Port::new(ports));
				for s in group {
					let (rt, stop, port) = (rt.clone(), stop.clone(), port.clone());
					tasks.push(Box::pin(async move {
						udp::serve(s, port, rt, offset as u16, stop.clone()).await;
						stop.is_cancelled()
					}));
				}
			}
		}
	}
	tasks
}

fn panic_message(e: tokio::task::JoinError) -> String {
	if !e.is_panic() {
		return e.to_string();
	}
	let payload = e.into_panic();
	payload
		.downcast_ref::<&str>()
		.map(|s| s.to_string())
		.or_else(|| payload.downcast_ref::<String>().cloned())
		.unwrap_or_else(|| "unknown panic".into())
}

/// A udp rule's `proxy_protocol.from` with public ranges (#354): UDP sources are not
/// proven, so anyone who can spoof an address in them can name any client in a header
/// (and pass `allow_from`, `limits` and the logs as that client). Allowed, with a warning.
fn warn_public_proxy_from(spec: &RuleSpec) {
	if spec.key.protocol != Protocol::Udp {
		return;
	}
	let public = spec.proxy_protocol.as_ref().map(|pp| pp.public_from()).unwrap_or_default();
	if !public.is_empty() {
		warn!(event = "rule.proxy_protocol_public", rule = %spec.key, from = ?public,
			"proxy_protocol.from of a udp rule has public ranges: spoofed datagrams from them can name any client");
	}
}

/// A rule that names a deprecated DTLS implementation (`tls.dtls_engine` or
/// `tls.upstream.dtls_engine: webrtc`, v0.5.3): it loads and runs dtls13, with this warning,
/// once each time the rule starts (or a PATCH in place changes its `tls`).
fn warn_deprecated_dtls(spec: &RuleSpec) {
	for (field, engine) in spec.tls.deprecated_dtls_engines() {
		warn!(event = "rule.deprecated", rule = %spec.key, field, value = engine.as_str(), runs = engine.effective().as_str(),
			"{}", deprecated_dtls_message(field, engine));
	}
}

/// The text of the warning about a deprecated DTLS implementation (the log and `--check-config`).
pub(crate) fn deprecated_dtls_message(field: &str, engine: tlsconf::DtlsEngine) -> String {
	format!(
		"{field}: {} is deprecated (the webrtc-rs DTLS implementation was removed in v0.5.3) and runs {}; remove it or write {}",
		engine.as_str(),
		engine.effective().as_str(),
		engine.effective().as_str()
	)
}

/// Two rules clash when they share a protocol and ports on an address of either
/// (`listen_addr` or `extra_listen_addrs`), or on a wildcard that covers it.
pub(crate) fn overlaps(a: &RuleSpec, b: &RuleSpec) -> bool {
	let (a0, b0) = (u32::from(a.key.listen.port()), u32::from(b.key.listen.port()));
	let (a1, b1) = (a0 + u32::from(a.port_count) - 1, b0 + u32::from(b.port_count) - 1);
	if a.key.protocol != b.key.protocol || a0 > b1 || b0 > a1 {
		return false;
	}
	let (bs, av, bv) = (b.listen_ips(), a.v6only(), b.v6only());
	a.listen_ips().into_iter().any(|x| bs.iter().any(|y| crate::net::listen::clash(x, av, *y, bv)))
}

/// The `already_exists` message for `spec` clashing with the rule `other`: which rule (and its rule
/// set), and why a different address still clashes (a wildcard takes the port on every address).
pub(crate) fn overlap_message(spec: &RuleSpec, other: &RuleSpec) -> String {
	let mut m = format!("{} overlaps with {}", spec.key, other.key);
	if let Some(set) = &other.ruleset {
		m.push_str(&format!(" (rule set {set})"));
	}
	let wild = |s: &RuleSpec| s.listen_ips().iter().any(|ip| ip.is_unspecified());
	if spec.key.listen.ip() != other.key.listen.ip() && (wild(spec) || wild(other)) {
		m.push_str(": a rule on 0.0.0.0 / :: takes the port on every address; give both rules specific addresses (listen_freebind for addresses not on the host yet)");
	}
	m
}

/// A rule on `::`, whose socket takes IPv4 too unless it has extra addresses.
pub(crate) fn is_dual_stack_wildcard(key: &Key) -> bool {
	key.listen.is_ipv6() && key.listen.ip().is_unspecified()
}


impl Registry {
	pub fn new(cfg: Config) -> Arc<Self> {
		// fixes the start time of the process (`rproxy_process_start_time_seconds`)
		crate::core::bandwidth::process_start();
		Arc::new(Registry {
			cfg,
			rules: Mutex::default(),
			next_generation: AtomicU64::new(1),
			config_status: RwLock::default(),
			certs: CertStore::default(),
			acme: Default::default(),
			persist: std::sync::OnceLock::new(),
			rulesets: Default::default(),
			conditions: Default::default(),
			readiness: Default::default(),
			owners: Default::default(),
			invalid: Default::default(),
			shared_warned: Default::default(),
			global: Default::default(),
			overlays: Default::default(),
			static_turn: Mutex::const_new(()),
		})
	}

	/// `global` and what is in force (#342, `GET` / `PATCH /config/global`).
	pub fn global(&self) -> &crate::config::global::Settings {
		&self.global
	}

	/// What the rules use of `global` (#342, #345: it is not taken away from them).
	pub async fn uses_global(&self) -> crate::config::global::RulesUse {
		rules_use(&*self.rules.lock().await)
	}

	/// Runs `f` with the rules lock held and what the rules use of `global.crowdsec`
	/// and `global.geoip` (#342, #345): a change of `global` swapped in there cannot
	/// cross a rule being created or changed (they check `crowdsec_gate` and
	/// `geoip_gate` under the same lock).
	pub async fn under_rules_lock<R>(&self, f: impl FnOnce(crate::config::global::RulesUse) -> R) -> R {
		let rules = self.rules.lock().await;
		f(rules_use(&rules))
	}

	/// Starts again the rules that failed for want of `global.crowdsec` (or its
	/// `appsec_url`), after a change of `global` brought it (#342: the stored values
	/// read late by the periodic check, a `PATCH`, a reload). Returns how many started.
	pub async fn retry_waiting_for_crowdsec(self: &Arc<Self>) -> usize {
		self.retry_waiting_for(crate::error::Reason::NeedsCrowdsec).await
	}

	/// Starts again the rules that failed waiting for `reason` (`global.crowdsec`,
	/// `global.geoip`, #342, #345), after a change of `global` brought what they wait
	/// for. Returns how many started.
	pub async fn retry_waiting_for(self: &Arc<Self>, reason: crate::error::Reason) -> usize {
		let waiting: Vec<(RuleSpec, u64)> = self
			.rules
			.lock()
			.await
			.values()
			.filter_map(|e| match e {
				Entry::Failed(f) if f.reason == Some(reason) => Some((f.spec.clone(), f.generation)),
				_ => None,
			})
			.collect();
		let mut started = 0;
		for (spec, generation) in waiting {
			let key = spec.key;
			let prepared = self.prepare(&spec).await;
			let mut rules = self.rules.lock().await;
			// still the same failed rule: not replaced, nor changed in place meanwhile (#347)
			let Some(Entry::Failed(f)) =
				rules.get_mut(&key).filter(|e| matches!(e, Entry::Failed(f) if f.generation == generation && f.spec == spec))
			else {
				continue;
			};
			let result = prepared.and_then(|p| self.start(spec.clone(), p));
			match result {
				Ok(running) => {
					info!(event = "rule.create", rule = %key, phase = "global", waited_for = ?reason, "what the rule waited for in global is in force now");
					rules.insert(key, Entry::Running(running));
					started += 1;
				}
				Err(e) => {
					// targets that cannot be resolved yet are retried in the background, as in `insert_failed` (#347)
					if e.code == "resolve_failed" && f.retry.is_none() {
						f.retry = Some(tokio::spawn(retry_start(Arc::downgrade(self), spec, generation)));
					}
					f.error = e.message;
					f.code = e.code;
					f.reason = e.reason;
				}
			}
		}
		started
	}

	/// A rule that uses `crowdsec` (or its `appsec`) needs `global.crowdsec` (with
	/// `appsec_url`) in force: checked again with the rules lock held, right before
	/// it goes into the table, so a `global` change cannot take it away in between (#342).
	fn crowdsec_gate(&self, spec: &RuleSpec) -> Result<(), ApiError> {
		let (mut any, mut appsec) = (spec.crowdsec, false);
		for m in spec.http.iter().flat_map(|h| h.middlewares.values()) {
			if let crate::l7::MiddlewareSpec::Crowdsec { appsec: a, .. } = m {
				any = true;
				appsec |= *a;
			}
		}
		if !any {
			return Ok(());
		}
		match self.cfg.http.crowdsec() {
			None => Err(ApiError::needs_crowdsec(format!("crowdsec {NEEDS_CROWDSEC} (the settings file or PATCH /config/global)"))),
			Some(b) if appsec && !b.has_appsec() => Err(ApiError::needs_crowdsec(format!("crowdsec appsec {NEEDS_CROWDSEC}.appsec_url"))),
			Some(_) => Ok(()),
		}
	}

	/// A rule whose `geoip` lists (its own or a middleware's) need a database of
	/// `global.geoip` is checked again with the rules lock held, right before it goes
	/// into the table: a `global` change cannot take the database away in between (#345).
	fn geoip_gate(&self, spec: &RuleSpec) -> Result<(), ApiError> {
		let need = crate::config::global::GeoipUse::of(spec);
		if need == Default::default() {
			return Ok(());
		}
		let geoip = self.cfg.http.geoip();
		match need.refuses(geoip.as_ref().map(|g| g.spec())) {
			Some(why) => Err(ApiError::needs_geoip(format!("geoip: {why} (the settings file or PATCH /config/global)"))),
			None => Ok(()),
		}
	}

	/// Sets the store of API-created rules (#144), before rules are restored.
	pub fn set_persist(&self, store: Arc<crate::config::persist::Store>) {
		let _ = self.persist.set(store);
	}

	pub fn persist(&self) -> Option<&Arc<crate::config::persist::Store>> {
		self.persist.get()
	}

	/// Whether the startup restore is done, for `GET /readyz` (#28).
	pub fn readiness(&self) -> &crate::core::ruleset::Readiness {
		&self.readiness
	}

	/// Sets `global.acme` (at the start before rules are loaded; while running under the
	/// rules lock, #345) and returns the one it replaces (the caller stops it after the
	/// lock: `acme_swapped`). A certificate written by ACME is swapped in like a
	/// certificate file that changed.
	pub fn set_acme(self: &Arc<Self>, acme: Option<Arc<crate::acme::Acme>>) -> Option<Arc<crate::acme::Acme>> {
		if let Some(acme) = &acme {
			// protected from rules for the rest of the process, also once replaced (#345, #319)
			crate::net::protected::remember_acme(acme);
			let weak = Arc::downgrade(self);
			acme.set_on_change(Box::new(move || {
				if let Some(registry) = weak.upgrade() {
					tokio::spawn(async move {
						let (ok, failed) = registry.reload_changed_tls().await;
						info!(event = "reload.tls", part = "acme", reloaded = ok, failed);
					});
				}
			}));
		}
		std::mem::replace(&mut *self.acme.write().unwrap_or_else(|e| e.into_inner()), acme)
	}

	pub fn acme(&self) -> Option<Arc<crate::acme::Acme>> {
		self.acme.read().unwrap_or_else(|e| e.into_inner()).clone()
	}

	/// After `set_acme` swapped a new `global.acme` in (#345), with the rules lock let go:
	/// the one replaced stops (its order in flight gives up and removes its TXT records;
	/// the new one starts once it has, up to `acme::RETIRE_WAIT`), the rules with ACME
	/// certificates take their files from the new storage (a stand-in until issued),
	/// and the new one is told which certificates the rules want.
	pub async fn acme_swapped(self: &Arc<Self>, old: Option<Arc<crate::acme::Acme>>) {
		let new = self.acme();
		match &new {
			Some(n) => n.spawn(old),
			None => {
				if let Some(o) = old {
					o.shutdown();
				}
			}
		}
		let changed: HashSet<Source> = {
			let rules = self.rules.lock().await;
			rules
				.values()
				.flat_map(|e| self.sources(&e.spec().tls))
				.map(|(_, s)| s)
				.filter(|s| matches!(s, Source::Acme { .. }))
				.collect()
		};
		if !changed.is_empty() {
			let (ok, failed) = self.apply_certs(&certstore::Changes { changed, failed: HashSet::new() }, false).await;
			info!(event = "reload.tls", part = "acme", reason = "global.acme changed", reloaded = ok, failed);
		}
		self.gc_certs().await;
	}

	/// The addresses of `global.acme.http01_listen` in force (rules may not take them).
	pub fn http01_listen(&self) -> Vec<SocketAddr> {
		self.acme().map(|a| a.http01_listen().to_vec()).unwrap_or_default()
	}

	/// A rule with ACME certificates needs the resolver and the names it asks for in
	/// the `global.acme` in force: checked again with the rules lock held, right before
	/// it goes into the table, so a `global` change cannot take them away in between (#345).
	/// `prepared.tls` was built with the `global.acme` of then: when another one is in
	/// force now (a change crossed the rule's), it is built again with this one (its
	/// storage's files, or the stand-in).
	fn acme_gate(&self, spec: &RuleSpec, prepared: &mut Prepared) -> Result<(), ApiError> {
		if spec.tls.certificates.iter().any(|c| c.acme.is_some()) {
			self.check_acme(spec)?;
			let now = self.acme();
			let same = match (&prepared.acme, &now) {
				(Some(a), Some(b)) => Arc::ptr_eq(a, b),
				(None, None) => true,
				_ => false,
			};
			if !same {
				prepared.tls = Arc::new(self.build_tls(spec)?);
				prepared.acme = now;
			}
		}
		Ok(())
	}

	/// The certificate files a rule's TLS settings use (ACME ones included).
	fn sources(&self, tls: &tlsconf::TlsSpec) -> Vec<(tlsconf::CertRole, Source)> {
		certstore::sources_with(tls, self.acme().as_deref())
	}

	/// Checks the ACME certificates of a rule: `global.acme` is set, the
	/// resolver exists, the names are allowed, and the rule is TCP.
	fn check_acme(&self, spec: &RuleSpec) -> Result<(), ApiError> {
		for c in &spec.tls.certificates {
			let Some(resolver) = &c.acme else { continue };
			let acme = self.acme().ok_or_else(|| {
				ApiError::needs_acme(format!("acme resolver {resolver:?}: global.acme is not configured (the settings file or PATCH /config/global)"))
			})?;
			if spec.key.protocol != Protocol::Tcp {
				return Err(ApiError::tls_config("acme certificates are for tcp rules (DTLS takes cert_file / key_file)"));
			}
			acme.check(resolver, &c.domains).map_err(|e| ApiError::needs_acme(e.message))?;
		}
		Ok(())
	}

	/// The certificate store (#115).
	pub fn certs(&self) -> &CertStore {
		&self.certs
	}

	/// A rule's view with the expiry of its certificates.
	pub(super) fn view_of(&self, entry: &Entry) -> RuleView {
		let mut view = entry.view();
		let now = tlsconf::unix_now();
		let warn = self.certs.warn_secs();
		let sources = self.sources(&entry.spec().tls);
		view.acme = sources
			.iter()
			.filter_map(|(_, s)| match s {
				Source::Acme { id, .. } => self.acme()?.status(id),
				_ => None,
			})
			.collect();
		view.cert_status = sources
			.into_iter()
			.filter_map(|(role, source)| {
				let not_after = self.certs.not_after(&source)?;
				Some(certstore::CertStatusView::new(role, source.file(), not_after, now, warn))
			})
			.collect();
		if view.origin == Origin::Api {
			if let Some(store) = self.persist() {
				store.decorate(&entry.spec().key, &mut view);
			}
		}
		self.decorate_dynamic(&entry.spec().key, &mut view);
		view.etag = Some(crate::config::plan::etag(entry.spec()));
		if view.origin == Origin::Static {
			view.overlay = self.overlay_summary(&entry.spec().key);
		}
		if self.caps().features.conditions {
			let cause = match entry {
				Entry::Failed(f) => Some(f.cause()),
				Entry::Running(_) => None,
			};
			view.conditions = self.conditions.stamp(entry.spec().key, crate::core::ruleset::conditions(&view, cause));
		}
		view
	}

	/// The rule's TLS settings, with its certificates from the store.
	fn build_tls(&self, spec: &RuleSpec) -> Result<TlsRuntime, ApiError> {
		let tls = spec.runtime_tls();
		self.check_acme(spec)?;
		let loaded = self.certs.rule_certs_with(&tls, self.acme().as_deref())?;
		TlsRuntime::build(spec.key.protocol, &tls, spec.starttls, spec.starttls_required, &loaded)
	}

	/// Forgets certificates no rule uses any more, and tells ACME which
	/// certificates the rules use now.
	pub(super) async fn gc_certs(&self) {
		let used: HashSet<Source> =
			self.rules.lock().await.values().flat_map(|e| self.sources(&e.spec().tls)).map(|(_, s)| s).collect();
		if let Some(acme) = self.acme() {
			acme.set_wanted(
				used.iter()
					.filter_map(|s| match s {
						Source::Acme { id, .. } => Some(id.clone()),
						_ => None,
					})
					.collect(),
			);
		}
		self.certs.retain(&used);
	}

	pub fn reserved(&self) -> &[SocketAddr] {
		&self.cfg.reserved
	}

	/// The control API's own address, if the rule would take it.
	pub(super) fn reserved_clash(&self, spec: &RuleSpec) -> Option<SocketAddr> {
		if spec.key.protocol != Protocol::Tcp {
			return None;
		}
		let start = u32::from(spec.key.listen.port());
		let end = start + u32::from(spec.port_count) - 1;
		let ips = spec.listen_ips();
		// the control API's own sockets may be dual-stack; global.acme.http01_listen (#345)
		let http01 = self.http01_listen();
		self.cfg.reserved.iter().chain(http01.iter()).copied().find(|r| {
			(start..=end).contains(&u32::from(r.port())) && ips.iter().any(|ip| crate::net::listen::clash(*ip, spec.v6only(), r.ip(), false))
		})
	}

	pub fn caps(&self) -> Caps {
		Caps {
			transparent: self.cfg.transparent,
			transparent_ipv6: self.cfg.transparent_ipv6,
			max_range_ports: self.cfg.max_range_ports,
			features: crate::core::rule::Features::CURRENT,
		}
	}

	/// Validates a rule loaded at startup (DB or static file). A rule that is
	/// well-formed but needs something this process lacks (transparent without
	/// CAP_NET_ADMIN, a v0.3 feature this build cannot run yet) comes back with
	/// the reason, to be registered as failed instead of being dropped or
	/// stopping the startup.
	pub(crate) fn validate_at_startup(&self, req: RuleRequest) -> Result<(RuleSpec, Option<String>), ApiError> {
		let caps = self.caps();
		match req.clone().validate(&caps) {
			Ok(spec) => Ok((spec, None)),
			Err(e) if e.code == "unsupported" => {
				let everything =
					Caps { transparent: true, transparent_ipv6: true, features: crate::core::rule::Features::ALL, ..caps };
				// still unsupported with everything available: a real mistake (e.g. proxy_v1 on udp)
				let spec = req.validate(&everything)?;
				Ok((spec, Some(e.message)))
			}
			Err(e) => Err(e),
		}
	}

	pub fn transparent_available(&self) -> bool {
		self.cfg.transparent
	}

	pub fn transparent_ipv6_available(&self) -> bool {
		self.cfg.transparent_ipv6
	}

	fn generation(&self) -> u64 {
		self.next_generation.fetch_add(1, Ordering::Relaxed)
	}

	pub async fn list(&self) -> Vec<RuleView> {
		let rules = self.rules.lock().await;
		let invalid = self.invalid_snapshot();
		let mut views: Vec<(Key, RuleView)> = rules.iter().map(|(k, e)| (*k, self.view_of(e))).collect();
		views.extend(invalid.iter().filter(|(k, _)| !rules.contains_key(k)).map(|(k, i)| (*k, self.invalid_view(k, i))));
		views.sort_by_key(|(k, _)| (k.protocol == Protocol::Udp, k.listen));
		views.into_iter().map(|(_, v)| v).collect()
	}

	pub async fn get(&self, key: &Key) -> Result<RuleView, ApiError> {
		if let Some(view) = self.rules.lock().await.get(key).map(|e| self.view_of(e)) {
			return Ok(view);
		}
		self.invalid_of(key).map(|i| self.invalid_view(key, &i)).ok_or_else(|| ApiError::not_found(key.to_string()))
	}

	/// Who made a `dynamic` rule through the API and when, and who changed it last (v0.5.5); not
	/// for rules restored from the UI's `forward_rules` (no token made them), of sets or static.
	fn decorate_dynamic(&self, key: &Key, view: &mut RuleView) {
		if view.origin != Origin::Dynamic || view.ruleset.is_some() {
			return;
		}
		if let Some(made) = self.owners.lock().unwrap_or_else(|e| e.into_inner()).get(key) {
			made.decorate(view);
		}
	}

	fn invalid_snapshot(&self) -> HashMap<Key, Invalid> {
		self.invalid.lock().unwrap_or_else(|e| e.into_inner()).clone()
	}

	fn invalid_of(&self, key: &Key) -> Option<Invalid> {
		self.invalid.lock().unwrap_or_else(|e| e.into_inner()).get(key).cloned()
	}

	/// The view of a rule that did not validate (#327): failed, its body as stored.
	fn invalid_view(&self, key: &Key, invalid: &Invalid) -> RuleView {
		let mut view = RuleView::invalid(&invalid.request, *key, invalid.origin, invalid.error.clone());
		if view.origin == Origin::Api {
			if let Some(store) = self.persist() {
				store.decorate(key, &mut view);
			}
		}
		self.decorate_dynamic(key, &mut view);
		view.etag = Some(crate::config::plan::request_etag(&invalid.request));
		if self.caps().features.conditions {
			view.conditions = self.conditions.stamp(*key, crate::core::ruleset::conditions(&view, Some((INVALID, false))));
		}
		view
	}

	/// The rules restored that did not validate (#327): (key, body as stored, origin).
	pub fn invalid_rules(&self) -> Vec<(Key, RuleRequest, Origin)> {
		self.invalid_snapshot().into_iter().map(|(k, i)| (k, i.request, i.origin)).collect()
	}

	/// Registers a restored rule that did not validate (#327), unless its key is taken
	/// (by a rule, or by an earlier one of these: `rule.duplicate`). Without a key it
	/// can be named by (`listen_addr` not an address) it is only logged.
	pub(crate) async fn note_invalid(&self, req: RuleRequest, origin: Origin, e: &ApiError, phase: &str) {
		let label = format!("{}/{}:{}", req.protocol, req.listen_addr, req.listen_port);
		error!(event = "rule.failed", rule = %label, error = %e.message, code = e.code, phase, origin = ?origin,
			"a restored rule does not validate; it is shown in GET /rules as failed: fix it with PATCH or delete it");
		let Ok(listen) = crate::core::rule::parse_listen(&req.listen_addr, req.listen_port) else { return };
		let key = Key { protocol: req.protocol, listen };
		let rules = self.rules.lock().await;
		let mut invalid = self.invalid.lock().unwrap_or_else(|e| e.into_inner());
		if rules.contains_key(&key) || invalid.contains_key(&key) {
			warn!(event = "rule.duplicate", rule = %key, phase);
			return;
		}
		invalid.insert(key, Invalid { request: req, origin, error: e.message.clone() });
	}

	/// Forgets a rule that did not validate (its row changed or is gone, #327).
	pub(crate) fn forget_invalid(&self, key: &Key) -> Option<Invalid> {
		let gone = self.invalid.lock().unwrap_or_else(|e| e.into_inner()).remove(key);
		if gone.is_some() {
			self.conditions.forget(key);
			// the same row again is a new one to the periodic check
			if let Some(store) = self.persist() {
				store.forget_invalid_row(key);
			}
		}
		gone
	}

	/// Forgets a rule that did not validate and who made it: it is deleted, its row is
	/// gone or changed, or a rule set takes its key (#327, #323).
	pub(crate) fn drop_invalid(&self, key: &Key) -> Option<Invalid> {
		let gone = self.forget_invalid(key);
		if gone.is_some() {
			self.owners.lock().unwrap_or_else(|e| e.into_inner()).remove(key);
		}
		gone
	}

	/// A rule set restored at startup or after a live upgrade wins over restored rules that
	/// did not validate with the keys of its rules (#327), as a running rule of the UI wins
	/// over a row: they are put aside while the set is applied (`settle_invalid` after).
	pub(crate) fn stash_invalid(&self, reqs: &[RuleRequest]) -> Vec<(Key, Invalid)> {
		let mut invalid = self.invalid.lock().unwrap_or_else(|e| e.into_inner());
		reqs.iter()
			.filter_map(|r| crate::core::rule::parse_listen(&r.listen_addr, r.listen_port).ok().map(|listen| Key { protocol: r.protocol, listen }))
			.filter_map(|key| invalid.remove(&key).map(|i| (key, i)))
			.collect()
	}

	/// After a restored set was applied: the rules `stash_invalid` put aside whose keys the
	/// set's rules hold now are gone (`restore.conflict`; who made them and their row's
	/// `created_by` are forgotten); the others come back as they were.
	pub(crate) async fn settle_invalid(&self, set: &str, stashed: Vec<(Key, Invalid)>) {
		if stashed.is_empty() {
			return;
		}
		let rules = self.rules.lock().await;
		let mut invalid = self.invalid.lock().unwrap_or_else(|e| e.into_inner());
		for (key, entry) in stashed {
			match rules.get(&key) {
				None => {
					invalid.entry(key).or_insert(entry);
				}
				Some(e) if e.spec().ruleset.as_deref() == Some(set) => {
					warn!(event = "restore.conflict", rule = %key, ruleset = set,
						"a restored rule that does not validate has the key of a rule of a restored rule set; the rule set's rule is kept");
					self.owners.lock().unwrap_or_else(|e| e.into_inner()).remove(&key);
					if let Some(store) = self.persist().filter(|_| entry.origin == Origin::Api) {
						store.forget_meta(&key);
						store.forget_invalid_row(&key);
					}
				}
				// a rule outside the set took the key meanwhile (not reached today): only the
				// stashed rule goes; who made the holder and its row's records are the holder's
				Some(_) => warn!(event = "rule.duplicate", rule = %key, phase = "restore"),
			}
		}
	}

	/// The body a PATCH makes of a rule that did not validate (#327): the stored body
	/// with each field the PATCH has in place of its own, the targets as a whole (as a
	/// PATCH of any rule). None when the key holds no such rule.
	pub(crate) fn invalid_patched(&self, key: &Key, req: &UpdateRequest) -> Option<RuleRequest> {
		self.invalid_of(key).map(|i| crate::core::rule::patched_request(i.request, req.clone()))
	}

	/// Whose a rule is, for its key and secret files (#323): the settings file's, its
	/// set's owner's, the token that created it (`api` rules restored from the
	/// database: their row's `created_by`), else `Owner::Restored`.
	pub(crate) fn owner_of(&self, spec: &RuleSpec) -> crate::net::protected::Owner {
		self.owner_of_key(&spec.key, spec.origin, spec.ruleset.as_deref())
	}

	/// `owner_of` by the rule's key, origin and set (a rule that did not validate has no spec).
	///
	/// The `owners` map wins over `created_by`: it holds the token that made the rule in
	/// this process (or the old one of a live upgrade), the same as `created_by` for an
	/// `api` rule made here. It is never stale: an entry is written as the rule goes into
	/// the table (`create_spec_in`) and removed with it (`take`, `drop_invalid`, a stashed
	/// rule a set took), and a rule made without a token (restored) clears it.
	fn owner_of_key(&self, key: &Key, origin: Origin, ruleset: Option<&str>) -> crate::net::protected::Owner {
		use crate::net::protected::Owner;
		if origin == Origin::Static {
			return Owner::Static;
		}
		if let Some(set) = ruleset {
			return self.rulesets.owner(set).map(Owner::Token).unwrap_or(Owner::Restored);
		}
		if let Some(made) = self.owners.lock().unwrap_or_else(|e| e.into_inner()).get(key) {
			return Owner::Token(made.created_by.clone());
		}
		if origin == Origin::Api {
			// a row without a creator (an older version's) is no token's (#401)
			if let Some(by) = self.persist().and_then(|s| s.created_by(key)).filter(|by| !by.is_empty()) {
				return Owner::Token(by);
			}
		}
		Owner::Restored
	}

	/// Whose the rule of `key` is (#401: who may change or delete it), also of a rule that did
	/// not validate; None when the key holds no rule or a rule of a set (changed only through
	/// its set: `409 owned`).
	pub async fn rule_owner(&self, key: &Key) -> Option<crate::net::protected::Owner> {
		if let Some(spec) = self.rules.lock().await.get(key).map(|e| e.spec()) {
			return spec.ruleset.is_none().then(|| self.owner_of(spec));
		}
		self.invalid_of(key).map(|i| self.owner_of_key(key, i.origin, None))
	}

	/// The tokens that created the rules made through the API (a live upgrade, #323).
	pub fn owners(&self) -> Vec<(Key, String)> {
		self.owners.lock().unwrap_or_else(|e| e.into_inner()).iter().map(|(k, m)| (*k, m.created_by.clone())).collect()
	}

	/// `owners` with when, and who changed each rule last (a live upgrade, v0.5.5).
	pub fn made(&self) -> Vec<(Key, Made)> {
		self.owners.lock().unwrap_or_else(|e| e.into_inner()).iter().map(|(k, m)| (*k, m.clone())).collect()
	}

	/// Takes over the token that created a rule (a live upgrade, #323).
	pub fn set_owner(&self, key: Key, by: &str) {
		self.set_made(key, Made { created_by: by.to_string(), ..Made::default() });
	}

	/// `set_owner` with when, and who changed it last (a live upgrade, v0.5.5).
	pub fn set_made(&self, key: Key, made: Made) {
		self.owners.lock().unwrap_or_else(|e| e.into_inner()).insert(key, made);
	}

	/// `updated_by` and `updated_at` of a rule made through the API, after a change by `by`.
	fn note_updated(&self, key: &Key, by: &str) {
		if let Some(made) = self.owners.lock().unwrap_or_else(|e| e.into_inner()).get_mut(key) {
			made.updated_by = by.to_string();
			made.updated_at = tlsconf::unix_now().max(0) as u64;
		}
	}

	/// The etag of the rule of `key` (v0.5.5, `features.rule_etag`), also of a rule that did not
	/// validate (from its body as stored); None when the key holds no rule.
	pub async fn rule_etag(&self, key: &Key) -> Option<String> {
		if let Some(etag) = self.rules.lock().await.get(key).map(|e| crate::config::plan::etag(e.spec())) {
			return Some(etag);
		}
		self.invalid_of(key).map(|i| crate::config::plan::request_etag(&i.request))
	}

	/// Rules of different owners that name the same key or secret file (#323), restored
	/// from before the check (the database, stored rule sets, a live upgrade): not
	/// refused but said once per pair (`rule.shared_file`, `warn`, the rules and fields,
	/// not the path). Changes to them through the API that keep the file are allowed.
	pub async fn warn_shared_files(&self, phase: &str) {
		let rules: Vec<(String, crate::net::protected::Owner, Vec<crate::net::protected::FileRef>)> = self
			.file_refs()
			.await
			.into_iter()
			.filter(|(_, _, _, refs)| refs.iter().any(|f| f.is_secret()))
			.map(|(key, _, owner, refs)| (key.to_string(), owner, refs))
			.collect();
		if rules.len() < 2 {
			return;
		}
		let pairs = tokio::task::spawn_blocking(move || crate::net::protected::shared_secrets(&rules)).await.unwrap_or_default();
		let mut warned = self.shared_warned.lock().unwrap_or_else(|e| e.into_inner());
		for pair in pairs {
			if warned.insert(pair.clone()) {
				let (rule, field, other, other_field) = pair;
				warn!(event = "rule.shared_file", rule, field, other_rule = other, other_field, phase,
					"rules of different owners name the same key or secret file (#323); they run, but the API refuses it in new rules of a token without admin (409 file_in_use)");
			}
		}
	}

	fn spawn_resolver(
		&self,
		key: Key,
		host: &str,
		target: String,
		tx: &Arc<watch::Sender<Vec<SocketAddr>>>,
	) -> Option<Resolver> {
		// http rules have no remote_addr; their backends are resolved per request
		if host.is_empty() || resolve::is_ip_literal(host) {
			return None;
		}
		let cancel = CancellationToken::new();
		let task = resolve::spawn_refresh(key, target, self.cfg.lookup.clone(), self.cfg.dns_interval, tx.clone(), cancel.clone());
		Some((cancel, task))
	}

	/// Resolves targets and reads certificates, without holding the rules lock.
	/// What a rule needs besides sockets and name resolution: its TLS settings
	/// with the certificates from the store, and its compiled `http` (secret files
	/// read). Shared by starting a rule and by `--check-config` (`check_rules`).
	pub(super) fn build_parts(&self, spec: &RuleSpec) -> Result<(Arc<TlsRuntime>, Option<Arc<crate::l7::server::Router>>), ApiError> {
		self.build_parts_reusing(spec, None)
	}

	/// `build_parts`; the router takes over from `previous` what did not change (#397).
	fn build_parts_reusing(
		&self,
		spec: &RuleSpec,
		previous: Option<&crate::l7::server::Router>,
	) -> Result<(Arc<TlsRuntime>, Option<Arc<crate::l7::server::Router>>), ApiError> {
		let tls = Arc::new(self.build_tls(spec)?);
		if spec.crowdsec && self.cfg.http.crowdsec().is_none() {
			return Err(ApiError::needs_crowdsec(format!("crowdsec {NEEDS_CROWDSEC} (the settings file or PATCH /config/global)")));
		}
		// geoip lists need the databases of global.geoip (#168)
		let databases = self.cfg.http.geoip();
		let geoip = databases.as_ref().map(|g| g.spec());
		if let Some(g) = &spec.geoip {
			g.check_databases("geoip", geoip).map_err(ApiError::needs_geoip)?;
		}
		let http = match &spec.http {
			Some(h) => {
				for (name, m) in &h.middlewares {
					if let crate::l7::MiddlewareSpec::Geoip(g) = m {
						g.check_databases(&format!("middleware {name}"), geoip).map_err(ApiError::needs_geoip)?;
					}
				}
				crate::l7::middleware::crowdsec::check_refs(h, self.cfg.http.crowdsec().as_ref())?;
				Some(Arc::new(crate::l7::server::Router::compile_reusing(h, &spec.tls.upstream, self.cfg.lookup.clone(), previous)?))
			}
			None => None,
		};
		Ok((tls, http))
	}

	async fn prepare(&self, spec: &RuleSpec) -> Result<Prepared, ApiError> {
		self.prepare_as(spec, Overlaying::No).await
	}

	/// `prepare`; a static rule with an overlay (#397) runs with it merged in. An overlay that
	/// cannot apply is the error for `Overlaying::Put`; otherwise the rule runs with the file's
	/// part alone and the overlay is `not_applied`.
	async fn prepare_as(&self, spec: &RuleSpec, overlaying: Overlaying<'_>) -> Result<Prepared, ApiError> {
		use crate::core::overlay::{Reason, Status};
		// an overlay change takes over the router's state that did not change
		let previous = match overlaying {
			Overlaying::No => None,
			_ => self.rules.lock().await.get(&spec.key).and_then(|e| match e {
				Entry::Running(r) => r.rt.http_router(),
				Entry::Failed(_) => None,
			}),
		};
		let previous = previous.as_deref();
		let overlay = match overlaying {
			Overlaying::Put(o) => Some(o.clone()),
			_ => (spec.origin == Origin::Static).then(|| self.overlay_spec(&spec.key)).flatten(),
		};
		let Some(overlay) = overlay else {
			return self.prepare_spec(spec, usize::MAX, previous).await;
		};
		let (reason, e) = match crate::core::overlay::merge(spec, &overlay, &self.caps().features) {
			Ok(mut merged) => match self.prepare_spec(&merged.spec, merged.tls_from, previous).await {
				Ok(mut prepared) => {
					merged.certificates(&prepared.tls.names);
					for s in &merged.shadowed {
						if s.partly {
							info!(event = "rule.overlay", rule = %spec.key, kind = %s.kind, name = %s.name, reason = %s.reason,
								"the names the settings file serves stay its own under this passthrough name of the overlay");
						} else {
							warn!(event = "rule.overlay", rule = %spec.key, kind = %s.kind, name = %s.name, reason = %s.reason,
								"an item of the overlay added through the API is left out: the settings file has the name");
						}
					}
					prepared.file_names = merged.file_names.map(Arc::new);
					prepared.overlay = Some(Status::Applied { shadowed: merged.shadowed });
					return Ok(prepared);
				}
				Err(e) => (Reason::Failed, e),
			},
			Err(refused) => refused,
		};
		if matches!(overlaying, Overlaying::Put(_)) {
			return Err(e);
		}
		warn!(event = "rule.overlay", rule = %spec.key, reason = reason.as_str(), error = %e.message,
			"the overlay added through the API does not apply; the rule runs with the settings file's part alone");
		let mut prepared = self.prepare_spec(spec, usize::MAX, previous).await?;
		prepared.overlay = Some(Status::NotApplied { reason, error: e.message });
		Ok(prepared)
	}

	async fn prepare_spec(&self, spec: &RuleSpec, tls_from: usize, previous: Option<&crate::l7::server::Router>) -> Result<Prepared, ApiError> {
		// certificates, keys and secret files are read from disk (#358)
		let acme = self.acme();
		let (tls, http) = crate::net::files::blocking(|| self.build_parts_reusing(spec, previous))?;
		// with several targets, one that cannot be resolved yet is retried in the
		// background; the rule fails only when none can be
		let wanted = spec.members();
		let mut members = vec![];
		let mut first_error = None;
		for t in wanted.iter() {
			match resolve::resolve(&self.cfg.lookup, &t.remote()).await {
				Ok(addrs) => members.push((t.clone(), addrs)),
				Err(e) => {
					warn!(event = "dns.stale", rule = %spec.key, target = %t.remote(), error = %e.message);
					first_error.get_or_insert(e);
					members.push((t.clone(), vec![]));
				}
			}
		}
		if let Some(e) = first_error.filter(|_| members.iter().all(|(_, a)| a.is_empty())) {
			return Err(e);
		}
		let mut routes = vec![];
		for route in &spec.tls.routes {
			// like the rule's targets: one that cannot be resolved yet is retried; all of them failing fails the rule
			let mut members = vec![];
			let mut first_error = None;
			for t in route.members() {
				match resolve::resolve(&self.cfg.lookup, &t.remote()).await {
					Ok(addrs) => members.push((t, addrs)),
					Err(e) if route.targets.is_empty() => return Err(e),
					Err(e) => {
						warn!(event = "dns.stale", rule = %spec.key, target = %t.remote(), error = %e.message);
						first_error.get_or_insert(e);
						members.push((t, vec![]));
					}
				}
			}
			if let Some(e) = first_error.filter(|_| members.iter().all(|(_, a)| a.is_empty())) {
				return Err(e);
			}
			routes.push((route.clone(), members));
		}
		Ok(Prepared { members, routes, tls, http, acme, http_spec: spec.http.clone(), tls_from, overlay: None, file_names: None })
	}

	/// The run-time targets of a rule, with their name resolution and health checks.
	/// `before`: the pool they replace, whose open connections go on counting against
	/// the targets' `max_connections` (#341).
	fn install_pool(
		&self,
		spec: &RuleSpec,
		members: Vec<(TargetSpec, Vec<SocketAddr>)>,
		events: &Arc<watch::Sender<u64>>,
		kill: &CancellationToken,
		before: Option<&Pool>,
	) -> (Arc<Pool>, Backends) {
		let mut backends = Backends::default();
		let mut pool_members = vec![];
		let mut taken = vec![];
		for (t, addrs) in members {
			let tx = Arc::new(watch::channel(addrs).0);
			backends.resolvers.extend(self.spawn_resolver(spec.key, &t.addr, t.remote(), &tx));
			let active = before.and_then(|p| p.counter_for(&t, &mut taken));
			pool_members.push(Arc::new(Member::new(t, tx, active)));
		}
		let reported = pool_members.len() > 1 || spec.health_check.is_some();
		let outlier = crate::core::outlier::L4Outlier::new(spec.outlier_detection.as_ref());
		let mut pool = Pool::new(pool_members, spec.balance, events.clone(), reported).with_outlier(outlier);
		if let Some(before) = before {
			pool = pool.retiring(before, &taken);
		}
		let pool = Arc::new(pool);
		if let Some(check) = spec.health_check.clone().filter(|_| !pool.members.is_empty()) {
			let stop = kill.child_token();
			balance::spawn_health_checks(spec.key, pool.clone(), check, stop.clone());
			backends.health = Some(stop);
		}
		(pool, backends)
	}

	/// The run-time `tls.routes`: a pool of targets each (#234), like the rule's.
	/// `before`: the routes they replace; a route of the same names hands its targets'
	/// counts on (`max_connections`, #341).
	fn install_routes(
		&self,
		key: Key,
		routes: Vec<(Route, Resolved)>,
		before: &[RouteTarget],
		tls_from: usize,
		file_names: Option<Arc<Vec<String>>>,
	) -> (Arc<crate::core::proxy::Routes>, Vec<Resolver>) {
		let mut targets = vec![];
		let mut resolvers = vec![];
		for (i, (route, members)) in routes.into_iter().enumerate() {
			let patterns = route.patterns();
			let old = before.iter().find(|r| r.patterns == patterns).map(|r| &r.pool);
			let mut taken = vec![];
			let mut pool_members = vec![];
			for (t, addrs) in members {
				// the resolver task keeps the sender; without one the last value stays readable
				let tx = Arc::new(watch::channel(addrs).0);
				resolvers.extend(self.spawn_resolver(key, &t.addr, t.remote(), &tx));
				let active = old.and_then(|p| p.counter_for(&t, &mut taken));
				pool_members.push(Arc::new(Member::new(t, tx, active)));
			}
			let events = Arc::new(watch::channel(0).0);
			let mut pool = Pool::new(pool_members, route.balance, events, false).with_outlier(crate::core::outlier::L4Outlier::new(None));
			if let Some(old) = old {
				pool = pool.retiring(old, &taken);
			}
			targets.push(RouteTarget {
				patterns,
				passthrough: route.passthrough,
				source_ip: route.source_ip,
				pool: Arc::new(pool),
				overlay: i >= tls_from,
			});
		}
		(Arc::new(crate::core::proxy::Routes { list: targets, file_names }), resolvers)
	}

	/// Binds every port of the rule and starts serving. Called with the rules lock held.
	fn start(self: &Arc<Self>, spec: RuleSpec, mut prepared: Prepared) -> Result<Running, ApiError> {
		// called with the rules lock held (#342)
		self.crowdsec_gate(&spec)?;
		self.geoip_gate(&spec)?;
		self.acme_gate(&spec, &mut prepared)?;
		let key = spec.key;
		let (idle_tx, idle_rx) = watch::channel(spec.udp_idle);
		let overlay = prepared.overlay.take();
		let (routes, route_resolvers) = self.install_routes(key, prepared.routes, &[], prepared.tls_from, prepared.file_names.take());
		let kill = CancellationToken::new();
		let events = Arc::new(watch::channel(0).0);
		let (pool, backends) = self.install_pool(&spec, prepared.members, &events, &kill, None);
		let rt = Arc::new(Runtime {
			key,
			source_ip: spec.source_ip,
			pool: RwLock::new(pool),
			pool_events: events,
			routes: RwLock::new(routes),
			tls: RwLock::new(prepared.tls),
			allow_from: RwLock::new(Arc::new(spec.allow_from.clone())),
			proxy_protocol: crate::net::proxy_in::Slot::new(spec.proxy_protocol.clone()),
			crowdsec: spec.crowdsec.into(),
			geoip: RwLock::new(spec.geoip.as_ref().map(|g| Arc::new(crate::net::geoip::Policy::new(g)))),
			http: RwLock::new(prepared.http),
			global: self.cfg.http.clone(),
			http_stats: Default::default(),
			h3: Default::default(),
			listen: RwLock::new(spec.listen_ips()),
			listen_freebind: spec.listen_freebind,
			connect_timeout_ms: crate::core::proxy::timeout_ms(spec.connect_timeout).into(),
			idle_timeout_ms: crate::core::proxy::relay_timeout_ms(spec.idle_timeout, crate::l4::idle::DEFAULT_IDLE_TIMEOUT).into(),
			half_close_timeout_ms: crate::core::proxy::relay_timeout_ms(spec.half_close_timeout, crate::l4::idle::DEFAULT_HALF_CLOSE_TIMEOUT)
				.into(),
			udp_idle: idle_rx,
			udp_unreplied: Default::default(),
			stats: Stats::default(),
			denied_log: crate::logging::Throttle::for_protocol(key.protocol),
			limits: Default::default(),
			limited_log: crate::logging::Throttle::for_protocol(key.protocol),
			bandwidth: Default::default(),
			stop: kill.child_token(),
			kill,
			handed_over: Default::default(),
			tracker: TaskTracker::new(),
		});

		rt.limits.set(spec.limits.as_ref());
		rt.bandwidth.set(spec.bandwidth.as_ref());
		warn_public_proxy_from(&spec);
		warn_deprecated_dtls(&spec);

		// bind everything first so a failure leaves nothing half-open
		let bound = spec.listen_ips().into_iter().map(|ip| Ok((ip, bind_all(&spec, ip)?))).collect::<Result<Vec<_>, ApiError>>()?;
		let mut set = JoinSet::new();
		let mut listeners = HashMap::new();
		for (ip, sockets) in bound {
			let token = rt.stop.child_token();
			for task in listener_tasks(sockets, &rt, &token) {
				set.spawn(task);
			}
			listeners.insert(ip, token);
		}
		if spec.http.as_ref().is_some_and(|h| h.http3) {
			crate::l7::h3::start(&rt);
		}
		let stop = rt.stop.clone();
		let (add_listeners, mut added) = mpsc::unbounded_channel::<ListenerTask>();
		let serve = tokio::spawn(async move {
			let mut adding = true;
			loop {
				tokio::select! {
					done = set.join_next(), if !set.is_empty() => match done {
						Some(Err(e)) if e.is_panic() => std::panic::resume_unwind(e.into_panic()),
						// the listener's address was taken off the rule
						Some(Ok(true)) => {}
						// one listener ending on its own fails the whole rule
						_ if !stop.is_cancelled() => return,
						_ => {}
					},
					task = added.recv(), if adding => match task {
						Some(task) => {
							set.spawn(task);
						}
						None => adding = false,
					},
					else => return,
				}
				if stop.is_cancelled() && set.is_empty() {
					return;
				}
			}
		});

		let generation = self.generation();
		let supervisor = tokio::spawn(supervise(Arc::downgrade(self), key, generation, rt.clone(), serve));
		if let Some(status) = overlay {
			self.set_overlay_status(&key, status);
		}
		let started_at = std::time::SystemTime::now()
			.duration_since(std::time::UNIX_EPOCH)
			.map(|d| d.as_secs())
			.unwrap_or(0);
		Ok(Running { generation, started_at, spec, rt, listeners, add_listeners, idle_tx, backends, route_resolvers, supervisor })
	}

	pub(super) async fn create_spec(self: &Arc<Self>, spec: RuleSpec) -> Result<RuleView, ApiError> {
		self.create_spec_in(spec, false, None, None).await
	}

	/// `create_spec`; `fixing`: in place of the rule of the key that did not validate (#327);
	/// `by`: the token that owns it (#323), recorded as it goes into the table.
	async fn create_spec_in(
		self: &Arc<Self>,
		spec: RuleSpec,
		fixing: bool,
		by: Option<&str>,
		owner: Option<ChangeCheck<'_>>,
	) -> Result<RuleView, ApiError> {
		if let Some(api) = self.reserved_clash(&spec) {
			return Err(ApiError::reserved(format!("{} would take rproxy's control API ({api})", spec.key)));
		}
		let prepared = self.prepare(&spec).await?;
		let mut rules = self.rules.lock().await;
		if rules.contains_key(&spec.key) {
			return Err(ApiError::already_exists(spec.key.to_string()));
		}
		if !fixing {
			self.refuse_invalid_key(&spec.key)?;
		}
		// a fix by a token (#401): of the rule that did not validate, if it is still there, and
		// only if the token may change it (and If-Match matches it, v0.5.5)
		if let (true, Some(check)) = (fixing, owner) {
			let invalid = self.invalid_of(&spec.key).ok_or_else(|| check.missing(&spec.key))?;
			check.run(&spec.key, &self.owner_of_key(&spec.key, invalid.origin, None), || crate::config::plan::request_etag(&invalid.request))?;
		}
		if let Some((_, e)) = rules.iter().find(|(_, e)| overlaps(e.spec(), &spec)) {
			return Err(ApiError::already_exists(overlap_message(&spec, e.spec())));
		}
		// a token's new rule: within the limits of the process (#358)
		if by.is_some() {
			let added = crate::core::quota::sockets(&spec);
			// global.acme.http01_listen counts too (#345)
			let sockets: usize = rules.values().map(|e| crate::core::quota::sockets(e.spec())).sum::<usize>() + self.http01_listen().len();
			crate::core::quota::check_process(rules.len() + 1, 1, sockets + added, added)?;
		}
		let key = spec.key;
		let entry = Entry::Running(self.start(spec, prepared)?);
		let view = self.view_of(&entry);
		rules.insert(key, entry);
		{
			let mut owners = self.owners.lock().unwrap_or_else(|e| e.into_inner());
			match by {
				Some(by) => {
					let now = tlsconf::unix_now().max(0) as u64;
					owners.insert(key, Made { created_by: by.to_string(), created_at: now, updated_by: by.to_string(), updated_at: now });
				}
				// a fixed rule keeps who made it; another has none recorded
				None if !fixing => {
					owners.remove(&key);
				}
				None => {}
			}
		}
		// who fixed it, with the change (v0.5.5)
		if let Some(by) = owner.and_then(|c| c.by).filter(|_| fixing) {
			self.note_updated(&key, by);
		}
		if fixing {
			self.forget_invalid(&key);
		}
		drop(rules);
		// ACME learns about new certificates (their state is in the view)
		self.gc_certs().await;
		let view = self.get(&key).await.unwrap_or(view);
		info!(event = "rule.create", rule = %key, target = %format!("{}:{}", view.remote_addr, view.remote_port),
			ports = view.listen_port_end.map(|e| e - view.listen_port + 1).unwrap_or(1),
			source_ip = view.source_ip, tls = ?view.tls.mode, starttls = view.starttls.map(|s| s.as_str()).unwrap_or(""),
			resolved = ?view.resolved, labels = %crate::core::ruleset::labels_text(&view.labels),
			ruleset = view.ruleset.as_deref().unwrap_or(""));
		Ok(view)
	}

	/// The `global` settings of `http` rules.
	pub fn http_global(&self) -> Arc<crate::l7::access::HttpGlobal> {
		self.cfg.http.clone()
	}

	pub async fn create(self: &Arc<Self>, req: RuleRequest) -> Result<RuleView, ApiError> {
		self.create_as(req, Origin::Dynamic).await
	}

	/// `create` with the rule's origin: `Api` for a `persist: true` token (#144).
	pub async fn create_as(self: &Arc<Self>, req: RuleRequest, origin: Origin) -> Result<RuleView, ApiError> {
		let mut spec = req.validate(&self.caps())?;
		spec.origin = origin;
		self.create_spec(spec).await
	}

	/// `create_as` by the token `by`, who owns the rule's files from then on (#323).
	pub async fn create_by(self: &Arc<Self>, req: RuleRequest, origin: Origin, by: &str) -> Result<RuleView, ApiError> {
		let mut spec = req.validate(&self.caps())?;
		spec.origin = origin;
		self.create_spec_in(spec, false, Some(by), None).await
	}

	/// `409 already_exists` while a rule that did not validate holds the key (#327).
	fn refuse_invalid_key(&self, key: &Key) -> Result<(), ApiError> {
		if self.invalid.lock().unwrap_or_else(|e| e.into_inner()).contains_key(key) {
			return Err(ApiError::already_exists(format!(
				"{key} is a restored rule that does not validate (state failed in GET /rules); fix it with PATCH or delete it first"
			)));
		}
		Ok(())
	}

	pub async fn update(self: &Arc<Self>, key: &Key, req: UpdateRequest) -> Result<RuleView, ApiError> {
		self.update_as(key, req, None).await
	}

	/// `update`, refused by `owner` (#401) unless the rule it changes, looked at under the
	/// rules lock, may be changed by the token.
	pub async fn update_as(self: &Arc<Self>, key: &Key, req: UpdateRequest, owner: Option<OwnerCheck<'_>>) -> Result<RuleView, ApiError> {
		self.update_checked(key, req, ChangeCheck::owner(owner)).await
	}

	/// `update_as` with the checks of a PATCH of the control API under the rules lock: the owner,
	/// `If-Match` (v0.5.5), and who changes it (`updated_by`).
	pub async fn update_checked(self: &Arc<Self>, key: &Key, req: UpdateRequest, check: ChangeCheck<'_>) -> Result<RuleView, ApiError> {
		// the change is made from the rule as read here; with If-Match, the rule under the lock
		// must still be that one (`ChangeCheck::base`)
		let result = match self.invalid_of(key) {
			Some(invalid) => {
				let base = crate::config::plan::request_etag(&invalid.request);
				let fixed = crate::core::rule::patched_request(invalid.request, req);
				self.fix_invalid(key, fixed, ChangeCheck { base: Some(&base), ..check }).await
			}
			None => match self.updated_spec(key, req).await {
				Ok((current, spec, tls_changed, http_changed)) => {
					let base = crate::config::plan::etag(&current);
					let check = ChangeCheck { base: Some(&base), ..check };
					self.apply_as(key, spec, tls_changed, http_changed, Overlaying::No, Some(check)).await
				}
				// with If-Match, a key without a rule is 412
				Err(e) if e.code == "not_found" && check.if_match.is_some() && self.rule_etag(key).await.is_none() => Err(check.missing(key)),
				Err(e) => Err(e),
			},
		};
		match result {
			// the view with who changed it
			Ok(view) => Ok(self.get(key).await.unwrap_or(view)),
			Err(e) => Err(e),
		}
	}

	/// A PATCH of a rule that did not validate (#327): the body it makes is validated
	/// as a new rule (`400` and nothing changes while it still does not) and started in
	/// its place, keeping its origin. One that validates but cannot start (a port in
	/// use, a name that does not resolve) is registered as failed, as a PATCH of a
	/// failed rule leaves it.
	async fn fix_invalid(self: &Arc<Self>, key: &Key, req: RuleRequest, owner: ChangeCheck<'_>) -> Result<RuleView, ApiError> {
		let Some(origin) = self.invalid_of(key).map(|i| i.origin) else { return Err(owner.missing(key)) };
		let mut spec = req.validate(&self.caps())?;
		if spec.key != *key {
			return Err(ApiError::invalid(format!("the PATCH would move {key} to {}; delete and re-create the rule", spec.key)));
		}
		spec.origin = origin;
		match self.create_spec_in(spec.clone(), true, None, Some(owner)).await {
			Ok(view) => {
				info!(event = "rule.update", rule = %key, phase = "fixed", "a restored rule that did not validate was fixed");
				Ok(view)
			}
			// refused before anything changed: the rule stays as it is
			Err(e) if ["already_exists", "reserved", "not_owner", "not_found", "precondition_failed"].contains(&e.code) => Err(e),
			Err(e) => {
				error!(event = "rule.failed", rule = %key, error = %e.message, phase = "update");
				self.insert_failed(spec, e.clone()).await;
				Err(e)
			}
		}
	}

	/// What a PATCH makes of a rule: (current spec, new spec, whether `tls`
	/// was replaced, whether `http` was). Validates the request; changes nothing.
	pub(crate) async fn updated_spec(&self, key: &Key, req: UpdateRequest) -> Result<(RuleSpec, RuleSpec, bool, bool), ApiError> {
		let udp_idle = match req.udp_idle_secs {
			Some(secs) => Some(validate_udp_idle(Some(secs))?),
			None => None,
		};

		let mut spec = {
			let rules = self.rules.lock().await;
			rules.get(key).map(|e| e.spec().clone()).ok_or_else(|| ApiError::not_found(key.to_string()))?
		};
		let current = spec.clone();
		if spec.origin == Origin::Static {
			return Err(ApiError::static_rule(format!("{key} is a static rule; edit the settings file (RPROXY_CONFIG), which is re-read when it changes")));
		}
		if let Some(set) = &spec.ruleset {
			return Err(crate::core::ruleset::owned(key, set));
		}
		if let Some(list) = &req.allow_from {
			spec.allow_from = crate::net::cidr::parse_list(list)?;
		}
		if let Some(on) = req.crowdsec {
			spec.crowdsec = on;
		}
		if let Some(pp) = req.proxy_protocol {
			spec.proxy_protocol = crate::net::proxy_in::validate(Some(pp))?;
		}
		if let Some(list) = &req.extra_listen_addrs {
			spec.extra_listen = validate_extra_listen(key.listen.ip(), list)?;
		}
		if req.source_ip.is_some_and(|s| s != spec.source_ip) {
			return Err(ApiError::unsupported("source_ip cannot be changed; delete and re-create the rule"));
		}
		if req.listen_freebind.is_some_and(|f| f != spec.listen_freebind) {
			return Err(ApiError::unsupported("listen_freebind cannot be changed; delete and re-create the rule"));
		}
		if let Some(end) = req.listen_port_end {
			if end != key.listen.port() + spec.port_count - 1 {
				return Err(ApiError::unsupported("the port range cannot be changed; delete and re-create the rule"));
			}
		}
		let is_http = req.http.is_some() || spec.http.is_some();
		let mut targets = req.targets;
		if targets.is_empty() && u32::from(req.remote_port) + u32::from(spec.port_count) - 1 > 65_535 {
			return Err(ApiError::invalid("remote_port + range length exceeds 65535"));
		}
		let (remote_host, remote_port) = validate_backends(&req.remote_addr, req.remote_port, &mut targets, is_http, spec.port_count)?;
		spec.remote_host = remote_host;
		spec.remote_port = remote_port;
		// the backends are replaced as a whole: left out means the default
		spec.targets = targets;
		spec.balance = req.balance.unwrap_or_default();
		spec.health_check = req.health_check;
		if let Some(c) = &spec.health_check {
			if is_http {
				return Err(ApiError::invalid("health_check of a rule is not used with http; use http.services.<name>.health_check"));
			}
			c.validate(key.protocol)?;
		}
		if let Some(idle) = udp_idle {
			spec.udp_idle = idle;
		}
		if let Some(t) = &req.connect_timeout {
			spec.connect_timeout = crate::core::rule::validate_connect_timeout(Some(t), key.protocol, is_http)?;
		}
		if let Some(t) = &req.idle_timeout {
			spec.idle_timeout = crate::core::rule::validate_relay_timeout("idle_timeout", Some(t), key.protocol, is_http)?;
		}
		if let Some(t) = &req.half_close_timeout {
			spec.half_close_timeout = crate::core::rule::validate_relay_timeout("half_close_timeout", Some(t), key.protocol, is_http)?;
		}
		let tls_changed = req.tls.is_some();
		if let Some(tls) = req.tls {
			tlsconf::validate_range(key.protocol, &tls, req.starttls, spec.port_count)?;
			if req.starttls.is_none() && req.starttls_required == Some(false) {
				return Err(ApiError::invalid("starttls_required needs starttls"));
			}
			spec.tls = tls;
			spec.starttls = req.starttls;
			spec.starttls_required = req.starttls != Some(crate::tls::config::StartTls::Smtp) || req.starttls_required.unwrap_or(true);
		}
		let http_changed = req.http.is_some();
		if let Some(http) = req.http {
			if spec.http.is_none() {
				return Err(ApiError::unsupported("a rule cannot be turned into an http rule; delete and re-create it"));
			}
			if key.protocol != crate::core::rule::Protocol::Tcp || spec.tls.mode == crate::tls::config::TlsMode::Sni || spec.starttls.is_some() {
				return Err(ApiError::invalid("http needs protocol tcp with tls mode terminate (or no TLS) and no starttls"));
			}
			http.validate()?;
			spec.http = Some(http);
		}
		if let Some(h) = &spec.http {
			crate::core::rule::check_http_tls(&spec.tls, spec.source_ip, h)?;
		}
		// v0.4: each replaces the current value when present (`{}` removes it)
		if let Some(labels) = req.labels {
			spec.labels = labels;
		}
		let v04 = crate::core::rule::V04Settings {
			limits: req.limits.or_else(|| spec.limits.take()),
			bandwidth: req.bandwidth.or_else(|| spec.bandwidth.take()),
			geoip: req.geoip.or_else(|| spec.geoip.take()),
			outlier_detection: req.outlier_detection.or_else(|| spec.outlier_detection.take()),
		}
		.validate(key.protocol, spec.http.is_some(), &spec.labels)?;
		spec.limits = v04.limits;
		spec.bandwidth = v04.bandwidth;
		spec.geoip = v04.geoip;
		spec.outlier_detection = v04.outlier_detection;
		// whatever was replaced, the rule must stay within what this build can run
		self.caps().features.check(&spec.tls, spec.http.as_ref())?;
		self.caps().features.check_v04(&spec)?;
		if spec.source_ip == SourceIp::Transparent {
			check_transparent_families(&spec.extra_listen, &spec.members(), &self.caps())?;
		}
		// a udp address forwarded by DPDK does not read PROXY headers (#312): refused as when it is created
		// (rule set PUTs and reloads re-create such a rule instead, `config::plan::in_place`)
		#[cfg(feature = "dpdk")]
		if let Some(e) = crate::l4::dpdk::proxy_protocol_refused(&spec) {
			return Err(e);
		}
		Ok((current, spec, tls_changed, http_changed))
	}

	/// A rule's spec and view, and whether it is running (dry runs, #169; storing, #144).
	pub(crate) async fn current(&self, key: &Key) -> Option<(RuleSpec, bool, RuleView)> {
		let rules = self.rules.lock().await;
		rules.get(key).map(|e| (e.spec().clone(), matches!(e, Entry::Running(_)), self.view_of(e)))
	}

	/// The rules and their listening sockets (`quota::sockets`) now, and the rules of the
	/// token `by` (its own and those of its rule sets), for the limits of #358.
	pub async fn usage(&self, by: &str) -> Usage {
		let rules = self.rules.lock().await;
		let owner = crate::net::protected::Owner::Token(by.to_string());
		Usage {
			rules: rules.len(),
			// global.acme.http01_listen counts too (#345)
			sockets: rules.values().map(|e| crate::core::quota::sockets(e.spec())).sum::<usize>() + self.http01_listen().len(),
			owned: rules.values().filter(|e| self.owner_of(e.spec()) == owner).count(),
		}
	}

	/// Every rule's spec, and whether it is running.
	pub(crate) async fn specs(&self) -> Vec<(RuleSpec, bool)> {
		self.rules.lock().await.values().map(|e| (e.spec().clone(), matches!(e, Entry::Running(_)))).collect()
	}

	/// What creating `spec` (or putting it in place of the rule `replacing`)
	/// checks short of sockets and name resolution: the control API's address,
	/// other rules' keys and addresses, certificates and secret files (read).
	pub(crate) async fn check_start(&self, spec: &RuleSpec, replacing: Option<&Key>) -> Result<(), ApiError> {
		if let Some(api) = self.reserved_clash(spec) {
			return Err(ApiError::reserved(format!("{} would take rproxy's control API ({api})", spec.key)));
		}
		{
			let rules = self.rules.lock().await;
			if replacing != Some(&spec.key) && rules.contains_key(&spec.key) {
				return Err(ApiError::already_exists(spec.key.to_string()));
			}
			if replacing != Some(&spec.key) {
				self.refuse_invalid_key(&spec.key)?;
			}
			if let Some((_, e)) = rules.iter().find(|(k, e)| Some(*k) != replacing && **k != spec.key && overlaps(e.spec(), spec)) {
				return Err(ApiError::already_exists(overlap_message(spec, e.spec())));
			}
		}
		crate::net::files::blocking(|| self.build_parts(spec)).map(|_| ())
	}

	/// Puts a changed spec into effect on an existing rule, keeping its
	/// connections (the fields PATCH can change: target, timeouts, TLS, allow_from, http).
	pub(super) async fn apply(self: &Arc<Self>, key: &Key, spec: RuleSpec, tls_changed: bool, http_changed: bool) -> Result<RuleView, ApiError> {
		self.apply_as(key, spec, tls_changed, http_changed, Overlaying::No, None).await
	}

	/// `apply`; `strict`: a change of a static rule's overlay (#397), which fails if the
	/// overlay cannot apply (`prepare_as`).
	async fn apply_as(
		self: &Arc<Self>,
		key: &Key,
		spec: RuleSpec,
		tls_changed: bool,
		http_changed: bool,
		overlaying: Overlaying<'_>,
		owner: Option<ChangeCheck<'_>>,
	) -> Result<RuleView, ApiError> {
		if let Some(api) = self.reserved_clash(&spec) {
			return Err(ApiError::reserved(format!("{key} would take rproxy's control API ({api})")));
		}
		// an overlay's passthrough routes on an http rule (v0.5.5) follow the file's names: they
		// are merged again, and the routes installed again, when its http changes
		let overlay_routes = match overlaying {
			Overlaying::Put(o) => !o.tls_routes().is_empty(),
			_ => self.overlay_spec(key).is_some_and(|o| !o.tls_routes().is_empty()),
		};
		let tls_changed = tls_changed || (http_changed && overlay_routes);
		let mut prepared = self.prepare_as(&spec, overlaying).await?;

		let mut rules = self.rules.lock().await;
		if let Some((other, _)) = rules.iter().find(|(k, e)| *k != key && overlaps(e.spec(), &spec)) {
			return Err(ApiError::already_exists(format!("{key} overlaps with {other}")));
		}
		self.crowdsec_gate(&spec)?;
		self.geoip_gate(&spec)?;
		self.acme_gate(&spec, &mut prepared)?;
		let entry = rules.get_mut(key).ok_or_else(|| owner.map_or_else(|| ApiError::not_found(key.to_string()), |c| c.missing(key)))?;
		// the rule as it is now, under the lock (#401): not one another token made in its place;
		// If-Match against it (v0.5.5), after the owner
		if let Some(check) = owner {
			check.run(key, &self.owner_of(entry.spec()), || crate::config::plan::etag(entry.spec()))?;
		}
		match entry {
			Entry::Running(r) => {
				// open the added addresses first: a failure changes nothing
				let listen_changed = r.spec.extra_listen != spec.extra_listen;
				if listen_changed && is_dual_stack_wildcard(key) && r.spec.v6only() != spec.v6only() {
					return Err(ApiError::unsupported(
						"a rule on :: listens dual-stack alone and IPv6-only with extra_listen_addrs; delete and re-create it to switch",
					));
				}
				let old_ips = r.spec.listen_ips();
				let added = spec
					.listen_ips()
					.into_iter()
					.filter(|ip| !old_ips.contains(ip))
					.map(|ip| Ok((ip, bind_all(&spec, ip)?)))
					.collect::<Result<Vec<_>, ApiError>>()?;
				if listen_changed {
					let new_ips = spec.listen_ips();
					r.listeners.retain(|ip, token| {
						let keep = new_ips.contains(ip);
						if !keep {
							token.cancel();
						}
						keep
					});
					for (ip, sockets) in added {
						let token = r.rt.stop.child_token();
						for task in listener_tasks(sockets, &r.rt, &token) {
							// the watching task ends only with the rule
							let _ = r.add_listeners.send(task);
						}
						r.listeners.insert(ip, token);
					}
					*r.rt.listen.write().unwrap() = new_ips;
					info!(event = "rule.listen", rule = %key, addrs = ?r.rt.listen.read().unwrap());
				}
				let backends_changed = r.spec.members() != spec.members()
					|| r.spec.balance != spec.balance
					|| r.spec.health_check != spec.health_check;
				r.idle_tx.send_replace(spec.udp_idle);
				*r.rt.allow_from.write().unwrap() = Arc::new(spec.allow_from.clone());
				if r.spec.proxy_protocol != spec.proxy_protocol {
					warn_public_proxy_from(&spec);
				}
				if r.spec.tls != spec.tls {
					warn_deprecated_dtls(&spec);
				}
				r.rt.proxy_protocol.set(spec.proxy_protocol.clone());
				r.rt.crowdsec.store(spec.crowdsec, Ordering::Relaxed);
				r.rt.set_connect_timeout(spec.connect_timeout);
				r.rt.set_relay_timeouts(spec.idle_timeout, spec.half_close_timeout);
				// from the next connection / read on; what the limits count is kept
				if r.spec.limits != spec.limits {
					r.rt.limits.set(spec.limits.as_ref());
				}
				if r.spec.bandwidth != spec.bandwidth {
					r.rt.bandwidth.set(spec.bandwidth.as_ref());
				}
				*r.rt.geoip.write().unwrap() = spec.geoip.as_ref().map(|g| Arc::new(crate::net::geoip::Policy::new(g)));
				if backends_changed {
					// new connections use the new targets; UDP sessions move when theirs is gone
					r.backends.stop();
					let before = r.rt.pool();
					let (pool, backends) = self.install_pool(&spec, prepared.members, &r.rt.pool_events, &r.rt.kill, Some(&before));
					*r.rt.pool.write().unwrap() = pool;
					r.backends = backends;
					r.rt.pool().notify();
				} else {
					// outlier_detection: the targets keep their counts and ejections
					r.rt.pool().set_outlier(crate::core::outlier::L4Outlier::new(spec.outlier_detection.as_ref()));
				}
				if http_changed {
					*r.rt.http.write().unwrap() = prepared.http;
					// with a static rule's overlay (#397), its routes' counts stay too
					if let Some(h) = &prepared.http_spec {
						r.rt.http_stats.retain(h);
					}
				}
				// the routes and the file's names that guard them go together (`Routes`): new names
				// install the routes again too
				let names_changed = r.rt.routes.read().unwrap().file_names != prepared.file_names;
				if tls_changed || names_changed {
					*r.rt.tls.write().unwrap() = prepared.tls;
					r.stop_route_resolvers();
					let before = r.rt.routes.read().unwrap().clone();
					let (routes, resolvers) = self.install_routes(*key, prepared.routes, &before, prepared.tls_from, prepared.file_names.take());
					*r.rt.routes.write().unwrap() = routes;
					r.route_resolvers = resolvers;
				}
				// HTTP/3 turned on or off (new certificates are picked up per QUIC connection)
				let h3_was = r.spec.http.as_ref().is_some_and(|h| h.http3);
				let h3_now = spec.http.as_ref().is_some_and(|h| h.http3);
				if h3_now && (!h3_was || r.rt.h3.port().is_none() || listen_changed) {
					crate::l7::h3::start(&r.rt);
				} else if h3_was && !h3_now {
					crate::l7::h3::stop(&r.rt);
				}
				r.spec = spec;
				if let Some(status) = prepared.overlay.take() {
					self.set_overlay_status(key, status);
				}
			}
			Entry::Failed(f) => {
				if let Some(retry) = f.retry.take() {
					retry.abort();
				}
				f.spec = spec.clone();
				match self.start(spec, prepared) {
					Ok(running) => *entry = Entry::Running(running),
					Err(e) => {
						f.error = e.message.clone();
						f.code = e.code;
						f.reason = e.reason;
						return Err(e);
					}
				}
			}
		}
		// who changed it, with the change (v0.5.5): two PATCHes in turn leave the later one's
		if let Some(by) = owner.and_then(|c| c.by) {
			self.note_updated(key, by);
		}
		let view = self.view_of(entry);
		drop(rules);
		// certificates no rule uses any more are let go, and ACME learns the new ones (#358)
		if tls_changed {
			self.gc_certs().await;
		}
		info!(event = "rule.update", rule = %key, target = %format!("{}:{}", view.remote_addr, view.remote_port),
			udp_idle_secs = view.udp_idle_secs, tls = ?view.tls.mode, resolved = ?view.resolved,
			labels = %crate::core::ruleset::labels_text(&view.labels), ruleset = view.ruleset.as_deref().unwrap_or(""));
		Ok(view)
	}

	/// SIGHUP: reloads every certificate of the store (and the secret files of
	/// authentication middlewares), then rebuilds the TLS settings of every TLS
	/// rule. Returns (rules updated, rules whose certificates could not be reloaded,
	/// which keep their current ones).
	pub async fn reload_tls(self: &Arc<Self>) -> (usize, usize) {
		let changes = self.certs.reload_all();
		self.apply_certs(&changes, true).await
	}

	/// Re-reads the certificates whose files changed since they were loaded
	/// (renewed by certbot, cert-manager, ...; #90), once per certificate, and
	/// updates the rules that use them. A version that does not load (half
	/// written) keeps the current certificate and is tried again on the next call.
	pub async fn reload_changed_tls(self: &Arc<Self>) -> (usize, usize) {
		let changes = self.certs.refresh();
		self.apply_certs(&changes, false).await
	}

	/// A certificate was stored or replaced through `PUT /certs/{name}` (#240):
	/// the rules using it take it now (without waiting for
	/// `RPROXY_CERT_CHECK_SECS`), and failed rules waiting for it start.
	pub async fn cert_stored(self: &Arc<Self>, name: &str) -> (usize, usize) {
		let mut changes = self.certs.refresh();
		let (cert, key) = crate::tls::named::files(name);
		changes.changed.insert(Source::Named { name: name.to_string(), cert, key });
		self.apply_certs(&changes, false).await
	}

	/// Rules started without the API's checks (restored from the database, a reconcile, a
	/// live upgrade, stored rule sets): a file rules from the API may not name (#319), which
	/// an earlier version accepted, is not refused but said (`rule.protected_file`, `warn`,
	/// the field and not the path). A PATCH of the rule is refused until it is replaced.
	pub fn warn_protected(&self, rule: &str, tls: Option<&tlsconf::TlsSpec>, http: Option<&crate::l7::HttpSpec>, phase: &str) {
		let refs = crate::net::protected::refs(tls, http);
		if refs.is_empty() {
			return;
		}
		let global = self.http_global();
		let crowdsec = global.crowdsec();
		let entries = crate::net::protected::current(self.acme().as_deref(), crowdsec.as_ref().map(|b| b.key_file()));
		for f in refs {
			if crate::net::protected::protecting(&f.path, &entries).is_some() {
				warn!(event = "rule.protected_file", rule, field = %f.field, phase,
					"the rule names a file rules from the API may not name (#319); it runs, but changes to it through the API are refused until the file is replaced");
			}
		}
	}

	/// The files every rule names (#319), with its key, rule set and owner (#323; the
	/// specs are copied under the lock and looked at after).
	#[allow(clippy::type_complexity)]
	pub async fn file_refs(&self) -> Vec<(Key, Option<String>, crate::net::protected::Owner, Vec<crate::net::protected::FileRef>)> {
		let (specs, invalid): (Vec<RuleSpec>, HashMap<Key, Invalid>) = {
			let rules = self.rules.lock().await;
			let specs =
				rules.values().map(|e| e.spec()).filter(|s| s.tls != tlsconf::TlsSpec::default() || s.http.is_some()).cloned().collect();
			let invalid = self.invalid_snapshot().into_iter().filter(|(k, _)| !rules.contains_key(k)).collect();
			(specs, invalid)
		};
		let running = specs
			.into_iter()
			.map(|s| (s.key, s.ruleset.clone(), self.owner_of(&s), crate::net::protected::refs(Some(&s.tls), s.http.as_ref())));
		// restored rules that do not validate (#327) are their owners' too: their files
		// count, and a PATCH that fixes one keeps them
		let invalid = invalid.into_iter().map(|(key, i)| {
			let refs = crate::net::protected::refs(i.request.tls.as_ref(), i.request.http.as_ref());
			(key, None, self.owner_of_key(&key, i.origin, None), refs)
		});
		running.chain(invalid).chain(self.overlay_refs()).filter(|(_, _, _, refs)| !refs.is_empty()).collect()
	}

	/// The rules that name the stored certificate `name` (#240), as `protocol/addr:port`.
	pub async fn rules_using_cert(&self, name: &str) -> Vec<String> {
		let mut keys: Vec<String> = self
			.rules
			.lock()
			.await
			.values()
			.filter(|e| e.spec().tls.certificates.iter().any(|c| c.cert.as_deref() == Some(name)))
			.map(|e| e.spec().key.to_string())
			.collect();
		keys.sort();
		keys
	}

	/// The daily expiry check: rules drop server certificates that have expired
	/// since the last check, and stop when none is left. Returns the rules updated.
	pub async fn check_certificate_expiry(self: &Arc<Self>) -> usize {
		let expired = self.certs.newly_expired(tlsconf::unix_now());
		let changes = certstore::Changes { changed: expired, failed: HashSet::new() };
		self.apply_certs(&changes, false).await.0
	}

	/// Applies certificate changes of the store to the rules that use them
	/// (`all`: every rule, SIGHUP): new TLS settings (an expired server
	/// certificate is left out); a rule whose server certificates have all
	/// expired is taken out of service (failed, listeners closed); a rule
	/// stopped for that starts again once a renewed certificate loads.
	async fn apply_certs(self: &Arc<Self>, changes: &certstore::Changes, all: bool) -> (usize, usize) {
		let uses = |spec: &RuleSpec, set: &HashSet<Source>| self.sources(&spec.tls).iter().any(|(_, s)| set.contains(s));
		let (mut ok, mut failed) = (0, 0);
		let mut stopped = vec![];
		let mut restart = vec![];
		{
			let mut rules = self.rules.lock().await;
			let keys: Vec<Key> = rules.keys().copied().collect();
			for key in keys {
				let action = match &rules[&key] {
					Entry::Running(r) => {
						if all {
							if let Some(router) = r.rt.http_router() {
								router.reload_secrets();
							}
						}
						if uses(&r.spec, &changes.failed) {
							CertAction::Failed
						} else if r.spec.tls.mode != TlsMode::Terminate || !(all || uses(&r.spec, &changes.changed)) {
							CertAction::Nothing
						} else {
							match self.build_tls(&r.spec) {
								Ok(tls) => {
									*r.rt.tls.write().unwrap() = Arc::new(tls);
									CertAction::Rebuilt
								}
								Err(e) if tlsconf::is_cert_expired(&e) => CertAction::Expired(e.message),
								Err(e) => {
									warn!(event = "reload.tls", rule = %key, error = %e.message, "keeping current certificates");
									CertAction::Failed
								}
							}
						}
					}
					// expired, or waiting for a stored certificate (#240)
					Entry::Failed(f)
						if (tlsconf::is_cert_expired_text(&f.error) || crate::tls::named::is_missing(&f.error))
							&& (all || uses(&f.spec, &changes.changed)) =>
					{
						CertAction::Restart(Box::new(f.spec.clone()), f.generation)
					}
					Entry::Failed(_) => CertAction::Nothing,
				};
				match action {
					CertAction::Nothing => {}
					CertAction::Failed => failed += 1,
					CertAction::Rebuilt => {
						ok += 1;
						info!(event = "reload.tls", rule = %key, reason = if all { "sighup" } else { "certificates changed" });
					}
					CertAction::Expired(error) => {
						error!(event = "rule.failed", rule = %key, error = %error, phase = "certificates");
						if let Some(Entry::Running(r)) = rules.remove(&key) {
							let generation = self.generation();
							let code = "tls_config";
							rules.insert(
								key,
								Entry::Failed(Failed { generation, spec: r.spec.clone(), error, code, reason: None, retry: None }),
							);
							stopped.push((key, r));
						}
					}
					CertAction::Restart(spec, generation) => restart.push((spec, generation)),
				}
			}
		}
		for (key, r) in stopped {
			self.stop_entry(&key, Entry::Running(r), None).await;
		}
		for (spec, generation) in restart {
			let spec = *spec;
			let key = spec.key;
			let still_failed = |rules: &HashMap<Key, Entry>| matches!(rules.get(&key), Some(Entry::Failed(f)) if f.generation == generation);
			let prepared = match self.prepare(&spec).await {
				Ok(p) => p,
				Err(e) => {
					let mut rules = self.rules.lock().await;
					if still_failed(&rules) {
						if let Some(Entry::Failed(f)) = rules.get_mut(&key) {
							f.error = e.message;
							f.code = e.code;
							f.reason = e.reason;
						}
					}
					continue;
				}
			};
			let mut rules = self.rules.lock().await;
			if !still_failed(&rules) {
				continue;
			}
			match self.start(spec, prepared) {
				Ok(running) => {
					info!(event = "rule.create", rule = %key, phase = "certificates renewed");
					rules.insert(key, Entry::Running(running));
					ok += 1;
				}
				Err(e) => {
					error!(event = "rule.failed", rule = %key, error = %e.message, phase = "certificates");
					if let Some(Entry::Failed(f)) = rules.get_mut(&key) {
						f.error = e.message;
						f.code = e.code;
						f.reason = e.reason;
					}
				}
			}
		}
		self.gc_certs().await;
		(ok, failed)
	}

	/// Stops a rule. Returns once the listener is closed and every connection has ended.
	pub async fn delete(&self, key: &Key, drain: Option<Duration>) -> Result<(), ApiError> {
		let taken = self.take(key).await?;
		self.stop_taken(taken, drain).await;
		Ok(())
	}

	/// The first half of `delete`: takes the rule out of the table (it is gone
	/// from the list and its key is free); `stop_taken` stops it.
	pub async fn take(&self, key: &Key) -> Result<Taken, ApiError> {
		self.take_as(key, None).await
	}

	/// `take`, refused by `owner` (#401) unless the rule it takes, looked at under the rules
	/// lock, may be deleted by the token.
	pub async fn take_as(&self, key: &Key, owner: Option<OwnerCheck<'_>>) -> Result<Taken, ApiError> {
		self.take_checked(key, ChangeCheck::owner(owner)).await
	}

	/// `take_as` with the checks of a DELETE of the control API under the rules lock: the owner,
	/// then `If-Match` (v0.5.5).
	pub async fn take_checked(&self, key: &Key, check: ChangeCheck<'_>) -> Result<Taken, ApiError> {
		let entry = {
			let mut rules = self.rules.lock().await;
			match rules.get(key) {
				// static rules and rules of sets: refused below as before
				Some(e) if e.spec().origin == Origin::Static || e.spec().ruleset.is_some() => {}
				Some(e) => check.run(key, &self.owner_of(e.spec()), || crate::config::plan::etag(e.spec()))?,
				None => match self.invalid_of(key) {
					Some(i) => check.run(key, &self.owner_of_key(key, i.origin, None), || crate::config::plan::request_etag(&i.request))?,
					None => return Err(check.missing(key)),
				},
			}
			match rules.get(key) {
				// a rule that did not validate (#327) has nothing to stop
				None => match self.drop_invalid(key) {
					Some(_) => {
						info!(event = "rule.delete", rule = %key, phase = "invalid");
						return Ok(Taken { key: *key, entry: None });
					}
					None => return Err(ApiError::not_found(key.to_string())),
				},
				Some(e) if e.spec().origin == Origin::Static => {
					return Err(ApiError::static_rule(format!("{key} is a static rule; edit the settings file (RPROXY_CONFIG), which is re-read when it changes")));
				}
				Some(e) if e.spec().ruleset.is_some() => {
					return Err(crate::core::ruleset::owned(key, e.spec().ruleset.as_deref().unwrap_or_default()));
				}
				Some(_) => match rules.remove(key) {
					Some(entry) => entry,
					None => return Err(ApiError::not_found(key.to_string())),
				},
			}
		};
		self.owners.lock().unwrap_or_else(|e| e.into_inner()).remove(key);
		entry.stop_accepting();
		Ok(Taken { key: *key, entry: Some(entry) })
	}

	/// The second half of `delete`: stops the rule `take` took out, after `drain`.
	pub async fn stop_taken(&self, mut taken: Taken, drain: Option<Duration>) {
		let key = taken.key;
		let Some(entry) = taken.entry.take() else { return };
		self.stop_entry(&key, entry, drain).await;
		self.gc_certs().await;
		info!(event = "rule.delete", rule = %key, drain_secs = drain.map(|d| d.as_secs()));
	}

	/// Stops a rule already taken out of the table.
	pub(super) async fn stop_entry(&self, key: &Key, entry: Entry, drain: Option<Duration>) {
		self.conditions.forget(key);
		match entry {
			Entry::Failed(f) => {
				if let Some(retry) = f.retry {
					retry.abort();
				}
			}
			Entry::Running(mut r) => {
				r.rt.stop.cancel();
				r.rt.tracker.close();
				if let Some(drain) = drain {
					let _ = tokio::time::timeout(drain, r.rt.tracker.wait()).await;
				}
				r.rt.kill.cancel();
				r.rt.tracker.wait().await;
				for task in r.stop_resolver() {
					let _ = task.await;
				}
				r.stop_route_resolvers();
				let _ = r.supervisor.await;
			}
		}
	}

	/// Starts rules loaded at boot. Rules whose target cannot be resolved yet are
	/// kept as failed and retried until resolution succeeds.
	pub async fn restore(self: &Arc<Self>, reqs: Vec<RuleRequest>) {
		self.restore_as(reqs, Origin::Dynamic).await
	}

	/// `restore` with the rules' origin (`Api`: from `rproxy_rules`, #144).
	pub async fn restore_as(self: &Arc<Self>, reqs: Vec<RuleRequest>, origin: Origin) {
		let (mut started, mut failed) = (0, 0);
		for req in reqs {
			let validated = self.validate_at_startup(req.clone()).map(|(mut spec, missing)| {
				spec.origin = origin;
				(spec, missing)
			});
			let spec = match validated {
				Ok((spec, None)) => spec,
				Ok((spec, Some(missing))) => {
					failed += 1;
					error!(event = "rule.failed", rule = %spec.key, error = %missing, phase = "restore");
					self.insert_failed(spec, ApiError::unsupported(missing)).await;
					continue;
				}
				// shown as failed (#327)
				Err(e) => {
					failed += 1;
					self.note_invalid(req, origin, &e, "restore").await;
					continue;
				}
			};
			let key = spec.key;
			self.warn_protected(&key.to_string(), Some(&spec.tls), spec.http.as_ref(), "restore");
			match self.create_spec(spec.clone()).await {
				Ok(_) => started += 1,
				Err(e) if e.code == "already_exists" => {
					warn!(event = "rule.duplicate", rule = %key, phase = "restore");
				}
				Err(e) => {
					failed += 1;
					error!(event = "rule.failed", rule = %key, error = %e.message, phase = "restore");
					self.insert_failed(spec, e).await;
				}
			}
		}
		info!(event = "restore.done", started, failed, origin = ?origin);
		self.warn_shared_files("restore").await;
	}

	/// Registers a rule that could not start; one whose targets could not be
	/// resolved is retried in the background.
	pub(super) async fn insert_failed(self: &Arc<Self>, spec: RuleSpec, e: ApiError) {
		let generation = self.generation();
		let key = spec.key;
		let retry = (e.code == "resolve_failed").then(|| tokio::spawn(retry_start(Arc::downgrade(self), spec.clone(), generation)));
		let mut rules = self.rules.lock().await;
		// the key is this rule's now (#327)
		self.forget_invalid(&key);
		rules.insert(key, Entry::Failed(Failed { generation, spec, error: e.message, code: e.code, reason: e.reason, retry }));
	}

	/// The running rules' runtimes (a live upgrade reads and adds counters, #174).
	/// With when each started (`stats.counters_since`, #166).
	pub async fn runtimes(&self) -> Vec<(Key, Arc<Runtime>, u64)> {
		self.rules
			.lock()
			.await
			.iter()
			.filter_map(|(k, e)| match e {
				Entry::Running(r) => Some((*k, r.rt.clone(), r.started_at)),
				Entry::Failed(_) => None,
			})
			.collect()
	}

	/// Keeps a rule's start (`started_at`, `stats.counters_since`) from the
	/// process that handed over (#174): its counters go on from there.
	pub async fn keep_started_at(&self, key: &Key, secs: u64) {
		if let Some(Entry::Running(r)) = self.rules.lock().await.get_mut(key) {
			r.started_at = secs;
		}
	}

	/// Stops accepting on every rule at once, lets the connections end until
	/// `until` is done, then closes the rest (after a live upgrade, #174).
	pub async fn drain_all(&self, until: impl std::future::Future<Output = ()>) {
		let entries: Vec<(Key, Entry)> = self.rules.lock().await.drain().collect();
		let mut trackers = vec![];
		for (_, entry) in &entries {
			if let Entry::Running(r) = entry {
				// before `stop`: a UDP receive loop that ends on it ends its DTLS sessions too
				r.rt.handed_over.store(true, std::sync::atomic::Ordering::Release);
				r.rt.stop.cancel();
				r.rt.tracker.close();
				trackers.push(r.rt.tracker.clone());
			}
		}
		tokio::select! {
			_ = futures_util::future::join_all(trackers.iter().map(|t| t.wait())) => {}
			_ = until => {}
		}
		for (key, entry) in entries {
			self.stop_entry(&key, entry, None).await;
		}
	}

	/// A graceful shutdown's drain (docs/DESIGN-v0.4.x.md 2.): every rule stops
	/// accepting (HTTP closes its keep-alive connections after their request,
	/// UDP makes no new sessions), then the connections may end until `until`
	/// is done. The rules stay listed (`GET /rules`, `/metrics`) until
	/// `shutdown`. Returns the connections and sessions open when the drain
	/// began, and those still open at its end (cut by `shutdown`).
	pub async fn drain_in_place(&self, until: impl std::future::Future<Output = ()>) -> (usize, usize) {
		let mut trackers = vec![];
		{
			let mut rules = self.rules.lock().await;
			for entry in rules.values_mut() {
				match entry {
					Entry::Running(r) => {
						r.rt.stop.cancel();
						r.rt.tracker.close();
						trackers.push(r.rt.tracker.clone());
					}
					// a failed rule is not started again now
					Entry::Failed(f) => {
						if let Some(retry) = f.retry.take() {
							retry.abort();
						}
					}
				}
			}
		}
		let open = trackers.iter().map(|t| t.len()).sum();
		tokio::select! {
			_ = futures_util::future::join_all(trackers.iter().map(|t| t.wait())) => {}
			_ = until => {}
		}
		(open, trackers.iter().map(|t| t.len()).sum())
	}

	/// Connections and UDP sessions open on every rule.
	pub async fn open_connections(&self) -> usize {
		self.rules
			.lock()
			.await
			.values()
			.map(|e| match e {
				Entry::Running(r) => r.rt.tracker.len(),
				Entry::Failed(_) => 0,
			})
			.sum()
	}

	pub async fn shutdown(&self) {
		let entries: Vec<(Key, Entry)> = self.rules.lock().await.drain().collect();
		for (key, entry) in entries {
			self.stop_entry(&key, entry, None).await;
		}
	}

	/// Starts the rules from the static rules file. Every rule is validated
	/// first so a broken file stops startup instead of half applying.
	pub async fn load_static(self: &Arc<Self>, reqs: Vec<RuleRequest>) -> Result<usize, String> {
		let labeled = reqs.into_iter().enumerate().map(|(i, r)| (format!("static rule #{}", i + 1), r)).collect();
		self.load_static_labeled(labeled).await
	}

	/// `load_static` with a label per rule for messages (file and position).
	pub async fn load_static_labeled(self: &Arc<Self>, reqs: Vec<(String, RuleRequest)>) -> Result<usize, String> {
		let specs = self.validate_static(reqs)?;
		let count = specs.len();
		for (spec, missing) in specs {
			self.start_static(spec, missing, "static").await;
		}
		self.gc_certs().await;
		info!(event = "static.loaded", rules = count);
		Ok(count)
	}

	/// Validates the rules of the settings file as a whole: (spec, reason it
	/// cannot run here). Only mistakes in the file are errors.
	pub(crate) fn validate_static(&self, reqs: Vec<(String, RuleRequest)>) -> Result<Vec<(RuleSpec, Option<String>)>, String> {
		let mut specs: Vec<(RuleSpec, Option<String>, String)> = vec![];
		for (label, req) in reqs {
			let (mut spec, missing) = self.validate_at_startup(req).map_err(|e| format!("{label}: {}", e.message))?;
			spec.origin = Origin::Static;
			if let Some((other, _, other_label)) = specs.iter().find(|(s, _, _)| overlaps(s, &spec)) {
				return Err(format!("{label}: {} overlaps with {} ({other_label})", spec.key, other.key));
			}
			if let Some(api) = self.reserved_clash(&spec) {
				return Err(format!("{label}: {} would take the control API ({api})", spec.key));
			}
			specs.push((spec, missing, label));
		}
		Ok(specs.into_iter().map(|(s, m, _)| (s, m)).collect())
	}

	/// Checks the rules of a settings file without starting anything (`rproxy-api
	/// --check-config`): the same validation as `validate_static`, then what
	/// `prepare` does short of name resolution (certificates, `http`, secret
	/// files). Unlike `validate_static` it goes on after a mistake, so every
	/// problem is reported.
	pub fn check_rules(&self, reqs: Vec<(String, RuleRequest)>) -> RulesCheck {
		let mut out = RulesCheck::default();
		let mut specs: Vec<(RuleSpec, String)> = vec![];
		for (label, req) in reqs {
			let (spec, missing) = match self.validate_at_startup(req) {
				Ok(v) => v,
				Err(e) => {
					out.errors.push((label, e.message));
					continue;
				}
			};
			if let Some((other, other_label)) = specs.iter().find(|(s, _)| overlaps(s, &spec)) {
				out.errors.push((label, format!("{} overlaps with {} ({other_label})", spec.key, other.key)));
				continue;
			}
			if let Some(api) = self.reserved_clash(&spec) {
				out.errors.push((label, format!("{} would take the control API ({api})", spec.key)));
				continue;
			}
			let missing_reported = missing.is_some();
			if let Some(missing) = missing {
				out.warnings.push((
					label.clone(),
					format!("cannot run with this build or these permissions (it would be registered as failed): {missing}"),
				));
			}
			for w in spec.http.as_ref().map(|h| h.warnings()).unwrap_or_default() {
				out.warnings.push((label.clone(), w));
			}
			for (field, engine) in spec.tls.deprecated_dtls_engines() {
				out.warnings.push((label.clone(), deprecated_dtls_message(field, engine)));
			}
			match self.build_parts(&spec) {
				Ok(_) => out.ok += 1,
				// the part this build cannot run is the warning above
				Err(e) if missing_reported && e.code == "unsupported" => {}
				Err(e) => out.errors.push((label.clone(), e.message)),
			}
			specs.push((spec, label));
		}
		// expiry of every certificate the rules use; a rule whose server
		// certificates have all expired is already an error from build_tls
		let now = tlsconf::unix_now();
		let warn = self.certs.warn_secs();
		let mut seen = HashSet::new();
		for (spec, label) in &specs {
			for (role, source) in self.sources(&spec.tls) {
				if !seen.insert(source.clone()) {
					continue;
				}
				out.files.extend(source.files().into_iter().map(str::to_string));
				let Some(not_after) = self.certs.not_after(&source) else { continue };
				let file = source.file().to_string();
				let when = certstore::rfc3339(not_after);
				let server = role == tlsconf::CertRole::Certificate;
				let role = serde_json::to_value(role).ok().and_then(|v| v.as_str().map(str::to_string)).unwrap_or_default();
				match certstore::CertState::of(not_after, now, warn) {
					// a server certificate that has expired is not used (#115): a mistake to fix
					certstore::CertState::Expired if server => {
						let msg = format!("{file} ({role}) expired at {when}");
						if !out.errors.iter().any(|(l, m)| l == label && m.contains(&file)) {
							out.errors.push((label.clone(), msg));
						}
					}
					// CA and client certificates towards backends only warn when running
					certstore::CertState::Expired => out.warnings.push((label.clone(), format!("{file} ({role}) expired at {when}"))),
					certstore::CertState::Expiring => out.warnings.push((label.clone(), format!("{file} ({role}) expires at {when}"))),
					certstore::CertState::Ok => {}
				}
			}
		}
		out
	}

	/// Starts one rule of the settings file; false if it ended up failed.
	async fn start_static(self: &Arc<Self>, spec: RuleSpec, missing: Option<String>, phase: &'static str) -> bool {
		let key = spec.key;
		if let Some(missing) = missing {
			error!(event = "rule.failed", rule = %key, error = %missing, phase);
			self.insert_failed(spec, ApiError::unsupported(missing)).await;
			return false;
		}
		match self.create_spec(spec.clone()).await {
			Ok(_) => true,
			Err(e) => {
				error!(event = "rule.failed", rule = %key, error = %e.message, phase);
				// a rule made through the API already holds the key: leave it alone
				if e.code != "already_exists" {
					self.insert_failed(spec, e).await;
				}
				false
			}
		}
	}

	/// Applies a changed settings file: validates all of its rules first (a
	/// mistake changes nothing), then stops removed rules, starts new ones,
	/// changes the rest in place where PATCH could (keeping connections) or
	/// re-creates them, and leaves unchanged rules alone.
	pub async fn reload_static(self: &Arc<Self>, reqs: Vec<(String, RuleRequest)>) -> Result<ReloadCounts, String> {
		let specs = self.validate_static(reqs)?;
		// an overlay change waits (#397): it applies to the file's rule as this leaves it
		let _turn = self.static_turn.lock().await;
		let current: HashMap<Key, (RuleSpec, bool)> = self
			.rules
			.lock()
			.await
			.iter()
			.filter(|(_, e)| e.spec().origin == Origin::Static)
			.map(|(k, e)| (*k, (e.spec().clone(), matches!(e, Entry::Running(_)))))
			.collect();
		let mut counts = ReloadCounts::default();

		// removed first, so a rule that moved to another key or range does not overlap itself
		let wanted: std::collections::HashSet<Key> = specs.iter().map(|(s, _)| s.key).collect();
		for key in current.keys().filter(|k| !wanted.contains(k)) {
			let entry = self.rules.lock().await.remove(key);
			if let Some(entry) = entry {
				self.stop_entry(key, entry, None).await;
				info!(event = "rule.delete", rule = %key, phase = "reload");
				counts.removed += 1;
			}
		}
		for (spec, missing) in specs {
			let key = spec.key;
			match current.get(&key) {
				None => {
					counts.added += 1;
					if !self.start_static(spec, missing, "reload").await {
						counts.failed += 1;
					}
				}
				Some((old, _)) if *old == spec => counts.unchanged += 1,
				Some((old, running)) => {
					counts.changed += 1;
					let in_place = *running && missing.is_none() && crate::config::plan::in_place(old, &spec);
					if in_place {
						let tls_changed =
							old.tls != spec.tls || old.starttls != spec.starttls || old.starttls_required != spec.starttls_required;
						let http_changed = old.http != spec.http;
						match self.apply(&key, spec.clone(), tls_changed, http_changed).await {
							Ok(_) => continue,
							Err(e) => warn!(event = "rule.update", rule = %key, error = %e.message, phase = "reload",
								"could not change in place; re-creating"),
						}
					}
					let entry = self.rules.lock().await.remove(&key);
					if let Some(entry) = entry {
						self.stop_entry(&key, entry, None).await;
					}
					if !self.start_static(spec, missing, "reload").await {
						counts.failed += 1;
					}
				}
			}
		}
		self.gc_certs().await;
		Ok(counts)
	}

	/// Remembers how the settings file was last read, for `GET /config`.
	pub fn set_config_status(&self, status: ConfigStatus) {
		*self.config_status.write().unwrap() = Some(status);
	}

	pub fn config_status(&self) -> Option<ConfigStatus> {
		self.config_status.read().unwrap().clone()
	}

	pub async fn metrics(&self) -> String {
		let rules = self.rules.lock().await;
		let mut out = String::new();
		let running = rules.values().filter(|e| matches!(e, Entry::Running(_))).count();
		// restored rules that do not validate are failed rules too (#327)
		let invalid: Vec<Key> = self.invalid_snapshot().into_keys().filter(|k| !rules.contains_key(k)).collect();
		let _ = writeln!(out, "# HELP rproxy_rules Number of rules by state.");
		let _ = writeln!(out, "# TYPE rproxy_rules gauge");
		let _ = writeln!(out, "rproxy_rules{{state=\"running\"}} {running}");
		let _ = writeln!(out, "rproxy_rules{{state=\"failed\"}} {}", rules.len() - running + invalid.len());

		let mut lines: [(&str, &str, &str, Vec<String>); 8] = [
			("rproxy_rule_up", "gauge", "1 if the rule is running.", vec![]),
			("rproxy_connections", "gauge", "Open TCP connections or UDP sessions.", vec![]),
			("rproxy_connections_total", "counter", "TCP connections or UDP sessions handled.", vec![]),
			("rproxy_bytes_total", "counter", "Bytes forwarded; rx is client to backend.", vec![]),
			("rproxy_tls_failures_total", "counter", "Failed TLS / DTLS handshakes and STARTTLS dialogues.", vec![]),
			("rproxy_udp_dropped_total", "counter", "UDP datagrams rproxy could not pass on (a session queue full, sending failed, or over bandwidth).", vec![]),
			("rproxy_rule_limited_total", "counter", "Connections (TCP), datagrams (UDP) or requests (http, target_full and fd_budget) refused by the rule's limits (or, UDP, the default cap of sessions), because every target was at its max_connections (reason target_full), or because the process's descriptor budget was full (reason fd_budget), by reason.", vec![]),
			("rproxy_rule_bandwidth_dropped_total", "counter", "UDP datagrams dropped over the rule's bandwidth.", vec![]),
		];
		for (key, entry) in rules.iter() {
			let labels = format!("protocol=\"{}\",listen=\"{}\"", key.protocol, key.listen);
			match entry {
				Entry::Running(r) => {
					let s = &r.rt.stats;
					lines[4].3.push(format!("{{{labels}}} {}", s.tls_failures.load(Ordering::Relaxed)));
					if key.protocol == Protocol::Udp {
						lines[5].3.push(format!("{{{labels}}} {}", s.dropped.load(Ordering::Relaxed)));
					}
					if r.spec.limits.is_some() || s.limited_total() > 0 || r.spec.has_target_caps() {
						for reason in crate::core::limits::Reason::ALL {
							let n = s.limited_counter(reason).load(Ordering::Relaxed);
							lines[6].3.push(format!("{{{labels},reason=\"{}\"}} {n}", reason.as_str()));
						}
					}
					if key.protocol == Protocol::Udp && (r.spec.bandwidth.is_some() || s.bandwidth_dropped.load(Ordering::Relaxed) > 0) {
						lines[7].3.push(format!("{{{labels}}} {}", s.bandwidth_dropped.load(Ordering::Relaxed)));
					}
					lines[0].3.push(format!("{{{labels}}} 1"));
					lines[1].3.push(format!("{{{labels}}} {}", s.active.load(Ordering::Relaxed)));
					lines[2].3.push(format!("{{{labels}}} {}", s.total.load(Ordering::Relaxed)));
					lines[3].3.push(format!("{{{labels},direction=\"rx\"}} {}", s.rx_bytes.load(Ordering::Relaxed)));
					lines[3].3.push(format!("{{{labels},direction=\"tx\"}} {}", s.tx_bytes.load(Ordering::Relaxed)));
				}
				Entry::Failed(_) => lines[0].3.push(format!("{{{labels}}} 0")),
			}
		}
		for key in &invalid {
			lines[0].3.push(format!("{{protocol=\"{}\",listen=\"{}\"}} 0", key.protocol, key.listen));
		}
		for (name, kind, help, samples) in lines.iter_mut() {
			samples.sort();
			let _ = writeln!(out, "# HELP {name} {help}");
			let _ = writeln!(out, "# TYPE {name} {kind}");
			for sample in samples.iter() {
				let _ = writeln!(out, "{name}{sample}");
			}
		}
		target_metrics(&mut out, &rules);
		http_metrics(&mut out, &rules);
		self.cert_metrics(&mut out, &rules);
		self.overlay_metrics(&mut out, &rules);
		crate::core::ruleset::label_metrics(&mut out, rules.iter().map(|(k, e)| (k, &e.spec().labels)));
		if let Some(b) = self.cfg.http.crowdsec() {
			let _ = writeln!(out, "# HELP rproxy_crowdsec_decisions Addresses and ranges blocked by the CrowdSec LAPI decisions.");
			let _ = writeln!(out, "# TYPE rproxy_crowdsec_decisions gauge");
			let _ = writeln!(out, "rproxy_crowdsec_decisions {}", b.decision_count());
			let _ = writeln!(out, "# HELP rproxy_crowdsec_synced Whether the decisions have been pulled from the LAPI at least once.");
			let _ = writeln!(out, "# TYPE rproxy_crowdsec_synced gauge");
			let _ = writeln!(out, "rproxy_crowdsec_synced {}", u8::from(b.synced()));
			let status = b.status();
			let _ = writeln!(out, "# HELP rproxy_crowdsec_connected Whether the last pull of the decisions from the LAPI succeeded.");
			let _ = writeln!(out, "# TYPE rproxy_crowdsec_connected gauge");
			let _ = writeln!(out, "rproxy_crowdsec_connected {}", u8::from(status.connected));
			if let Some(at) = status.last_success {
				let _ = writeln!(out, "# HELP rproxy_crowdsec_last_success_timestamp_seconds Unix time of the last successful pull from the LAPI.");
				let _ = writeln!(out, "# TYPE rproxy_crowdsec_last_success_timestamp_seconds gauge");
				let _ = writeln!(out, "rproxy_crowdsec_last_success_timestamp_seconds {at}");
			}
		}
		let _ = writeln!(out, "# HELP rproxy_process_start_time_seconds Start time of the process in Unix seconds (kept over a handoff).");
		let _ = writeln!(out, "# TYPE rproxy_process_start_time_seconds gauge");
		let _ = writeln!(out, "rproxy_process_start_time_seconds {}", crate::core::bandwidth::process_start());
		let _ = writeln!(out, "# HELP rproxy_log_suppressed_total Log lines left out so that refusals and errors under attack do not flood the log (conn.denied, conn.limited, conn.error, tls.error, accept.error, control API audit).");
		let _ = writeln!(out, "# TYPE rproxy_log_suppressed_total counter");
		let _ = writeln!(out, "rproxy_log_suppressed_total {}", crate::logging::suppressed_total());
		let _ = writeln!(out, "# HELP rproxy_log_dropped_total Log lines dropped because writing them fell behind (more than 8192 waiting; main log and access log files).");
		let _ = writeln!(out, "# TYPE rproxy_log_dropped_total counter");
		let _ = writeln!(out, "rproxy_log_dropped_total {}", crate::logging::dropped_total());
		// offload-verify builds only (tests, #260): mismatches of the kernel fast paths
		#[cfg(all(feature = "offload-verify", target_os = "linux"))]
		{
			let _ = writeln!(out, "# HELP rproxy_offload_verify_failures_total Mismatches the offload-verify build found in the kernel fast paths (testing builds only).");
			let _ = writeln!(out, "# TYPE rproxy_offload_verify_failures_total counter");
			let _ = writeln!(out, "rproxy_offload_verify_failures_total {}", crate::net::offload::verify::failures());
		}
		out
	}
}

impl Registry {
	/// Seconds until each certificate a rule uses expires (negative once
	/// expired), and the control API's.
	fn cert_metrics(&self, out: &mut String, rules: &HashMap<Key, Entry>) {
		let esc = crate::core::prom::label;
		let now = tlsconf::unix_now();
		let mut samples = vec![];
		for (key, entry) in rules {
			for (role, source) in self.sources(&entry.spec().tls) {
				if let Some(not_after) = self.certs.not_after(&source) {
					samples.push(format!(
						"{{protocol=\"{}\",listen=\"{}\",role=\"{}\",file=\"{}\"}} {}",
						key.protocol,
						key.listen,
						role.as_str(),
						esc(source.file()),
						not_after - now
					));
				}
			}
		}
		for (role, file, not_after) in self.certs.external() {
			samples.push(format!("{{role=\"{}\",file=\"{}\"}} {}", role.as_str(), esc(&file), not_after - now));
		}
		if samples.is_empty() {
			return;
		}
		samples.sort();
		let _ = writeln!(out, "# HELP rproxy_cert_expiry_seconds Seconds until the certificate expires (negative once expired).");
		let _ = writeln!(out, "# TYPE rproxy_cert_expiry_seconds gauge");
		for sample in samples {
			let _ = writeln!(out, "rproxy_cert_expiry_seconds{sample}");
		}
	}
}

/// Targets of L4 rules with several targets or a health check.
fn target_metrics(out: &mut String, rules: &HashMap<Key, Entry>) {
	let mut up = vec![];
	let mut conns = vec![];
	let mut full = vec![];
	let mut all_down = vec![];
	let mut keys: Vec<&Key> = rules.keys().collect();
	keys.sort_by_key(|k| (k.protocol.to_string(), k.listen));
	for key in keys {
		let Some(Entry::Running(r)) = rules.get(key) else { continue };
		let pool = r.rt.pool();
		let esc = crate::core::prom::label;
		let mut one = |route: Option<&str>, t: crate::core::balance::TargetStatus, reported: bool| {
			let target = crate::core::balance::TargetSpec { addr: t.addr.clone(), port: t.port, weight: None, backup: false, max_connections: None }.remote();
			let labels = format!("protocol=\"{}\",listen=\"{}\",target=\"{}\"", key.protocol, key.listen, esc(&target));
			// up / down only where it is reported (several targets or a health check), as before #341
			if reported {
				up.push(format!("rproxy_target_up{{{labels}}} {}", u8::from(t.up)));
			}
			// the same labels on every series: `route` empty for the rule's own targets
			let labels = format!("protocol=\"{}\",listen=\"{}\",route=\"{}\",target=\"{}\"", key.protocol, key.listen, esc(route.unwrap_or("")), esc(&target));
			conns.push(format!("rproxy_target_connections{{{labels}}} {}", t.connections));
			if t.max_connections.is_some() {
				full.push(format!("rproxy_target_full{{{labels}}} {}", u8::from(t.full)));
			}
		};
		if pool.reported {
			all_down.push(format!("rproxy_rule_all_targets_down{{protocol=\"{}\",listen=\"{}\"}} {}", key.protocol, key.listen, u8::from(pool.all_down())));
		}
		if pool.shown() {
			for t in pool.status() {
				one(None, t, pool.reported);
			}
		}
		// the targets of `tls.routes[]` shown in `stats.tls_routes` (#341), with the route's names
		for route in r.rt.routes.read().unwrap().iter().filter(|t| t.pool.members.len() > 1 || t.pool.capped()) {
			let names = route.patterns.join(",");
			for t in route.pool.status() {
				one(Some(&names), t, false);
			}
		}
	}
	let _ = writeln!(out, "# HELP rproxy_target_up Targets of rules with several targets or a health check: 1 up, 0 down.");
	let _ = writeln!(out, "# TYPE rproxy_target_up gauge");
	for line in up {
		let _ = writeln!(out, "{line}");
	}
	let _ = writeln!(out, "# HELP rproxy_rule_all_targets_down Rules with several targets or a health check: 1 when every target is down.");
	let _ = writeln!(out, "# TYPE rproxy_rule_all_targets_down gauge");
	for line in all_down {
		let _ = writeln!(out, "{line}");
	}
	let _ = writeln!(out, "# HELP rproxy_target_connections Open TCP connections or UDP sessions per target (route: the tls.routes entry's names, for its targets).");
	let _ = writeln!(out, "# TYPE rproxy_target_connections gauge");
	for line in conns {
		let _ = writeln!(out, "{line}");
	}
	let _ = writeln!(out, "# HELP rproxy_target_full Targets with max_connections: 1 while at it (skipped for new connections).");
	let _ = writeln!(out, "# TYPE rproxy_target_full gauge");
	for line in full {
		let _ = writeln!(out, "{line}");
	}
}

/// Requests of `http` rules: a counter by route and status class, and a duration
/// histogram by route. Routes are named in the settings, so the labels stay few.
fn http_metrics(out: &mut String, rules: &HashMap<Key, Entry>) {
	use crate::l7::access::{BUCKETS, CLASSES};
	let mut requests = vec![];
	let mut durations = vec![];
	let mut limited = vec![];
	let mut blocked = vec![];
	let mut mirror_dropped = vec![];
	let mut cache = vec![];
	let mut cache_usage = vec![];
	let mut up = vec![];
	let mut service_down = vec![];
	let mut keys: Vec<&Key> = rules.keys().collect();
	keys.sort_by_key(|k| (k.protocol.to_string(), k.listen));
	for key in keys {
		let Some(Entry::Running(r)) = rules.get(key) else { continue };
		if r.spec.http.is_none() {
			continue;
		}
		for (route, c) in r.rt.http_stats.snapshot() {
			let route = crate::core::prom::label(&route);
			let labels = format!("protocol=\"{}\",listen=\"{}\",route=\"{route}\"", key.protocol, key.listen);
			for (class, n) in CLASSES.iter().zip(c.by_class) {
				if n > 0 {
					requests.push(format!("rproxy_http_requests_total{{{labels},code=\"{class}\"}} {n}"));
				}
			}
			for (bound, n) in BUCKETS.iter().zip(c.buckets) {
				durations.push(format!("rproxy_http_request_duration_seconds_bucket{{{labels},le=\"{bound}\"}} {n}"));
			}
			let total = c.requests();
			durations.push(format!("rproxy_http_request_duration_seconds_bucket{{{labels},le=\"+Inf\"}} {total}"));
			durations.push(format!("rproxy_http_request_duration_seconds_sum{{{labels}}} {}", c.duration_sum));
			durations.push(format!("rproxy_http_request_duration_seconds_count{{{labels}}} {total}"));
		}
		let esc = crate::core::prom::label;
		for ((route, middleware), n) in r.rt.http_stats.limited_snapshot() {
			limited.push(format!(
				"rproxy_http_limited_total{{protocol=\"{}\",listen=\"{}\",route=\"{}\",middleware=\"{}\"}} {n}",
				key.protocol,
				key.listen,
				esc(&route),
				esc(&middleware)
			));
		}
		for ((route, middleware), n) in r.rt.http_stats.blocked_snapshot() {
			blocked.push(format!(
				"rproxy_http_blocked_total{{protocol=\"{}\",listen=\"{}\",route=\"{}\",middleware=\"{}\"}} {n}",
				key.protocol,
				key.listen,
				esc(&route),
				esc(&middleware)
			));
		}
		for ((route, middleware), n) in r.rt.http_stats.mirror_dropped_snapshot() {
			mirror_dropped.push(format!(
				"rproxy_http_mirror_dropped_total{{protocol=\"{}\",listen=\"{}\",route=\"{}\",middleware=\"{}\"}} {n}",
				key.protocol,
				key.listen,
				esc(&route),
				esc(&middleware)
			));
		}
		for ((route, middleware), n) in r.rt.http_stats.cache_snapshot() {
			for (outcome, n) in crate::l7::middleware::cache::Outcome::ALL.iter().zip(n) {
				cache.push(format!(
					"rproxy_http_cache_total{{protocol=\"{}\",listen=\"{}\",route=\"{}\",middleware=\"{}\",result=\"{}\"}} {n}",
					key.protocol,
					key.listen,
					esc(&route),
					esc(&middleware),
					outcome.as_str().to_ascii_lowercase()
				));
			}
		}
		if let Some(router) = r.rt.http_router() {
			for (middleware, entries, bytes) in router.cache_usage() {
				let labels = format!("protocol=\"{}\",listen=\"{}\",middleware=\"{}\"", key.protocol, key.listen, esc(&middleware));
				cache_usage.push(format!("rproxy_http_cache_entries{{{labels}}} {entries}"));
				cache_usage.push(format!("rproxy_http_cache_bytes{{{labels}}} {bytes}"));
			}
			for (service, servers) in router.health() {
				service_down.push(format!(
					"rproxy_http_service_down{{protocol=\"{}\",listen=\"{}\",service=\"{}\"}} {}",
					key.protocol,
					key.listen,
					esc(&service),
					u8::from(!servers.iter().any(|s| s.up))
				));
				for s in servers {
					up.push(format!(
						"rproxy_http_server_up{{protocol=\"{}\",listen=\"{}\",service=\"{}\",server=\"{}\"}} {}",
						key.protocol,
						key.listen,
						esc(&service),
						esc(&s.url),
						u8::from(s.up)
					));
				}
			}
		}
	}
	let _ = writeln!(out, "# HELP rproxy_http_server_up Servers of http services with health_check: 1 up, 0 down.");
	let _ = writeln!(out, "# TYPE rproxy_http_server_up gauge");
	for line in up {
		let _ = writeln!(out, "{line}");
	}
	let _ = writeln!(out, "# HELP rproxy_http_service_down Services of http rules with health_check: 1 when no server is up.");
	let _ = writeln!(out, "# TYPE rproxy_http_service_down gauge");
	for line in service_down {
		let _ = writeln!(out, "{line}");
	}
	let _ = writeln!(out, "# HELP rproxy_http_requests_total HTTP requests of http rules by route and status class.");
	let _ = writeln!(out, "# TYPE rproxy_http_requests_total counter");
	for line in requests {
		let _ = writeln!(out, "{line}");
	}
	let _ = writeln!(out, "# HELP rproxy_http_limited_total HTTP requests of http rules refused by rate_limit / in_flight.");
	let _ = writeln!(out, "# TYPE rproxy_http_limited_total counter");
	for line in limited {
		let _ = writeln!(out, "{line}");
	}
	let _ = writeln!(out, "# HELP rproxy_http_blocked_total HTTP requests of http rules refused by crowdsec.");
	let _ = writeln!(out, "# TYPE rproxy_http_blocked_total counter");
	for line in blocked {
		let _ = writeln!(out, "{line}");
	}
	let _ = writeln!(out, "# HELP rproxy_http_mirror_dropped_total Copies of mirror middlewares of http rules not sent, with as many being sent already.");
	let _ = writeln!(out, "# TYPE rproxy_http_mirror_dropped_total counter");
	for line in mirror_dropped {
		let _ = writeln!(out, "{line}");
	}
	let _ = writeln!(out, "# HELP rproxy_http_cache_total HTTP requests at cache middlewares of http rules by result: hit, miss, stale, bypass.");
	let _ = writeln!(out, "# TYPE rproxy_http_cache_total counter");
	for line in cache {
		let _ = writeln!(out, "{line}");
	}
	let _ = writeln!(out, "# HELP rproxy_http_cache_entries Answers kept by cache middlewares of http rules.");
	let _ = writeln!(out, "# TYPE rproxy_http_cache_entries gauge");
	for line in cache_usage.iter().filter(|l| l.starts_with("rproxy_http_cache_entries")) {
		let _ = writeln!(out, "{line}");
	}
	let _ = writeln!(out, "# HELP rproxy_http_cache_bytes Bytes of the answers kept by cache middlewares of http rules.");
	let _ = writeln!(out, "# TYPE rproxy_http_cache_bytes gauge");
	for line in cache_usage.iter().filter(|l| l.starts_with("rproxy_http_cache_bytes")) {
		let _ = writeln!(out, "{line}");
	}
	// all caches together (#349), after the ones above dropped what is past its time
	let (limit, used) = crate::l7::middleware::cache::memory();
	let _ = writeln!(out, "# HELP rproxy_http_cache_memory_bytes Bytes all cache middlewares of the process keep together (answers and passes).");
	let _ = writeln!(out, "# TYPE rproxy_http_cache_memory_bytes gauge");
	let _ = writeln!(out, "rproxy_http_cache_memory_bytes {used}");
	let _ = writeln!(out, "# HELP rproxy_http_cache_memory_limit_bytes RPROXY_CACHE_MAX_MEMORY in force: bytes all cache middlewares may keep together (0: no limit).");
	let _ = writeln!(out, "# TYPE rproxy_http_cache_memory_limit_bytes gauge");
	let _ = writeln!(out, "rproxy_http_cache_memory_limit_bytes {limit}");
	// the process's descriptors for connections and sessions (#354, TCP and http #373)
	let _ = writeln!(out, "# HELP rproxy_session_budget_in_use Descriptors held now of rproxy_session_budget_limit: 2 per TCP connection (1 for an http one), 1 per connection of an http rule to a server, 1 per UDP session, 2 per splice pipe.");
	let _ = writeln!(out, "# TYPE rproxy_session_budget_in_use gauge");
	let _ = writeln!(out, "rproxy_session_budget_in_use {}", crate::core::budget::in_use());
	let _ = writeln!(out, "# HELP rproxy_session_budget_limit Descriptors TCP and http connections, their connections to servers and UDP sessions may hold together: RLIMIT_NOFILE less a reserve of 1024 and RPROXY_MAX_LISTENERS (0: no limit). Past it, new ones are refused (rproxy_rule_limited_total reason fd_budget).");
	let _ = writeln!(out, "# TYPE rproxy_session_budget_limit gauge");
	// 0: no limit (an unlimited RLIMIT_NOFILE)
	let budget = match crate::core::budget::limit() {
		u64::MAX => 0,
		n => n,
	};
	let _ = writeln!(out, "rproxy_session_budget_limit {budget}");
	// the DPDK path's NAT ports refused by client prefix (#366)
	#[cfg(feature = "dpdk")]
	if let Some(n) = crate::l4::dpdk::nat_prefix_full() {
		let _ = writeln!(out, "# HELP rproxy_dpdk_nat_prefix_full_total New UDP sessions the DPDK path refused because their client's /24 held its share of the NAT ports of an address.");
		let _ = writeln!(out, "# TYPE rproxy_dpdk_nat_prefix_full_total counter");
		let _ = writeln!(out, "rproxy_dpdk_nat_prefix_full_total {n}");
	}
	let _ = writeln!(out, "# HELP rproxy_http_compress_skipped_total Responses compress middlewares sent as they were because as many were being compressed (#356).");
	let _ = writeln!(out, "# TYPE rproxy_http_compress_skipped_total counter");
	let _ = writeln!(out, "rproxy_http_compress_skipped_total {}", crate::l7::compress::skipped());
	let _ = writeln!(out, "# HELP rproxy_http_request_duration_seconds Time until the response of http rules ended, by route.");
	let _ = writeln!(out, "# TYPE rproxy_http_request_duration_seconds histogram");
	for line in durations {
		let _ = writeln!(out, "{line}");
	}
}

/// Watches a listener task and marks the rule failed if it dies on its own.
async fn supervise(registry: Weak<Registry>, key: Key, generation: u64, rt: Arc<Runtime>, serve: JoinHandle<()>) {
	let outcome = serve.await;
	if rt.stop.is_cancelled() && outcome.is_ok() {
		return;
	}
	let error = match outcome {
		Ok(()) => "listener stopped unexpectedly".to_string(),
		Err(e) => format!("listener task failed: {}", panic_message(e)),
	};
	rt.kill.cancel();
	error!(event = "rule.failed", rule = %key, error = %error);

	let Some(registry) = registry.upgrade() else { return };
	let mut rules = registry.rules.lock().await;
	if let Some(Entry::Running(r)) = rules.get_mut(&key) {
		if r.generation == generation {
			r.stop_resolver();
			r.stop_route_resolvers();
			let spec = r.spec.clone();
			rules.insert(key, Entry::Failed(Failed { generation, spec, error, code: "failed", reason: None, retry: None }));
		}
	}
}

/// In the error of a rule that cannot run without `global.crowdsec` (or its
/// `appsec_url`, `ApiError::needs_crowdsec`): such rules are started again once
/// it is in force (#342, #347).
pub const NEEDS_CROWDSEC: &str = "needs global.crowdsec";

/// What the rules in the table use of `global.crowdsec` (#342) and `global.geoip` (#345).
fn rules_use(rules: &HashMap<Key, Entry>) -> crate::config::global::RulesUse {
	let mut out = crate::config::global::RulesUse::default();
	for e in rules.values() {
		let spec = e.spec();
		out.crowdsec.any |= spec.crowdsec;
		for m in spec.http.iter().flat_map(|h| h.middlewares.values()) {
			if let crate::l7::MiddlewareSpec::Crowdsec { appsec, .. } = m {
				out.crowdsec.any = true;
				out.crowdsec.appsec |= *appsec;
			}
		}
		// the settings file's rules are checked against its own global.geoip and
		// global.acme, which win
		if spec.origin != Origin::Static {
			out.geoip.add(crate::config::global::GeoipUse::of(spec));
			for c in &spec.tls.certificates {
				if let Some(resolver) = &c.acme {
					out.acme.insert((resolver.clone(), c.domains.clone()));
				}
			}
		}
		out.sockets += crate::core::quota::sockets(spec);
		if spec.key.protocol == Protocol::Tcp {
			let start = spec.key.listen.port();
			let end = start.saturating_add(spec.port_count.max(1) - 1);
			let key = spec.key.to_string();
			out.tcp.push(crate::config::global::Listening { key, ips: spec.listen_ips(), v6only: spec.v6only(), ports: (start, end) });
		}
	}
	out
}

async fn retry_start(registry: Weak<Registry>, spec: RuleSpec, generation: u64) {
	loop {
		let Some(interval) = registry.upgrade().map(|r| r.cfg.dns_interval) else { return };
		tokio::time::sleep(interval).await;
		let Some(registry) = registry.upgrade() else { return };
		let prepared = match registry.prepare(&spec).await {
			Ok(p) => p,
			Err(e) if e.code == "resolve_failed" => continue,
			Err(e) => {
				error!(event = "rule.failed", rule = %spec.key, error = %e.message, phase = "retry");
				if let Some(Entry::Failed(f)) = registry.rules.lock().await.get_mut(&spec.key) {
					f.error = e.message;
					f.code = e.code;
					f.reason = e.reason;
					f.retry = None;
				}
				return;
			}
		};

		let mut rules = registry.rules.lock().await;
		let current = matches!(rules.get(&spec.key), Some(Entry::Failed(f)) if f.generation == generation);
		if !current {
			return;
		}
		match registry.start(spec.clone(), prepared) {
			Ok(running) => {
				info!(event = "rule.create", rule = %spec.key, phase = "retry");
				rules.insert(spec.key, Entry::Running(running));
			}
			Err(e) => {
				error!(event = "rule.failed", rule = %spec.key, error = %e.message, phase = "retry");
				if let Some(Entry::Failed(f)) = rules.get_mut(&spec.key) {
					f.error = e.message;
					f.code = e.code;
					f.reason = e.reason;
					f.retry = None;
				}
			}
		}
		return;
	}
}

/// What the API adds on static rules' listeners (#397, `core::overlay`).
impl Registry {
	fn overlay_spec(&self, key: &Key) -> Option<crate::core::overlay::OverlaySpec> {
		self.overlays.lock().unwrap_or_else(|e| e.into_inner()).get(key).map(|o| o.spec.clone())
	}

	fn set_overlay_status(&self, key: &Key, status: crate::core::overlay::Status) {
		if let Some(o) = self.overlays.lock().unwrap_or_else(|e| e.into_inner()).get_mut(key) {
			o.status = status;
		}
	}

	/// Every overlay (a live upgrade, storing).
	pub fn overlays(&self) -> Vec<(Key, crate::core::overlay::Overlay)> {
		self.overlays.lock().unwrap_or_else(|e| e.into_inner()).iter().map(|(k, o)| (*k, o.clone())).collect()
	}

	pub fn overlay(&self, key: &Key) -> Option<crate::core::overlay::Overlay> {
		self.overlays.lock().unwrap_or_else(|e| e.into_inner()).get(key).cloned()
	}

	/// The overlay's summary for a static rule's view.
	fn overlay_summary(&self, key: &Key) -> Option<crate::core::overlay::OverlaySummary> {
		self.overlays.lock().unwrap_or_else(|e| e.into_inner()).get(key).map(|o| o.summary())
	}

	/// The file's rule of `key`, or why there is none to overlay.
	async fn static_rule(&self, key: &Key) -> Result<RuleSpec, ApiError> {
		let rules = self.rules.lock().await;
		match rules.get(key).map(|e| e.spec()) {
			Some(s) if s.origin == Origin::Static => Ok(s.clone()),
			Some(s) if s.ruleset.is_some() => Err(ApiError::not_static(format!(
				"{key} belongs to rule set {}; change it with PUT /rulesets (overlays are for rules of the settings file)",
				s.ruleset.as_deref().unwrap_or_default()
			))),
			Some(_) => Err(ApiError::not_static(format!("{key} is not from the settings file; change it with PATCH (overlays are for static rules)"))),
			None if self.invalid_of(key).is_some() => {
				Err(ApiError::not_static(format!("{key} is a restored rule, not one of the settings file")))
			}
			None => Err(ApiError::not_found(format!("{key}: no static rule has this key"))),
		}
	}

	/// `GET /rules/{key}/overlay`.
	pub async fn overlay_view(&self, key: &Key) -> Result<crate::core::overlay::OverlayView, ApiError> {
		let o = self.overlay(key).ok_or_else(|| ApiError::not_found(format!("{key} has no overlay")))?;
		let exists = self.rules.lock().await.get(key).is_some_and(|e| e.spec().origin == Origin::Static);
		let persisted = self.persist().filter(|s| s.enabled() && o.stored).map(|s| s.overlay_persisted(key));
		Ok(o.view(key.to_string(), exists, persisted))
	}

	/// An overlay is changed or removed by the token that made it (`created_by`), a token of its
	/// group (v0.5.5) or an `admin` one (#401): `may_change` says, told `created_by`. Anyone with
	/// the ports may make one where there is none. Looked at in turn with the other overlay
	/// changes (`static_turn`).
	fn check_overlay_owner(&self, key: &Key, may_change: MayChange<'_>) -> Result<(), ApiError> {
		match self.overlay(key) {
			Some(o) if !may_change(&o.created_by) => Err(ApiError::not_owner(format!(
				"{key}: the overlay belongs to another token (outside this token's group); only it, its group or an admin token may change it"
			))),
			_ => Ok(()),
		}
	}

	/// The preconditions of an overlay change, under `static_turn`: `If-Match` (`*` or one of
	/// the ETags: the overlay is there as read) and `If-None-Match` (#399, `*` or one of the
	/// ETags: the overlay is not there, or not as named; `*` makes a `PUT` create only).
	fn check_if_match(
		&self,
		key: &Key,
		if_match: Option<&str>,
		if_none_match: Option<&str>,
	) -> Result<Option<crate::core::overlay::Overlay>, ApiError> {
		let current = self.overlay(key);
		let names = |header: &str, o: &crate::core::overlay::Overlay| {
			let header = header.trim();
			header == "*" || header.split(',').any(|t| t.trim() == o.spec.etag())
		};
		if if_match.is_some_and(|want| !current.as_ref().is_some_and(|o| names(want, o))) {
			return Err(ApiError::precondition_failed(format!("{key}: the overlay changed (If-Match does not match its ETag)")));
		}
		if let Some(want) = if_none_match.filter(|want| current.as_ref().is_some_and(|o| names(want, o))) {
			return Err(ApiError::precondition_failed(format!("{key}: the overlay exists (If-None-Match {})", want.trim())));
		}
		Ok(current)
	}

	/// The `http` of the static rule of `key` (#397: what an overlay may name), if any.
	pub async fn static_http(&self, key: &Key) -> Option<crate::l7::HttpSpec> {
		self.static_rule(key).await.ok().and_then(|s| s.http)
	}

	/// `PUT /rules/{key}/overlay` (`persist`: by a `persist: true` token; `ports`: whether the
	/// token may use the rule's ports, first and last, looked at in turn with reloads): checks it
	/// against the file's rule (a name the file has is `409 overlay_conflict`, a merge that does
	/// not validate or build is the error) and puts it in force in place, taking over the
	/// router's state that did not change. `if_match` / `if_none_match`: the preconditions,
	/// checked under `static_turn` (`412 precondition_failed`). `dry_run`: only the checks and
	/// the plan.
	#[allow(clippy::too_many_arguments)]
	pub async fn put_overlay(
		self: &Arc<Self>,
		key: &Key,
		spec: crate::core::overlay::OverlaySpec,
		by: &str,
		may_change: MayChange<'_>,
		persist: Storing,
		ports: &(dyn Fn(u16, u16) -> Result<(), ApiError> + Sync),
		if_match: Option<&str>,
		if_none_match: Option<&str>,
		dry_run: bool,
	) -> Result<crate::core::overlay::Change, ApiError> {
		use crate::core::overlay::{Change, Overlay, Status};
		spec.check()?;
		let _turn = self.static_turn.lock().await;
		let file = self.static_rule(key).await?;
		ports(key.listen.port(), key.listen.port().saturating_add(file.port_count.saturating_sub(1)))?;
		// the preconditions first: a create (If-None-Match: *) that lost the race is 412 (#399)
		let current = self.check_if_match(key, if_match, if_none_match)?;
		self.check_overlay_owner(key, may_change)?;
		let mut merged = crate::core::overlay::merge(&file, &spec, &self.caps().features).map_err(|(_, e)| e)?;
		// the files it names and the compiled router, without starting anything
		let (tls, _) = crate::net::files::blocking(|| self.build_parts(&merged.spec))?;
		merged.certificates(&tls.names);
		if merged.left_out().next().is_some() {
			let names: Vec<String> = merged.left_out().map(|s| format!("{} {:?} ({})", s.kind, s.name, s.reason)).collect();
			return Err(ApiError::overlay_conflict(format!("{key}: the settings file has these names: {}", names.join(", "))));
		}
		let change = Change::of(key, current.as_ref().map(|o| &o.spec), Some(&spec));
		if dry_run {
			return Ok(change);
		}
		let (http_changed, tls_changed) = (spec.http_differs(current.as_ref().map(|o| &o.spec)), spec.tls_differs(current.as_ref().map(|o| &o.spec)));
		// in force first (the overlay given, not held yet), then held: a failure leaves the
		// previous one held and in force
		self.apply_as(key, file, tls_changed, http_changed, Overlaying::Put(&spec), None).await?;
		let now = tlsconf::unix_now().max(0) as u64;
		let overlay = Overlay {
			created_by: current.as_ref().map_or_else(|| by.to_string(), |o| o.created_by.clone()),
			created_at: current.as_ref().map_or(now, |o| o.created_at),
			updated_by: by.to_string(),
			updated_at: now,
			// a PUT refuses names the file has: nothing is left out (a passthrough wildcard over
			// names the file serves is kept, with the note)
			status: Status::Applied { shadowed: merged.shadowed },
			// as `api` rules: a `persist: true` token's is stored, and a stored one stays stored; a
			// token of the owner's group keeps it as it is (v0.5.5: neither widened nor narrowed)
			stored: match (persist, &current) {
				(Storing::Token(_), Some(o)) if o.created_by != by => o.stored,
				(Storing::Token(p) | Storing::Admin(p), _) => p || current.as_ref().is_some_and(|o| o.stored),
			},
			spec,
		};
		self.overlays.lock().unwrap_or_else(|e| e.into_inner()).insert(*key, overlay);
		info!(event = "rule.overlay", rule = %key, action = "put", token = by);
		Ok(change)
	}

	/// `DELETE /rules/{key}/overlay`: the rule runs with the file's part alone again (also
	/// for an overlay whose static rule is gone: `ports` then has the key's port alone).
	pub async fn delete_overlay(
		self: &Arc<Self>,
		key: &Key,
		by: &str,
		may_change: MayChange<'_>,
		ports: &(dyn Fn(u16, u16) -> Result<(), ApiError> + Sync),
		if_match: Option<&str>,
		dry_run: bool,
	) -> Result<crate::core::overlay::Change, ApiError> {
		use crate::core::overlay::Change;
		let _turn = self.static_turn.lock().await;
		let file = self.static_rule(key).await.ok();
		let last = key.listen.port().saturating_add(file.as_ref().map_or(0, |f| f.port_count.saturating_sub(1)));
		ports(key.listen.port(), last)?;
		// the preconditions first, as for a PUT
		let current = self.check_if_match(key, if_match, None)?.ok_or_else(|| ApiError::not_found(format!("{key} has no overlay")))?;
		self.check_overlay_owner(key, may_change)?;
		let change = Change::of(key, Some(&current.spec), None);
		if dry_run {
			return Ok(change);
		}
		self.overlays.lock().unwrap_or_else(|e| e.into_inner()).remove(key);
		if let Some(file) = file {
			let (http_changed, tls_changed) = (current.spec.http_differs(None), current.spec.tls_differs(None));
			if let Err(e) = self.apply_as(key, file, tls_changed, http_changed, Overlaying::Change, None).await {
				self.overlays.lock().unwrap_or_else(|e| e.into_inner()).insert(*key, current);
				return Err(e);
			}
		}
		info!(event = "rule.overlay", rule = %key, action = "delete", token = by);
		Ok(change)
	}

	/// Overlays from the database or a live upgrade (#397): put in force on their static
	/// rules as they are now. One that cannot apply is kept `not_applied`, never refused.
	pub async fn restore_overlays(self: &Arc<Self>, overlays: Vec<(Key, crate::core::overlay::Overlay)>, phase: &'static str) -> usize {
		let _turn = self.static_turn.lock().await;
		let count = overlays.len();
		for (key, overlay) in overlays {
			let (http_changed, tls_changed) = (overlay.spec.http_differs(None), overlay.spec.tls_differs(None));
			self.overlays.lock().unwrap_or_else(|e| e.into_inner()).insert(key, overlay);
			match self.static_rule(&key).await {
				Ok(file) => {
					if let Err(e) = self.apply(&key, file, tls_changed, http_changed).await {
						warn!(event = "rule.overlay", rule = %key, phase, error = %e.message, "could not put the overlay in force");
					}
				}
				Err(_) => warn!(event = "rule.overlay", rule = %key, phase, reason = "no_static_rule",
					"no static rule has the overlay's key; kept until one does"),
			}
		}
		count
	}

	/// The overlays' files (#319, #323): the token that made each owns them.
	fn overlay_refs(&self) -> Vec<(Key, Option<String>, crate::net::protected::Owner, Vec<crate::net::protected::FileRef>)> {
		self.overlays()
			.into_iter()
			.map(|(k, o)| (k, None, crate::net::protected::Owner::Token(o.created_by.clone()), o.spec.file_refs()))
			.filter(|(_, _, _, refs)| !refs.is_empty())
			.collect()
	}

	/// The files of `key`'s overlay (a `PUT` keeps them).
	pub fn overlay_files(&self, key: &Key) -> Vec<crate::net::protected::FileRef> {
		self.overlay(key).map(|o| o.spec.file_refs()).unwrap_or_default()
	}

	/// `rproxy_rule_overlay`.
	fn overlay_metrics(&self, out: &mut String, rules: &HashMap<Key, Entry>) {
		let mut samples: Vec<String> = self
			.overlays()
			.iter()
			.map(|(k, o)| {
				let (state, _) = o.state(rules.get(k).is_some_and(|e| e.spec().origin == Origin::Static));
				format!("{{protocol=\"{}\",listen=\"{}\",state=\"{state}\"}} 1", k.protocol, k.listen)
			})
			.collect();
		if samples.is_empty() {
			return;
		}
		samples.sort();
		let _ = writeln!(out, "# HELP rproxy_rule_overlay Overlays added through the API on static rules (#397), by whether they apply.");
		let _ = writeln!(out, "# TYPE rproxy_rule_overlay gauge");
		for s in samples {
			let _ = writeln!(out, "rproxy_rule_overlay{s}");
		}
	}
}

#[cfg(test)]
mod tests {
	use super::*;
	use crate::core::rule::RuleRequest;

	/// v0.5.5: with `If-Match`, the rule under the lock must still be the one the PATCH was made
	/// from (`base`): after A → B → A, a PATCH made from B is 412 although the etag is A's again.
	#[test]
	fn if_match_needs_the_rule_the_change_was_made_from() {
		let key = Key { protocol: Protocol::Tcp, listen: "127.0.0.1:1".parse().unwrap() };
		let owner = crate::net::protected::Owner::Restored;
		let check = |base: Option<&'static str>| ChangeCheck { if_match: Some("\"r-a\""), base, ..ChangeCheck::default() };
		assert!(check(Some("r-a")).run(&key, &owner, || "r-a".into()).is_ok());
		assert_eq!(check(Some("r-b")).run(&key, &owner, || "r-a".into()).unwrap_err().code, "precondition_failed");
		assert_eq!(check(Some("r-a")).run(&key, &owner, || "r-b".into()).unwrap_err().code, "precondition_failed");
		// without If-Match nothing is compared (as before v0.5.5)
		let plain = ChangeCheck { base: Some("r-b"), ..ChangeCheck::default() };
		assert!(plain.run(&key, &owner, || "r-a".into()).is_ok());
	}

	/// One socket per UDP port unless asked for more (#194); a range is capped.
	#[test]
	fn udp_shards_default_to_one() {
		if std::env::var_os("RPROXY_UDP_SHARDS").is_none() {
			assert_eq!(udp_shards(1), 1);
		}
		force_udp_shards(8);
		assert_eq!((udp_shards(1), udp_shards(16), udp_shards(10_000)), (8, 4, 1));
		force_udp_shards(0);
	}

	fn registry() -> Arc<Registry> {
		Registry::new(Config {
			dns_interval: Duration::from_secs(30),
			lookup: resolve::system_lookup(),
			transparent: false,
			transparent_ipv6: false,
			max_range_ports: crate::core::rule::DEFAULT_MAX_RANGE_PORTS,
			reserved: vec![],
			http: Default::default(),
		})
	}

	fn tcp_rule(port: u16) -> RuleRequest {
		serde_json::from_value(serde_json::json!({
			"protocol": "tcp", "listen_addr": "127.0.0.1", "listen_port": port,
			"remote_addr": "127.0.0.1", "remote_port": 9,
		}))
		.unwrap()
	}

	fn free_port() -> u16 {
		std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
	}

	#[tokio::test]
	async fn a_panicking_listener_marks_only_its_rule_failed() {
		let reg = registry();
		let (a, b) = (free_port(), free_port());
		reg.create(tcp_rule(a)).await.unwrap();
		reg.create(tcp_rule(b)).await.unwrap();
		let key_a = Key { protocol: Protocol::Tcp, listen: format!("127.0.0.1:{a}").parse().unwrap() };

		let (generation, rt) = match reg.rules.lock().await.get(&key_a) {
			Some(Entry::Running(r)) => (r.generation, r.rt.clone()),
			_ => panic!("rule a should be running"),
		};
		let serve = tokio::spawn(async { panic!("boom") });
		supervise(Arc::downgrade(&reg), key_a, generation, rt.clone(), serve).await;

		let view = reg.get(&key_a).await.unwrap();
		assert_eq!(view.state, State::Failed);
		assert!(view.error.unwrap().contains("boom"));
		assert!(rt.kill.is_cancelled(), "connections of the failed rule are closed");

		let key_b = Key { protocol: Protocol::Tcp, listen: format!("127.0.0.1:{b}").parse().unwrap() };
		assert_eq!(reg.get(&key_b).await.unwrap().state, State::Running, "the other rule keeps running");
		reg.shutdown().await;
	}

	#[tokio::test]
	async fn a_stale_supervisor_does_not_touch_a_recreated_rule() {
		let reg = registry();
		let port = free_port();
		reg.create(tcp_rule(port)).await.unwrap();
		let key = Key { protocol: Protocol::Tcp, listen: format!("127.0.0.1:{port}").parse().unwrap() };
		let rt = match reg.rules.lock().await.get(&key) {
			Some(Entry::Running(r)) => r.rt.clone(),
			_ => unreachable!(),
		};

		// a supervisor from an older generation reports a failure
		supervise(Arc::downgrade(&reg), key, 0, rt, tokio::spawn(async { panic!("old") })).await;
		assert_eq!(reg.get(&key).await.unwrap().state, State::Running);
		reg.shutdown().await;
	}
}
