//! A live upgrade (#174, docs/DESIGN-v0.4.md 10.1): the running process starts
//! the binary on disk as its child and hands its listening sockets over.
//!
//! 1. The old process listens on the handoff socket (`--handoff-socket`, 0600)
//!    and starts the new binary with the same arguments and
//!    `RPROXY_HANDOFF_FROM=<socket>`. Only that child (by its pid) may connect.
//! 2. The child says its version (`H`). Another major.minor is refused (`R`):
//!    the shape of what is handed over may change between minors.
//! 3. The old process sends every listening socket it has (`F`, SCM_RIGHTS, in
//!    batches): the rules' TCP and UDP sockets, HTTP/3's UDP sockets, the
//!    control API on TCP and the Unix socket, `http01_listen`. Then its state
//!    (`S`… `E`): the rules made through the API and every rule's counters.
//! 4. The child starts as usual, but takes the inherited socket wherever it
//!    would open one (`inherit`), restores the API's rules from the state
//!    instead of the database, adds the counters, and says it is ready (`Y`).
//! 5. The old process tells systemd / `rproxy-api launch` the new main pid,
//!    stops accepting, lets its connections finish (`--handoff-drain`), closes
//!    the rest, sends its final counters (`C`… `Z`, so nothing counted while it
//!    drained is lost) and exits.
//!
//! If the child does not get ready within `--handoff-timeout` (or exits), the
//! old process stops it and goes on as before (`handoff.failed`).

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use tokio::sync::Notify;
use tracing::{error, info, warn};

use super::fdpass::{Channel, Listener, MAX_FDS};
use crate::core::proxy::Runtime;
use crate::core::registry::Registry;
use crate::core::rule::{Key, Origin, RuleRequest};

/// Set in the new process's environment: the old process's handoff socket.
pub const ENV_FROM: &str = "RPROXY_HANDOFF_FROM";

const HELLO: u8 = b'H';
const REFUSE: u8 = b'R';
const FDS: u8 = b'F';
const STATE: u8 = b'S';
const STATE_END: u8 = b'E';
const READY: u8 = b'Y';
const FAILED: u8 = b'X';
const FINAL: u8 = b'C';
const FINAL_END: u8 = b'Z';

/// A rule's counters, by its key: `of` reads them from the runtime, `since`
/// takes what the old process counted during its drain, `add_to` adds them in
/// the new process. `counters_since` is a start time: it is kept, not added.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Counters {
	pub protocol: String,
	pub listen_addr: String,
	pub listen_port: u16,
	pub total: u64,
	pub rx_bytes: u64,
	pub tx_bytes: u64,
	pub tls_failures: u64,
	pub denied: u64,
	pub dropped: u64,
	/// Refused by `limits` (#165), by reason (`Stats::limited`).
	#[serde(default)]
	pub limited: [u64; 4],
	/// Refused because every target was full (#341, `limits::Reason::TargetFull`): apart
	/// from `limited`, whose length an older process reads as it is.
	#[serde(default)]
	pub target_full: u64,
	/// Refused because the descriptor budget was full (#373, `limits::Reason::FdBudget`),
	/// apart from `limited` as `target_full`.
	#[serde(default)]
	pub fd_budget: u64,
	/// UDP datagrams dropped over `bandwidth` (#166).
	#[serde(default)]
	pub bandwidth_dropped: u64,
	/// `stats.counters_since` (#166): when the counters started, in Unix
	/// seconds. Set from the snapshot, not added.
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub counters_since: Option<u64>,
	/// `stats.http`: requests by route (`http` rules).
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub http: Option<crate::l7::access::HttpCounters>,
}

impl Counters {
	fn of(key: &Key, rt: &Runtime, counters_since: Option<u64>) -> Counters {
		let s = &rt.stats;
		Counters {
			protocol: key.protocol.to_string(),
			listen_addr: key.listen.ip().to_string(),
			listen_port: key.listen.port(),
			total: s.total.load(Ordering::Relaxed),
			rx_bytes: s.rx_bytes.load(Ordering::Relaxed),
			tx_bytes: s.tx_bytes.load(Ordering::Relaxed),
			tls_failures: s.tls_failures.load(Ordering::Relaxed),
			denied: s.denied.load(Ordering::Relaxed),
			dropped: s.dropped.load(Ordering::Relaxed),
			limited: std::array::from_fn(|i| s.limited[i].load(Ordering::Relaxed)),
			target_full: s.target_full.load(Ordering::Relaxed),
			fd_budget: s.fd_budget.load(Ordering::Relaxed),
			bandwidth_dropped: s.bandwidth_dropped.load(Ordering::Relaxed),
			counters_since,
			http: Some(rt.http_stats.export()).filter(|h| !h.is_empty()),
		}
	}

	fn key(&self) -> Option<Key> {
		Some(Key {
			protocol: self.protocol.parse().ok()?,
			listen: crate::core::rule::parse_listen(&self.listen_addr, self.listen_port).ok()?,
		})
	}

	/// `self - before`, never below zero.
	fn since(&self, before: &Counters) -> Counters {
		Counters {
			total: self.total.saturating_sub(before.total),
			rx_bytes: self.rx_bytes.saturating_sub(before.rx_bytes),
			tx_bytes: self.tx_bytes.saturating_sub(before.tx_bytes),
			tls_failures: self.tls_failures.saturating_sub(before.tls_failures),
			denied: self.denied.saturating_sub(before.denied),
			dropped: self.dropped.saturating_sub(before.dropped),
			limited: std::array::from_fn(|i| self.limited[i].saturating_sub(before.limited[i])),
			target_full: self.target_full.saturating_sub(before.target_full),
			fd_budget: self.fd_budget.saturating_sub(before.fd_budget),
			bandwidth_dropped: self.bandwidth_dropped.saturating_sub(before.bandwidth_dropped),
			http: match (&self.http, &before.http) {
				(Some(now), Some(then)) => Some(now.since(then)),
				(now, _) => now.clone(),
			},
			..self.clone()
		}
	}

	fn add_to(&self, rt: &Runtime) {
		let s = &rt.stats;
		s.total.fetch_add(self.total, Ordering::Relaxed);
		s.rx_bytes.fetch_add(self.rx_bytes, Ordering::Relaxed);
		s.tx_bytes.fetch_add(self.tx_bytes, Ordering::Relaxed);
		s.tls_failures.fetch_add(self.tls_failures, Ordering::Relaxed);
		s.denied.fetch_add(self.denied, Ordering::Relaxed);
		s.dropped.fetch_add(self.dropped, Ordering::Relaxed);
		for (mine, n) in s.limited.iter().zip(self.limited) {
			mine.fetch_add(n, Ordering::Relaxed);
		}
		s.target_full.fetch_add(self.target_full, Ordering::Relaxed);
		s.fd_budget.fetch_add(self.fd_budget, Ordering::Relaxed);
		s.bandwidth_dropped.fetch_add(self.bandwidth_dropped, Ordering::Relaxed);
		if let Some(h) = &self.http {
			rt.http_stats.add(h);
		}
	}
}

/// What the old process hands over besides the sockets.
#[derive(Debug, Default, Serialize, Deserialize)]
pub struct State {
	/// The old process's version.
	pub version: String,
	/// `rproxy_process_start_time_seconds` of the first process, as text (a
	/// float through JSON can lose its last digit).
	pub process_start_time: String,
	/// Rules that are not from the settings file, as `GET /rules` shows them.
	pub rules: Vec<serde_json::Value>,
	/// Every rule's counters.
	pub counters: Vec<Counters>,
	/// Rule sets (#28) with their rules, applied again as they were.
	#[serde(default)]
	pub rulesets: Vec<SetSnapshot>,
	/// Writes of `api` rules and stored rule sets (#144, #241) that are on their
	/// way or did not go through: the new process writes them again, and its
	/// periodic check does not take the rows over them.
	#[serde(default)]
	pub persist_pending: crate::config::persist::Pending,
	/// Rules restored from the database that did not validate (#327), with their
	/// bodies as stored: restored (and validated) again, not in `rules`.
	#[serde(default)]
	pub invalid_rules: Vec<InvalidSnapshot>,
	/// The tokens that created the rules made through the API (#323).
	#[serde(default)]
	pub owners: Vec<RuleOwner>,
	/// The `global` values set through the API (#342), put in force before the rules.
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub global: Option<crate::config::global::Handoff>,
	/// The storages and secrets of the `global.acme`s the old process had (#389): rules
	/// may not name them here either (`protected::acme_seen`). Empty from an older process.
	#[serde(default, skip_serializing_if = "Vec::is_empty")]
	pub acme_protected: Vec<crate::net::protected::Entry>,
	/// Overlays on static rules added through the API (#397): put on the static rules the
	/// new process read from the settings file. Empty from an older process.
	#[serde(default, skip_serializing_if = "Vec::is_empty")]
	pub overlays: Vec<OverlaySnapshot>,
}

/// An overlay on a static rule (#397), as handed over.
#[derive(Debug, Serialize, Deserialize)]
pub struct OverlaySnapshot {
	pub protocol: crate::core::rule::Protocol,
	pub listen: std::net::SocketAddr,
	pub spec: serde_json::Value,
	pub created_by: String,
	pub created_at: u64,
	pub updated_by: String,
	pub updated_at: u64,
	/// Kept in `rproxy_rule_overlays` (otherwise memory only, a `persist: false` token's).
	#[serde(default)]
	pub stored: bool,
}

/// A rule restored from the database that did not validate (#327), as handed over.
#[derive(Debug, Default, Serialize, Deserialize)]
pub struct InvalidSnapshot {
	/// The body as stored.
	pub rule: serde_json::Value,
	/// `api` or `dynamic`.
	pub origin: String,
	#[serde(default)]
	pub created_by: String,
	#[serde(default)]
	pub created_at: u64,
	#[serde(default)]
	pub persisted: bool,
	/// The row's `updated_by` and `updated_at` (v0.5.5); empty from an older process.
	#[serde(default)]
	pub updated_by: String,
	#[serde(default)]
	pub updated_at: u64,
}

/// The token that created a rule through the API (#323).
#[derive(Debug, Serialize, Deserialize)]
pub struct RuleOwner {
	pub protocol: crate::core::rule::Protocol,
	pub listen: std::net::SocketAddr,
	pub by: String,
	/// When, and who changed it last (v0.5.5, the view of `dynamic` rules); 0 and empty from an
	/// older process (not shown).
	#[serde(default)]
	pub created_at: u64,
	#[serde(default)]
	pub updated_by: String,
	#[serde(default)]
	pub updated_at: u64,
}

/// A rule set (`PUT /rulesets/{name}`, #28) as handed over.
#[derive(Debug, Default, Serialize, Deserialize)]
pub struct SetSnapshot {
	pub name: String,
	pub generation: u64,
	pub updated_by: String,
	/// The token that created the set (security review M3); empty from an older process.
	#[serde(default)]
	pub owner: String,
	pub rules: Vec<serde_json::Value>,
}

/// A rule as `GET /rules` shows it, as a body that creates it again.
fn request_value(v: &crate::core::rule::RuleView) -> Option<serde_json::Value> {
	let mut v = serde_json::to_value(v).ok()?;
	// with `targets`, remote_addr / remote_port only repeat the first one
	if v["targets"].as_array().is_some_and(|t| !t.is_empty()) {
		v["remote_addr"] = "".into();
		v["remote_port"] = 0.into();
	}
	Some(v)
}

#[derive(Serialize, Deserialize)]
struct Hello {
	version: String,
	pid: u32,
}

/// Whether `version` has this build's major.minor.
pub fn same_minor(version: &str) -> bool {
	let mut it = version.trim().trim_start_matches('v').split('.').map(|p| p.parse::<u64>().ok());
	match (it.next().flatten(), it.next().flatten()) {
		(Some(a), Some(b)) => (a, b) == super::own_minor(),
		_ => false,
	}
}

/// The binary on disk: where `/proc/self/exe` pointed (a package upgrade
/// replaced the file, so the link reads `... (deleted)`).
pub fn binary_on_disk() -> std::io::Result<PathBuf> {
	let exe = std::env::current_exe()?;
	let text = exe.to_string_lossy();
	Ok(match text.strip_suffix(" (deleted)") {
		Some(path) => PathBuf::from(path),
		None => exe,
	})
}

/// The settings of a live upgrade.
#[derive(Clone, Debug)]
pub struct Config {
	pub socket: PathBuf,
	pub timeout: Duration,
	pub drain: Duration,
}

/// How handoffs ended (`rproxy_handoffs_total{outcome}`).
#[derive(Default)]
pub struct Outcomes {
	pub done: AtomicU64,
	pub failed: AtomicU64,
	pub refused: AtomicU64,
}

pub static OUTCOMES: Outcomes = Outcomes { done: AtomicU64::new(0), failed: AtomicU64::new(0), refused: AtomicU64::new(0) };

/// A handoff in progress or done (mutating API requests wait: `guard`).
static ACTIVE: AtomicBool = AtomicBool::new(false);
/// The old process is draining after a handoff (`/readyz`: `draining`).
static DRAINING: AtomicBool = AtomicBool::new(false);

/// Until when the old process of the handoff that started this one may still drain (#358):
/// its last counters come to this process (`Adopted::follow`), so no new handoff starts
/// before it has ended — at the latest its drain and `PARENT_MARGIN` after the handoff
/// (it is killed then), whatever `follow` hears.
static PARENT_UNTIL: std::sync::Mutex<Option<std::time::Instant>> = std::sync::Mutex::new(None);

/// What `PARENT_UNTIL` adds to the old process's drain.
pub const PARENT_MARGIN: Duration = Duration::from_secs(60);

/// Whether the old process of the last handoff is still draining.
pub fn parent_draining() -> bool {
	PARENT_UNTIL.lock().unwrap_or_else(|e| e.into_inner()).is_some_and(|t| std::time::Instant::now() < t)
}

/// The old process drains for at most `drain` from now (None: it has ended).
pub fn set_parent_draining(drain: Option<Duration>) {
	*PARENT_UNTIL.lock().unwrap_or_else(|e| e.into_inner()) = drain.map(|d| std::time::Instant::now() + d + PARENT_MARGIN);
}

pub fn active() -> bool {
	ACTIVE.load(Ordering::Acquire)
}

/// Marks a handoff as in progress or not (tests of `prepare`; `Upgrader::start`
/// does it otherwise).
#[doc(hidden)]
pub fn set_active(on: bool) {
	ACTIVE.store(on, Ordering::Release);
}

pub fn draining() -> bool {
	DRAINING.load(Ordering::Relaxed)
}

/// The new process took over; the old one drains with this.
pub struct HandedOff {
	channel: Channel,
	pub pid: u32,
}

/// Why a handoff did not happen.
enum Failure {
	Refused(String),
	Failed(String),
}

impl From<std::io::Error> for Failure {
	fn from(e: std::io::Error) -> Self {
		Failure::Failed(e.to_string())
	}
}

impl From<serde_json::Error> for Failure {
	fn from(e: serde_json::Error) -> Self {
		Failure::Failed(e.to_string())
	}
}

impl From<String> for Failure {
	fn from(e: String) -> Self {
		Failure::Failed(e)
	}
}

/// Called with the binary and the error when a handoff to a binary other than
/// the one on disk failed.
pub type OnFailure = Box<dyn Fn(&Path, &str) + Send + Sync>;

/// The old process's side: starts handoffs (SIGUSR2, `POST /admin/upgrade`,
/// the self-update) one at a time.
pub struct Upgrader {
	cfg: Config,
	registry: Arc<Registry>,
	handed: Mutex<Option<HandedOff>>,
	wake: Notify,
	/// The self-update marks a release that failed as bad.
	on_failure: Mutex<Option<OnFailure>>,
	/// The self-update takes back its trial of a release that was not handed over to.
	on_abort: Mutex<Option<OnFailure>>,
}

impl Upgrader {
	pub fn new(cfg: Config, registry: Arc<Registry>) -> Arc<Upgrader> {
		Arc::new(Upgrader {
			cfg,
			registry,
			handed: Mutex::default(),
			wake: Notify::new(),
			on_failure: Mutex::default(),
			on_abort: Mutex::default(),
		})
	}

	pub fn config(&self) -> &Config {
		&self.cfg
	}

	pub fn set_on_failure(&self, f: OnFailure) {
		*self.on_failure.lock().unwrap_or_else(|e| e.into_inner()) = Some(f);
	}

	/// Called with the binary when a handoff to it did not happen, for whatever
	/// reason (also after `OnFailure`): the self-update takes back its trial of
	/// that version (a version that never ran is not on trial).
	pub fn set_on_abort(&self, f: OnFailure) {
		*self.on_abort.lock().unwrap_or_else(|e| e.into_inner()) = Some(f);
	}

	/// Starts a handoff to `exe` (default: the binary on disk) in the background.
	/// Err when one is already running.
	pub fn start(self: &Arc<Self>, exe: Option<PathBuf>, reason: &'static str) -> Result<(), String> {
		if crate::core::shutdown::active() {
			return Err("rproxy is shutting down".into());
		}
		if parent_draining() {
			return Err(
				"the process this one took over from is still draining its connections; a new live upgrade can start once it has ended (handoff.counters)"
					.into(),
			);
		}
		if ACTIVE.swap(true, Ordering::AcqRel) {
			return Err("a live upgrade is already in progress".into());
		}
		let me = self.clone();
		tokio::spawn(async move { me.run(exe, reason).await });
		Ok(())
	}

	async fn run(self: Arc<Self>, exe: Option<PathBuf>, reason: &'static str) {
		// every way out but a handoff that happened (an error, a refusal, a panic)
		// lets the changes run again and rolls back the self-update's trial
		let mut running = Running::new(self.clone(), None);
		let explicit = exe.is_some();
		let exe = match exe.map(Ok).unwrap_or_else(binary_on_disk) {
			Ok(exe) => exe,
			Err(e) => {
				self.failed(None, format!("cannot find the binary: {e}"));
				return;
			}
		};
		running.exe = Some(exe.clone());
		info!(event = "handoff.start", exe = %exe.display(), reason, socket = %self.cfg.socket.display());
		let state = match prepare(&self.registry, crate::config::persist::FREEZE_WAIT).await {
			Ok(state) => state,
			// not the binary's fault: the self-update does not mark it bad (`Running`
			// takes its trial back)
			Err(why) => return self.failed(None, why),
		};
		let cfg = self.cfg.clone();
		let exe2 = exe.clone();
		let result = tokio::task::spawn_blocking(move || hand_over(&cfg, &exe2, &state))
			.await
			.unwrap_or_else(|e| Err(Failure::Failed(format!("handoff task: {e}"))));
		match result {
			Ok(handed) => {
				running.handed_over();
				info!(event = "handoff.ready", pid = handed.pid, exe = %exe.display());
				// systemd (Type=notify, NotifyAccess=all) and `rproxy-api launch` follow the new process
				super::notify::notify(&format!("MAINPID={}", handed.pid));
				*self.handed.lock().unwrap_or_else(|e| e.into_inner()) = Some(handed);
				self.wake.notify_one();
			}
			Err(Failure::Refused(why)) => {
				OUTCOMES.refused.fetch_add(1, Ordering::Relaxed);
				warn!(event = "handoff.refused", reason = "version", error = %why, "restart rproxy-api to change the minor version");
			}
			Err(Failure::Failed(why)) => self.failed(explicit.then_some(exe.as_path()), why),
		}
	}

	fn failed(&self, exe: Option<&Path>, why: String) {
		OUTCOMES.failed.fetch_add(1, Ordering::Relaxed);
		error!(event = "handoff.failed", error = %why, "the current process keeps running");
		if let (Some(exe), Some(f)) = (exe, self.on_failure.lock().unwrap_or_else(|e| e.into_inner()).as_ref()) {
			f(exe, &why);
		}
	}

	/// Waits until a handoff has succeeded.
	pub async fn handed_off(&self) -> HandedOff {
		loop {
			if let Some(h) = self.handed.lock().unwrap_or_else(|e| e.into_inner()).take() {
				return h;
			}
			self.wake.notified().await;
		}
	}

	/// After the drain: the final counters to the new process, then done.
	pub async fn finish(&self, handed: HandedOff, runtimes: Vec<(Key, Arc<Runtime>, u64)>) {
		let counters: Vec<Counters> = runtimes.iter().map(|(k, rt, _)| Counters::of(k, rt, None)).collect();
		let pid = handed.pid;
		let sent = tokio::task::spawn_blocking(move || {
			let body = serde_json::to_vec(&counters).unwrap_or_default();
			handed.channel.send_chunked(FINAL, FINAL_END, &body)
		})
		.await;
		if let Ok(Err(e)) = sent {
			warn!(event = "handoff.counters", error = %e, "the final counters did not reach the new process");
		}
		OUTCOMES.done.fetch_add(1, Ordering::Relaxed);
		info!(event = "handoff.done", pid);
	}
}

/// A handoff under way (`Upgrader::run`): unless it ends with the new process
/// taking over (`handed_over`), dropping it, on every way out (an error, a
/// refusal, a panic), ends the handoff: changes run again (`active()` false,
/// the store thawed: the changes that waited go on, not refused) and the
/// self-update takes back its trial of `exe` (`Upgrader::set_on_abort`).
#[doc(hidden)]
pub struct Running {
	upgrader: Arc<Upgrader>,
	pub exe: Option<PathBuf>,
	done: bool,
}

impl Running {
	pub fn new(upgrader: Arc<Upgrader>, exe: Option<PathBuf>) -> Running {
		Running { upgrader, exe, done: false }
	}

	/// The new process took over: nothing to undo.
	pub fn handed_over(&mut self) {
		self.done = true;
	}
}

impl Drop for Running {
	fn drop(&mut self) {
		if self.done {
			return;
		}
		ACTIVE.store(false, Ordering::Release);
		thaw(&self.upgrader.registry);
		if let (Some(exe), Ok(f)) = (&self.exe, self.upgrader.on_abort.lock()) {
			if let Some(f) = f.as_ref() {
				f(exe, "the live upgrade did not happen");
			}
		}
	}
}

/// Marks this process as draining (after `handed_off`).
pub fn set_draining() {
	DRAINING.store(true, Ordering::Release);
}

/// The old process's state for the new one, taken once no change is under way
/// (#305): the API's changes to rules and rule sets (and the periodic check's)
/// are waited for up to `wait` and then held off (`persist::Store::freeze`)
/// until the store's `release` after the handoff, or `thaw` if it fails. A
/// change that gets its turn meanwhile is refused (`503 upgrading`,
/// `control::api::changing`), so none is made in the old process only. Err:
/// changes were still under way after `wait`; the handoff must not happen
/// (the old process keeps running and keeps them).
#[doc(hidden)]
pub async fn prepare(registry: &Registry, wait: Duration) -> Result<State, String> {
	if let Some(store) = registry.persist() {
		if !store.freeze(wait).await {
			return Err(format!(
				"changes to rules or rule sets were still under way after {}s; the live upgrade did not start (send it again)",
				wait.as_secs()
			));
		}
	}
	Ok(snapshot(registry).await)
}

/// The handoff did not happen after `prepare`: changes run again.
fn thaw(registry: &Registry) {
	if let Some(store) = registry.persist() {
		store.thaw();
	}
}

/// The rules made through the API (and from the database) and the counters.
async fn snapshot(registry: &Registry) -> State {
	// the rules of rule sets go with their set; those that did not validate (#327) as stored
	let invalid = registry.invalid_rules();
	let views = registry.list().await;
	let key_of = |v: &crate::core::rule::RuleView| {
		crate::core::rule::parse_listen(&v.listen_addr, v.listen_port).ok().map(|listen| Key { protocol: v.protocol, listen })
	};
	let rules = views
		.iter()
		.filter(|v| v.origin != Origin::Static && v.ruleset.is_none())
		.filter(|v| !key_of(v).is_some_and(|k| invalid.iter().any(|(i, _, _)| *i == k)))
		.filter_map(request_value)
		.collect();
	let invalid_rules = invalid
		.iter()
		.filter_map(|(key, req, origin)| {
			let view = views.iter().find(|v| key_of(v) == Some(*key));
			Some(InvalidSnapshot {
				rule: serde_json::to_value(req).ok()?,
				origin: if *origin == Origin::Api { "api" } else { "dynamic" }.into(),
				created_by: view.and_then(|v| v.created_by.clone()).unwrap_or_default(),
				created_at: view.and_then(|v| v.created_at).unwrap_or(0),
				persisted: view.and_then(|v| v.persisted).unwrap_or(false),
				updated_by: view.and_then(|v| v.updated_by.clone()).unwrap_or_default(),
				updated_at: view.and_then(|v| v.updated_at).unwrap_or(0),
			})
		})
		.collect();
	let owners = registry
		.made()
		.into_iter()
		.map(|(k, m)| RuleOwner {
			protocol: k.protocol,
			listen: k.listen,
			by: m.created_by,
			created_at: m.created_at,
			updated_by: m.updated_by,
			updated_at: m.updated_at,
		})
		.collect();
	let mut rulesets = vec![];
	for summary in registry.list_rulesets().await {
		if let Ok(set) = registry.get_ruleset(&summary.name).await {
			rulesets.push(SetSnapshot {
				name: set.name,
				generation: set.generation,
				updated_by: set.updated_by,
				owner: set.owner,
				rules: set.rules.iter().filter_map(request_value).collect(),
			});
		}
	}
	let counters = registry.runtimes().await.iter().map(|(k, rt, since)| Counters::of(k, rt, Some(*since))).collect();
	let persist_pending = registry.persist().map(|s| s.pending()).unwrap_or_default();
	let global = registry.global().has_api_values().then(|| registry.global().handoff());
	State {
		version: env!("CARGO_PKG_VERSION").into(),
		process_start_time: super::process_start_time().to_string(),
		rules,
		counters,
		rulesets,
		persist_pending,
		invalid_rules,
		owners,
		global,
		acme_protected: crate::net::protected::acme_seen(),
		overlays: registry
			.overlays()
			.into_iter()
			.map(|(k, o)| OverlaySnapshot {
				protocol: k.protocol,
				listen: k.listen,
				spec: serde_json::to_value(&o.spec).unwrap_or_default(),
				created_by: o.created_by,
				created_at: o.created_at,
				updated_by: o.updated_by,
				updated_at: o.updated_at,
				stored: o.stored,
			})
			.collect(),
	}
}

/// Every listening socket of this process, duplicated (so a socket closed
/// meanwhile cannot turn into another descriptor), except `skip`.
fn listening_sockets(skip: &[i32]) -> Vec<std::os::fd::OwnedFd> {
	use std::os::fd::{FromRawFd, OwnedFd};
	let Ok(dir) = std::fs::read_dir("/proc/self/fd") else { return vec![] };
	let mut out = vec![];
	for entry in dir.flatten() {
		let Some(fd) = entry.file_name().to_str().and_then(|n| n.parse::<i32>().ok()) else { continue };
		if skip.contains(&fd) || super::inherit::classify(fd).is_none() {
			continue;
		}
		// SAFETY: F_DUPFD_CLOEXEC makes a new descriptor we own (or fails if fd is gone)
		let dup = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 3) };
		if dup >= 0 && super::inherit::classify(dup).is_some() {
			out.push(unsafe { OwnedFd::from_raw_fd(dup) });
		} else if dup >= 0 {
			// SAFETY: closing the duplicate we just made
			unsafe { libc::close(dup) };
		}
	}
	out
}

/// The old process's side, blocking.
fn hand_over(cfg: &Config, exe: &Path, state: &State) -> Result<HandedOff, Failure> {
	use std::os::fd::AsRawFd;
	let listener = Listener::bind(&cfg.socket).map_err(|e| format!("handoff socket {}: {e}", cfg.socket.display()))?;
	let deadline = Instant::now() + cfg.timeout;
	let left = || deadline.saturating_duration_since(Instant::now());
	let mut child = Command::new(exe)
		.args(std::env::args_os().skip(1))
		.env(ENV_FROM, &cfg.socket)
		.stdin(Stdio::null())
		.spawn()
		.map_err(|e| format!("starting {}: {e}", exe.display()))?;
	let child_pid = child.id();
	let result = (|| -> Result<HandedOff, Failure> {
		// only the child we started may take the sockets
		let channel = loop {
			let (ch, pid) = listener.accept(left())?;
			if pid as u32 == child_pid {
				break ch;
			}
			warn!(event = "handoff.refused", reason = "peer", pid, "a process other than the new rproxy-api connected; ignored");
		};
		let (tag, data, _) = channel.recv(left())?;
		if tag != HELLO {
			return Err(Failure::Failed("the new process did not introduce itself".into()));
		}
		let hello: Hello = serde_json::from_slice(&data)?;
		if !same_minor(&hello.version) {
			let why = format!("the new binary is {} and this is {}; a live upgrade stays within one minor", hello.version, env!("CARGO_PKG_VERSION"));
			let _ = channel.send(REFUSE, why.as_bytes(), &[]);
			return Err(Failure::Refused(why));
		}
		let sockets = listening_sockets(&[listener.raw_fd(), channel.raw_fd()]);
		let raw: Vec<i32> = sockets.iter().map(|s| s.as_raw_fd()).collect();
		for batch in raw.chunks(MAX_FDS) {
			channel.send(FDS, b"", batch)?;
		}
		drop(sockets);
		let body = serde_json::to_vec(state)?;
		channel.send_chunked(STATE, STATE_END, &body)?;
		info!(event = "handoff.sent", sockets = raw.len(), rules = state.rules.len(), pid = child_pid);
		match channel.recv(left()) {
			Ok((READY, _, _)) => Ok(HandedOff { channel, pid: child_pid }),
			Ok((FAILED, why, _)) => Err(Failure::Failed(format!("the new process failed: {}", String::from_utf8_lossy(&why)))),
			Ok((tag, _, _)) => Err(Failure::Failed(format!("unexpected message {:?}", tag as char))),
			Err(e) if e.kind() == std::io::ErrorKind::TimedOut => {
				Err(Failure::Failed(format!("the new process was not ready within {}s", cfg.timeout.as_secs())))
			}
			Err(e) => Err(Failure::Failed(format!("the new process stopped before it was ready: {e}"))),
		}
	})();
	drop(listener);
	let _ = std::fs::remove_file(&cfg.socket);
	if result.is_err() {
		let _ = child.kill();
		let _ = child.wait();
	}
	result
}

/// The new process's side: what came from the old process.
pub struct Received {
	channel: Channel,
	pub fds: Vec<std::os::fd::OwnedFd>,
	pub state: State,
}

/// Connects to the old process and takes its sockets and state (blocking; at
/// the very start, before anything listens).
pub fn receive(socket: &Path, timeout: Duration) -> Result<Received, String> {
	// the socket's directory: nobody else may put a socket of their own there (security review L2)
	if let Some(dir) = socket.parent().filter(|d| !d.as_os_str().is_empty()) {
		use std::os::unix::fs::MetadataExt;
		let meta = std::fs::metadata(dir).map_err(|e| format!("handoff socket: {}: {e}", dir.display()))?;
		// SAFETY: geteuid has no preconditions
		let me = unsafe { libc::geteuid() };
		if meta.mode() & 0o002 != 0 && meta.mode() & 0o1000 == 0 || (meta.uid() != me && meta.uid() != 0) {
			return Err(format!("handoff socket: {} may be written by other users", dir.display()));
		}
	}
	let channel = Channel::connect(socket).map_err(|e| format!("handoff socket: {e}"))?;
	// the old process started us: it is our parent and runs as our user (security review L2)
	let cred = channel.peer_cred().map_err(|e| format!("handoff socket: {e}"))?;
	// SAFETY: getppid / geteuid have no preconditions
	let (parent, me) = unsafe { (libc::getppid(), libc::geteuid()) };
	if cred.pid != parent || cred.uid != me {
		return Err(format!("handoff socket: the other end (pid {}, uid {}) is not the process that started this one", cred.pid, cred.uid));
	}
	let hello = serde_json::to_vec(&Hello { version: env!("CARGO_PKG_VERSION").into(), pid: std::process::id() }).unwrap_or_default();
	channel.send(HELLO, &hello, &[]).map_err(|e| format!("handoff: {e}"))?;
	let mut fds = vec![];
	let mut body = vec![];
	loop {
		let (tag, data, got) = channel.recv(timeout).map_err(|e| format!("handoff: {e}"))?;
		match tag {
			REFUSE => return Err(format!("handoff refused: {}", String::from_utf8_lossy(&data))),
			FDS => fds.extend(got),
			STATE => body.extend(data),
			STATE_END => break,
			other => return Err(format!("handoff: unexpected message {:?}", other as char)),
		}
	}
	let state: State = serde_json::from_slice(&body).map_err(|e| format!("handoff state: {e}"))?;
	Ok(Received { channel, fds, state })
}

/// The new process after its startup: rules, counters, ready.
pub struct Adopted {
	channel: Channel,
	snapshot: Vec<Counters>,
}

impl Received {
	/// The rules made through the API, with their origin as they were.
	pub fn rules(&self) -> Vec<(RuleRequest, &serde_json::Value)> {
		self.state.rules()
	}

	/// Starts the old process's rules (`State::restore_rules`).
	pub async fn restore_rules(&self, registry: &Arc<Registry>) {
		self.state.restore_rules(registry).await
	}

	/// Applies the rule sets of the old process again (`State::restore_rulesets`).
	pub async fn restore_rulesets(&self, registry: &Arc<Registry>) {
		self.state.restore_rulesets(registry).await
	}

	/// Adds the old counters to the rules now running and tells the old process
	/// this one is ready.
	pub async fn ready(self, registry: &Registry) -> Result<Adopted, String> {
		add_counters(registry, &self.state.counters, |c| c.clone()).await;
		let channel = self.channel;
		let channel = tokio::task::spawn_blocking(move || channel.send(READY, b"", &[]).map(|_| channel))
			.await
			.map_err(|e| e.to_string())?
			.map_err(|e| format!("handoff: {e}"))?;
		Ok(Adopted { channel, snapshot: self.state.counters })
	}

	/// The sockets, for `inherit::adopt`.
	pub fn take_fds(&mut self) -> Vec<std::os::fd::OwnedFd> {
		std::mem::take(&mut self.fds)
	}
}

impl State {
	/// The rules made through the API, with their origin as they were.
	pub fn rules(&self) -> Vec<(RuleRequest, &serde_json::Value)> {
		self.rules
			.iter()
			.filter_map(|v| match serde_json::from_value::<RuleRequest>(v.clone()) {
				Ok(r) => Some((r, v)),
				Err(e) => {
					warn!(event = "handoff.rule", error = %e, rule = %v, "a rule from the old process could not be read; dropped");
					None
				}
			})
			.collect()
	}

	/// Starts the old process's rules (not from the database, which it read at
	/// its start): `dynamic` ones as restored rules, `api` ones (#144) as `api`
	/// with who made them, when, and whether their row was up to date; then the
	/// rule sets.
	pub async fn restore_rules(&self, registry: &Arc<Registry>) {
		// the previous `global.acme`s' storages and secrets stay protected (#389)
		crate::net::protected::adopt_acme_seen(self.acme_protected.clone());
		// the global values set through the API first: rules using crowdsec need it (#342)
		if let Some(g) = &self.global {
			let settings = registry.global();
			settings
				.restore(registry, &g.values, g.updated_by.clone(), g.updated_at, g.persisted, g.kept(), "handoff")
				.await;
			// the old process had not read the stored values: the periodic check reads them
			if g.not_loaded {
				settings.set_not_loaded();
			}
		}
		// overlays on the static rules (#397), read from the settings file before this
		self.restore_overlays(registry).await;
		let (mut dynamic, mut api) = (vec![], vec![]);
		for (req, view) in self.rules() {
			if view["origin"] == "api" {
				if let (Some(store), Ok(listen)) = (registry.persist(), crate::core::rule::parse_listen(&req.listen_addr, req.listen_port)) {
					store.adopt(
						Key { protocol: req.protocol, listen },
						crate::config::persist::Meta {
							created_by: view["created_by"].as_str().unwrap_or_default().to_string(),
							created_at: view["created_at"].as_u64().unwrap_or(0),
							persisted: view["persisted"].as_bool().unwrap_or(false),
							updated_by: view["updated_by"].as_str().unwrap_or_default().to_string(),
							updated_at: view["updated_at"].as_u64().unwrap_or(0),
						},
					);
				}
				api.push(req);
			} else {
				dynamic.push(req);
			}
		}
		info!(event = "restore.start", rules = dynamic.len(), api_rules = api.len(), rulesets = self.rulesets.len(), from = "handoff");
		registry.restore(dynamic).await;
		if !api.is_empty() {
			registry.restore_as(api, Origin::Api).await;
		}
		// rules that did not validate (#327): validated again (this version may take them)
		for inv in &self.invalid_rules {
			let req = match serde_json::from_value::<RuleRequest>(inv.rule.clone()) {
				Ok(r) => r,
				Err(e) => {
					warn!(event = "handoff.rule", error = %e, rule = %inv.rule, "a rule from the old process could not be read; dropped");
					continue;
				}
			};
			let origin = if inv.origin == "api" { Origin::Api } else { Origin::Dynamic };
			if origin == Origin::Api {
				if let (Some(store), Ok(listen)) = (registry.persist(), crate::core::rule::parse_listen(&req.listen_addr, req.listen_port)) {
					store.adopt(
						Key { protocol: req.protocol, listen },
						crate::config::persist::Meta {
							created_by: inv.created_by.clone(),
							created_at: inv.created_at,
							persisted: inv.persisted,
							updated_by: inv.updated_by.clone(),
							updated_at: inv.updated_at,
						},
					);
				}
			}
			registry.restore_as(vec![req], origin).await;
		}
		// who made the rules (#323), for the rules that came back
		let present = registry.list().await;
		for o in &self.owners {
			let key = Key { protocol: o.protocol, listen: o.listen };
			if present.iter().any(|v| v.protocol == key.protocol && crate::core::rule::parse_listen(&v.listen_addr, v.listen_port).ok() == Some(key.listen)) {
				registry.set_made(
					key,
					crate::core::registry::Made {
						created_by: o.by.clone(),
						created_at: o.created_at,
						updated_by: o.updated_by.clone(),
						updated_at: o.updated_at,
					},
				);
			}
		}
		self.restore_rulesets(registry).await;
		if let Some(store) = registry.persist() {
			store.adopt_pending(self.persist_pending.clone());
		}
	}

	/// Puts the old process's overlays (#397) on the static rules again.
	pub async fn restore_overlays(&self, registry: &Arc<Registry>) {
		let mut overlays = vec![];
		for o in &self.overlays {
			match serde_json::from_value::<crate::core::overlay::OverlaySpec>(o.spec.clone()) {
				Ok(spec) => overlays.push((
					Key { protocol: o.protocol, listen: o.listen },
					crate::core::overlay::Overlay {
						spec,
						created_by: o.created_by.clone(),
						created_at: o.created_at,
						updated_by: o.updated_by.clone(),
						updated_at: o.updated_at,
						status: crate::core::overlay::Status::Applied { shadowed: vec![] },
						stored: o.stored,
					},
				)),
				Err(e) => warn!(event = "handoff.overlay", error = %e, rule = %o.listen, "an overlay from the old process could not be read; dropped"),
			}
		}
		if !overlays.is_empty() {
			let n = registry.restore_overlays(overlays, "handoff").await;
			info!(event = "restore.overlays", overlays = n, from = "handoff");
		}
	}

	/// Applies the rule sets of the old process again (#28), as they were.
	pub async fn restore_rulesets(&self, registry: &Arc<Registry>) {
		for set in &self.rulesets {
			let rules: Result<Vec<RuleRequest>, _> = set.rules.iter().map(|v| serde_json::from_value(v.clone())).collect();
			let rules = match rules {
				Ok(r) => r,
				Err(e) => {
					warn!(event = "handoff.ruleset", ruleset = %set.name, error = %e, "a rule set from the old process could not be read; dropped");
					continue;
				}
			};
			let stashed = registry.stash_invalid(&rules);
			for (i, r) in rules.iter().enumerate() {
				registry.warn_protected(&format!("{}: rules[{i}]", set.name), r.tls.as_ref(), r.http.as_ref(), "handoff");
			}
			let req = crate::core::ruleset::RulesetRequest { generation: set.generation, rules };
			let owner = if set.owner.is_empty() { set.updated_by.as_str() } else { set.owner.as_str() };
			let opts = crate::core::ruleset::PutOptions {
				if_match: None,
				dry_run: false,
				by: &set.updated_by,
				admin: true,
				group: None,
				owner: Some(owner),
				may_use_ports: &|_, _| true,
				limits: None,
			};
			if let Err(e) = registry.put_ruleset(&set.name, req, opts).await {
				warn!(event = "handoff.ruleset", ruleset = %set.name, error = %e.error.message, "a rule set from the old process could not be applied");
			}
			registry.settle_invalid(&set.name, stashed).await;
		}
		registry.warn_shared_files("handoff").await;
	}
}

async fn add_counters(registry: &Registry, counters: &[Counters], f: impl Fn(&Counters) -> Counters) {
	let runtimes = registry.runtimes().await;
	for c in counters {
		let Some(key) = c.key() else { continue };
		if let Some((_, rt, _)) = runtimes.iter().find(|(k, _, _)| *k == key) {
			f(c).add_to(rt);
			if let Some(since) = c.counters_since {
				registry.keep_started_at(&key, since).await;
			}
		}
	}
}

impl Adopted {
	/// Waits for the old process's final counters (it sends them after its
	/// drain) and adds what it counted after the snapshot.
	/// `drain`: how long the old process drains at most (`--handoff-drain`); no new handoff
	/// starts meanwhile (`parent_draining`, #358).
	pub fn follow(self, registry: Arc<Registry>, drain: Duration) -> impl std::future::Future<Output = ()> + Send {
		/// Lets new handoffs start again however `follow` ends.
		struct Drained;
		impl Drop for Drained {
			fn drop(&mut self) {
				set_parent_draining(None);
			}
		}
		set_parent_draining(Some(drain));
		let drained = Drained;
		async move {
			let _drained = drained;
			self.follow_counters(registry).await
		}
	}

	async fn follow_counters(self, registry: Arc<Registry>) {
		let channel = self.channel;
		let finals = tokio::task::spawn_blocking(move || -> Option<Vec<Counters>> {
			let mut body = vec![];
			loop {
				// the old process drains for up to --handoff-drain (and is killed after)
				match channel.recv(Duration::from_secs(25 * 3600)) {
					Ok((FINAL, data, _)) => body.extend(data),
					Ok((FINAL_END, _, _)) => return serde_json::from_slice(&body).ok(),
					_ => return None,
				}
			}
		})
		.await
		.ok()
		.flatten();
		let Some(finals) = finals else {
			info!(event = "handoff.counters", "the old process ended without its final counters");
			return;
		};
		let before = self.snapshot;
		add_counters(&registry, &finals, |f| match before.iter().find(|b| b.key() == f.key()) {
			Some(b) => f.since(b),
			None => f.clone(),
		})
		.await;
		info!(event = "handoff.counters", rules = finals.len(), "counted the old process's last connections");
	}
}

#[cfg(test)]
mod tests {
	use super::*;

	/// A handoff waits for the old process of the last one, at most its drain and the margin (#358).
	#[test]
	fn the_parent_drains_for_a_bounded_time() {
		assert!(!parent_draining());
		set_parent_draining(Some(Duration::ZERO));
		assert!(parent_draining(), "the margin");
		*PARENT_UNTIL.lock().unwrap() = Some(std::time::Instant::now());
		assert!(!parent_draining(), "past it");
		set_parent_draining(Some(Duration::from_secs(3600)));
		set_parent_draining(None);
		assert!(!parent_draining());
	}

	#[test]
	fn versions_within_the_minor() {
		let (a, b) = super::super::own_minor();
		assert!(same_minor(&format!("{a}.{b}.99")));
		assert!(same_minor(&format!("v{a}.{b}.0")));
		assert!(!same_minor(&format!("{a}.{}.0", b + 1)));
		assert!(!same_minor(&format!("{}.{b}.0", a + 1)));
		assert!(!same_minor("garbage"));
	}

	#[test]
	fn counters_add_what_came_after_the_snapshot() {
		let before = Counters { protocol: "tcp".into(), listen_addr: "127.0.0.1".into(), listen_port: 80, total: 5, rx_bytes: 100, ..Default::default() };
		let after = Counters { total: 7, rx_bytes: 90, tx_bytes: 3, ..before.clone() };
		let d = after.since(&before);
		assert_eq!((d.total, d.rx_bytes, d.tx_bytes), (2, 0, 3));
		assert_eq!(before.key().unwrap().to_string(), "tcp/127.0.0.1:80");
		// target_full (#341) apart from `limited`: an older process reads the state as it was
		let after = Counters { limited: [1, 0, 0, 0], target_full: 4, ..before.clone() };
		let d = after.since(&Counters { target_full: 1, ..before.clone() });
		assert_eq!((d.limited, d.target_full), ([1, 0, 0, 0], 3));
		let old: serde_json::Value = serde_json::from_str(r#"{"protocol":"tcp","listen_addr":"127.0.0.1","listen_port":80,"total":1,"rx_bytes":0,"tx_bytes":0,"tls_failures":0,"denied":0,"dropped":0,"limited":[1,2,3,4]}"#).unwrap();
		let read: Counters = serde_json::from_value(old).unwrap();
		assert_eq!((read.limited, read.target_full), ([1, 2, 3, 4], 0), "the state of a process before #341");
		// fd_budget (#373) the same way
		let after = Counters { fd_budget: 6, ..before.clone() };
		assert_eq!(after.since(&Counters { fd_budget: 2, ..before.clone() }).fd_budget, 4);
		assert_eq!(read.fd_budget, 0, "the state of a process before #373");
	}

	/// The previous `global.acme`s' storages and secrets go to the new process and stay
	/// protected there (#389); an older process's state has none.
	#[tokio::test]
	async fn the_previous_acme_storages_are_handed_over() {
		use crate::net::protected::{Entry, acme_seen, current};
		let storage = std::env::temp_dir().join(format!("rproxy-handoff-acme-seen-{}", std::process::id()));
		let entry = Entry::tree("under the ACME storage (global.acme.storage)", &storage);
		let sent = State { acme_protected: vec![entry.clone()], ..Default::default() };
		let read: State = serde_json::from_str(&serde_json::to_string(&sent).unwrap()).unwrap();
		assert_eq!(read.acme_protected, vec![entry.clone()]);
		let older: State = serde_json::from_str(r#"{"version":"0.4.21","process_start_time":"1","rules":[],"counters":[]}"#).unwrap();
		assert!(older.acme_protected.is_empty());
		assert!(!serde_json::to_value(&older).unwrap().as_object().unwrap().contains_key("acme_protected"), "nothing to send: left out");
		let registry = Registry::new(crate::core::registry::Config {
			dns_interval: Duration::from_secs(30),
			lookup: crate::core::resolve::system_lookup(),
			transparent: false,
			transparent_ipv6: false,
			max_range_ports: 100,
			reserved: vec![],
			http: Arc::new(crate::l7::access::HttpGlobal::default()),
		});
		read.restore_rules(&registry).await;
		assert!(acme_seen().contains(&entry));
		assert!(current(None, None).contains(&entry), "protected in the new process");
		read.restore_rules(&registry).await;
		assert_eq!(acme_seen().iter().filter(|e| **e == entry).count(), 1, "not twice");
	}
}
