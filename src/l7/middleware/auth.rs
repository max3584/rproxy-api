//! Authentication middlewares (#59): `basic_auth` (htpasswd file) and the
//! request / response handling of `forward_auth` (the server sends the request
//! to the auth server). `oidc` is in `oidc.rs`. Secret files are read when the
//! rule is compiled, again when they change (checked at most every few seconds
//! while requests come in) and on SIGHUP.

use std::collections::HashMap;
use std::io;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use base64::Engine as _;
use hyper::header::{self, HeaderMap, HeaderName, HeaderValue};
use hyper::http::request::Parts;
use sha1::Sha1;
use sha2::{Digest, Sha256};
use tracing::{info, warn};

use crate::error::ApiError;

/// How often a secret file is looked at for changes while requests come in.
const RECHECK: Duration = Duration::from_secs(5);
/// Verified user:password pairs remembered (bcrypt is slow on purpose).
const CACHE_MAX: usize = 1024;
pub const DEFAULT_REALM: &str = "rproxy";
pub const DEFAULT_FORWARD_AUTH_TIMEOUT: Duration = Duration::from_secs(10);

fn fingerprint(path: &Path) -> u64 {
	crate::tls::config::fingerprint([path.to_str().unwrap_or("")])
}

/// A file with a secret (users, client secret, cookie key), parsed into `T`.
/// Missing or malformed at compile time is a configuration error; unreadable
/// (permissions) leaves it empty, and the middleware answers 503 until it can be read.
pub struct SecretFile<T> {
	path: PathBuf,
	parse: fn(&str) -> Result<T, String>,
	/// The largest file read (#358).
	max: u64,
	state: Arc<RwLock<Loaded<T>>>,
	/// A reload runs on a blocking thread (`get`).
	reloading: Arc<AtomicBool>,
}

struct Loaded<T> {
	value: Option<Arc<T>>,
	print: u64,
	checked: Instant,
	/// The version of the file whose problem was logged (once per version).
	reported: Option<u64>,
}

impl<T: Send + Sync + 'static> SecretFile<T> {
	/// Errors say what is wrong with the file only in the log and in `--check-config`; the
	/// control API's answer does not (no owner, mode, existence or line of it, #333).
	pub fn open(path: &str, what: &str, parse: fn(&str) -> Result<T, String>) -> Result<SecretFile<T>, ApiError> {
		Self::open_at_most(path, what, parse, crate::net::files::MAX_FILE)
	}

	/// `open` for a file of at most `max` bytes (`users_file`: `MAX_USERS_FILE`, #358).
	pub fn open_at_most(path: &str, what: &str, parse: fn(&str) -> Result<T, String>, max: u64) -> Result<SecretFile<T>, ApiError> {
		let shown = path;
		let path = PathBuf::from(path);
		let print = fingerprint(&path);
		let unusable =
			|e: &dyn std::fmt::Display| ApiError::invalid(crate::net::files::rule_file_error(what, shown, &format!("{shown}: {e}")));
		let value = match crate::net::files::read_to_string_at_most(&path, crate::net::files::Kind::Secret, max) {
			Ok(text) => {
				let value = parse(&text).map_err(|e| unusable(&e))?;
				crate::net::files::rule_file_ok(shown);
				Some(Arc::new(value))
			}
			// a file rproxy may not use (owner, mode) is a mistake of the settings, not of the environment
			Err(e) if matches!(e.kind(), io::ErrorKind::NotFound | io::ErrorKind::InvalidData) || crate::net::files::is_refused(&e) => {
				return Err(unusable(&e));
			}
			Err(e) => {
				warn!(event = "degraded", part = "http.auth", file = %path.display(), error = %e,
					"requests through this middleware get 503 until the file can be read");
				None
			}
		};
		Ok(SecretFile {
			path,
			parse,
			max,
			state: Arc::new(RwLock::new(Loaded { value, print, checked: Instant::now(), reported: None })),
			reloading: Arc::default(),
		})
	}

	/// The current value. When it was last looked at a while ago, the file is looked at
	/// again on a blocking thread (#333: a request's tokio worker does not wait for the
	/// disk); the request goes on with the value it has, a changed file counts from the
	/// next requests. Outside a tokio runtime the file is looked at right away.
	pub fn get(&self) -> Option<Arc<T>> {
		{
			let s = self.state.read().unwrap();
			if s.checked.elapsed() < RECHECK {
				return s.value.clone();
			}
		}
		match tokio::runtime::Handle::try_current() {
			Ok(rt) => {
				if !self.reloading.swap(true, Ordering::AcqRel) {
					/// Lets the next reload start however this one ends (a panic in parse too).
					struct Done(Arc<AtomicBool>);
					impl Drop for Done {
						fn drop(&mut self) {
							self.0.store(false, Ordering::Release);
						}
					}
					let done = Done(self.reloading.clone());
					let (path, parse, max, state) = (self.path.clone(), self.parse, self.max, self.state.clone());
					rt.spawn_blocking(move || {
						let _done = done;
						reload(&path, parse, max, &state, false);
					});
				}
			}
			Err(_) => self.reload(false),
		}
		self.state.read().unwrap().value.clone()
	}

	/// Re-reads the file if it changed (or always with `force`, for SIGHUP).
	/// A file that no longer reads or parses keeps the current value.
	pub fn reload(&self, force: bool) {
		reload(&self.path, self.parse, self.max, &self.state, force);
	}
}

fn reload<T>(path: &Path, parse: fn(&str) -> Result<T, String>, max: u64, state: &RwLock<Loaded<T>>, force: bool) {
	let print = fingerprint(path);
	{
		let s = state.read().unwrap();
		if !force && print == s.print && s.value.is_some() {
			drop(s);
			state.write().unwrap().checked = Instant::now();
			return;
		}
	}
	// read without holding the lock: requests keep the current value meanwhile
	let result =
		crate::net::files::read_to_string_at_most(path, crate::net::files::Kind::Secret, max).map_err(|e| e.to_string()).and_then(|t| parse(&t));
	let mut s = state.write().unwrap();
	s.checked = Instant::now();
	match result {
		Ok(v) => {
			if s.value.is_some() && print != s.print {
				info!(event = "reload.secret", file = %path.display());
			}
			s.value = Some(Arc::new(v));
			s.print = print;
			s.reported = None;
		}
		Err(e) => {
			if s.reported != Some(print) {
				warn!(event = "reload.secret", file = %path.display(), error = %e, "keeping the current contents");
				s.reported = Some(print);
			}
		}
	}
}

impl<T> std::fmt::Debug for SecretFile<T> {
	fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
		f.debug_struct("SecretFile").field("path", &self.path).finish_non_exhaustive()
	}
}

/// The first line of a file, trimmed (client secrets, keys); empty is an error.
pub fn one_line(text: &str) -> Result<String, String> {
	let line = text.lines().map(str::trim).find(|l| !l.is_empty() && !l.starts_with('#')).unwrap_or("");
	if line.is_empty() {
		return Err("the file is empty".into());
	}
	Ok(line.to_string())
}

/// A password hash of an htpasswd file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Hash {
	/// `$2y$` / `$2b$` / `$2a$` (htpasswd -B)
	Bcrypt(String),
	/// `{SHA}` + base64 of SHA-1 (htpasswd -s; weak, for old files)
	Sha1([u8; 20]),
	/// `$apr1$salt$hash` (htpasswd -m, its default; MD5-based, for old files)
	Apr1 { salt: String, hash: String },
}

/// The users of an htpasswd file, and the hash an unknown name is checked against.
#[derive(Debug)]
pub struct Users {
	pub map: HashMap<String, Hash>,
	/// The file's most expensive hash (#333), found once per loaded file.
	pub decoy: Option<Hash>,
}

pub fn parse_users(text: &str) -> Result<Users, String> {
	let map = parse_htpasswd(text)?;
	let decoy = map.values().max_by_key(|h| h.cost()).cloned();
	Ok(Users { map, decoy })
}

/// `user:hash` lines: bcrypt, APR1 and {SHA} (what htpasswd writes, as in
/// Traefik). Other schemes (crypt, plain text) are refused so that a file never
/// silently lets nobody in.
pub fn parse_htpasswd(text: &str) -> Result<HashMap<String, Hash>, String> {
	let mut users = HashMap::new();
	for (i, line) in text.lines().enumerate() {
		let line = line.trim();
		if line.is_empty() || line.starts_with('#') {
			continue;
		}
		let (user, hash) = line.split_once(':').ok_or_else(|| format!("line {}: expected user:hash", i + 1))?;
		let hash = if hash.starts_with("$2y$") || hash.starts_with("$2b$") || hash.starts_with("$2a$") {
			hash.parse::<bcrypt::HashParts>().map_err(|e| format!("line {}: {e}", i + 1))?;
			Hash::Bcrypt(hash.to_string())
		} else if let Some(rest) = hash.strip_prefix("$apr1$") {
			let (salt, h) = rest.split_once('$').ok_or_else(|| format!("line {}: malformed $apr1$ hash", i + 1))?;
			if salt.is_empty() || salt.len() > 8 || h.len() != 22 {
				return Err(format!("line {}: malformed $apr1$ hash", i + 1));
			}
			Hash::Apr1 { salt: salt.to_string(), hash: h.to_string() }
		} else if let Some(b64) = hash.strip_prefix("{SHA}") {
			let raw = base64::engine::general_purpose::STANDARD.decode(b64).map_err(|e| format!("line {}: {e}", i + 1))?;
			Hash::Sha1(raw.try_into().map_err(|_| format!("line {}: {{SHA}} must be 20 bytes", i + 1))?)
		} else {
			return Err(format!("line {}: user {user}: only bcrypt ($2y$, htpasswd -B), $apr1$ and {{SHA}} hashes are supported", i + 1));
		};
		if users.insert(user.to_string(), hash).is_some() {
			return Err(format!("line {}: user {user} appears twice", i + 1));
		}
	}
	if users.is_empty() {
		return Err("no users".into());
	}
	Ok(users)
}

impl Hash {
	/// How expensive checking a password is, to compare hashes: bcrypt by its cost, above
	/// APR1 (1000 rounds of MD5), above {SHA} (one SHA-1).
	fn cost(&self) -> u32 {
		match self {
			Hash::Bcrypt(h) => 100 + h.get(4..6).and_then(|c| c.parse::<u32>().ok()).unwrap_or(0),
			Hash::Apr1 { .. } => 2,
			Hash::Sha1(_) => 1,
		}
	}
}

/// The hash part of Apache's `$apr1$` (MD5-crypt with the `$apr1$` magic).
fn apr1(password: &[u8], salt: &[u8]) -> String {
	use md5::{Digest as _, Md5};
	const MAGIC: &[u8] = b"$apr1$";
	let alt = Md5::new().chain_update(password).chain_update(salt).chain_update(password).finalize();
	let mut ctx = Md5::new();
	ctx.update(password);
	ctx.update(MAGIC);
	ctx.update(salt);
	let mut n = password.len();
	while n > 0 {
		ctx.update(&alt[..n.min(16)]);
		n = n.saturating_sub(16);
	}
	let mut n = password.len();
	while n > 0 {
		ctx.update(if n & 1 == 1 { &[0u8][..] } else { &password[..1] });
		n >>= 1;
	}
	let mut sum = ctx.finalize();
	for i in 0..1000 {
		let mut c = Md5::new();
		if i & 1 == 1 {
			c.update(password);
		} else {
			c.update(sum);
		}
		if i % 3 != 0 {
			c.update(salt);
		}
		if i % 7 != 0 {
			c.update(password);
		}
		if i & 1 == 1 {
			c.update(sum);
		} else {
			c.update(password);
		}
		sum = c.finalize();
	}
	const ITOA64: &[u8] = b"./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
	let mut out = String::with_capacity(22);
	let mut put = |v: u32, n: usize| {
		let mut v = v;
		for _ in 0..n {
			out.push(ITOA64[(v & 0x3f) as usize] as char);
			v >>= 6;
		}
	};
	let b = |i: usize| u32::from(sum[i]);
	for (x, y, z) in [(0, 6, 12), (1, 7, 13), (2, 8, 14), (3, 9, 15), (4, 10, 5)] {
		put((b(x) << 16) | (b(y) << 8) | b(z), 4);
	}
	put(b(11), 2);
	out
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
	a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// `basic_auth`.
#[derive(Debug)]
pub struct BasicAuth {
	pub name: String,
	pub users: SecretFile<Users>,
	pub realm: String,
	/// Pass `Authorization` on to the backend.
	pub keep_authorization: bool,
	/// Header that tells the backend who signed in.
	pub user_header: Option<HeaderName>,
	/// `credentials_key(user, password)` of recent successes, for the current users file.
	cache: Mutex<(usize, HashMap<[u8; 32], String>)>,
	/// bcrypt checks going on, by `credentials_key(user, password)` and the users file (#356): requests
	/// with the same credentials at once share one check (a cold cache does not queue them all).
	checking: Mutex<HashMap<[u8; 32], Checking>>,
}

/// The key of a user and password in the caches of `BasicAuth`: HMAC-SHA256 with a key made
/// at random once per process, so a key in memory is not a plain hash of the password that
/// could be checked against guesses offline (a CodeQL finding, `rust/weak-sensitive-data-hashing`).
/// It never leaves the process.
fn credentials_key(user: &str, password: &str) -> [u8; 32] {
	static KEY: std::sync::OnceLock<ring::hmac::Key> = std::sync::OnceLock::new();
	let key = KEY.get_or_init(|| {
		let mut seed = [0u8; 32];
		// the system's random source does not fail on Linux once booted; a failure would only
		// leave the seed at zero, which still keys the HMAC (no worse than the plain hash)
		let _ = ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut seed);
		ring::hmac::Key::new(ring::hmac::HMAC_SHA256, &seed)
	});
	let mut ctx = ring::hmac::Context::with_key(key);
	ctx.update(user.as_bytes());
	ctx.update(b":");
	ctx.update(password.as_bytes());
	let mut out = [0u8; 32];
	out.copy_from_slice(ctx.sign().as_ref());
	out
}

/// The result of a bcrypt check several requests wait for (None: `Busy`).
type Checking = Arc<tokio::sync::OnceCell<Option<bool>>>;

/// Checks going on remembered at once; past it, those nobody waits for are forgotten.
const CHECKING_MAX: usize = 4096;

/// What `basic_auth` decided.
pub enum BasicVerdict {
	Allow(String),
	/// Why, for the access log (`auth_error`): `no_credentials`, `unknown_user` or
	/// `bad_password`. Neither the password nor the name tried is kept.
	Deny(&'static str),
	/// The users file could not be read.
	Unavailable,
	/// As many bcrypt checks as there are CPUs are running and many more wait (#356): 503.
	Busy,
}

/// bcrypt checks of the whole process at once: one per CPU (#356). More wait, up to
/// `BCRYPT_WAITING` per CPU for at most `BCRYPT_WAIT`; past that `Busy`.
static BCRYPT: std::sync::LazyLock<(tokio::sync::Semaphore, usize)> = std::sync::LazyLock::new(|| {
	let cpus = std::thread::available_parallelism().map_or(1, usize::from);
	(tokio::sync::Semaphore::new(cpus), cpus)
});
const BCRYPT_WAITING: usize = 8;
const BCRYPT_WAIT: Duration = Duration::from_secs(1);
static BCRYPT_WAITERS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// One request waiting for a bcrypt check.
struct Waiting;

impl Drop for Waiting {
	fn drop(&mut self) {
		BCRYPT_WAITERS.fetch_sub(1, Ordering::Relaxed);
	}
}

/// bcrypt on the blocking pool, at most one per CPU; None when too many wait.
async fn bcrypt_verify(password: String, hash: String) -> Option<bool> {
	let (slots, cpus) = &*BCRYPT;
	let permit = match slots.try_acquire() {
		Ok(p) => p,
		Err(_) => {
			if BCRYPT_WAITERS.fetch_add(1, Ordering::Relaxed) >= cpus * BCRYPT_WAITING {
				BCRYPT_WAITERS.fetch_sub(1, Ordering::Relaxed);
				return None;
			}
			let _waiting = Waiting;
			tokio::time::timeout(BCRYPT_WAIT, slots.acquire()).await.ok()?.ok()?
		}
	};
	// the place is held until bcrypt is done, also when the request is gone meanwhile
	tokio::task::spawn_blocking(move || {
		let _permit = permit;
		bcrypt::verify(password, &hash).unwrap_or(false)
	})
	.await
	.ok()
}

impl BasicAuth {
	pub fn new(name: &str, users_file: &str, realm: Option<&str>, keep_authorization: bool, user_header: Option<&str>) -> Result<BasicAuth, ApiError> {
		let what = format!("middleware {name}: users_file");
		let user_header = match user_header {
			Some(h) => Some(HeaderName::from_bytes(h.as_bytes()).map_err(|_| ApiError::invalid(format!("middleware {name}: user_header {h:?}")))?),
			None => None,
		};
		let realm = realm.unwrap_or(DEFAULT_REALM);
		if realm.contains('"') || crate::l7::header_value(realm).is_err() {
			return Err(ApiError::invalid(format!("middleware {name}: realm {realm:?}")));
		}
		Ok(BasicAuth {
			name: name.to_string(),
			users: SecretFile::open_at_most(users_file, &what, parse_users, crate::net::files::MAX_USERS_FILE)?,
			realm: realm.to_string(),
			keep_authorization,
			user_header,
			cache: Mutex::default(),
			checking: Mutex::default(),
		})
	}

	/// Checks `Authorization: Basic`. bcrypt runs on the blocking pool, one per CPU at once.
	pub async fn check(&self, headers: &HeaderMap) -> BasicVerdict {
		let Some(users) = self.users.get() else { return BasicVerdict::Unavailable };
		let Some((user, password)) = basic_credentials(headers) else { return BasicVerdict::Deny("no_credentials") };
		let key = credentials_key(&user, &password);
		let generation = Arc::as_ptr(&users) as usize;
		{
			let c = self.cache.lock().unwrap();
			if c.0 == generation && c.1.get(&key).is_some_and(|u| *u == user) {
				return BasicVerdict::Allow(user);
			}
		}
		// a user not in the file costs at least as much as a wrong password (#333): the password
		// is checked against the file's most expensive hash anyway, so the answer's time does
		// not tell which user names exist
		let known = users.map.get(&user);
		let Some(hash) = known.or(users.decoy.as_ref()).cloned() else { return BasicVerdict::Deny("unknown_user") };
		let known = known.is_some();
		let ok = match hash {
			Hash::Sha1(expected) => constant_time_eq(&Sha1::digest(password.as_bytes()), &expected),
			Hash::Apr1 { salt, hash } => constant_time_eq(apr1(password.as_bytes(), salt.as_bytes()).as_bytes(), hash.as_bytes()),
			Hash::Bcrypt(h) => match self.bcrypt_once(&key, generation, password, h).await {
				Some(ok) => ok,
				None => return BasicVerdict::Busy,
			},
		};
		if !known {
			return BasicVerdict::Deny("unknown_user");
		}
		if !ok {
			return BasicVerdict::Deny("bad_password");
		}
		let mut c = self.cache.lock().unwrap();
		if c.0 != generation || c.1.len() >= CACHE_MAX {
			*c = (generation, HashMap::new());
		}
		c.1.insert(key, user.clone());
		BasicVerdict::Allow(user)
	}

	/// `bcrypt_verify`, once for the requests with the same credentials at the same time.
	async fn bcrypt_once(&self, key: &[u8; 32], generation: usize, password: String, hash: String) -> Option<bool> {
		let mut h = Sha256::new();
		h.update(key);
		h.update(generation.to_le_bytes());
		let flight: [u8; 32] = h.finalize().into();
		let cell: Checking = {
			let mut m = self.checking.lock().unwrap_or_else(|e| e.into_inner());
			if m.len() >= CHECKING_MAX {
				m.retain(|_, c| Arc::strong_count(c) > 1);
			}
			m.entry(flight).or_default().clone()
		};
		let result = *cell.get_or_init(|| bcrypt_verify(password, hash)).await;
		let mut m = self.checking.lock().unwrap_or_else(|e| e.into_inner());
		if m.get(&flight).is_some_and(|c| Arc::ptr_eq(c, &cell)) {
			m.remove(&flight);
		}
		result
	}

	pub fn challenge(&self) -> HeaderValue {
		crate::l7::header_value(&format!("Basic realm=\"{}\"", self.realm)).unwrap_or(HeaderValue::from_static("Basic"))
	}
}

fn basic_credentials(headers: &HeaderMap) -> Option<(String, String)> {
	let value = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
	let (scheme, rest) = value.split_once(' ')?;
	if !scheme.eq_ignore_ascii_case("basic") {
		return None;
	}
	let decoded = base64::engine::general_purpose::STANDARD.decode(rest.trim()).ok()?;
	let text = String::from_utf8(decoded).ok()?;
	let (user, password) = text.split_once(':')?;
	Some((user.to_string(), password.to_string()))
}

/// RFC 7239's `Forwarded` as a client that is not a trusted proxy sent it, taken off the
/// request at its start (#333, `server.rs`): `forward_auth` with `trust_forward_header`
/// still sends it to the auth server.
#[derive(Clone, Debug)]
pub struct ClientForwarded(pub Vec<HeaderValue>);

/// `forward_auth`: what to ask and what to take from the answer.
#[derive(Debug)]
pub struct ForwardAuth {
	pub name: String,
	/// `address` as a service of its own, or a service of the rule (`service`, v0.4.3).
	pub service: Arc<crate::l7::backend::Service>,
	/// Path and query of `address`, or `path` with `service`; with `client_request`, the
	/// prefix of the client's path.
	pub path: String,
	/// Headers of the auth server's 2xx answer copied to the request for the backend.
	pub response_headers: Vec<HeaderName>,
	/// `response_headers: ["*"]` (v0.4.3): all but those about the answer itself.
	pub all_response_headers: bool,
	/// Headers of the client's request sent to the auth server; empty = all.
	pub request_headers: Vec<HeaderName>,
	pub trust_forward_header: bool,
	/// The time for one ask, with a service of the rule (`address` has it as its response time).
	pub limit: Option<Duration>,
	/// Envoy's ext_authz over gRPC (v0.4.3).
	pub grpc: bool,
	/// The client's method, path and Host (v0.4.3).
	pub client_request: bool,
	/// Statuses meaning "allowed" (default 200-299).
	pub allow: Vec<(u16, u16)>,
	/// Bytes of the client's body sent along (v0.4.3).
	pub forward_body: Option<u64>,
}

/// Headers of an auth server's answer never copied to the request (they describe the answer).
const ANSWER_ONLY: [&str; 6] = ["host", "content-length", "content-type", "content-encoding", "transfer-encoding", "date"];

/// What the client may say of where the request came from: dropped and set again by rproxy
/// unless `trust_forward_header` (`X-Real-IP` and RFC 7239's `Forwarded` too, #333).
pub const FORWARDED: [&str; 8] = [
	"x-forwarded-method",
	"x-forwarded-proto",
	"x-forwarded-host",
	"x-forwarded-uri",
	"x-forwarded-for",
	"x-forwarded-port",
	"x-real-ip",
	"forwarded",
];

impl ForwardAuth {
	/// Headers for the auth server: the client's (all, or `request_headers`),
	/// without hop-by-hop ones, and X-Forwarded-Method / Proto / Host / Uri / For and
	/// X-Real-IP (the client as rproxy sees it). `Forwarded` only with `trust_forward_header`.
	pub fn request_headers(&self, parts: &Parts, client: IpAddr, https: bool, host: &str) -> HeaderMap {
		let mut out = HeaderMap::new();
		for (name, value) in &parts.headers {
			let wanted = self.request_headers.is_empty() || self.request_headers.contains(name);
			if wanted && !is_hop_by_hop(name) && name != header::HOST && name != header::CONTENT_LENGTH {
				out.append(name.clone(), value.clone());
			}
		}
		if !self.trust_forward_header {
			for h in FORWARDED {
				out.remove(h);
			}
		} else if let Some(ClientForwarded(values)) = parts.extensions.get::<ClientForwarded>() {
			// the client's, taken off the request at its start: as a header the client sent
			// (only when `request_headers` lets it through), unless the rule set one since
			let wanted = self.request_headers.is_empty() || self.request_headers.contains(&header::FORWARDED);
			if wanted && !parts.headers.contains_key(header::FORWARDED) {
				for v in values {
					out.append(header::FORWARDED, v.clone());
				}
			}
		}
		let trust = self.trust_forward_header;
		let set = |out: &mut HeaderMap, name: &'static str, value: &str| {
			let name = HeaderName::from_static(name);
			if trust && out.contains_key(&name) {
				return;
			}
			if let Ok(v) = crate::l7::header_value(value) {
				out.insert(name, v);
			}
		};
		set(&mut out, "x-forwarded-method", parts.method.as_str());
		set(&mut out, "x-forwarded-proto", if https { "https" } else { "http" });
		set(&mut out, "x-forwarded-host", host);
		set(&mut out, "x-forwarded-uri", parts.uri.path_and_query().map(|p| p.as_str()).unwrap_or("/"));
		if trust {
			if let Some(v) = parts.headers.get("x-forwarded-for").and_then(|v| v.to_str().ok()) {
				if let Ok(v) = crate::l7::header_value(&format!("{v}, {client}")) {
					out.insert("x-forwarded-for", v);
				}
			}
		}
		set(&mut out, "x-forwarded-for", &client.to_string());
		set(&mut out, "x-real-ip", &client.to_string());
		out
	}

	/// Whether the auth server's status allows the request.
	pub fn allows(&self, status: u16) -> bool {
		self.allow.iter().any(|(a, b)| (*a..=*b).contains(&status))
	}

	/// After a 2xx: the named headers of the answer replace those of the request
	/// (all of them but those about the answer itself with `["*"]`).
	pub fn copy_answer(&self, answer: &HeaderMap, parts: &mut Parts) {
		if self.all_response_headers {
			for name in answer.keys() {
				if is_hop_by_hop(name) || ANSWER_ONLY.contains(&name.as_str()) {
					continue;
				}
				parts.headers.remove(name);
				for v in answer.get_all(name) {
					parts.headers.append(name.clone(), v.clone());
				}
			}
			return;
		}
		for name in &self.response_headers {
			parts.headers.remove(name);
			for v in answer.get_all(name) {
				parts.headers.append(name.clone(), v.clone());
			}
		}
	}
}

fn is_hop_by_hop(name: &HeaderName) -> bool {
	matches!(
		name.as_str(),
		"connection"
			| "keep-alive" | "proxy-connection"
			| "proxy-authenticate"
			| "proxy-authorization"
			| "te" | "trailer"
			| "transfer-encoding"
			| "upgrade" | "http2-settings"
	)
}

pub fn header_names(names: &[String], what: &str) -> Result<Vec<HeaderName>, ApiError> {
	names
		.iter()
		.map(|n| HeaderName::from_bytes(n.as_bytes()).map_err(|_| ApiError::invalid(format!("{what}: {n:?} is not a header name"))))
		.collect()
}

#[cfg(test)]
mod tests {
	use super::*;

	fn basic(user: &str, password: &str) -> HeaderMap {
		let mut h = HeaderMap::new();
		let v = base64::engine::general_purpose::STANDARD.encode(format!("{user}:{password}"));
		h.insert(header::AUTHORIZATION, crate::l7::header_value(&format!("Basic {v}")).unwrap());
		h
	}

	fn tempfile(name: &str, text: &str) -> PathBuf {
		let dir = std::env::temp_dir().join(format!("rproxy-auth-mw-{}-{name}", std::process::id()));
		std::fs::create_dir_all(&dir).unwrap();
		let p = dir.join("file");
		std::fs::write(&p, text).unwrap();
		p
	}

	#[test]
	fn credentials_keys_are_keyed_hashes() {
		use sha2::{Digest, Sha256};
		let k = credentials_key("alice", "secret");
		assert_eq!(k, credentials_key("alice", "secret"));
		assert_ne!(k, credentials_key("alice", "secreu"));
		assert_ne!(k, credentials_key("alicese", "cret"));
		// not the plain hash of the credentials
		let plain: [u8; 32] = Sha256::digest(b"alice:secret").into();
		assert_ne!(k, plain);
	}

	#[test]
	fn htpasswd_lines() {
		crate::net::files::private_umask();
		let bc = bcrypt::hash("pw", 4).unwrap();
		let sha = format!("{{SHA}}{}", base64::engine::general_purpose::STANDARD.encode(Sha1::digest(b"pw")));
		let users = parse_htpasswd(&format!("# c\nalice:{bc}\nbob:{sha}\n")).unwrap();
		assert!(matches!(users["alice"], Hash::Bcrypt(_)));
		assert!(matches!(users["bob"], Hash::Sha1(_)));
		// htpasswd -mb /dev/stdout user pw (Apache's own test vector style)
		let apr = parse_htpasswd("dave:$apr1$r31.....$ARC3pREO82RIm0aQ2zszC0\n").unwrap();
		assert!(matches!(&apr["dave"], Hash::Apr1 { .. }));
		for (bad, want) in [
			("carol:$apr1$abc$def", "malformed"),
			("carol:plain", "only bcrypt"),
			("nocolon", "user:hash"),
			("", "no users"),
			("{SHA}", "user:hash"),
		] {
			let e = parse_htpasswd(bad).unwrap_err();
			assert!(e.contains(want), "{bad}: {e}");
		}
		assert!(parse_htpasswd(&format!("a:{bc}\na:{bc}")).unwrap_err().contains("twice"));
	}

	#[test]
	fn apr1_matches_htpasswd() {
		crate::net::files::private_umask();
		// `openssl passwd -apr1 -salt r31..... password`
		assert_eq!(apr1(b"password", b"r31....."), "ARC3pREO82RIm0aQ2zszC0");
		assert_ne!(apr1(b"Password", b"r31....."), "ARC3pREO82RIm0aQ2zszC0");
	}

	#[tokio::test]
	async fn basic_auth_checks_and_reloads() {
		crate::net::files::private_umask();
		let file = tempfile("basic", &format!("alice:{}\n", bcrypt::hash("secret", 4).unwrap()));
		let b = BasicAuth::new("auth", file.to_str().unwrap(), None, false, Some("X-User")).unwrap();
		assert!(matches!(b.check(&basic("alice", "secret")).await, BasicVerdict::Allow(u) if u == "alice"));
		assert!(matches!(b.check(&basic("alice", "secret")).await, BasicVerdict::Allow(_)), "cached");
		assert!(matches!(b.check(&basic("alice", "wrong")).await, BasicVerdict::Deny("bad_password")));
		assert!(matches!(b.check(&basic("mallory", "secret")).await, BasicVerdict::Deny("unknown_user")));
		assert!(matches!(b.check(&HeaderMap::new()).await, BasicVerdict::Deny("no_credentials")));
		assert_eq!(b.challenge(), "Basic realm=\"rproxy\"");

		// a new file takes over (SIGHUP forces the check); the cache does not outlive it
		std::fs::write(&file, format!("alice:{}\n", bcrypt::hash("new", 4).unwrap())).unwrap();
		b.users.reload(true);
		assert!(matches!(b.check(&basic("alice", "secret")).await, BasicVerdict::Deny(_)));
		assert!(matches!(b.check(&basic("alice", "new")).await, BasicVerdict::Allow(_)));
		// a broken file keeps the current users
		std::fs::write(&file, "garbage").unwrap();
		b.users.reload(true);
		assert!(matches!(b.check(&basic("alice", "new")).await, BasicVerdict::Allow(_)));
		std::fs::remove_dir_all(file.parent().unwrap()).unwrap();
	}

	#[tokio::test]
	async fn unknown_users_cost_as_much_as_wrong_passwords() {
		// #333: a name not in the file is checked against a hash of the file anyway, and
		// is refused even when the password is that hash's
		crate::net::files::private_umask();
		let file = tempfile("decoy", "alice:{SHA}5en6G6MezRroT3XKqkdPOmY/BfQ=\n");
		let b = BasicAuth::new("auth", file.to_str().unwrap(), None, false, None).unwrap();
		assert!(matches!(b.check(&basic("alice", "secret")).await, BasicVerdict::Allow(_)));
		assert!(matches!(b.check(&basic("mallory", "secret")).await, BasicVerdict::Deny("unknown_user")));
		// the most expensive hash of the file is the one used
		let users = parse_users(&format!(
			"a:{{SHA}}5en6G6MezRroT3XKqkdPOmY/BfQ=\nb:{}\nc:$apr1$r31.....$ARC3pREO82RIm0aQ2zszC0\nd:{}\n",
			bcrypt::hash("x", 5).unwrap(),
			bcrypt::hash("x", 4).unwrap()
		))
		.unwrap();
		assert!(matches!(&users.decoy, Some(Hash::Bcrypt(h)) if h.starts_with("$2b$05$")));
		// with bcrypt the time is that of a wrong password
		std::fs::write(&file, format!("alice:{}\n", bcrypt::hash("secret", 8).unwrap())).unwrap();
		b.users.reload(true);
		let timed = |user: &'static str| {
			let b = &b;
			async move {
				let start = Instant::now();
				for _ in 0..3 {
					assert!(matches!(b.check(&basic(user, "wrong")).await, BasicVerdict::Deny(_)));
				}
				start.elapsed()
			}
		};
		let (wrong, unknown) = (timed("alice").await, timed("mallory").await);
		assert!(unknown * 3 > wrong, "unknown user {unknown:?}, wrong password {wrong:?}");
		std::fs::remove_dir_all(file.parent().unwrap()).unwrap();
	}

	#[test]
	fn missing_or_bad_files_are_configuration_errors() {
		crate::net::files::private_umask();
		let e = BasicAuth::new("a", "/nonexistent/rproxy/users", None, false, None).unwrap_err();
		assert!(e.message.contains("users_file"), "{}", e.message);
		let file = tempfile("bad", "alice:plain\n");
		// the answer does not show the file's lines (a user name), the log does (#333)
		let e = BasicAuth::new("a", file.to_str().unwrap(), None, false, None).unwrap_err();
		assert!(e.message.contains("users_file") && e.message.contains("cannot be used") && !e.message.contains("alice"), "{}", e.message);
		assert!(BasicAuth::new("a", file.to_str().unwrap(), Some("a\"b"), false, None).is_err());
		std::fs::remove_dir_all(file.parent().unwrap()).unwrap();
	}

	#[test]
	fn forward_auth_headers() {
		crate::net::files::private_umask();
		let service = Arc::new(crate::l7::backend::Service::single("http://127.0.0.1:1/auth").unwrap());
		let mut fa = ForwardAuth {
			name: "fa".into(),
			service,
			path: "/auth".into(),
			response_headers: vec![HeaderName::from_static("x-user")],
			all_response_headers: false,
			request_headers: vec![],
			trust_forward_header: false,
			limit: None,
			grpc: false,
			client_request: false,
			allow: vec![(200, 299)],
			forward_body: None,
		};
		let req = hyper::Request::post("/app/x?y=1")
			.header("cookie", "a=b")
			.header("x-forwarded-for", "6.6.6.6")
			.header("x-forwarded-host", "evil")
			.header("x-real-ip", "6.6.6.6")
			.header("forwarded", "for=6.6.6.6;host=evil")
			.header("connection", "keep-alive")
			.body(())
			.unwrap();
		let (parts, _) = req.into_parts();
		let client: IpAddr = "10.0.0.9".parse().unwrap();
		let h = fa.request_headers(&parts, client, true, "a.example");
		assert_eq!(h["x-forwarded-method"], "POST");
		assert_eq!(h["x-forwarded-proto"], "https");
		assert_eq!(h["x-forwarded-host"], "a.example");
		assert_eq!(h["x-forwarded-uri"], "/app/x?y=1");
		assert_eq!(h["x-forwarded-for"], "10.0.0.9");
		// the client's own X-Real-IP and Forwarded do not reach the auth server (#333)
		assert_eq!(h["x-real-ip"], "10.0.0.9");
		assert!(!h.contains_key("forwarded"));
		assert_eq!(h["cookie"], "a=b");
		assert!(!h.contains_key("connection"));

		fa.trust_forward_header = true;
		let h = fa.request_headers(&parts, client, true, "a.example");
		assert_eq!(h["x-forwarded-host"], "evil");
		assert_eq!(h["x-forwarded-for"], "6.6.6.6, 10.0.0.9");
		assert_eq!((h["x-real-ip"].as_bytes(), h["forwarded"].as_bytes()), (&b"6.6.6.6"[..], &b"for=6.6.6.6;host=evil"[..]));

		// a client's Forwarded taken off the request at its start (#333) goes back to the auth
		// server only with trust_forward_header; a value the rule set wins
		let (mut taken, _) = hyper::Request::get("/").body(()).unwrap().into_parts();
		taken.extensions.insert(ClientForwarded(vec![HeaderValue::from_static("for=6.6.6.6")]));
		assert_eq!(fa.request_headers(&taken, client, true, "a")["forwarded"], "for=6.6.6.6");
		taken.headers.insert("forwarded", HeaderValue::from_static("for=192.0.2.1"));
		assert_eq!(fa.request_headers(&taken, client, true, "a").get_all("forwarded").iter().collect::<Vec<_>>(), ["for=192.0.2.1"]);
		fa.trust_forward_header = false;
		assert!(!fa.request_headers(&taken, client, true, "a").contains_key("forwarded"));
		fa.trust_forward_header = true;
		// request_headers decides for the client's value too; a value the rule set (not listed)
		// is not replaced by the client's
		fa.request_headers = vec![HeaderName::from_static("authorization")];
		assert!(!fa.request_headers(&taken, client, true, "a").contains_key("forwarded"), "the rule's, not listed, not the client's");
		taken.headers.remove("forwarded");
		assert!(!fa.request_headers(&taken, client, true, "a").contains_key("forwarded"), "not listed");
		fa.request_headers = vec![HeaderName::from_static("forwarded")];
		assert_eq!(fa.request_headers(&taken, client, true, "a")["forwarded"], "for=6.6.6.6", "listed");
		fa.request_headers = vec![];

		fa.request_headers = vec![HeaderName::from_static("x-none")];
		assert!(!fa.request_headers(&parts, client, true, "a").contains_key("cookie"));

		let mut answer = HeaderMap::new();
		answer.insert("x-user", HeaderValue::from_static("alice"));
		answer.insert("x-other", HeaderValue::from_static("1"));
		let (mut parts, _) = hyper::Request::get("/").header("x-user", "forged").body(()).unwrap().into_parts();
		fa.copy_answer(&answer, &mut parts);
		assert_eq!(parts.headers["x-user"], "alice");
		assert!(!parts.headers.contains_key("x-other"));
		// ["*"]: all, but not those about the answer
		fa.all_response_headers = true;
		answer.insert("content-length", HeaderValue::from_static("99"));
		answer.insert("connection", HeaderValue::from_static("close"));
		let (mut parts, _) = hyper::Request::post("/").header("content-length", "5").body(()).unwrap().into_parts();
		fa.copy_answer(&answer, &mut parts);
		assert_eq!((parts.headers["x-user"].as_bytes(), parts.headers["x-other"].as_bytes()), (&b"alice"[..], &b"1"[..]));
		assert_eq!(parts.headers["content-length"], "5");
		assert!(!parts.headers.contains_key("connection"));
		assert!(fa.allows(204) && !fa.allows(302));
	}
}
