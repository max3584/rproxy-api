use std::io;
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, RwLock};

use crate::control::hardening::{ClientAuth, Lockout, LockoutConfig};

use serde::Deserialize;
use sha2::{Digest, Sha256};

/// What a token may do.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
pub enum Scope {
	#[serde(rename = "rules:read")]
	RulesRead,
	#[serde(rename = "rules:write")]
	RulesWrite,
	#[serde(rename = "metrics:read")]
	MetricsRead,
	/// Rules with ACME certificates (`tls.certificates[].acme`), and the ACME
	/// operations (`POST /acme/...`, over the Unix socket by default).
	#[serde(rename = "acme:write")]
	AcmeWrite,
	/// `GET /certs` (v0.4.2, #240).
	#[serde(rename = "certs:read")]
	CertsRead,
	/// `PUT` / `DELETE /certs/{name}` (v0.4.2, #240).
	#[serde(rename = "certs:write")]
	CertsWrite,
	/// Everything.
	#[serde(rename = "admin")]
	Admin,
}

impl Scope {
	pub fn as_str(self) -> &'static str {
		match self {
			Scope::RulesRead => "rules:read",
			Scope::RulesWrite => "rules:write",
			Scope::MetricsRead => "metrics:read",
			Scope::AcmeWrite => "acme:write",
			Scope::CertsRead => "certs:read",
			Scope::CertsWrite => "certs:write",
			Scope::Admin => "admin",
		}
	}
}

/// The caller of a request, once its token is accepted.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Principal {
	/// The token's name (`token-1`… for the one-per-line format, empty without authentication).
	pub name: String,
	scopes: Vec<Scope>,
	/// Listen ports the token may create, change or delete rules on.
	ports: Option<(u16, u16)>,
	/// Rules this token creates, changes or deletes are stored in `rproxy_rules` (#144, v0.4).
	pub persist: bool,
	/// How the request was authenticated, for the audit log (#167): `token`,
	/// `cert` or `token+cert` (empty without a token file).
	pub auth: &'static str,
	/// Name prefixes of the rule sets the token may create, change or delete
	/// (`allow_rulesets`; None: any). Security review M3.
	rulesets: Option<Vec<String>>,
	/// Name prefixes of the stored certificates (#240) the token may put,
	/// delete, read and use in rules (`allow_certs`; None: any).
	certs: Option<Vec<String>>,
	/// Rules the token may have (its own and those of its rule sets; `max_rules`, #358).
	pub max_rules: Option<usize>,
	/// Rule sets the token may own (`max_rulesets`, #358).
	pub max_rulesets: Option<usize>,
	/// `allow_freebind: true` of the token file (#358).
	allow_freebind: bool,
	/// `allow_restored: true` of the token file (#401): may change and delete rules whose
	/// creator is not known (restored from the UI's `forward_rules`), as `admin` may.
	allow_restored: bool,
	/// `group` of the token file (v0.5.5, docs/DESIGN-v0.5.md 9.2): the token may change and
	/// delete what the tokens of its group made, too.
	group: Option<String>,
	/// The groups of the token file the request was accepted with (token name → group and the
	/// token's `max_rules`, the
	/// tokens with a group only): the owner checks, also those under the rules lock, judge by
	/// it, so a reload in between does not change the answer within the request.
	groups: Arc<HashMap<String, (String, Option<usize>)>>,
}

impl Principal {
	/// Without a token file every request is allowed.
	fn anonymous() -> Self {
		Principal {
			name: String::new(),
			scopes: vec![Scope::Admin],
			ports: None,
			persist: false,
			auth: "",
			rulesets: None,
			certs: None,
			max_rules: None,
			max_rulesets: None,
			allow_freebind: false,
			allow_restored: false,
			group: None,
			groups: Arc::default(),
		}
	}

	/// The token's `group` (v0.5.5), for the audit log.
	pub fn group(&self) -> Option<&str> {
		self.group.as_deref()
	}

	/// Whether what the token `owner` made counts as this token's (v0.5.5): its own, or of a
	/// token of the same `group` in the token file the request was accepted with. A token that
	/// is no longer in the file is no group's.
	pub fn same_owner(&self, owner: &str) -> bool {
		owner == self.name || self.group.as_ref().is_some_and(|g| self.groups.get(owner).is_some_and(|(o, _)| o == g))
	}

	/// `max_rules` of `owner` when it is a token of this token's group (v0.5.5): what a change of
	/// its rule set by this token is held to besides this token's own. None: not of the group.
	pub fn member_max_rules(&self, owner: &str) -> Option<Option<usize>> {
		if owner == self.name {
			return Some(self.max_rules);
		}
		self.same_owner(owner).then(|| self.groups.get(owner).and_then(|(_, max)| *max))
	}

	/// Whether the token may ask for `listen_freebind` (#358): `admin`, `allow_freebind: true`,
	/// or (`in_ruleset`) a rule set's `PUT` by a token limited by `allow_rulesets` — what
	/// rproxy-gateway's token is, which sets it for Gateways with `spec.addresses`.
	pub fn may_freebind(&self, in_ruleset: bool) -> bool {
		self.has(Scope::Admin) || self.allow_freebind || (in_ruleset && self.rulesets.is_some())
	}

	/// `may_freebind(true)` holds only because of `allow_rulesets` (logged once, #358).
	pub fn freebind_by_rulesets_only(&self) -> bool {
		!self.has(Scope::Admin) && !self.allow_freebind && self.rulesets.is_some()
	}

	pub fn has(&self, scope: Scope) -> bool {
		self.scopes.iter().any(|s| *s == scope || *s == Scope::Admin)
	}

	/// Whether the listen ports `first..=last` are all within `allow_listen_ports`.
	pub fn may_use_ports(&self, first: u16, last: u16) -> bool {
		self.ports.is_none_or(|(lo, hi)| lo <= first && last <= hi)
	}

	/// Whether the token may change rule set `name` (`allow_rulesets`).
	pub fn may_use_ruleset(&self, name: &str) -> Result<(), crate::error::ApiError> {
		match &self.rulesets {
			Some(prefixes) if !prefixes.iter().any(|p| name.starts_with(p.as_str())) => Err(crate::error::ApiError::forbidden(format!(
				"this token may not change rule set {name:?} (allow_rulesets: {})",
				prefixes.join(", ")
			))),
			_ => Ok(()),
		}
	}

	/// Whether the token may change or delete a rule of `owner` (#401): `admin` any rule, the
	/// others their own (`created_by`, or the creator rproxy remembers) and those of the tokens
	/// of their `group` (v0.5.5, `same_owner`), and rules whose creator is not known only with
	/// `allow_restored`. Static rules and rules of sets are refused elsewhere (`409 static`,
	/// `409 owned`).
	pub fn may_change(&self, owner: &crate::net::protected::Owner) -> bool {
		use crate::net::protected::Owner;
		self.has(Scope::Admin)
			|| match owner {
				Owner::Static => true,
				Owner::Token(name) => self.same_owner(name),
				Owner::Restored => self.allow_restored,
			}
	}

	/// Whether the token is limited to some stored certificates (`allow_certs`): it may
	/// not name files in rules then (#319), which would get around the limit.
	pub fn limited_to_stored_certs(&self) -> bool {
		self.certs.is_some()
	}

	/// Whether the token may use the stored certificate `name` (`allow_certs`).
	pub fn may_use_cert(&self, name: &str) -> Result<(), crate::error::ApiError> {
		match &self.certs {
			Some(prefixes) if !prefixes.iter().any(|p| name.starts_with(p.as_str())) => Err(crate::error::ApiError::forbidden(format!(
				"this token may not use certificate {name:?} (allow_certs: {})",
				prefixes.join(", ")
			))),
			_ => Ok(()),
		}
	}
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Secret {
	Plain(String),
	Sha256([u8; 32]),
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Token {
	/// None: authenticated by the client certificate alone.
	secret: Option<Secret>,
	/// The client certificate's name the request must come with (#167).
	client_cert: Option<String>,
	principal: Principal,
	expires: Option<time::Date>,
}

/// One entry of the YAML token file.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TokenEntry {
	name: String,
	/// Required unless `client_cert` is given; with both, both must match.
	#[serde(default)]
	sha256: Option<String>,
	/// The client certificate's name (a DNS or URI SAN, else the CN) for the
	/// control API's mTLS (#167, v0.4).
	#[serde(default)]
	client_cert: Option<String>,
	/// Store the rules this token changes in `rproxy_rules` (#144, v0.4; default false).
	#[serde(default)]
	persist: bool,
	scopes: Vec<Scope>,
	#[serde(default)]
	allow_listen_ports: Option<String>,
	/// Name prefixes of the rule sets this token may change (security review M3).
	#[serde(default)]
	allow_rulesets: Option<Vec<String>>,
	/// Name prefixes of the stored certificates this token may use (#240, v0.4.2).
	#[serde(default)]
	allow_certs: Option<Vec<String>>,
	/// Rules this token may have (#358; default: only the process's limit).
	#[serde(default)]
	max_rules: Option<usize>,
	/// Rule sets this token may own (#358).
	#[serde(default)]
	max_rulesets: Option<usize>,
	/// Rules with `listen_freebind` without `admin` (#358).
	#[serde(default)]
	allow_freebind: bool,
	/// Change and delete rules whose creator is not known (#401; the UI's token).
	#[serde(default)]
	allow_restored: bool,
	/// Change and delete what the tokens of the same group made (v0.5.5).
	#[serde(default)]
	group: Option<String>,
	#[serde(default)]
	expires: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TokenDoc {
	tokens: Vec<TokenEntry>,
}

fn invalid(path: &std::path::Path, message: impl std::fmt::Display) -> io::Error {
	io::Error::new(io::ErrorKind::InvalidData, format!("{}: {message}", path.display()))
}

fn parse_hex(s: &str) -> Option<[u8; 32]> {
	let s = s.trim();
	if s.len() != 64 {
		return None;
	}
	let mut out = [0u8; 32];
	for (i, byte) in out.iter_mut().enumerate() {
		*byte = u8::from_str_radix(s.get(i * 2..i * 2 + 2)?, 16).ok()?;
	}
	Some(out)
}

fn parse_ports(s: &str) -> Option<(u16, u16)> {
	let (lo, hi) = s.split_once('-').unwrap_or((s, s));
	let (lo, hi): (u16, u16) = (lo.trim().parse().ok()?, hi.trim().parse().ok()?);
	(lo >= 1 && lo <= hi).then_some((lo, hi))
}

fn parse_date(s: &str) -> Option<time::Date> {
	let mut it = s.trim().splitn(3, '-');
	let year: i32 = it.next()?.parse().ok()?;
	let month: u8 = it.next()?.parse().ok()?;
	let day: u8 = it.next()?.parse().ok()?;
	time::Date::from_calendar_date(year, time::Month::try_from(month).ok()?, day).ok()
}

/// The mistakes of one entry of the YAML token file, in the order the load reports
/// them (it stops at the first); `earlier`: the entries before it. Each message
/// starts with the entry's name.
fn entry_problems(e: &TokenEntry, earlier: &[TokenEntry]) -> Vec<String> {
	let mut problems = vec![];
	if e.name.is_empty() || earlier.iter().any(|t| t.name == e.name) {
		problems.push(format!("token names must be unique and not empty: {:?}", e.name));
	}
	if let Some(name) = &e.client_cert {
		if name.trim().is_empty() || name.contains(char::is_whitespace) {
			problems.push(format!("{}: client_cert must be a certificate name (DNS or URI SAN, or CN)", e.name));
		}
		// a certificate alone must point at one token
		if e.sha256.is_none() && earlier.iter().any(|t| t.sha256.is_none() && t.client_cert.as_deref() == Some(name.as_str())) {
			problems.push(format!("{}: another token without sha256 has client_cert {name}", e.name));
		}
	}
	if e.sha256.is_none() && e.client_cert.is_none() {
		problems.push(format!("{}: give sha256 (sha256sum of the token) or client_cert", e.name));
	}
	if e.sha256.as_deref().is_some_and(|s| parse_hex(s).is_none()) {
		problems.push(format!("{}: sha256 must be 64 hex digits (sha256sum of the token)", e.name));
	}
	if e.allow_rulesets.as_ref().is_some_and(|p| p.is_empty() || p.iter().any(|p| p.is_empty())) {
		problems.push(format!("{}: allow_rulesets must list name prefixes (none empty)", e.name));
	}
	if e.allow_certs.as_ref().is_some_and(|p| p.is_empty() || p.iter().any(|p| p.is_empty())) {
		problems.push(format!("{}: allow_certs must list name prefixes (none empty)", e.name));
	}
	if e.scopes.is_empty() {
		problems.push(format!("{}: scopes must not be empty", e.name));
	}
	if let Some(p) = e.allow_listen_ports.as_deref().filter(|p| parse_ports(p).is_none()) {
		problems.push(format!("{}: allow_listen_ports: {p}", e.name));
	}
	if let Some(d) = e.expires.as_deref().filter(|d| parse_date(d).is_none()) {
		problems.push(format!("{}: expires must be YYYY-MM-DD: {d}", e.name));
	}
	if let Some(g) = e.group.as_deref().filter(|g| !group_name(g)) {
		problems.push(format!("{}: group must be 1 to 64 of A-Z a-z 0-9 . _ -: {g:?}", e.name));
	}
	problems
}

/// The form of a `group` name (v0.5.5): `[A-Za-z0-9._-]{1,64}`.
fn group_name(name: &str) -> bool {
	(1..=64).contains(&name.len()) && name.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// An entry `entry_problems` found nothing wrong with.
fn entry_token(e: TokenEntry) -> Token {
	let secret = e.sha256.as_deref().and_then(parse_hex).map(Secret::Sha256);
	let auth = match (&secret, &e.client_cert) {
		(Some(_), Some(_)) => "token+cert",
		(None, _) => "cert",
		_ => "token",
	};
	Token {
		secret,
		client_cert: e.client_cert,
		principal: Principal {
			name: e.name,
			scopes: e.scopes,
			ports: e.allow_listen_ports.as_deref().and_then(parse_ports),
			persist: e.persist,
			auth,
			rulesets: e.allow_rulesets,
			certs: e.allow_certs,
			max_rules: e.max_rules,
			max_rulesets: e.max_rulesets,
			allow_freebind: e.allow_freebind,
			allow_restored: e.allow_restored,
			group: e.group,
			groups: Arc::default(),
		},
		expires: e.expires.as_deref().and_then(parse_date),
	}
}

/// Gives every token the groups of the file (v0.5.5): token name → group. An `admin` token's
/// group has no effect (`--check` says so): it may change everything, and what it made stays
/// admin's alone.
fn with_groups(mut tokens: Vec<Token>) -> Vec<Token> {
	for t in tokens.iter_mut().filter(|t| t.principal.scopes.contains(&Scope::Admin)) {
		t.principal.group = None;
	}
	let groups: Arc<HashMap<String, (String, Option<usize>)>> = Arc::new(
		tokens.iter().filter_map(|t| t.principal.group.clone().map(|g| (t.principal.name.clone(), (g, t.principal.max_rules)))).collect(),
	);
	for t in &mut tokens {
		t.principal.groups = groups.clone();
	}
	tokens
}

/// Whether the token file is the YAML one (`tokens:`) rather than one token per line.
fn is_structured(text: &str) -> bool {
	text.lines().any(|l| l.trim_start().starts_with("tokens:"))
}

/// The lines of the one-per-line format that hold a token: (line number, token).
fn token_lines(text: &str) -> impl Iterator<Item = (usize, &str)> {
	text.lines().enumerate().map(|(i, l)| (i + 1, l.trim())).filter(|(_, l)| !l.is_empty() && !l.starts_with('#'))
}

/// The token file: either one token per line (each with every permission), or
/// YAML with `tokens:` (named tokens stored as SHA-256, with scopes).
fn read_tokens(path: &PathBuf) -> io::Result<Vec<Token>> {
	let text = std::fs::read_to_string(path)?;
	let tokens: Vec<Token> = if is_structured(&text) {
		let value: serde_json::Value = crate::config::yaml(&text).map_err(|e| invalid(path, e))?;
		let doc: TokenDoc = serde_json::from_value(value).map_err(|e| invalid(path, e))?;
		for (i, e) in doc.tokens.iter().enumerate() {
			if let Some(problem) = entry_problems(e, &doc.tokens[..i]).into_iter().next() {
				return Err(invalid(path, problem));
			}
		}
		with_groups(doc.tokens.into_iter().map(entry_token).collect())
	} else {
		token_lines(&text)
			.enumerate()
			.map(|(i, (_, l))| Token {
				secret: Some(Secret::Plain(l.to_string())),
				client_cert: None,
				principal: Principal {
					name: format!("token-{}", i + 1),
					scopes: vec![Scope::Admin],
					ports: None,
					persist: false,
					auth: "token",
					rulesets: None,
					certs: None,
					max_rules: None,
					max_rulesets: None,
					allow_freebind: false,
					allow_restored: false,
					group: None,
					groups: Arc::default(),
				},
				expires: None,
			})
			.collect()
	};
	if tokens.is_empty() {
		return Err(invalid(path, "no tokens"));
	}
	Ok(tokens)
}

/// What `check_file` found in a token file (`rproxy-api --check`).
#[derive(Debug, Default)]
pub struct FileCheck {
	/// `lines` (one token per line) or `yaml`; empty when the file could not be read.
	pub format: &'static str,
	/// The tokens the file has (entries without mistakes).
	pub tokens: usize,
	/// Entries with mistakes (not in `tokens`).
	pub invalid: usize,
	/// (where: `name (line n)`, `line n` or empty for the whole file, what).
	pub errors: Vec<(String, String)>,
	pub warnings: Vec<(String, String)>,
}

/// Plain tokens shorter than this are reported (`check_file`).
const SHORT_TOKEN: usize = 16;

/// `rproxy-api --check`: the token file as the startup and reloads read it, with every
/// mistake (not only the first) and where it is, and what is allowed but probably
/// not meant (warnings). Errors are what stops the startup; a file that exists but
/// cannot be read is a warning (the control API then refuses everything until it can).
/// `client_auth`: `--tls-client-auth`; `warn_days`: `--token-warn-days`; `database`:
/// whether `RPROXY_DATABASE_URL` is set (`persist`).
pub fn check_file(path: &std::path::Path, client_auth: ClientAuth, warn_days: u64, today: time::Date, database: bool) -> FileCheck {
	let mut c = FileCheck::default();
	let text = match std::fs::read_to_string(path) {
		Ok(t) => t,
		Err(e) if matches!(e.kind(), io::ErrorKind::NotFound | io::ErrorKind::InvalidData) => {
			c.errors.push((String::new(), format!("{}: {e}", path.display())));
			return c;
		}
		Err(e) => {
			c.warnings.push((
				String::new(),
				format!("{}: {e}; the control API refuses every request until the file can be read (SIGHUP)", path.display()),
			));
			return c;
		}
	};
	if is_structured(&text) {
		c.format = "yaml";
		check_yaml(&text, client_auth, warn_days, today, database, &mut c);
	} else {
		c.format = "lines";
		check_lines(&text, &mut c);
	}
	if c.tokens == 0 && c.errors.is_empty() {
		c.errors.push((String::new(), "no tokens".into()));
	}
	c
}

fn check_lines(text: &str, c: &mut FileCheck) {
	let mut seen: Vec<(&str, usize)> = vec![];
	for (n, token) in token_lines(text) {
		let at = format!("line {n}");
		c.tokens += 1;
		if let Some((_, first)) = seen.iter().find(|(t, _)| *t == token) {
			c.warnings.push((at.clone(), format!("the same token as line {first}")));
		} else {
			seen.push((token, n));
		}
		let yaml_like = ["name:", "sha256:", "scopes:", "- name:", "- {"].iter().any(|k| token.starts_with(k));
		if yaml_like {
			c.warnings.push((at, "looks like YAML, but the file has no `tokens:` line: it is read as one token per line, and this whole line is a token".into()));
		} else if token.contains(char::is_whitespace) {
			c.warnings.push((at, "the token has a space in it; it is used as written".into()));
		} else if token.chars().count() < SHORT_TOKEN {
			c.warnings.push((at, format!("short token ({} characters; use at least {SHORT_TOKEN}, e.g. openssl rand -hex 32)", token.chars().count())));
		}
	}
}

/// The line of the `n`th entry named `name` (1-based), for messages.
fn entry_line(text: &str, name: &str, nth: usize) -> Option<usize> {
	text.lines()
		.enumerate()
		.filter(|(_, l)| {
			let l = l.trim_start().trim_start_matches('-').trim_start().trim_start_matches('{').trim_start();
			l.strip_prefix("name:").is_some_and(|v| {
				let v = v.split([',', '}', '#']).next().unwrap_or_default().trim().trim_matches(['"', '\'']);
				v == name
			})
		})
		.nth(nth)
		.map(|(i, _)| i + 1)
}

/// The fields of an entry of the token file (`TokenEntry`).
const ENTRY_FIELDS: &[&str] = &[
	"name",
	"sha256",
	"client_cert",
	"persist",
	"scopes",
	"allow_listen_ports",
	"allow_rulesets",
	"allow_certs",
	"max_rules",
	"max_rulesets",
	"allow_freebind",
	"allow_restored",
	"group",
	"expires",
];

/// An entry without its unknown fields and scopes, what was wrong with them, and
/// whether scopes were left out (`check_yaml`).
fn known_parts(item: &serde_json::Value) -> (serde_json::Value, Vec<String>, bool) {
	let mut problems = vec![];
	let mut dropped = false;
	let Some(map) = item.as_object() else { return (item.clone(), problems, dropped) };
	let mut out = serde_json::Map::new();
	for (key, value) in map {
		if !ENTRY_FIELDS.contains(&key.as_str()) {
			let expected: Vec<String> = ENTRY_FIELDS.iter().map(|f| format!("`{f}`")).collect();
			problems.push(format!("unknown field `{key}`, expected one of {}", expected.join(", ")));
			continue;
		}
		let value = match (key.as_str(), value.as_array()) {
			("scopes", Some(scopes)) => {
				let mut kept = vec![];
				for s in scopes {
					match serde_json::from_value::<Scope>(s.clone()) {
						Ok(_) => kept.push(s.clone()),
						Err(e) => {
							problems.push(format!("scopes: {e}"));
							dropped = true;
						}
					}
				}
				serde_json::Value::Array(kept)
			}
			_ => value.clone(),
		};
		out.insert(key.clone(), value);
	}
	(serde_json::Value::Object(out), problems, dropped)
}

fn check_yaml(text: &str, client_auth: ClientAuth, warn_days: u64, today: time::Date, database: bool, c: &mut FileCheck) {
	let value: serde_json::Value = match crate::config::yaml(text) {
		Ok(v) => v,
		Err(e) => {
			c.errors.push((String::new(), e.to_string()));
			return;
		}
	};
	let Some(map) = value.as_object() else {
		c.errors.push((String::new(), "the file must be a mapping with `tokens:`".into()));
		return;
	};
	for key in map.keys().filter(|k| *k != "tokens") {
		c.errors.push((String::new(), format!("unknown field `{key}`, expected `tokens`")));
	}
	let Some(items) = map.get("tokens").and_then(|t| t.as_array()) else {
		c.errors.push((String::new(), "`tokens` must be a list".into()));
		return;
	};
	let mut entries: Vec<TokenEntry> = vec![];
	let mut labels: Vec<String> = vec![];
	// per entry of `entries`: no mistake so far
	let mut valid: Vec<bool> = vec![];
	let mut named: Vec<String> = vec![];
	for (i, item) in items.iter().enumerate() {
		let name = item.get("name").and_then(|n| n.as_str()).unwrap_or_default().to_string();
		let line = (!name.is_empty()).then(|| entry_line(text, &name, named.iter().filter(|n| **n == name).count())).flatten();
		named.push(name.clone());
		let label = match (name.is_empty(), line) {
			(false, Some(l)) => format!("{name} (line {l})"),
			(false, None) => name.clone(),
			(true, _) => format!("tokens[{i}]"),
		};
		// unknown fields and scopes are reported, then left out to find the entry's other mistakes
		let (item, mut problems, dropped_scopes) = known_parts(item);
		match serde_json::from_value::<TokenEntry>(item) {
			Ok(e) => {
				let prefix = format!("{}: ", e.name);
				let empty_scopes = format!("{}scopes must not be empty", prefix);
				problems.extend(entry_problems(&e, &entries).into_iter().filter(|p| !(dropped_scopes && *p == empty_scopes)));
				valid.push(problems.is_empty());
				for p in problems {
					c.errors.push((label.clone(), p.strip_prefix(&prefix).map(str::to_string).unwrap_or(p)));
				}
				entries.push(e);
				labels.push(label);
			}
			Err(e) => {
				problems.push(e.to_string());
				c.errors.extend(problems.into_iter().map(|p| (label.clone(), p)));
			}
		}
	}
	for (i, e) in entries.iter().enumerate() {
		let at = &labels[i];
		if e.client_cert.is_some() && client_auth == ClientAuth::None {
			valid[i] = false;
			c.errors.push((
				at.clone(),
				"client_cert needs --tls-client-auth optional or required (RPROXY_TLS_CLIENT_AUTH) and --tls-client-ca".into(),
			));
		}
		if let Some(first) = e.sha256.as_deref().and_then(parse_hex).and_then(|h| {
			entries[..i].iter().position(|t| t.sha256.as_deref().and_then(parse_hex) == Some(h))
		}) {
			c.warnings.push((at.clone(), format!("the same sha256 as {}: the two are one token, and which name a request gets is not defined", labels[first])));
		}
		let mut scopes: Vec<Scope> = vec![];
		for s in &e.scopes {
			if scopes.contains(s) {
				c.warnings.push((at.clone(), format!("scope {} is listed twice", s.as_str())));
			}
			scopes.push(*s);
		}
		if let Some(date) = e.expires.as_deref().and_then(parse_date) {
			let days_left = (date - today).whole_days();
			if days_left < 0 {
				c.warnings.push((at.clone(), format!("expired on {date}: the token is refused")));
			} else if (days_left as u64) < warn_days {
				c.warnings.push((at.clone(), format!("expires on {date} ({days_left} day(s) left; --token-warn-days {warn_days})")));
			}
		}
		if e.persist && !database {
			c.warnings.push((at.clone(), "persist: true, but RPROXY_DATABASE_URL is not set: the rules it makes are not stored".into()));
		}
		if let Some(group) = e.group.as_deref().filter(|g| group_name(g)) {
			if e.scopes.contains(&Scope::Admin) {
				c.warnings.push((at.clone(), format!("group {group} has no effect on an admin token, which may change everything")));
			} else if !entries.iter().enumerate().any(|(j, o)| j != i && o.group.as_deref() == Some(group)) {
				c.warnings.push((at.clone(), format!("group {group} has no other token: the group lets tokens change what the others made")));
			}
		}
	}
	c.tokens = valid.iter().filter(|v| **v).count();
	c.invalid = items.len() - c.tokens;
}

/// What the token file looks like on disk (#253): size, modification and
/// change time, inode and permissions of the file the path leads to. The path
/// is followed through symbolic links, so swapping the link (a Kubernetes
/// Secret volume's `..data`) is a new version too, and so is `chmod` (an
/// unreadable file that becomes readable).
fn file_version(path: &std::path::Path) -> u64 {
	use std::hash::{Hash, Hasher};
	let mut h = std::collections::hash_map::DefaultHasher::new();
	match std::fs::metadata(path) {
		Ok(m) => {
			m.len().hash(&mut h);
			m.modified().ok().hash(&mut h);
			#[cfg(unix)]
			{
				use std::os::unix::fs::MetadataExt;
				(m.dev(), m.ino(), m.ctime(), m.ctime_nsec(), m.mode(), m.uid(), m.gid()).hash(&mut h);
			}
		}
		Err(e) => e.kind().hash(&mut h),
	}
	h.finish()
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
	a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// Bearer tokens read from a file. Several may be valid at once so that a token
/// can be rotated without a gap.
pub struct Tokens {
	path: Option<PathBuf>,
	tokens: RwLock<Vec<Token>>,
	/// Whether the control API asks for client certificates
	/// (`--tls-client-auth`); without, tokens with `client_cert` are refused.
	client_auth: ClientAuth,
	/// Sources failing authentication over TCP (#167).
	lockout: Lockout,
	/// The version of the file last read, successfully or not (#253):
	/// `refresh` reads it again only when it changes.
	seen: Mutex<Option<u64>>,
}

impl Tokens {
	/// No token file: every request is allowed.
	pub fn disabled() -> Self {
		Self::with(None, vec![])
	}

	fn with(path: Option<PathBuf>, tokens: Vec<Token>) -> Self {
		// until with_client_auth says otherwise, client_cert entries are not refused
		let seen = Mutex::new(path.as_deref().map(file_version));
		Tokens { path, tokens: RwLock::new(tokens), client_auth: ClientAuth::Optional, lockout: Lockout::default(), seen }
	}

	pub fn from_file(path: PathBuf) -> io::Result<Self> {
		// the version is taken before reading: a change while reading is seen next time
		let version = file_version(&path);
		let tokens = read_tokens(&path)?;
		let this = Self::with(Some(path), tokens);
		*this.seen.lock().unwrap_or_else(|e| e.into_inner()) = Some(version);
		Ok(this)
	}

	/// Authentication is on but no token is known yet (the file could not be
	/// read): every request is refused until a reload succeeds (SIGHUP, or
	/// `refresh` once the file or its permissions change).
	pub fn locked(path: PathBuf) -> Self {
		Self::with(Some(path), vec![])
	}

	/// How the control API asks for client certificates. A token with
	/// `client_cert` while it asks for none is a mistake (now and on reload):
	/// the entry could never be used as written.
	pub fn with_client_auth(mut self, auth: ClientAuth) -> io::Result<Self> {
		self.client_auth = auth;
		let tokens = self.tokens.read().unwrap_or_else(|e| e.into_inner());
		self.check_client_auth(&tokens)?;
		drop(tokens);
		Ok(self)
	}

	fn check_client_auth(&self, tokens: &[Token]) -> io::Result<()> {
		if self.client_auth != ClientAuth::None {
			return Ok(());
		}
		match tokens.iter().find(|t| t.client_cert.is_some()) {
			Some(t) => Err(io::Error::new(
				io::ErrorKind::InvalidData,
				format!(
					"{}: token {}: client_cert needs --tls-client-auth optional or required (RPROXY_TLS_CLIENT_AUTH) and --tls-client-ca",
					self.path.as_deref().unwrap_or(std::path::Path::new("")).display(),
					t.principal.name
				),
			)),
			None => Ok(()),
		}
	}

	/// `--api-lockout-*` (on by default: 20 failures in 1m lock out for 5m).
	pub fn with_lockout(mut self, config: LockoutConfig) -> Self {
		self.lockout = Lockout::new(config);
		self
	}

	/// `--api-lockout-exempt` (security review M4).
	pub fn with_lockout_exempt(mut self, exempt: Vec<crate::net::cidr::Cidr>) -> Self {
		self.lockout = std::mem::take(&mut self.lockout).with_exempt(exempt);
		self
	}

	pub fn lockout(&self) -> &Lockout {
		&self.lockout
	}

	/// Tokens with `expires` (name, last valid day), for `token.expiring` and `/metrics`.
	pub fn expiries(&self) -> Vec<(String, time::Date)> {
		let tokens = self.tokens.read().unwrap_or_else(|e| e.into_inner());
		tokens.iter().filter_map(|t| t.expires.map(|d| (t.principal.name.clone(), d))).collect()
	}

	pub fn enabled(&self) -> bool {
		self.path.is_some()
	}

	/// Names of the tokens marked `persist: true` (#144).
	pub fn persisting(&self) -> Vec<String> {
		self.tokens.read().unwrap().iter().filter(|t| t.principal.persist).map(|t| t.principal.name.clone()).collect()
	}

	/// Re-reads the token file; on error the current tokens stay in effect.
	pub fn reload(&self) -> io::Result<usize> {
		let Some(path) = &self.path else { return Ok(0) };
		let mut seen = self.seen.lock().unwrap_or_else(|e| e.into_inner());
		// remembered even when the version is refused, so `refresh` warns once per version
		*seen = Some(file_version(path));
		let tokens = read_tokens(path)?;
		self.check_client_auth(&tokens)?;
		let count = tokens.len();
		// requests already authenticated keep their Principal; the lockout is separate
		*self.tokens.write().unwrap_or_else(|e| e.into_inner()) = tokens;
		Ok(count)
	}

	/// Re-reads the token file if it changed since it was last read (#253,
	/// `RPROXY_TOKENS_CHECK_SECS`): `None` when it did not. A version that
	/// cannot be read or has a mistake is tried once (the current tokens stay)
	/// and again only when the file changes once more.
	pub fn refresh(&self) -> Option<io::Result<usize>> {
		let path = self.path.as_deref()?;
		let unchanged = *self.seen.lock().unwrap_or_else(|e| e.into_inner()) == Some(file_version(path));
		if unchanged {
			return None;
		}
		Some(self.reload())
	}

	/// Checks an `Authorization` header value; `None` if it is missing, unknown or expired.
	pub fn authenticate(&self, header: Option<&str>) -> Option<Principal> {
		self.check(header).ok()
	}

	/// Like `authenticate`, with why a request is refused (for the audit log; never
	/// the token): `missing` (no bearer token), `invalid` (unknown) or `expired`.
	pub fn check(&self, header: Option<&str>) -> Result<Principal, &'static str> {
		self.check_with(header, &[])
	}

	/// Like `check`, with the names of the connection's verified client
	/// certificate (#167; empty without one). A bearer token, when given,
	/// decides (and needs its `client_cert` when it has one, else
	/// `client_cert`); without one, a token with `client_cert` and no `sha256`
	/// whose name the certificate has is used.
	pub fn check_with(&self, header: Option<&str>, cert: &[String]) -> Result<Principal, &'static str> {
		self.authenticate_on(header, cert, time::OffsetDateTime::now_utc().date())
	}

	fn authenticate_on(&self, header: Option<&str>, cert: &[String], today: time::Date) -> Result<Principal, &'static str> {
		if !self.enabled() {
			return Ok(Principal::anonymous());
		}
		let valid = |t: &Token| if t.expires.is_none_or(|d| today <= d) { Ok(t.principal.clone()) } else { Err("expired") };
		let has_cert = |t: &Token| t.client_cert.as_ref().is_some_and(|c| cert.iter().any(|n| n == c));
		let tokens = self.tokens.read().unwrap_or_else(|e| e.into_inner());
		let Some(presented) = header.and_then(|h| h.strip_prefix("Bearer ")).map(str::trim) else {
			if cert.is_empty() {
				return Err("missing");
			}
			return tokens.iter().find(|t| t.secret.is_none() && has_cert(t)).map_or(Err("invalid"), valid);
		};
		let hash: [u8; 32] = Sha256::digest(presented.as_bytes()).into();
		// check every token so the time taken does not reveal which one matched
		let mut found = Err("invalid");
		for t in tokens.iter() {
			let ok = match &t.secret {
				Some(Secret::Plain(s)) => constant_time_eq(s.as_bytes(), presented.as_bytes()),
				Some(Secret::Sha256(h)) => constant_time_eq(h, &hash),
				None => false,
			};
			if ok && found.is_err() {
				found = if t.client_cert.is_some() && !has_cert(t) { Err("client_cert") } else { valid(t) };
			}
		}
		found
	}
}

#[cfg(test)]
mod tests {
	use super::*;

	fn tempfile(name: &str, text: &str) -> PathBuf {
		let dir = std::env::temp_dir().join(format!("rproxy-auth-{}-{name}", std::process::id()));
		std::fs::create_dir_all(&dir).unwrap();
		let file = dir.join("tokens");
		std::fs::write(&file, text).unwrap();
		file
	}

	fn sha(s: &str) -> String {
		Sha256::digest(s.as_bytes()).iter().map(|b| format!("{b:02x}")).collect()
	}

	/// The checker knows the same fields as the loader.
	#[test]
	fn the_checker_knows_every_field_of_an_entry() {
		let e = serde_json::from_value::<TokenEntry>(serde_json::json!({"name": "x", "scopes": [], "zzz": 1})).err().unwrap().to_string();
		let expected: Vec<String> = ENTRY_FIELDS.iter().map(|f| format!("`{f}`")).collect();
		assert!(e.contains(&expected.join(", ")), "{e}");
	}

	/// `check_file` (`rproxy-api --check`) reports every mistake the load stops at the
	/// first of, and the load still stops at the same first one.
	#[test]
	fn the_check_reports_what_the_load_refuses() {
		let today = time::Date::from_calendar_date(2026, time::Month::December, 12).unwrap();
		let text = format!(
			"tokens:\n  - name: a\n    sha256: xyz\n    scopes: []\n  - {{name: b, sha256: {}, scopes: [admin, admin], expires: 2026-12-20}}\n",
			sha("b")
		);
		let file = tempfile("check", &text);
		let c = check_file(&file, ClientAuth::None, 14, today, false);
		let errors: Vec<String> = c.errors.iter().map(|(at, m)| format!("{at}: {m}")).collect();
		assert_eq!(errors, ["a (line 2): sha256 must be 64 hex digits (sha256sum of the token)", "a (line 2): scopes must not be empty"]);
		let warnings: Vec<String> = c.warnings.iter().map(|(at, m)| format!("{at}: {m}")).collect();
		assert_eq!(
			warnings,
			["b (line 5): scope admin is listed twice", "b (line 5): expires on 2026-12-20 (8 day(s) left; --token-warn-days 14)"]
		);
		assert_eq!((c.format, c.tokens, c.invalid), ("yaml", 1, 1));
		let e = Tokens::from_file(file).err().unwrap();
		assert!(e.to_string().ends_with("a: sha256 must be 64 hex digits (sha256sum of the token)"), "{e}");

		// a file that is fine is fine for both
		let good = tempfile("check-good", &format!("tokens:\n  - {{name: ui, sha256: {}, scopes: [rules:read]}}\n", sha("u")));
		let c = check_file(&good, ClientAuth::None, 14, today, false);
		assert!(c.errors.is_empty() && c.warnings.is_empty() && c.tokens == 1, "{c:?}");
		assert!(Tokens::from_file(good).is_ok());
	}

	/// #401: who may change a rule of each kind of owner.
	#[test]
	fn tokens_change_their_own_rules() {
		use crate::net::protected::Owner;
		let file = tempfile(
			"owners",
			&format!(
				"tokens:\n  - {{name: ci, sha256: {}, scopes: [rules:write]}}\n  - {{name: ui, sha256: {}, scopes: [rules:write], allow_restored: true}}\n  - {{name: root, sha256: {}, scopes: [admin]}}\n",
				sha("c"),
				sha("u"),
				sha("r")
			),
		);
		let tokens = Tokens::from_file(file).unwrap();
		let who = |t: &str| tokens.authenticate(Some(&format!("Bearer {t}"))).unwrap();
		let (ci, ui, root) = (who("c"), who("u"), who("r"));
		let mine = Owner::Token("ci".into());
		assert!(ci.may_change(&mine) && !ui.may_change(&mine) && root.may_change(&mine));
		assert!(!ci.may_change(&Owner::Restored) && ui.may_change(&Owner::Restored) && root.may_change(&Owner::Restored));
		// static rules are refused elsewhere (409 static)
		assert!(ci.may_change(&Owner::Static));
		// one-per-line tokens are admin, as is no token file
		let line = Tokens::from_file(tempfile("owners-line", "x\n")).unwrap();
		assert!(line.authenticate(Some("Bearer x")).unwrap().may_change(&mine));
		assert!(Principal::anonymous().may_change(&Owner::Restored));
	}

	/// v0.5.5: a token may change what the tokens of its group made; a group is judged by the
	/// file the request was accepted with; an admin token's group counts for nothing.
	#[test]
	fn tokens_of_a_group_change_each_others() {
		use crate::net::protected::Owner;
		let file = tempfile(
			"groups",
			&format!(
				"tokens:\n  - {{name: dev, sha256: {}, scopes: [rules:write], group: gate}}\n  - {{name: prod, sha256: {}, scopes: [rules:write], group: gate}}\n  - {{name: ci, sha256: {}, scopes: [rules:write]}}\n  - {{name: root, sha256: {}, scopes: [admin], group: gate}}\n",
				sha("d"),
				sha("p"),
				sha("c"),
				sha("r")
			),
		);
		let tokens = Tokens::from_file(file.clone()).unwrap();
		let who = |t: &str| tokens.authenticate(Some(&format!("Bearer {t}"))).unwrap();
		let (dev, prod, ci, root) = (who("d"), who("p"), who("c"), who("r"));
		let of = |n: &str| Owner::Token(n.into());
		assert!(prod.may_change(&of("dev")) && dev.may_change(&of("prod")) && prod.same_owner("dev"));
		assert!(!ci.may_change(&of("dev")) && !dev.may_change(&of("ci")));
		// root's group has no effect: what root made stays root's
		assert!(!dev.may_change(&of("root")) && root.group().is_none() && root.may_change(&of("dev")));
		// a token no longer in the file is no group's; restored rules still need allow_restored
		assert!(!dev.may_change(&of("gone")) && !dev.may_change(&Owner::Restored));
		assert_eq!(dev.group(), Some("gate"));
		// a reload without the group: prod as accepted before still judges by the old file
		std::fs::write(&file, format!("tokens:\n  - {{name: dev, sha256: {}, scopes: [rules:write]}}\n  - {{name: prod, sha256: {}, scopes: [rules:write], group: gate}}\n", sha("d"), sha("p"))).unwrap();
		tokens.reload().unwrap();
		assert!(prod.may_change(&of("dev")));
		assert!(!who("p").may_change(&of("dev")));
		// the form of a name
		for bad in ["", "a b", "x/y", &"g".repeat(65)] {
			assert!(!group_name(bad), "{bad:?}");
		}
		assert!(group_name("Team-1_a.b") && group_name(&"g".repeat(64)));
	}

	#[test]
	fn rotates_tokens() {
		let file = tempfile("rotate", "# comment\nold\nnew\n");
		let tokens = Tokens::from_file(file.clone()).unwrap();
		let allows = |h: Option<&str>| tokens.authenticate(h).is_some();
		assert!(allows(Some("Bearer old")));
		assert!(allows(Some("Bearer new")));
		assert!(!allows(Some("Bearer nope")));
		assert!(!allows(Some("old")));
		assert!(!allows(None));
		let p = tokens.authenticate(Some("Bearer new")).unwrap();
		assert_eq!(p.name, "token-2");
		assert!(p.has(Scope::RulesWrite) && p.has(Scope::MetricsRead), "one-per-line tokens may do everything");

		std::fs::write(&file, "new\n").unwrap();
		assert_eq!(tokens.reload().unwrap(), 1);
		assert!(tokens.authenticate(Some("Bearer old")).is_none());

		std::fs::write(&file, "\n").unwrap();
		assert!(tokens.reload().is_err());
		assert!(tokens.authenticate(Some("Bearer new")).is_some(), "a bad file keeps the current tokens");
		std::fs::remove_dir_all(file.parent().unwrap()).unwrap();
	}

	#[test]
	fn named_tokens_with_scopes() {
		let file = tempfile(
			"yaml",
			&format!(
				"# hashes only\ntokens:\n  - name: ui\n    sha256: {}\n    scopes: [rules:read, rules:write]\n  - name: ci\n    sha256: {}\n    scopes: [rules:write]\n    allow_listen_ports: 20000-29999\n    expires: 2027-03-31\n",
				sha("ui-secret"),
				sha("ci-secret").to_uppercase()
			),
		);
		let tokens = Tokens::from_file(file.clone()).unwrap();
		let ui = tokens.authenticate(Some("Bearer ui-secret")).unwrap();
		assert_eq!(ui.name, "ui");
		assert!(ui.has(Scope::RulesRead) && ui.has(Scope::RulesWrite) && !ui.has(Scope::MetricsRead));
		assert!(ui.may_use_ports(1, 65535));
		assert!(tokens.authenticate(Some(&format!("Bearer {}", sha("ui-secret")))).is_none(), "the hash is not the token");

		let day = |s| parse_date(s).unwrap();
		let ci = tokens.authenticate_on(Some("Bearer ci-secret"), &[], day("2027-03-31")).unwrap();
		assert!(!ci.has(Scope::RulesRead));
		assert!(ci.may_use_ports(20000, 20010) && !ci.may_use_ports(19999, 20000) && !ci.may_use_ports(29999, 30000));
		assert_eq!(tokens.authenticate_on(Some("Bearer ci-secret"), &[], day("2027-04-01")).err(), Some("expired"));
		// why a request is refused, for the audit log
		assert_eq!(tokens.check(None).err(), Some("missing"));
		assert_eq!(tokens.check(Some("Basic dTpw")).err(), Some("missing"));
		assert_eq!(tokens.check(Some("Bearer nope")).err(), Some("invalid"));
		std::fs::remove_dir_all(file.parent().unwrap()).unwrap();
	}

	#[test]
	fn mistakes_in_the_token_file() {
		for (text, want) in [
			("tokens:\n  - name: a\n    sha256: abc\n    scopes: [admin]\n", "64 hex"),
			("tokens:\n  - name: a\n    sha256: x\n    scopes: [root]\n", "unknown variant"),
			(&format!("tokens:\n  - name: a\n    sha256: {}\n    scopes: []\n", sha("a")), "scopes must not be empty"),
			(
				&format!("tokens:\n  - {{name: a, sha256: {0}, scopes: [admin]}}\n  - {{name: a, sha256: {0}, scopes: [admin]}}\n", sha("a")),
				"unique",
			),
			(&format!("tokens:\n  - {{name: a, sha256: {}, scopes: [admin], allow_listen_ports: 9-1}}\n", sha("a")), "allow_listen_ports"),
			(&format!("tokens:\n  - {{name: a, sha256: {}, scopes: [admin], expires: 2027-02-30}}\n", sha("a")), "YYYY-MM-DD"),
			(&format!("tokens:\n  - {{name: a, sha256: {}, scope: [admin]}}\n", sha("a")), "unknown field"),
			("tokens:\n  - {name: a, scopes: [admin]}\n", "give sha256"),
			("tokens:\n  - {name: a, client_cert: ui.example, scopes: [admin]}\n  - {name: b, client_cert: ui.example, scopes: [admin]}\n", "another token"),
			("tokens:\n  - {name: a, client_cert: 'a b', scopes: [admin]}\n", "certificate name"),
			("tokens: []\n", "no tokens"),
		] {
			let file = tempfile("bad", text);
			let e = Tokens::from_file(file.clone()).err().unwrap_or_else(|| panic!("accepted: {text}")).to_string();
			assert!(e.contains(want), "{text}: {e}");
			std::fs::remove_dir_all(file.parent().unwrap()).unwrap();
		}
	}

	/// v0.4 (#144): `persist` is read; it is false unless given.
	#[test]
	fn persist_marks() {
		let file = tempfile(
			"persist",
			&format!(
				"tokens:\n  - {{name: ci, sha256: {}, scopes: [rules:write], persist: true}}\n  - {{name: ui, sha256: {}, scopes: [rules:write]}}\n",
				sha("ci"),
				sha("ui")
			),
		);
		let tokens = Tokens::from_file(file.clone()).unwrap();
		assert_eq!(tokens.persisting(), ["ci"]);
		assert!(!tokens.authenticate(Some("Bearer ui")).unwrap().persist);
		std::fs::remove_dir_all(file.parent().unwrap()).unwrap();
	}

	/// v0.4 (#167): `client_cert` alone, or bound to a token.
	#[test]
	fn client_certificates() {
		let file = tempfile(
			"certs",
			&format!(
				"tokens:\n  - {{name: ui, client_cert: ui.rproxy.internal, scopes: [rules:read]}}\n  - {{name: ctl, sha256: {}, client_cert: 'spiffe://c/ns/x/sa/ctl', scopes: [admin], expires: 2027-01-31}}\n  - {{name: ci, sha256: {}, scopes: [rules:write]}}\n",
				sha("ctl"),
				sha("ci")
			),
		);
		let tokens = Tokens::from_file(file.clone()).unwrap();
		let day = |s| parse_date(s).unwrap();
		let today = day("2027-01-01");
		let names = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
		let check = |h: Option<&str>, cert: &[String]| tokens.authenticate_on(h, cert, today);
		// the certificate alone
		let ui = check(None, &names(&["other", "ui.rproxy.internal"])).unwrap();
		assert_eq!((ui.name.as_str(), ui.auth), ("ui", "cert"));
		assert_eq!(check(None, &names(&["nobody"])).err(), Some("invalid"));
		assert_eq!(check(None, &[]).err(), Some("missing"));
		// a bearer token decides: an unknown one is not saved by the certificate
		assert_eq!(check(Some("Bearer nope"), &names(&["ui.rproxy.internal"])).err(), Some("invalid"));
		// a token bound to a certificate needs both
		let ctl = check(Some("Bearer ctl"), &names(&["spiffe://c/ns/x/sa/ctl"])).unwrap();
		assert_eq!((ctl.name.as_str(), ctl.auth), ("ctl", "token+cert"));
		assert_eq!(check(Some("Bearer ctl"), &[]).err(), Some("client_cert"));
		assert_eq!(check(Some("Bearer ctl"), &names(&["ui.rproxy.internal"])).err(), Some("client_cert"));
		assert_eq!(tokens.authenticate_on(Some("Bearer ctl"), &names(&["spiffe://c/ns/x/sa/ctl"]), day("2027-02-01")).err(), Some("expired"));
		// plain tokens work with or without a certificate
		assert_eq!(check(Some("Bearer ci"), &names(&["ui.rproxy.internal"])).unwrap().auth, "token");
		assert_eq!(tokens.expiries(), [("ctl".to_string(), day("2027-01-31"))]);

		// client_cert needs the control API to ask for certificates
		let e = Tokens::from_file(file.clone()).unwrap().with_client_auth(ClientAuth::None).err().unwrap().to_string();
		assert!(e.contains("token ui: client_cert needs --tls-client-auth"), "{e}");
		let tokens = Tokens::from_file(file.clone()).unwrap().with_client_auth(ClientAuth::Required).unwrap();
		assert!(tokens.reload().is_ok());
		let plain = tempfile("plain", "secret\n");
		let tokens = Tokens::from_file(plain.clone()).unwrap().with_client_auth(ClientAuth::None).unwrap();
		std::fs::copy(&file, &plain).unwrap();
		assert!(tokens.reload().is_err(), "a reload adding client_cert is refused too");
		assert!(tokens.authenticate(Some("Bearer secret")).is_some(), "the current tokens stay");
		std::fs::remove_dir_all(file.parent().unwrap()).unwrap();
		std::fs::remove_dir_all(plain.parent().unwrap()).unwrap();
	}

	/// #253: a change of the file (or of the symbolic link it is reached
	/// through, as in a Kubernetes Secret volume) is read without SIGHUP; a
	/// broken version keeps the current tokens and is tried once.
	#[cfg(unix)]
	#[test]
	fn refresh_reads_changed_files() {
		let file = tempfile("refresh", "first\n");
		let config = LockoutConfig { failures: 1, window: std::time::Duration::from_secs(60), duration: std::time::Duration::from_secs(60) };
		let tokens = Tokens::from_file(file.clone()).unwrap().with_lockout(config);
		let ip: std::net::IpAddr = "192.0.2.1".parse().unwrap();
		tokens.lockout().failed(ip);
		assert!(tokens.refresh().is_none(), "unchanged");
		std::fs::write(&file, "first\nsecond\n").unwrap();
		assert_eq!(tokens.refresh().unwrap().unwrap(), 2);
		assert!(tokens.lockout().locked(ip).is_some(), "a reload leaves the lockout alone");
		assert!(tokens.authenticate(Some("Bearer second")).is_some());
		assert!(tokens.refresh().is_none());
		// a broken version: the current tokens stay, and it is reported once
		std::fs::write(&file, "tokens: [\n").unwrap();
		assert!(tokens.refresh().unwrap().is_err());
		assert!(tokens.refresh().is_none(), "the same broken version is not tried again");
		assert!(tokens.authenticate(Some("Bearer first")).is_some());
		std::fs::write(&file, "second\n").unwrap();
		assert_eq!(tokens.refresh().unwrap().unwrap(), 1);
		assert!(tokens.authenticate(Some("Bearer first")).is_none(), "a removed token stops working");
		// SIGHUP and the check do not read the same version twice
		std::fs::write(&file, "third\n").unwrap();
		assert_eq!(tokens.reload().unwrap(), 1);
		assert!(tokens.refresh().is_none());

		// a Secret volume: tokens -> ..data/tokens, ..data -> ..v1, swapped by rename
		let dir = file.parent().unwrap().join("secret");
		std::fs::create_dir_all(dir.join("..v1")).unwrap();
		std::fs::create_dir_all(dir.join("..v2")).unwrap();
		std::fs::write(dir.join("..v1/tokens"), "old\n").unwrap();
		std::fs::write(dir.join("..v2/tokens"), "new\n").unwrap();
		std::os::unix::fs::symlink("..v1", dir.join("..data")).unwrap();
		std::os::unix::fs::symlink("..data/tokens", dir.join("tokens")).unwrap();
		let tokens = Tokens::from_file(dir.join("tokens")).unwrap();
		assert!(tokens.authenticate(Some("Bearer old")).is_some());
		std::os::unix::fs::symlink("..v2", dir.join("..data_tmp")).unwrap();
		std::fs::rename(dir.join("..data_tmp"), dir.join("..data")).unwrap();
		assert_eq!(tokens.refresh().unwrap().unwrap(), 1);
		assert!(tokens.authenticate(Some("Bearer new")).is_some());
		assert!(tokens.authenticate(Some("Bearer old")).is_none());
		std::fs::remove_dir_all(file.parent().unwrap()).unwrap();
	}

	#[test]
	fn disabled_allows_all() {
		let p = Tokens::disabled().authenticate(None).unwrap();
		assert!(p.has(Scope::Admin) && p.may_use_ports(1, 65535));
	}
}
