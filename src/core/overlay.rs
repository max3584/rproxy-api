//! What the API adds on a static rule's listener (#397, docs/DESIGN-v0.4.x.md 26.):
//! routes, services and middlewares of `http`, and `tls.routes`, held apart from the
//! file's rule (`Registry.overlays`) and merged into what the rule runs with
//! (`Registry::prepare`). The file wins: its routes are tried first, and a name both
//! define is the file's (the overlay's item is left out, `shadowed`).

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::core::rule::{Features, RuleSpec};
use crate::error::ApiError;
use crate::l7::{HttpSpec, MiddlewareSpec, OverlayMarks, RouteSpec, ServiceSpec};
use crate::tls::config::{ClientAuthMode, Route, TlsMode};

/// The body of `PUT /rules/{key}/overlay`, as stored (`rproxy_rule_overlays.spec`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OverlaySpec {
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub http: Option<OverlayHttp>,
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub tls: Option<OverlayTls>,
}

/// The overlay's part of `http`: what may be added. `pre_routing`, `default`, `http3`,
/// `raw_path` and `strict_path` are the file's.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OverlayHttp {
	#[serde(default, skip_serializing_if = "Vec::is_empty")]
	pub routes: Vec<RouteSpec>,
	#[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
	pub services: BTreeMap<String, ServiceSpec>,
	#[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
	pub middlewares: BTreeMap<String, MiddlewareSpec>,
}

impl OverlayHttp {
	fn is_empty(&self) -> bool {
		self.routes.is_empty() && self.services.is_empty() && self.middlewares.is_empty()
	}
}

/// The overlay's part of `tls`: more server names (`routes`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OverlayTls {
	#[serde(default, skip_serializing_if = "Vec::is_empty")]
	pub routes: Vec<Route>,
}

impl OverlaySpec {
	fn http_part(&self) -> Option<&OverlayHttp> {
		self.http.as_ref().filter(|h| !h.is_empty())
	}

	pub(crate) fn tls_routes(&self) -> &[Route] {
		self.tls.as_ref().map(|t| t.routes.as_slice()).unwrap_or_default()
	}

	/// Whether the http part changes between `self` and `other` (the router is rebuilt).
	pub fn http_differs(&self, other: Option<&OverlaySpec>) -> bool {
		self.http_part() != other.and_then(OverlaySpec::http_part)
	}

	/// Whether `tls.routes` change between `self` and `other`.
	pub fn tls_differs(&self, other: Option<&OverlaySpec>) -> bool {
		self.tls_routes() != other.map(OverlaySpec::tls_routes).unwrap_or_default()
	}

	/// What the API is sent must hold on its own: names (`l7::check_name`), and no file
	/// read for a `tls.routes` entry (`upstream`).
	pub fn check(&self) -> Result<(), ApiError> {
		if let Some(h) = &self.http {
			let alone = HttpSpec {
				routes: h.routes.clone(),
				services: h.services.clone(),
				middlewares: h.middlewares.clone(),
				..Default::default()
			};
			alone.check_names()?;
		}
		for r in self.tls_routes() {
			// every name: the settings file's names would go too (docs/DESIGN-v0.5.md 9.5.1)
			if r.patterns().iter().any(|p| p == "*") {
				return Err(ApiError::invalid("tls.routes: * (every name) cannot be added; an overlay's routes name the server names they add"));
			}
			if r.upstream.is_some() {
				return Err(ApiError::invalid(format!(
					"tls.routes {}: an overlay's route takes no upstream (the rule's is used)",
					r.patterns().join(",")
				)));
			}
		}
		Ok(())
	}

	/// `ETag` of `GET` / `PUT` and what `If-Match` is compared with: the first 16 hex digits
	/// of the SHA-256 of the shape.
	pub fn etag(&self) -> String {
		use sha2::Digest;
		let body = serde_json::to_vec(self).unwrap_or_default();
		let digest = sha2::Sha256::digest(&body);
		let hex: String = digest.iter().take(8).map(|b| format!("{b:02x}")).collect();
		format!("\"o-{hex}\"")
	}

	/// Files it names (#319, #323): its services' `tls`, its middlewares' secrets.
	pub fn file_refs(&self) -> Vec<crate::net::protected::FileRef> {
		match &self.http {
			Some(h) => {
				let http = HttpSpec {
					routes: h.routes.clone(),
					services: h.services.clone(),
					middlewares: h.middlewares.clone(),
					..Default::default()
				};
				crate::net::protected::refs(None, Some(&http))
			}
			None => vec![],
		}
	}
}

impl OverlaySpec {
	/// The file's services and middlewares the overlay reaches (#397 review M2): named by its
	/// routes (`service`, `middlewares`), its middlewares' services (`mirror`, `errors`,
	/// `forward_auth`) and its services' `servers[].middlewares`, and from those on in the file.
	/// Their files count as the overlay's (`rule_files::check_overlay`): a secret of the file
	/// (a client key, an `oidc` secret, a `users_file`) is `409 file_in_use` for a token without
	/// `admin`. Without the file's own routes' middlewares: an overlay route reaches a file
	/// service directly.
	pub fn file_items(&self, file: &HttpSpec) -> HttpSpec {
		let Some(h) = &self.http else { return HttpSpec::default() };
		let mut services: Vec<&String> = vec![];
		let mut middlewares: Vec<&String> = vec![];
		for r in &h.routes {
			services.extend(r.service.iter());
			middlewares.extend(r.middlewares.iter());
		}
		for m in h.middlewares.values() {
			services.extend(service_of(m));
		}
		for s in h.services.values() {
			middlewares.extend(s.servers.iter().flat_map(|v| &v.middlewares));
		}
		let mut out = HttpSpec::default();
		loop {
			let mut more = false;
			for name in std::mem::take(&mut services) {
				if h.services.contains_key(name) || out.services.contains_key(name) {
					continue;
				}
				if let Some(s) = file.services.get(name) {
					out.services.insert(name.clone(), s.clone());
					middlewares.extend(s.servers.iter().flat_map(|v| &v.middlewares));
					more = true;
				}
			}
			for name in std::mem::take(&mut middlewares) {
				if h.middlewares.contains_key(name) || out.middlewares.contains_key(name) {
					continue;
				}
				if let Some(m) = file.middlewares.get(name) {
					out.middlewares.insert(name.clone(), m.clone());
					services.extend(service_of(m));
					more = true;
				}
			}
			if !more && services.is_empty() && middlewares.is_empty() {
				break;
			}
		}
		out
	}
}

/// An item of the overlay left out because the file has the name (or uses such an item).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Shadowed {
	/// `route`, `service`, `middleware` or `tls_route` (one server name pattern).
	pub kind: String,
	pub name: String,
	pub reason: String,
	/// Kept, but some of its names stay the settings file's (a passthrough wildcard over a name
	/// the file serves on an http rule, v0.5.5): shown with the others, not counted as left out.
	#[serde(skip)]
	pub partly: bool,
}

/// Why an overlay does not apply.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Reason {
	/// No static rule has the key (any more).
	NoStaticRule,
	/// The file's rule cannot take it: no `http`, another `tls.mode`.
	Shape,
	/// Merged, it does not validate (the file took away a service it used, ...).
	Invalid,
	/// Building it failed (a file it names, a name in it).
	Failed,
}

impl Reason {
	pub fn as_str(&self) -> &'static str {
		match self {
			Reason::NoStaticRule => "no_static_rule",
			Reason::Shape => "shape",
			Reason::Invalid => "invalid",
			Reason::Failed => "failed",
		}
	}
}

/// Whether an overlay is in what its rule runs with.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Status {
	Applied { shadowed: Vec<Shadowed> },
	NotApplied { reason: Reason, error: String },
}

/// One rule's overlay as the registry holds it.
#[derive(Clone, Debug)]
pub struct Overlay {
	pub spec: OverlaySpec,
	pub created_by: String,
	/// Unix seconds.
	pub created_at: u64,
	pub updated_by: String,
	pub updated_at: u64,
	pub status: Status,
	/// Kept in `rproxy_rule_overlays`: made by a `persist: true` token, or read from the table
	/// (changes by any token are written then, as for `api` rules). Otherwise memory only.
	pub stored: bool,
}

/// A static rule's spec with its overlay merged in.
#[derive(Debug)]
pub struct Merged {
	pub spec: RuleSpec,
	/// Where the overlay's `tls.routes` start (the file's count).
	pub tls_from: usize,
	/// Left out (and, `partly`, kept with some names the file's).
	pub shadowed: Vec<Shadowed>,
	/// An http rule with the overlay's passthrough `tls.routes` (v0.5.5): the names the settings
	/// file serves (`FileNames::names`), which stay the file's whatever the overlay's routes match
	/// (`Runtime::select`, with the names of the rule's certificates).
	pub file_names: Option<Vec<String>>,
}

impl Merged {
	/// The items left out (a `PUT` with any is `409 overlay_conflict`).
	pub fn left_out(&self) -> impl Iterator<Item = &Shadowed> {
		self.shadowed.iter().filter(|s| !s.partly)
	}

	/// The names of the rule's certificates (`TlsRuntime::names`) are the file's too, on an http
	/// rule with the overlay's passthrough routes (v0.5.5, owner decision 7): an overlay's name
	/// under one is left out (`Runtime::select` gives the connection to http whatever the routes
	/// say), a wildcard over one is kept with the note. Read once the certificates are.
	pub fn certificates(&mut self, certs: &[String]) {
		if self.file_names.is_none() {
			return;
		}
		let from = self.tls_from.min(self.spec.tls.routes.len());
		let patterns: Vec<String> = self.spec.tls.routes[from..].iter().flat_map(|r| r.patterns()).collect();
		for p in patterns {
			if self.shadowed.iter().any(|s| s.kind == "tls_route" && s.name == p) {
				continue;
			}
			if let Some(by) = certs.iter().find(|c| covers(c, &p)) {
				let why = format!("a certificate of the settings file's rule covers this name ({by})");
				self.shadowed.push(Shadowed::new("tls_route", &p, why));
			} else if certs.iter().any(|c| covers(&p, c)) {
				self.shadowed.push(Shadowed { partly: true, ..Shadowed::new("tls_route", &p, SOME_SUCH_NAMES.into()) });
			}
		}
	}
}

impl Shadowed {
	fn new(kind: &str, name: &str, reason: String) -> Shadowed {
		Shadowed { kind: kind.into(), name: name.into(), reason, partly: false }
	}
}

/// The note on an overlay's passthrough wildcard over names the settings file serves.
const SOME_SUCH_NAMES: &str = "the settings file serves some such names";

/// What the settings file's http rule names (v0.5.5, docs/DESIGN-v0.5.md 9.5.1): the server
/// names an overlay's passthrough `tls.routes` cannot take from it.
#[derive(Debug, Default)]
pub struct FileNames {
	/// The `Host(...)` names of its routes (anywhere in `match`) and the domains of its ACME
	/// certificates, in lower case. The names of its other certificates are read with them
	/// (`TlsRuntime::names`, `Merged::certificates`).
	pub names: Vec<String>,
	/// Its `HostRegexp`s: no list of names; an overlay's wildcard is left out, a name they match too.
	pub regexps: Vec<regex::Regex>,
}

impl FileNames {
	pub fn of(file: &RuleSpec) -> FileNames {
		let mut out = FileNames::default();
		if let Some(h) = &file.http {
			for r in &h.routes {
				if let Ok(m) = crate::l7::matcher::Matcher::parse(&r.rule) {
					m.hosts(&mut out.names, &mut out.regexps);
				}
			}
		}
		for c in file.tls.certificates.iter().filter(|c| c.acme.is_some()) {
			out.names.extend(c.domains.iter().map(|d| d.to_ascii_lowercase()));
		}
		out.names.sort();
		out.names.dedup();
		out
	}
}

fn shape(message: impl Into<String>) -> (Reason, ApiError) {
	(Reason::Shape, ApiError::invalid(message))
}

/// The service a middleware sends to (`mirror`, `forward_auth`'s `service`, `errors`).
fn service_of(m: &MiddlewareSpec) -> Option<&String> {
	match m {
		MiddlewareSpec::Mirror { service, .. } | MiddlewareSpec::Errors { service, .. } => Some(service),
		MiddlewareSpec::ForwardAuth { service, .. } => service.as_ref(),
		_ => None,
	}
}

/// Whether every name the pattern `p` matches is matched by the file's pattern `file` (the
/// overlay's pattern could never be used: the file's routes are looked at first).
fn covers(file: &str, p: &str) -> bool {
	let under = |d: &str| file.strip_prefix("**.").is_some_and(|e| d == e || d.ends_with(&format!(".{e}")));
	if let Some(d) = p.strip_prefix("**.") {
		under(d)
	} else if let Some(d) = p.strip_prefix("*.") {
		file == p || under(d)
	} else {
		crate::tls::config::best_match([std::slice::from_ref(&file.to_string())], p).is_some()
	}
}

/// Merges `overlay` into the file's rule `file`: the file's routes first, the overlay's
/// after them (`OverlayMarks`, `tls_from`); a name both define is the file's, and the
/// overlay's item goes (with what of the overlay uses it) into `shadowed`. The result is
/// validated as a whole. Err: why it cannot apply.
pub fn merge(file: &RuleSpec, overlay: &OverlaySpec, features: &Features) -> Result<Merged, (Reason, ApiError)> {
	let mut spec = file.clone();
	let mut shadowed = vec![];
	let mut shadow = |kind: &str, name: &str, reason: String| shadowed.push(Shadowed::new(kind, name, reason));
	if let Some(ov) = overlay.http_part() {
		let Some(f) = &file.http else {
			return Err(shape("the static rule has no http; routes, services and middlewares need an http rule"));
		};
		let mut gone_services: BTreeSet<&String> = BTreeSet::new();
		let mut gone_middlewares: BTreeSet<&String> = BTreeSet::new();
		for name in ov.services.keys().filter(|n| f.services.contains_key(*n)) {
			shadow("service", name, "the settings file defines it".into());
			gone_services.insert(name);
		}
		for name in ov.middlewares.keys().filter(|n| f.middlewares.contains_key(*n)) {
			shadow("middleware", name, "the settings file defines it".into());
			gone_middlewares.insert(name);
		}
		// what uses an item left out goes too: it would use the file's namesake instead
		loop {
			let mut more = false;
			for (name, m) in &ov.middlewares {
				if gone_middlewares.contains(name) {
					continue;
				}
				if let Some(s) = service_of(m).filter(|s| gone_services.contains(s)) {
					shadow("middleware", name, format!("uses service {s:?}, which the settings file defines"));
					gone_middlewares.insert(name);
					more = true;
				}
			}
			for (name, svc) in &ov.services {
				if gone_services.contains(name) {
					continue;
				}
				if let Some(m) = svc.servers.iter().flat_map(|s| &s.middlewares).find(|m| gone_middlewares.contains(m)) {
					shadow("service", name, format!("uses middleware {m:?}, which is left out"));
					gone_services.insert(name);
					more = true;
				}
			}
			if !more {
				break;
			}
		}
		let mut merged = f.clone();
		let mut marks = OverlayMarks { first_route: f.routes.len(), middlewares: BTreeSet::new() };
		for (name, s) in ov.services.iter().filter(|(n, _)| !gone_services.contains(n)) {
			merged.services.insert(name.clone(), s.clone());
		}
		for (name, m) in ov.middlewares.iter().filter(|(n, _)| !gone_middlewares.contains(n)) {
			merged.middlewares.insert(name.clone(), m.clone());
			marks.middlewares.insert(name.clone());
		}
		for r in &ov.routes {
			if f.routes.iter().any(|x| x.name == r.name) {
				shadow("route", &r.name, "the settings file defines it".into());
			} else if let Some(s) = r.service.as_ref().filter(|s| gone_services.contains(s)) {
				shadow("route", &r.name, format!("uses service {s:?}, which the settings file defines"));
			} else if let Some(m) = r.middlewares.iter().find(|m| gone_middlewares.contains(m)) {
				shadow("route", &r.name, format!("uses middleware {m:?}, which is left out"));
			} else {
				merged.routes.push(r.clone());
			}
		}
		merged.overlay = Some(marks);
		merged.validate().map_err(|e| (Reason::Invalid, e))?;
		crate::core::rule::check_http_tls(&spec.tls, spec.source_ip, &merged).map_err(|e| (Reason::Invalid, e))?;
		spec.http = Some(merged);
	}
	let tls_from = file.tls.routes.len();
	let mut file_names = None;
	if !overlay.tls_routes().is_empty() {
		match file.tls.mode {
			TlsMode::Sni => {}
			TlsMode::Terminate if file.tls.client_auth.mode != ClientAuthMode::None => {
				return Err(shape("tls.routes cannot be added to a rule with client_auth (they would skip the client check)"));
			}
			TlsMode::Terminate if file.http.is_some() => {
				// v0.5.5: passthrough ones only (relayed before http; the others would skip its routes)
				if let Some(r) = overlay.tls_routes().iter().find(|r| !r.passthrough) {
					return Err((
						Reason::Shape,
						ApiError::tls_config(format!(
							"tls.routes {}: tls.routes cannot be added to an http rule unless passthrough: only passthrough tls.routes can be added to an http rule (the others would skip its routes; add http.routes)",
							r.label()
						)),
					));
				}
			}
			TlsMode::Terminate => {}
			_ => return Err(shape("tls.routes need a static rule with tls mode sni (or terminate without http and client_auth)")),
		}
		// an http rule: the names the file serves stay its own (docs/DESIGN-v0.5.md 9.5.1)
		let names = file.http.as_ref().map(|_| FileNames::of(file));
		let taken: Vec<String> = file.tls.routes.iter().flat_map(|r| r.patterns()).collect();
		let mut added: Vec<String> = vec![];
		let mut notes = vec![];
		for r in overlay.tls_routes() {
			let mut kept = vec![];
			for p in r.patterns() {
				let wildcard = p.starts_with("*.") || p.starts_with("**.");
				if let Some(by) = taken.iter().find(|f| covers(f, &p)) {
					let why = if *by == p {
						"the settings file routes this name".to_string()
					} else {
						format!("the settings file routes every such name ({by})")
					};
					shadow("tls_route", &p, why);
				} else if let Some(by) = names.as_ref().and_then(|n| n.names.iter().find(|f| covers(f, &p))) {
					let why = if *by == p {
						"the settings file serves this name (Host or certificate)".to_string()
					} else {
						format!("the settings file serves every such name ({by})")
					};
					shadow("tls_route", &p, why);
				} else if names.as_ref().is_some_and(|n| !n.regexps.is_empty() && (wildcard || n.regexps.iter().any(|x| x.is_match(&p)))) {
					let why = if wildcard {
						"the settings file matches hosts by regexp"
					} else {
						"the settings file matches this name by regexp (HostRegexp)"
					};
					shadow("tls_route", &p, why.into());
				} else if !kept.contains(&p) {
					if wildcard && names.as_ref().is_some_and(|n| n.names.iter().any(|f| covers(&p, f))) && !added.contains(&p) {
						notes.push(Shadowed { partly: true, ..Shadowed::new("tls_route", &p, SOME_SUCH_NAMES.into()) });
					}
					added.push(p.clone());
					kept.push(p);
				}
			}
			if kept.is_empty() {
				continue;
			}
			let mut route = r.clone();
			if kept != r.patterns() {
				route.server_name = String::new();
				route.server_names = kept;
			}
			spec.tls.routes.push(route);
		}
		shadowed.extend(notes);
		if let Some(names) = names {
			// the overlay's own http routes for a name it passes through would never be reached
			let mut own = vec![];
			for r in spec.http.iter().flat_map(|h| h.routes.iter().skip(h.overlay.as_ref().map_or(usize::MAX, |m| m.first_route))) {
				if let Ok(m) = crate::l7::matcher::Matcher::parse(&r.rule) {
					let mut hosts = vec![];
					m.hosts(&mut hosts, &mut vec![]);
					own.extend(hosts.into_iter().map(|h| (r.name.clone(), h)));
				}
			}
			if let Some((route, host, p)) = own.iter().find_map(|(route, h)| added.iter().find(|p| covers(p, h)).map(|p| (route, h, p))) {
				return Err((
					Reason::Invalid,
					ApiError::overlay_conflict(format!(
						"the overlay's route {route:?} matches Host({host}), which its passthrough tls.routes name {p} takes first (it would never be reached)"
					)),
				));
			}
			file_names = Some(names.names);
		}
		crate::tls::config::validate_range(spec.key.protocol, &spec.tls, spec.starttls, spec.port_count)
			.map_err(|e| (Reason::Invalid, e))?;
	}
	features.check(&spec.tls, spec.http.as_ref()).map_err(|e| (Reason::Invalid, e))?;
	Ok(Merged { spec, tls_from, shadowed, file_names })
}

/// What a `PUT` / `DELETE` of an overlay does (the answer of a dry run, `action` of the audit).
#[derive(Clone, Debug, Serialize)]
pub struct Change {
	pub dry_run: bool,
	/// `create`, `update`, `delete` or `none`.
	pub action: &'static str,
	pub rule: String,
	#[serde(skip_serializing_if = "Option::is_none")]
	pub before: Option<serde_json::Value>,
	#[serde(skip_serializing_if = "Option::is_none")]
	pub after: Option<serde_json::Value>,
	pub diff: Vec<crate::config::plan::DiffEntry>,
}

impl Change {
	pub fn of(key: &crate::core::rule::Key, before: Option<&OverlaySpec>, after: Option<&OverlaySpec>) -> Change {
		let action = match (before, after) {
			(None, Some(_)) => "create",
			(Some(_), None) => "delete",
			(Some(b), Some(a)) if b == a => "none",
			_ => "update",
		};
		let json = |o: Option<&OverlaySpec>| o.map(|o| serde_json::to_value(o).unwrap_or_default());
		let (before, after) = (json(before), json(after));
		let empty = serde_json::Value::Object(Default::default());
		let diff = crate::config::plan::diff(before.as_ref().unwrap_or(&empty), after.as_ref().unwrap_or(&empty));
		Change { dry_run: true, action, rule: key.to_string(), before, after, diff }
	}
}

/// What `GET /rules/{key}/overlay` answers.
#[derive(Clone, Debug, Serialize)]
pub struct OverlayView {
	pub rule: String,
	#[serde(flatten)]
	pub spec: OverlaySpec,
	/// `applied` or `not_applied`.
	pub state: &'static str,
	#[serde(skip_serializing_if = "Option::is_none")]
	pub reason: Option<&'static str>,
	#[serde(skip_serializing_if = "Option::is_none")]
	pub error: Option<String>,
	#[serde(skip_serializing_if = "Vec::is_empty")]
	pub shadowed: Vec<Shadowed>,
	pub etag: String,
	pub created_by: String,
	pub created_at: u64,
	pub updated_by: String,
	pub updated_at: u64,
	/// Whether `rproxy_rule_overlays` has it as it is (absent without a database).
	#[serde(skip_serializing_if = "Option::is_none")]
	pub persisted: Option<bool>,
}

/// What a rule's view says of its overlay (`overlay` in `GET /rules`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct OverlaySummary {
	pub state: &'static str,
	#[serde(skip_serializing_if = "Option::is_none")]
	pub reason: Option<&'static str>,
	/// Items of the overlay in force (routes, services, middlewares, tls.routes entries).
	pub routes: usize,
	pub tls_routes: usize,
	#[serde(skip_serializing_if = "is_zero")]
	pub shadowed: usize,
}

fn is_zero(n: &usize) -> bool {
	*n == 0
}

impl Overlay {
	/// `state` and `reason`, with no static rule under the key (`exists` false) said first.
	pub fn state(&self, exists: bool) -> (&'static str, Option<Reason>) {
		match (&self.status, exists) {
			(_, false) => ("not_applied", Some(Reason::NoStaticRule)),
			(Status::Applied { .. }, true) => ("applied", None),
			(Status::NotApplied { reason, .. }, true) => ("not_applied", Some(*reason)),
		}
	}

	pub fn view(&self, rule: String, exists: bool, persisted: Option<bool>) -> OverlayView {
		let (state, reason) = self.state(exists);
		let (shadowed, error) = match &self.status {
			Status::Applied { shadowed } if exists => (shadowed.clone(), None),
			Status::NotApplied { error, .. } if exists => (vec![], Some(error.clone())),
			_ => (vec![], None),
		};
		OverlayView {
			rule,
			etag: self.spec.etag(),
			spec: self.spec.clone(),
			state,
			reason: reason.map(|r| r.as_str()),
			error,
			shadowed,
			created_by: self.created_by.clone(),
			created_at: self.created_at,
			updated_by: self.updated_by.clone(),
			updated_at: self.updated_at,
			persisted,
		}
	}

	pub fn summary(&self) -> OverlaySummary {
		let (state, reason) = self.state(true);
		let shadowed = match &self.status {
			Status::Applied { shadowed } => shadowed.as_slice(),
			Status::NotApplied { .. } => &[],
		};
		let gone = |kind: &str, name: &str| shadowed.iter().any(|s| !s.partly && s.kind == kind && s.name == name);
		let applied = state == "applied";
		OverlaySummary {
			state,
			reason: reason.map(|r| r.as_str()),
			routes: if applied {
				self.spec.http.as_ref().map_or(0, |h| h.routes.iter().filter(|r| !gone("route", &r.name)).count())
			} else {
				0
			},
			tls_routes: if applied {
				self.spec.tls_routes().iter().filter(|r| r.patterns().iter().any(|p| !gone("tls_route", p))).count()
			} else {
				0
			},
			shadowed: shadowed.iter().filter(|s| !s.partly).count(),
		}
	}
}

#[cfg(test)]
mod tests {
	use super::*;
	use crate::core::rule::{Caps, RuleRequest};

	fn rule(body: serde_json::Value) -> RuleSpec {
		let req: RuleRequest = serde_json::from_value(body).unwrap();
		let caps = Caps { transparent: false, transparent_ipv6: false, max_range_ports: 100, features: Features::CURRENT };
		req.validate(&caps).unwrap()
	}

	fn http_rule() -> RuleSpec {
		rule(serde_json::json!({
			"protocol": "tcp", "listen_addr": "127.0.0.1", "listen_port": 8080,
			"http": {
				"routes": [{"name": "app", "match": "Host(`a.test`)", "service": "app", "middlewares": ["auth"]}],
				"services": {"app": {"servers": [{"url": "http://127.0.0.1:1"}]}},
				"middlewares": {"auth": {"ip_allow": {"source_range": ["10.0.0.0/8"]}}}
			}
		}))
	}

	fn overlay(body: serde_json::Value) -> OverlaySpec {
		serde_json::from_value(body).unwrap()
	}

	#[test]
	fn routes_services_and_middlewares_are_added_after_the_files() {
		let ov = overlay(serde_json::json!({"http": {
			"routes": [{"name": "b", "match": "Host(`b.test`)", "service": "b", "middlewares": ["auth", "hdr"], "priority": 9999}],
			"services": {"b": {"servers": [{"url": "http://127.0.0.1:2"}]}},
			"middlewares": {"hdr": {"headers": {"request": {"set": {"x-a": "1"}}}}}
		}}));
		let m = merge(&http_rule(), &ov, &Features::CURRENT).unwrap();
		let h = m.spec.http.unwrap();
		assert_eq!(h.routes.iter().map(|r| r.name.as_str()).collect::<Vec<_>>(), ["app", "b"]);
		assert_eq!(h.overlay.as_ref().unwrap().first_route, 1);
		assert!(h.overlay.as_ref().unwrap().middlewares.contains("hdr"));
		assert!(h.services.contains_key("b"));
		assert!(m.shadowed.is_empty());
	}

	#[test]
	fn the_file_wins_on_names_and_what_uses_the_overlays_item_goes_too() {
		let ov = overlay(serde_json::json!({"http": {
			"routes": [
				{"name": "app", "match": "Host(`x.test`)", "to": "http://127.0.0.1:3"},
				{"name": "uses", "match": "Host(`y.test`)", "service": "app"},
				{"name": "mw", "match": "Host(`z.test`)", "to": "http://127.0.0.1:3", "middlewares": ["auth"]},
				{"name": "ok", "match": "Host(`w.test`)", "to": "http://127.0.0.1:3"}
			],
			"services": {"app": {"servers": [{"url": "http://127.0.0.1:2"}]}},
			"middlewares": {"auth": {"respond": {"status": 200}}}
		}}));
		let m = merge(&http_rule(), &ov, &Features::CURRENT).unwrap();
		let names: Vec<_> = m.shadowed.iter().map(|s| format!("{}:{}", s.kind, s.name)).collect();
		assert_eq!(names, ["service:app", "middleware:auth", "route:app", "route:uses", "route:mw"]);
		let h = m.spec.http.unwrap();
		assert_eq!(h.routes.iter().map(|r| r.name.as_str()).collect::<Vec<_>>(), ["app", "ok"]);
		assert_eq!(h.services["app"].servers[0].url, "http://127.0.0.1:1", "the file's service stays");
	}

	#[test]
	fn http_needs_an_http_rule_and_a_merge_that_validates() {
		let plain = rule(
			serde_json::json!({"protocol": "tcp", "listen_addr": "127.0.0.1", "listen_port": 8081, "remote_addr": "127.0.0.1", "remote_port": 1}),
		);
		let ov = overlay(serde_json::json!({"http": {"routes": [{"name": "b", "match": "Host(`b.test`)", "to": "http://127.0.0.1:2"}]}}));
		assert_eq!(merge(&plain, &ov, &Features::CURRENT).unwrap_err().0, Reason::Shape);
		let missing = overlay(serde_json::json!({"http": {"routes": [{"name": "b", "match": "Host(`b.test`)", "service": "nope"}]}}));
		assert_eq!(merge(&http_rule(), &missing, &Features::CURRENT).unwrap_err().0, Reason::Invalid);
	}

	#[test]
	fn tls_routes_add_names_the_file_does_not_route() {
		let sni = rule(serde_json::json!({
			"protocol": "tcp", "listen_addr": "127.0.0.1", "listen_port": 8443, "remote_addr": "127.0.0.1", "remote_port": 1,
			"tls": {"mode": "sni", "routes": [{"server_name": "a.test", "remote_addr": "127.0.0.1", "remote_port": 2}]}
		}));
		let ov = overlay(serde_json::json!({"tls": {"routes": [
			{"server_names": ["A.test", "b.test"], "remote_addr": "127.0.0.1", "remote_port": 3},
			{"server_name": "a.test", "remote_addr": "127.0.0.1", "remote_port": 4}
		]}}));
		let m = merge(&sni, &ov, &Features::CURRENT).unwrap();
		assert_eq!(m.tls_from, 1);
		assert_eq!(m.spec.tls.routes.len(), 2);
		assert_eq!(m.spec.tls.routes[1].server_names, ["b.test"]);
		assert_eq!(m.shadowed.len(), 2);
		let terminate_http = http_rule();
		assert_eq!(merge(&terminate_http, &ov, &Features::CURRENT).unwrap_err().0, Reason::Shape);
	}

	/// A 443 http rule: `admin.example` behind its authentication, `Host`-less `/health`,
	/// `http.default`, an ACME certificate for `acme.example`.
	fn https_rule(extra_match: Option<&str>) -> RuleSpec {
		let mut routes = vec![
			serde_json::json!({"name": "admin", "match": "Host(`Admin.example`) && PathPrefix(`/`)", "service": "app", "middlewares": ["auth"]}),
			serde_json::json!({"name": "health", "match": "PathPrefix(`/health`)", "service": "app"}),
		];
		if let Some(m) = extra_match {
			routes.push(serde_json::json!({"name": "extra", "match": m, "service": "app"}));
		}
		rule(serde_json::json!({
			"protocol": "tcp", "listen_addr": "127.0.0.1", "listen_port": 8443,
			"tls": {"mode": "terminate", "certificates": [
				{"cert_file": "/nonexistent/c.pem", "key_file": "/nonexistent/k.pem"},
				{"acme": "le", "domains": ["acme.example"]}
			]},
			"http": {
				"routes": routes,
				"default": {"status": 404},
				"services": {"app": {"servers": [{"url": "http://127.0.0.1:1"}]}},
				"middlewares": {"auth": {"ip_allow": {"source_range": ["10.0.0.0/8"]}}}
			}
		}))
	}

	fn passthrough(names: &[&str]) -> OverlaySpec {
		overlay(serde_json::json!({"tls": {"routes": [
			{"server_names": names, "remote_addr": "127.0.0.1", "remote_port": 9, "passthrough": true}
		]}}))
	}

	fn left_out(m: &Merged) -> Vec<String> {
		m.left_out().map(|s| s.name.clone()).collect()
	}

	#[test]
	fn http_rules_take_passthrough_names_the_file_does_not_serve() {
		let file = https_rule(None);
		let m = merge(&file, &passthrough(&["custom.test", "**.tenant.test"]), &Features::CURRENT).unwrap();
		assert!(m.shadowed.is_empty(), "{:?}", m.shadowed);
		assert_eq!(m.spec.tls.routes.len(), 1);
		assert_eq!(m.file_names.as_deref(), Some(["acme.example".to_string(), "admin.example".to_string()].as_slice()));
		// the file's Host and ACME names are its own; a wildcard over them is kept, with the note
		let m = merge(&file, &passthrough(&["ADMIN.example", "acme.example", "**.example", "ok.test"]), &Features::CURRENT).unwrap();
		assert_eq!(left_out(&m), ["admin.example", "acme.example"]);
		assert_eq!(m.spec.tls.routes[0].server_names, ["**.example", "ok.test"]);
		let note = m.shadowed.iter().find(|s| s.partly).unwrap();
		assert_eq!((note.name.as_str(), note.reason.as_str()), ("**.example", SOME_SUCH_NAMES));
		// a file's wildcard Host covers the overlay's names under it
		let m = merge(&https_rule(Some("Host(`*.app.test`)")), &passthrough(&["x.app.test", "y.test"]), &Features::CURRENT).unwrap();
		assert_eq!(left_out(&m), ["x.app.test"]);
		// the certificates' names, once read
		let mut m = merge(&file, &passthrough(&["cert.test", "*.wild.test", "**.other.test", "free.test"]), &Features::CURRENT).unwrap();
		m.certificates(&["cert.test".into(), "*.wild.test".into(), "a.other.test".into()]);
		assert_eq!(left_out(&m), ["cert.test", "*.wild.test"]);
		assert!(m.shadowed.iter().any(|s| s.partly && s.name == "**.other.test"));
	}

	#[test]
	fn host_headers_are_the_files_names_too() {
		let file = https_rule(Some("Header(`Host`, `hdr.test`) && PathPrefix(`/`)"));
		let m = merge(&file, &passthrough(&["hdr.test", "custom.test"]), &Features::CURRENT).unwrap();
		assert_eq!(left_out(&m), ["hdr.test"]);
		let file = https_rule(Some("HeaderRegexp(`host`, `^h[.]test$`)"));
		let m = merge(&file, &passthrough(&["**.other.test", "h.test", "custom.test"]), &Features::CURRENT).unwrap();
		assert_eq!(left_out(&m), ["**.other.test", "h.test"]);
	}

	#[test]
	fn http_rules_with_a_host_regexp_keep_wildcards_and_matching_names() {
		let file = https_rule(Some("HostRegexp(`^[a-z]+[.]rx[.]test$`)"));
		let m = merge(&file, &passthrough(&["*.other.test", "**.x.test", "a.rx.test", "custom.test"]), &Features::CURRENT).unwrap();
		assert_eq!(left_out(&m), ["*.other.test", "**.x.test", "a.rx.test"]);
		assert_eq!(m.spec.tls.routes[0].server_names, ["custom.test"]);
		assert!(m.shadowed[0].reason.contains("regexp"), "{:?}", m.shadowed);
	}

	#[test]
	fn http_rules_refuse_other_tls_routes_and_their_own_hosts() {
		let file = https_rule(None);
		let plain = overlay(serde_json::json!({"tls": {"routes": [
			{"server_name": "a.test", "remote_addr": "127.0.0.1", "remote_port": 9, "passthrough": true},
			{"server_name": "b.test", "remote_addr": "127.0.0.1", "remote_port": 9}
		]}}));
		let (reason, e) = merge(&file, &plain, &Features::CURRENT).unwrap_err();
		assert_eq!((reason, e.code), (Reason::Shape, "tls_config"));
		assert!(e.message.contains("only passthrough tls.routes can be added to an http rule"), "{}", e.message);
		let mut own = passthrough(&["**.mine.test"]);
		own.http = Some(OverlayHttp {
			routes: vec![serde_json::from_value(serde_json::json!({"name": "mine", "match": "Host(`a.mine.test`)", "service": "app"})).unwrap()],
			..Default::default()
		});
		let (_, e) = merge(&file, &own, &Features::CURRENT).unwrap_err();
		assert_eq!(e.code, "overlay_conflict", "{}", e.message);
		assert!(passthrough(&["*"]).check().is_err_and(|e| e.code == "invalid"));
		let mut auth = file.clone();
		auth.tls.client_auth.mode = ClientAuthMode::Required;
		assert!(merge(&auth, &passthrough(&["a.test"]), &Features::CURRENT).unwrap_err().1.message.contains("client_auth"));
	}

	#[test]
	fn an_overlay_route_takes_no_upstream_and_names_are_checked() {
		let ov = overlay(
			serde_json::json!({"tls": {"routes": [{"server_name": "b.test", "remote_addr": "127.0.0.1", "remote_port": 3, "upstream": {"tls": true}}]}}),
		);
		assert!(ov.check().is_err());
		let bad = overlay(serde_json::json!({"http": {"services": {"a b": {"servers": [{"url": "http://127.0.0.1:2"}]}}}}));
		assert!(bad.check().is_err());
		assert!(serde_json::from_value::<OverlaySpec>(serde_json::json!({"http": {"pre_routing": ["x"]}})).is_err());
	}

	#[test]
	fn the_etag_follows_the_shape() {
		let a = overlay(serde_json::json!({"http": {"routes": [{"name": "b", "match": "Host(`b.test`)", "to": "http://127.0.0.1:2"}]}}));
		let b = overlay(serde_json::json!({"http": {"routes": [{"name": "b", "match": "Host(`b.test`)", "to": "http://127.0.0.1:3"}]}}));
		assert_ne!(a.etag(), b.etag());
		assert_eq!(a.etag(), a.clone().etag());
	}

	#[test]
	fn a_pattern_the_file_takes_entirely_is_covered() {
		assert!(covers("*.wild.test", "x.wild.test"));
		assert!(!covers("*.wild.test", "x.y.wild.test"));
		assert!(covers("**.test", "*.a.test"));
		assert!(covers("**.test", "**.a.test"));
		assert!(covers("**.a.test", "*.a.test"));
		assert!(!covers("*.a.test", "**.a.test"));
		assert!(!covers("a.test", "*.test"));
		assert!(covers("A.test".to_ascii_lowercase().as_str(), "a.test"));
	}

	#[test]
	fn file_items_follow_what_the_overlay_reaches() {
		let mut file = http_rule().http.unwrap();
		file.middlewares.insert("m".into(), serde_json::from_value(serde_json::json!({"mirror": {"service": "copy"}})).unwrap());
		file.services
			.insert("copy".into(), serde_json::from_value(serde_json::json!({"servers": [{"url": "http://127.0.0.1:9"}]})).unwrap());
		file.services
			.insert("other".into(), serde_json::from_value(serde_json::json!({"servers": [{"url": "http://127.0.0.1:8"}]})).unwrap());
		let ov = overlay(
			serde_json::json!({"http": {"routes": [{"name": "x", "match": "Path(`/x`)", "service": "app", "middlewares": ["m"]}]}}),
		);
		let reached = ov.file_items(&file);
		assert_eq!(reached.services.keys().collect::<Vec<_>>(), ["app", "copy"]);
		assert_eq!(reached.middlewares.keys().collect::<Vec<_>>(), ["m"]);
	}
}
