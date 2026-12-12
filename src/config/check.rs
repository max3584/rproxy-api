//! `rproxy-api --check-config`: validates the settings file (`RPROXY_CONFIG`) the
//! way startup and reloads do, without opening sockets, the database or the
//! control API, and without touching a running rproxy (#140).

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use serde::Serialize;

use crate::config::{ConfigDoc, LoadError};
use crate::l7::access::{access_log_dir, HttpGlobal};
use crate::l7::middleware::crowdsec::{Bouncer, CrowdsecError};
use crate::l7::MiddlewareSpec;
use crate::core::registry::{Config, Registry};

/// What to check, from the same options the service starts with.
pub struct CheckInput {
	/// `RPROXY_CONFIG`: a file or a directory.
	pub path: PathBuf,
	/// The control API's listen addresses; rules may not take them.
	pub reserved: Vec<SocketAddr>,
	pub max_range_ports: u16,
	pub warn_days: u64,
}

/// One problem: where (a file, a rule) and what.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Finding {
	/// The rule (`file rule #n`), or empty for the file as a whole / `global`.
	#[serde(skip_serializing_if = "String::is_empty")]
	pub rule: String,
	pub message: String,
}

#[derive(Debug, Default, Serialize)]
pub struct Report {
	pub ok: bool,
	/// The settings file or directory.
	pub path: String,
	/// The files read, in order.
	pub files: Vec<String>,
	/// Rules in the files.
	pub rules: usize,
	pub errors: Vec<Finding>,
	pub warnings: Vec<Finding>,
	/// `--diff` (#169): what the running rproxy would change (`POST /config/plan`).
	#[serde(skip_serializing_if = "Option::is_none")]
	pub plan: Option<serde_json::Value>,
}

impl Report {
	fn error(&mut self, rule: impl Into<String>, message: impl Into<String>) {
		self.errors.push(Finding { rule: rule.into(), message: message.into() });
	}

	fn warning(&mut self, rule: impl Into<String>, message: impl Into<String>) {
		self.warnings.push(Finding { rule: rule.into(), message: message.into() });
	}

	/// For people: one line per finding, then a summary.
	pub fn to_text(&self) -> String {
		let mut out = String::new();
		for e in &self.errors {
			out.push_str(&line("error", e));
		}
		for w in &self.warnings {
			out.push_str(&line("warning", w));
		}
		out.push_str(&format!(
			"{}: {} file(s), {} rule(s), {} error(s), {} warning(s) — {}\n",
			self.path,
			self.files.len(),
			self.rules,
			self.errors.len(),
			self.warnings.len(),
			if self.ok { "OK" } else { "NG" }
		));
		out
	}
}

fn line(kind: &str, f: &Finding) -> String {
	if f.rule.is_empty() {
		format!("{kind}: {}\n", f.message)
	} else {
		format!("{kind}: {}: {}\n", f.rule, f.message)
	}
}

/// Checks the settings. Needs a tokio runtime (compiling `http` rules may start
/// timers); opens no sockets and does not resolve names.
pub async fn check(input: &CheckInput) -> Report {
	let mut report = Report { path: input.path.display().to_string(), ..Default::default() };
	let doc = match ConfigDoc::load(&input.path) {
		Ok(doc) => doc,
		Err(LoadError::Read(file, e)) => {
			report.error("", format!("{}: {e}", file.display()));
			return report;
		}
		Err(LoadError::Invalid(e)) => {
			report.error("", e);
			return report;
		}
	};
	report.files = doc.files.iter().map(|f| f.display().to_string()).collect();
	if let Some(Err(e)) = doc.global.files.as_ref().map(|f| f.validate()) {
		report.error("", e);
	}
	report.rules = doc.rules.len();
	// v0.4 global settings this build cannot apply yet: ignored at startup (degraded)
	for part in doc.global.unsupported(&crate::core::rule::Features::CURRENT) {
		report.warning("", format!("{part}: not available in this version; ignored (see GET /capabilities features)"));
	}

	// global: what startup builds, without starting anything
	let mut secrets: Vec<String> = vec![];
	if let Some(log) = &doc.global.access_log {
		match access_log_dir(Path::new(log)) {
			Ok(dir) => warn_unreadable(&mut report, dir, "global.access_log", true),
			Err(e) => report.error("", format!("global.access_log: {}", access_error(e))),
		}
	}
	let bouncer = match &doc.global.crowdsec {
		Some(c) => match Bouncer::new(c) {
			Ok(b) => {
				secrets.push(c.api_key_file.clone());
				Some(b)
			}
			Err(CrowdsecError::Config(e)) => {
				report.error("", e);
				None
			}
		},
		None => None,
	};
	// global.geoip: the databases are read as at startup (#168)
	let geoip = match &doc.global.geoip {
		Some(g) if crate::core::rule::Features::CURRENT.geoip => {
			secrets.extend(g.country_db.iter().chain(&g.asn_db).cloned());
			match crate::net::geoip::Geoip::open(g) {
				Ok(geoip) => Some(geoip),
				Err(crate::net::geoip::GeoipError::Config(e)) => {
					report.error("", e);
					// the rules' lists are still checked against the paths given
					crate::net::geoip::Geoip::from_bytes(g.clone(), None, None).ok()
				}
			}
		}
		_ => None,
	};
	let http = HttpGlobal::without_file(&doc.global.trusted_proxies).with_crowdsec(bouncer).with_geoip(geoip);
	// global.acme: built as at startup (nothing is started, nothing is written)
	let acme = match &doc.global.acme {
		Some(a) => match crate::acme::Acme::new(a) {
			Ok(acme) => {
				secrets.extend(acme.secret_files());
				if acme.storage().exists() {
					warn_unreadable(&mut report, acme.storage(), "global.acme.storage", true);
				}
				Some(acme)
			}
			Err(e) => {
				report.error("", e);
				None
			}
		},
		None => None,
	};
	let mut reserved = input.reserved.clone();
	reserved.extend(acme.iter().flat_map(|a| a.http01_listen().to_vec()));

	let registry = Registry::new(Config {
		dns_interval: Duration::from_secs(30),
		lookup: crate::core::resolve::system_lookup(),
		transparent: crate::net::source::transparent_available(),
		transparent_ipv6: crate::net::source::transparent_v6_available(),
		max_range_ports: input.max_range_ports.max(1),
		reserved,
		http: Arc::new(http),
	});
	registry.certs().set_warn_days(input.warn_days);
	if let Some(a) = acme {
		registry.set_acme(Some(a));
	}
	let checked = registry.check_rules(doc.labeled_rules());
	for (rule, message) in checked.errors {
		report.error(rule, message);
	}
	for (rule, message) in checked.warnings {
		report.warning(rule, message);
	}
	// #319: files a rule from the API may not name; the settings file's rules may (they are the administrator's)
	{
		use crate::net::protected::{self, FileRef, Use};
		let crowdsec_key = doc.global.crowdsec.as_ref().map(|c| Path::new(c.api_key_file.as_str()));
		let entries = protected::current(registry.acme().as_deref(), crowdsec_key);
		let refs: Vec<(String, Vec<FileRef>)> =
			doc.labeled_rules().into_iter().map(|(label, r)| (label, protected::refs(r.tls.as_ref(), r.http.as_ref()))).collect();
		for (label, files) in &refs {
			for f in files {
				if let Some(what) = protected::protecting(&f.path, &entries) {
					report.warning(
						label.clone(),
						format!("{}: {} is {}; allowed in the settings file, but the same rule from the API is refused (403 protected_file)", f.field, f.path, what),
					);
				}
			}
		}
		let uses: Vec<Use<'_>> = refs.iter().flat_map(|(label, files)| files.iter().map(|f| Use { rule: label.clone(), file: f, new: true })).collect();
		for conflict in protected::secret_conflicts(&uses) {
			report.warning("", format!("{conflict} (the same rules from the API are refused: 409 secret_reuse)"));
		}
	}

	// files rproxy reads while running: they must be readable by its user too
	for r in &doc.rules {
		for m in r.http.iter().flat_map(|h| h.middlewares.values()) {
			match m {
				MiddlewareSpec::BasicAuth { users_file, .. } => secrets.push(users_file.clone()),
				MiddlewareSpec::Oidc { client_secret_file, cookie_secret_file, ca_file, .. } => {
					secrets.extend([client_secret_file.clone(), cookie_secret_file.clone()]);
					secrets.extend(ca_file.clone());
				}
				_ => {}
			}
		}
		// the services' own TLS files (#236)
		for t in r.http.iter().flat_map(|h| h.services.values()).filter_map(|s| s.tls.as_ref()) {
			secrets.extend(t.files().cloned());
		}
	}
	let mut files: Vec<String> = report.files.clone();
	files.extend(checked.files);
	files.extend(secrets);
	files.sort();
	files.dedup();
	// read without the owner check (`owner_check_for_service_user`): judged for the service user
	let file_strict = doc.global.files.as_ref().map(|f| f.owner_check).unwrap_or_default() == crate::net::files::OwnerCheck::Strict;
	if file_strict && crate::net::files::owner_check() == crate::net::files::OwnerCheck::Off {
		#[cfg(unix)]
		if let Some((uid, _)) = service_user() {
			let settings = report.files.clone();
			for f in files.iter().filter(|f| !settings.contains(f)) {
				let path = Path::new(f);
				if let Ok(meta) = std::fs::metadata(path) {
					let link = std::fs::symlink_metadata(path).ok();
					let dirs = crate::net::files::trusted_dirs();
					let trusted = std::fs::canonicalize(path).is_ok_and(|real| crate::net::files::under_trusted(&real, &dirs));
					if let Some(why) = crate::net::files::problem(path, link.as_ref(), &meta, crate::net::files::Kind::Public, uid, trusted) {
						report.warning("", format!("{why} (rproxy runs as {SERVICE_USER}, uid {uid}; global.files.owner_check: strict)"));
					}
				}
			}
		}
	}
	for f in &files {
		warn_unreadable(&mut report, Path::new(f), f, false);
	}

	report.ok = report.errors.is_empty();
	report
}

fn access_error(e: crate::l7::access::AccessLogError) -> String {
	match e {
		crate::l7::access::AccessLogError::Config(m) | crate::l7::access::AccessLogError::Unavailable(m) => m,
	}
}

/// `--check-config` run by another user than the service's (root, by hand): the files
/// are read without the owner check (it would judge them for the wrong user), and
/// `check` judges them for the service user instead, as warnings. Run as the service
/// user (the unit's ExecReload), the check is the server's own: errors.
pub fn owner_check_for_service_user(path: &Path, env_trusted_dirs: Option<&str>) {
	let files = ConfigDoc::load(path).ok().and_then(|d| d.global.files);
	crate::net::files::set_trusted_dirs(crate::net::files::effective_trusted_dirs(files.as_ref(), env_trusted_dirs));
	#[cfg(unix)]
	{
		let strict = files.map(|f| f.owner_check).unwrap_or_default();
		// SAFETY: geteuid has no preconditions
		let me = unsafe { libc::geteuid() };
		match service_user() {
			Some((uid, _)) if uid != me => crate::net::files::set_owner_check(crate::net::files::OwnerCheck::Off),
			_ => crate::net::files::set_owner_check(strict),
		}
	}
	#[cfg(not(unix))]
	let _ = path;
}

/// The service runs as this user (debian/rproxy-api.service).
const SERVICE_USER: &str = "rproxy-api";

/// Warns when the `rproxy` user (if it exists and is not the one checking) may
/// not read `path` (or write it, for a directory), judged from its owner and
/// mode only (supplementary groups and ACLs are not looked at).
fn warn_unreadable(report: &mut Report, path: &Path, what: &str, write: bool) {
	if let Some(why) = service_user_problem(path, write) {
		report.warning("", format!("{what}: {why}"));
	}
}

/// `warn_unreadable`'s judgement, also for `rproxy-api --check` (the token file, the
/// control API's TLS files): None when the service user may read (or write) `path`,
/// is the one checking (the real reads tell), does not exist, or the file does not.
pub fn service_user_problem(path: &Path, write: bool) -> Option<String> {
	#[cfg(unix)]
	{
		use std::os::unix::fs::MetadataExt;
		let (uid, gid) = service_user()?;
		// SAFETY: plain syscall
		if unsafe { libc::geteuid() } == uid {
			return None; // the real reads already ran as that user
		}
		let meta = std::fs::metadata(path).ok()?;
		let mode = meta.mode();
		let (r, w) = if meta.uid() == uid {
			(mode & 0o400 != 0, mode & 0o200 != 0)
		} else if meta.gid() == gid {
			(mode & 0o040 != 0, mode & 0o020 != 0)
		} else {
			(mode & 0o004 != 0, mode & 0o002 != 0)
		};
		if !r || (write && !w) {
			let need = if write { "write to" } else { "read" };
			return Some(format!(
				"rproxy runs as user {SERVICE_USER}, which may not be able to {need} {} (owner {}:{}, mode {:o})",
				path.display(),
				meta.uid(),
				meta.gid(),
				mode & 0o7777
			));
		}
		None
	}
	#[cfg(not(unix))]
	{
		let _ = (path, write);
		None
	}
}

#[cfg(unix)]
fn service_user() -> Option<(u32, u32)> {
	let name = std::ffi::CString::new(SERVICE_USER).ok()?;
	// SAFETY: getpwnam returns a pointer into static storage or null; copied at once
	unsafe {
		let pw = libc::getpwnam(name.as_ptr());
		if pw.is_null() {
			return None;
		}
		Some(((*pw).pw_uid, (*pw).pw_gid))
	}
}
