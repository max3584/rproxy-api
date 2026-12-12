//! `rproxy-api --check`: the whole startup configuration, checked without starting
//! anything (no listener, no database, no kernel test, no file written unless
//! `--check=db` / `--check=kernel` asks). It covers every `RPROXY_*` variable and flag
//! (also the ones the startup reads leniently, and names that are no setting at all),
//! what the startup checks across them (`check_exposure`, `v04_findings`, the socket,
//! the TLS files), the token file entry by entry, the directories and limits, and the
//! settings file as `--check-config` does (`config_report`).
//!
//! Errors are what stops the startup, and values that can never work as written (the
//! startup may replace those by a default); warnings are what lets it start but not as
//! configured (an unreadable file, a directory that is not there yet, the file limit).

use std::ffi::OsString;
use std::path::Path;
use std::process::ExitCode;

use clap::{CommandFactory, FromArgMatches};
use serde::Serialize;

use super::{CheckAlso, Options};

/// One problem with the startup options.
#[derive(Debug, Default, Serialize)]
pub struct Finding {
	/// The environment variable (or flag, when it was given as one) the problem is
	/// about; `.env`, or empty.
	pub option: String,
	/// Where in the file the option names, e.g. a token (`ui (line 4)`); null otherwise.
	pub entry: Option<String>,
	pub message: String,
}

#[derive(Debug, Default, Serialize)]
pub struct TokenSummary {
	pub file: String,
	/// `yaml` or `lines` (one token per line); empty when it could not be read.
	pub format: &'static str,
	/// Tokens without mistakes.
	pub tokens: usize,
	/// Entries with mistakes (not counted in `tokens`).
	pub invalid: usize,
}

#[derive(Debug, Default, Serialize)]
pub struct Report {
	pub ok: bool,
	/// Whether the options could be read and checked: false after a mistake on the
	/// command line (then `tokens`, `config` and `kernel` are null as not checked).
	pub checked: bool,
	pub errors: Vec<Finding>,
	pub warnings: Vec<Finding>,
	/// What was not checked, and how to (`--check=db`, ...), and the limits worked out.
	pub notes: Vec<String>,
	/// The token file; null without one.
	pub tokens: Option<TokenSummary>,
	/// The settings file, as `--check-config` reports it; null without one.
	pub config: Option<rproxy_api::config::check::Report>,
	/// `--check=kernel`: the kernel fast paths' test, as `--check-kernel --check-config-format json`;
	/// null otherwise.
	pub kernel: Option<serde_json::Value>,
	/// Variables left out after a mistake (name, value): the other checks used their defaults.
	#[serde(skip)]
	defaulted: Vec<(String, String)>,
}

impl Report {
	fn error(&mut self, option: impl Into<String>, message: impl Into<String>) {
		self.errors.push(Finding { option: option.into(), entry: None, message: message.into() });
	}

	fn warning(&mut self, option: impl Into<String>, message: impl Into<String>) {
		self.warnings.push(Finding { option: option.into(), entry: None, message: message.into() });
	}

	fn note(&mut self, message: impl Into<String>) {
		self.notes.push(message.into());
	}

	/// For people: one line per finding, the settings file's report, then a summary.
	pub fn to_text(&self) -> String {
		let line = |kind: &str, f: &Finding| {
			let mut out = format!("{kind}: ");
			for part in [Some(&f.option), f.entry.as_ref()].into_iter().flatten() {
				if !part.is_empty() {
					out.push_str(part);
					out.push_str(": ");
				}
			}
			out + &f.message + "\n"
		};
		let mut out = String::new();
		for e in &self.errors {
			out.push_str(&line("error", e));
		}
		for w in &self.warnings {
			out.push_str(&line("warning", w));
		}
		for n in &self.notes {
			out.push_str(&format!("note: {n}\n"));
		}
		if let Some(t) = &self.tokens {
			match t.format {
				"" => out.push_str(&format!("token file {}: not read\n", t.file)),
				format => out.push_str(&format!("token file {} ({format}): {} token(s), {} with mistakes\n", t.file, t.tokens, t.invalid)),
			}
		}
		match &self.config {
			Some(c) => out.push_str(&c.to_text()),
			None if !self.checked => out.push_str("settings file: not checked (the command line has a mistake)\n"),
			None => out.push_str("settings file: none (RPROXY_CONFIG is not set)\n"),
		}
		out.push_str(&format!(
			"startup options: {} error(s), {} warning(s); settings file: {} — {}\n",
			self.errors.len(),
			self.warnings.len(),
			match &self.config {
				Some(c) => format!("{} error(s), {} warning(s)", c.errors.len(), c.warnings.len()),
				None if !self.checked => "not checked".into(),
				None => "none".into(),
			},
			if self.ok { "OK" } else { "NG" }
		));
		out
	}
}

/// Whether the command line asks for `--check` (before the options are parsed, so
/// that their mistakes become findings).
pub fn requested() -> bool {
	std::env::args_os().skip(1).take_while(|a| a != "--").any(|a| a == "--check" || a.to_str().is_some_and(|a| a.starts_with("--check=")))
}

/// `rproxy-api --check`. `dotenv`: a malformed `.env` (read before).
pub fn run(dotenv: Option<String>) -> ExitCode {
	let mut report = Report::default();
	if let Some(e) = dotenv {
		report.error(".env", e);
	}
	let args: Vec<OsString> = std::env::args_os().collect();
	let opts = parse(&args, &mut report);
	// the findings after these are those of the checks below
	let parsed = report.errors.len();
	let json = match &opts {
		Some(o) => o.check_config_format == "json",
		None => wants_json(&args),
	};
	if let Some(opts) = &opts {
		report.checked = true;
		super::set_process_paths(opts);
		check(opts, &mut report);
		report.mark_defaulted(parsed);
	}
	report.ok = report.errors.is_empty() && report.config.as_ref().is_none_or(|c| c.ok);
	if json {
		println!("{}", serde_json::to_string_pretty(&report).unwrap_or_default());
	} else {
		print!("{}", report.to_text());
	}
	if report.ok {
		ExitCode::SUCCESS
	} else {
		ExitCode::FAILURE
	}
}

/// `--check-config-format json` on a command line clap did not take.
fn wants_json(args: &[OsString]) -> bool {
	let args: Vec<&str> = args.iter().filter_map(|a| a.to_str()).collect();
	args.contains(&"--check-config-format=json") || args.windows(2).any(|w| w == ["--check-config-format", "json"])
}

/// The options as the startup reads them. A mistake clap finds becomes an error; when
/// it is in an environment variable, the variable is left out and the rest is read
/// again, so every variable's mistake is reported. None: a mistake on the command line.
fn parse(args: &[OsString], report: &mut Report) -> Option<Options> {
	// each round leaves one variable out, so this ends; the bound is only a guard
	for _ in 0..512 {
		// built again each round: clap reads the environment when the command is built
		let cmd = Options::command();
		let err = match cmd.clone().try_get_matches_from(args) {
			Ok(m) => match Options::from_arg_matches(&m) {
				Ok(o) => return Some(o),
				Err(e) => e,
			},
			Err(e) => e,
		};
		use clap::error::ErrorKind;
		if matches!(err.kind(), ErrorKind::DisplayHelp | ErrorKind::DisplayVersion | ErrorKind::DisplayHelpOnMissingArgumentOrSubcommand) {
			err.exit();
		}
		let arg = invalid_arg(&cmd, &err);
		let env = arg.and_then(|a| a.get_env()).map(|e| e.to_string_lossy().into_owned());
		let flag = arg.and_then(|a| a.get_long()).map(|l| format!("--{l}"));
		let on_command_line = flag.as_deref().is_some_and(|f| {
			let with_value = format!("{f}=");
			args.iter().skip(1).filter_map(|a| a.to_str()).any(|a| a == f || a.starts_with(&with_value))
		});
		let from_env = env.as_ref().filter(|e| !on_command_line && std::env::var_os(e).is_some());
		let option = from_env.cloned().or(flag).unwrap_or_default();
		report.error(option, clap_message(&err));
		// read without it: its mistake is reported, the others are found next (with its default)
		let var = from_env?;
		let value = std::env::var_os(var).map(|v| v.to_string_lossy().into_owned()).unwrap_or_default();
		std::env::remove_var(var);
		report.defaulted.push((var.clone(), value));
	}
	None
}

/// The argument a clap error is about.
fn invalid_arg<'a>(cmd: &'a clap::Command, err: &clap::Error) -> Option<&'a clap::Arg> {
	use clap::error::{ContextKind, ContextValue};
	let ContextValue::String(text) = err.get(ContextKind::InvalidArg)? else { return None };
	let long = text.split([' ', '=', '[']).next()?.strip_prefix("--")?;
	cmd.get_arguments().find(|a| a.get_long() == Some(long))
}

/// clap's message without its `error: ` and the usage after it.
fn clap_message(err: &clap::Error) -> String {
	let text = err.render().to_string();
	let lines: Vec<&str> = text
		.lines()
		.map(str::trim)
		.take_while(|l| !l.starts_with("Usage:") && !l.starts_with("For more information"))
		.filter(|l| !l.is_empty())
		.collect();
	let message = lines.join(" ");
	message.strip_prefix("error: ").unwrap_or(&message).to_string()
}

impl Report {
	/// The variables left out after a clap mistake were checked with their defaults: the
	/// findings that name them (or their flags) say so, and a note lists them.
	fn mark_defaulted(&mut self, first_others: usize) {
		let defaulted = self.defaulted.clone();
		for (var, _) in &defaulted {
			let flag = flag_of(var);
			let mentions = |f: &Finding| {
				f.option == *var || f.message.contains(var.as_str()) || flag.as_deref().is_some_and(|fl| f.message.contains(fl))
			};
			let suffix = format!(" (checked with the default, as {var} is wrong)");
			// the clap mistakes themselves come first; only the findings after them are marked
			let errors = self.errors.iter_mut().skip(first_others);
			// a check that already used what could be read of the variable says so itself
			for f in errors.chain(self.warnings.iter_mut()).filter(|f| mentions(f) && !f.message.contains("that could be read")) {
				if !f.message.ends_with(&suffix) {
					f.message.push_str(&suffix);
				}
			}
		}
		if !defaulted.is_empty() {
			let names: Vec<&str> = defaulted.iter().map(|(v, _)| v.as_str()).collect();
			self.note(format!("{} could not be read; the other checks used the default instead", names.join(", ")));
		}
	}
}

/// The flag of an environment variable (`RPROXY_API_PORT` → `--api-port`).
fn flag_of(var: &str) -> Option<String> {
	Options::command().get_arguments().find(|a| a.get_env().is_some_and(|e| e == var))?.get_long().map(|l| format!("--{l}"))
}

/// Every check, in the order the startup meets them.
fn check(opts: &Options, r: &mut Report) {
	unknown_variables(r);
	let file_performance = opts
		.config
		.as_ref()
		.or(opts.static_rules.as_ref())
		.and_then(|p| rproxy_api::config::ConfigDoc::load(p).ok())
		.and_then(|d| d.global.performance);
	use rproxy_api::config::performance::Lenient;
	for (var, problem) in rproxy_api::config::performance::lenient_env_problems(file_performance.as_ref()) {
		match problem {
			Lenient::Error(m) => r.error(var, m),
			Lenient::Warning(m) => r.warning(var, m),
			Lenient::Unused(m) => r.note(format!("{var}: {m}")),
		}
	}
	control_api(opts, r);
	tokens(opts, r);
	let (errors, ignored) = super::v04_findings(opts);
	for e in errors {
		let option = option_in(&e);
		r.error(option, e);
	}
	for flag in ignored {
		r.warning(
			env_of(flag).unwrap_or_else(|| flag.to_string()),
			"not available in this version; ignored (see GET /capabilities features)",
		);
	}
	logs(opts, r);
	directories(opts, r);
	update_files(opts, r);
	database(opts, r);
	match super::config_report(opts, None) {
		Ok(Some(c)) => r.config = Some(c),
		Ok(None) => {}
		Err(e) => r.error(option_in(&e), e),
	}
	performance(opts, r);
	file_limit(opts, r);
}

/// The environment variable of a flag (`--api-port` → `RPROXY_API_PORT`).
fn env_of(flag: &str) -> Option<String> {
	let long = flag.strip_prefix("--")?;
	Options::command().get_arguments().find(|a| a.get_long() == Some(long))?.get_env().map(|e| e.to_string_lossy().into_owned())
}

/// The option a message is about: its first `RPROXY_*` name, else its first flag's variable.
fn option_in(message: &str) -> String {
	let words = || message.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '-'));
	if let Some(var) = words().find(|w| w.starts_with("RPROXY_")) {
		return var.to_string();
	}
	words().filter(|w| w.starts_with("--")).find_map(env_of).unwrap_or_default()
}

/// Variables read outside clap (`config::performance`, `config::offload`,
/// `l4::splice`, `net::listen`, `net::offload::verify`, `control::upgrade`).
const OTHER_VARIABLES: &[&str] = &[
	"RPROXY_UDP_SHARDS",
	"RPROXY_UDP_RCVBUF",
	"RPROXY_SPLICE",
	"RPROXY_SPLICE_AFTER",
	"RPROXY_SPLICE_FULL_READS",
	"RPROXY_SPLICE_PIPE_SIZE",
	"RPROXY_OFFLOAD_VERIFY_STALL_SECS",
	"RPROXY_UPDATE_CA_FILE",
	"RPROXY_XDP_MODE",
	"RPROXY_XDP_INTERFACES",
	"RPROXY_XDP_ATTACH",
	"RPROXY_XDP_ZERO_COPY",
	"RPROXY_XDP_QUEUES",
	"RPROXY_XDP_RING_SIZE",
	"RPROXY_XDP_FRAME_SIZE",
	"RPROXY_XDP_BATCH",
	"RPROXY_XDP_BUSY_POLL",
	"RPROXY_XDP_FALLBACK",
];

/// Every variable rproxy-api reads.
fn known_variables() -> Vec<String> {
	let cmd = Options::command();
	let mut known: Vec<String> = cmd
		.get_arguments()
		.chain(cmd.get_subcommands().flat_map(|s| s.get_arguments()))
		.filter_map(|a| a.get_env())
		.map(|e| e.to_string_lossy().into_owned())
		.collect();
	known.extend(OTHER_VARIABLES.iter().map(|v| v.to_string()));
	known.push(rproxy_api::control::upgrade::handoff::ENV_FROM.to_string());
	known.sort();
	known.dedup();
	known
}

/// Variables of the admin UI (TCP-UDP-rproxy-ui), which may share an environment file
/// with rproxy-api; besides these, every `RPROXY_UI_*`.
const UI_VARIABLES: &[&str] =
	&["RPROXY_API_URL", "RPROXY_API_TOKEN", "RPROXY_API_TOKEN_FILE", "RPROXY_API_TLS_CA", "RPROXY_API_TLS_CERT", "RPROXY_API_TLS_KEY"];

fn is_ui_variable(name: &str) -> bool {
	name.starts_with("RPROXY_UI_") || UI_VARIABLES.contains(&name)
}

/// `RPROXY_*` variables rproxy-api does not read: a typo leaves the setting at its default.
/// The admin UI's are a note.
fn unknown_variables(r: &mut Report) {
	let known = known_variables();
	let mut names: Vec<String> =
		std::env::vars_os().filter_map(|(k, _)| k.into_string().ok()).filter(|k| k.starts_with("RPROXY_") && !known.contains(k)).collect();
	names.sort();
	let (ui, names): (Vec<String>, Vec<String>) = names.into_iter().partition(|n| is_ui_variable(n));
	if !ui.is_empty() {
		r.note(format!("{}: settings of the admin UI (rproxy-api does not read them)", ui.join(", ")));
	}
	for name in names {
		let message = match closest(&name, &known) {
			Some(near) => format!("not a setting of rproxy-api; ignored (did you mean {near}?)"),
			None => "not a setting of rproxy-api; ignored".into(),
		};
		r.warning(name, message);
	}
}

/// The known name nearest to `name`, when it is near enough to be a typo.
fn closest<'a>(name: &str, known: &'a [String]) -> Option<&'a str> {
	known.iter().map(|k| (distance(name, k), k)).filter(|(d, _)| *d <= 3).min_by_key(|(d, _)| *d).map(|(_, k)| k.as_str())
}

/// Levenshtein distance.
fn distance(a: &str, b: &str) -> usize {
	let b: Vec<char> = b.chars().collect();
	let mut row: Vec<usize> = (0..=b.len()).collect();
	for (i, ca) in a.chars().enumerate() {
		let mut prev = row[0];
		row[0] = i + 1;
		for (j, cb) in b.iter().enumerate() {
			let cur = row[j + 1];
			row[j + 1] = if ca == *cb { prev } else { 1 + prev.min(cur).min(row[j]) };
			prev = cur;
		}
	}
	row[b.len()]
}

/// The control API's addresses, socket and TLS files.
fn control_api(opts: &Options, r: &mut Report) {
	let addrs = if opts.api_port == 0 { vec![] } else { opts.api_addr.clone() };
	if addrs.is_empty() && opts.api_socket.is_none() {
		r.error("RPROXY_API_PORT", "--api-port 0 turns TCP off; give --api-socket (RPROXY_API_SOCKET) for the control API");
	}
	for (i, a) in opts.api_addr.iter().enumerate() {
		if opts.api_addr[..i].contains(a) {
			r.warning("RPROXY_API_ADDR", format!("{a} is listed twice"));
		}
	}
	if let Err(e) = super::check_exposure(opts, &addrs) {
		r.error("RPROXY_API_ADDR", e);
	}
	// RPROXY_API_ADDR could not be read: the addresses in it that can be still need what
	// the startup would ask of them (`0.0.0.0, bad` is no reason to skip the exposure)
	if let Some((_, raw)) = r.defaulted.iter().find(|(v, _)| v == "RPROXY_API_ADDR").cloned() {
		let readable: Vec<std::net::IpAddr> = raw.split(',').filter_map(|a| super::trimmed_ip(a).ok()).collect();
		if opts.api_port != 0 {
			if let Err(e) = super::check_exposure(opts, &readable) {
				r.error("RPROXY_API_ADDR", format!("{e} (of the addresses in it that could be read)"));
			}
		}
	}
	#[cfg(unix)]
	if let Some(path) = &opts.api_socket {
		if let Err(e) = rproxy_api::control::unix_api::parse_mode(&opts.api_socket_mode) {
			r.error("RPROXY_API_SOCKET_MODE", e);
		}
		if let Some(group) = &opts.api_socket_group {
			if let Err(e) = rproxy_api::control::unix_api::group_id(group) {
				r.error("RPROXY_API_SOCKET_GROUP", e);
			}
		}
		let parent = path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new("."));
		if !parent.is_dir() {
			let message = format!("{}: directory {} does not exist", path.display(), parent.display());
			match systemd_creates(parent) {
				Some(how) => r.warning("RPROXY_API_SOCKET", format!("{message} now ({how})")),
				None => r.error("RPROXY_API_SOCKET", message),
			}
		} else if let Err(e) = rproxy_api::net::files::writable_dir(parent) {
			r.warning("RPROXY_API_SOCKET", format!("{}: {e}; the control API is not on the Unix socket then", parent.display()));
		}
		match std::fs::symlink_metadata(path) {
			Ok(m) if !std::os::unix::fs::FileTypeExt::is_socket(&m.file_type()) => {
				r.error("RPROXY_API_SOCKET", format!("{} exists and is not a socket", path.display()));
			}
			_ => {}
		}
	}
	if opts.tls_cert.is_some() != opts.tls_key.is_some() {
		let option = if opts.tls_cert.is_some() { "RPROXY_TLS_KEY" } else { "RPROXY_TLS_CERT" };
		r.error(option, "--tls-cert and --tls-key must be given together");
	}
	let Some(files) = super::api_tls_files(opts) else { return };
	match files.load() {
		Ok(_) => {
			// the same check, logs and metrics as the rules' certificates (note_api_cert)
			if let Ok(expiry) = rproxy_api::tls::config::file_expiry(&files.cert.to_string_lossy()) {
				let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0);
				let days = (expiry - now).div_euclid(86_400);
				if expiry <= now {
					r.warning("RPROXY_TLS_CERT", format!("{}: the certificate has expired", files.cert.display()));
				} else if (days as u64) < opts.cert_warn_days {
					r.warning("RPROXY_TLS_CERT", format!("{}: the certificate expires in {days} day(s)", files.cert.display()));
				}
			}
		}
		Err(rproxy_api::control::hardening::ApiTlsError::Config(e)) => r.error(tls_option(&e, opts), e),
		Err(rproxy_api::control::hardening::ApiTlsError::Unreadable(e)) => {
			r.warning(tls_option(&e, opts), format!("{e}; the control API waits for its certificate"));
		}
	}
	for (var, path) in
		[("RPROXY_TLS_CERT", Some(&files.cert)), ("RPROXY_TLS_KEY", Some(&files.key)), ("RPROXY_TLS_CLIENT_CA", files.client_ca.as_ref())]
	{
		if let Some(why) = path.and_then(|p| rproxy_api::config::check::service_user_problem(p, false)) {
			r.warning(var, why);
		}
	}
}

/// A missing directory systemd makes when the unit starts (`RuntimeDirectory=`,
/// `LogsDirectory=`, `StateDirectory=`, `CacheDirectory=` of debian/rproxy-api.service):
/// `--check` runs outside the unit, so it is not there yet while the service is stopped.
fn systemd_creates(dir: &Path) -> Option<&'static str> {
	let parent = dir.parent()?;
	[
		("/run", "systemd's RuntimeDirectory= makes it when the service starts"),
		("/var/log", "systemd's LogsDirectory= makes it when the service starts"),
		("/var/lib", "systemd's StateDirectory= makes it when the service starts"),
		("/var/cache", "systemd's CacheDirectory= makes it when the service starts"),
	]
	.into_iter()
	.find(|(base, _)| parent == Path::new(base))
	.map(|(_, how)| how)
}

/// Which of the TLS files a message of `ApiTlsFiles::load` is about: the file it names
/// (`<path>: ...`), else the part it names (`TLS: private key: ...`), else the certificate.
fn tls_option(message: &str, opts: &Options) -> &'static str {
	let names = |p: &Option<std::path::PathBuf>| p.as_ref().is_some_and(|p| message.contains(&format!("{}:", p.display())));
	if names(&opts.tls_key) {
		"RPROXY_TLS_KEY"
	} else if names(&opts.tls_client_ca) {
		"RPROXY_TLS_CLIENT_CA"
	} else if names(&opts.tls_cert) {
		"RPROXY_TLS_CERT"
	} else if message.contains("private key") {
		"RPROXY_TLS_KEY"
	} else {
		"RPROXY_TLS_CERT"
	}
}

/// The token file, entry by entry (`auth::check_file`), and who may read and change it.
fn tokens(opts: &Options, r: &mut Report) {
	let Some(path) = &opts.token_file else {
		r.note("no token file (RPROXY_TOKEN_FILE): every request to the control API is allowed");
		return;
	};
	let hardening = super::hardening_options(opts);
	let today = time::OffsetDateTime::now_utc().date();
	let c = rproxy_api::control::auth::check_file(
		path,
		hardening.client_auth(),
		hardening.token_warn_days(),
		today,
		opts.database_url.is_some(),
	);
	let finding = |(entry, message): (String, String)| Finding {
		option: "RPROXY_TOKEN_FILE".into(),
		entry: (!entry.is_empty()).then_some(entry),
		message,
	};
	r.errors.extend(c.errors.into_iter().map(finding));
	r.warnings.extend(c.warnings.into_iter().map(finding));
	#[cfg(unix)]
	if let Ok(meta) = std::fs::metadata(path) {
		use std::os::unix::fs::PermissionsExt;
		let mode = meta.permissions().mode() & 0o7777;
		if mode & 0o022 != 0 {
			r.warning("RPROXY_TOKEN_FILE", format!("{}: others may change the tokens (mode {mode:o}); chmod go-w", path.display()));
		}
		if c.format == "lines" && mode & 0o004 != 0 {
			r.warning(
				"RPROXY_TOKEN_FILE",
				format!("{}: anyone may read the tokens, kept in plain text (mode {mode:o}); chmod o-r", path.display()),
			);
		}
	}
	if let Some(why) = rproxy_api::config::check::service_user_problem(path, false) {
		r.warning("RPROXY_TOKEN_FILE", why);
	}
	if opts.tokens_check_secs == 0 {
		r.note("RPROXY_TOKENS_CHECK_SECS=0: a changed token file is read only on SIGHUP (systemctl reload)");
	}
	r.tokens = Some(TokenSummary { file: path.display().to_string(), format: c.format, tokens: c.tokens, invalid: c.invalid });
}

/// The log level and file (`logging::check`).
fn logs(opts: &Options, r: &mut Report) {
	match rproxy_api::logging::check(&opts.log_level, opts.log_file.as_deref()) {
		Ok(None) => {}
		Ok(Some(w)) => r.warning("RPROXY_LOG_FILE", w),
		Err(e) if e.starts_with("invalid log level") => r.error("RPROXY_LOG_LEVEL", e),
		Err(e) => {
			let dir = opts.log_file.as_deref().and_then(Path::parent).filter(|d| !d.as_os_str().is_empty());
			match dir.and_then(systemd_creates) {
				Some(how) => r.warning("RPROXY_LOG_FILE", format!("{e} now ({how})")),
				None => r.error("RPROXY_LOG_FILE", e),
			}
		}
	}
}

/// The directories the options name: the trusted ones, the certificate store and
/// those the control API may set files in.
fn directories(opts: &Options, r: &mut Report) {
	if let Some(list) = &opts.files_trusted_dirs {
		let dirs = rproxy_api::net::files::parse_dirs(list);
		if let Err(e) = rproxy_api::net::files::check_dirs(&dirs) {
			r.error("RPROXY_FILES_TRUSTED_DIRS", e);
		}
		for d in dirs.iter().filter(|d| Path::new(d).is_absolute() && !Path::new(d).is_dir()) {
			r.warning("RPROXY_FILES_TRUSTED_DIRS", format!("{d} does not exist"));
		}
	}
	// the certificate store (#240): never under a trusted directory (also those of global.files)
	let files = opts
		.config
		.as_ref()
		.or(opts.static_rules.as_ref())
		.and_then(|p| rproxy_api::config::ConfigDoc::load(p).ok())
		.and_then(|d| d.global.files);
	let trusted = rproxy_api::net::files::effective_trusted_dirs(files.as_ref(), opts.files_trusted_dirs.as_deref());
	let store = rproxy_api::tls::named::dir();
	let real = std::fs::canonicalize(&store).unwrap_or_else(|_| store.clone());
	if trusted.iter().filter_map(|d| std::fs::canonicalize(d).ok()).any(|d| real.starts_with(d)) {
		r.error(
			"RPROXY_CERT_STORE",
			format!("{} is under a trusted directory ({}); keep stored keys in rproxy's own directory", store.display(), trusted.join(":")),
		);
	}
	if opts.cert_store.is_some() {
		// the startup creates it (0700); here nothing is created
		let existing = store.ancestors().find(|a| a.exists()).unwrap_or(Path::new("/"));
		match rproxy_api::net::files::writable_dir(existing) {
			Ok(()) if existing == store => {}
			Ok(()) => r.note(format!("RPROXY_CERT_STORE {} does not exist yet; the startup creates it", store.display())),
			Err(e) => r.warning(
				"RPROXY_CERT_STORE",
				format!("{}: {e}; PUT /certs answers 503 cert_store_unavailable until it can be written", existing.display()),
			),
		}
		if let Some(why) = rproxy_api::config::check::service_user_problem(existing, true) {
			r.warning("RPROXY_CERT_STORE", why);
		}
	}
	for (var, dir, what) in [
		("RPROXY_API_ACCESS_LOG_DIR", &opts.api_access_log_dir, "access logs set through the API"),
		("RPROXY_API_GEOIP_DIR", &opts.api_geoip_dir, "GeoIP databases set through the API"),
		("RPROXY_API_ACME_DIR", &opts.api_acme_dir, "the files of global.acme set through the API"),
	] {
		let Some(dir) = dir else { continue };
		if !dir.is_absolute() {
			r.warning(
				var,
				format!("{} is a relative path: the startup takes it from its working directory; give an absolute path", dir.display()),
			);
		}
		if !dir.is_dir() {
			r.warning(var, format!("{} does not exist; {what} cannot be used until it does", dir.display()));
		}
	}
}

/// Files of the self-update and live upgrades.
fn update_files(opts: &Options, r: &mut Report) {
	for (var, file) in [
		("RPROXY_UPDATE_PUBKEY", opts.update_pubkey.clone()),
		("RPROXY_UPDATE_CA_FILE", std::env::var_os("RPROXY_UPDATE_CA_FILE").map(Into::into)),
	] {
		let Some(file) = file else { continue };
		if let Err(e) = std::fs::File::open(&file) {
			r.error(var, format!("{}: {e}", file.display()));
		}
	}
	if let Some(socket) = &opts.handoff_socket {
		let parent = socket.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new("."));
		if !parent.is_dir() {
			r.warning("RPROXY_HANDOFF_SOCKET", format!("directory {} does not exist; live upgrades cannot start", parent.display()));
		}
	}
	if let Some(file) = &opts.diff_token_file {
		if let Err(e) = std::fs::File::open(file) {
			r.warning("RPROXY_DIFF_TOKEN_FILE", format!("{}: {e} (used by --check-config --diff)", file.display()));
		}
	}
	if let Some(api) = &opts.diff_api {
		if let Err(e) = api.parse::<rproxy_api::config::plan::Api>() {
			r.error("RPROXY_DIFF_API", e);
		}
	}
}

/// `RPROXY_DATABASE_URL`: its shape always, the connection with `--check=db` only.
fn database(opts: &Options, r: &mut Report) {
	use std::str::FromStr;
	let wanted = opts.check.as_ref().is_some_and(|c| c.contains(&CheckAlso::Db));
	let Some(url) = &opts.database_url else {
		if wanted {
			r.error("RPROXY_DATABASE_URL", "--check=db: RPROXY_DATABASE_URL is not set");
		}
		return;
	};
	// the URL holds the password: never in a message
	let options = match sqlx::mysql::MySqlConnectOptions::from_str(url) {
		Ok(o) => o,
		Err(e) => {
			r.error("RPROXY_DATABASE_URL", format!("not a mysql://user:pass@host:port/db URL: {}", without(&e.to_string(), url)));
			return;
		}
	};
	if !url.starts_with("mysql://") && !url.starts_with("mariadb://") {
		r.warning("RPROXY_DATABASE_URL", "does not start with mysql://; it is read as a MySQL / MariaDB URL");
	}
	if !wanted {
		r.note("RPROXY_DATABASE_URL: only its form was checked; --check=db also connects");
		return;
	}
	let connect = async {
		use sqlx::Connection;
		let mut conn = tokio::time::timeout(std::time::Duration::from_secs(10), sqlx::mysql::MySqlConnection::connect_with(&options))
			.await
			.map_err(|_| "no answer within 10s".to_string())?
			.map_err(|e| e.to_string())?;
		conn.ping().await.map_err(|e| e.to_string())?;
		conn.close().await.map_err(|e| e.to_string())
	};
	let result =
		tokio::runtime::Builder::new_current_thread().enable_all().build().map_err(|e| e.to_string()).and_then(|rt| rt.block_on(connect));
	match result {
		Ok(()) => r.note("RPROXY_DATABASE_URL: connected"),
		Err(e) => r.error("RPROXY_DATABASE_URL", format!("cannot connect: {}", without(&e, url))),
	}
}

/// `text` with `secret` taken out.
fn without(text: &str, secret: &str) -> String {
	if secret.is_empty() {
		text.to_string()
	} else {
		text.replace(secret, "<RPROXY_DATABASE_URL>")
	}
}

/// `global.performance` over the variables: what the startup would use, and with
/// `--check=kernel` the test of the requested kernel fast paths (`probe_offload`).
fn performance(opts: &Options, r: &mut Report) {
	let perf = super::performance_settings(opts);
	if !perf.missing_cpus.is_empty() {
		let missing: Vec<String> = perf.missing_cpus.iter().map(|c| c.to_string()).collect();
		r.warning("RPROXY_CPU_AFFINITY", format!("CPUs {} do not exist or this process may not use them; left out", missing.join(",")));
	}
	let requested = perf.xdp.mode != rproxy_api::config::offload::XdpMode::Off || perf.dpdk.is_some();
	if !opts.check.as_ref().is_some_and(|c| c.contains(&CheckAlso::Kernel)) {
		if requested {
			r.note("kernel fast paths are requested (global.performance / RPROXY_XDP_*); --check=kernel tests them as the startup does");
		}
		return;
	}
	use rproxy_api::net::offload::probe;
	let report = probe::run(&perf, probe::Scope::Requested);
	for f in report.features.iter().filter(|f| f.requested != "off" && !f.active) {
		let reason = f.reason.as_deref().unwrap_or("not usable");
		if f.fallback {
			r.warning(f.part, format!("{} = {}: {reason}; the current path runs", f.part, f.requested));
		} else {
			r.error(f.part, format!("{} = {}: {reason} (fallback: false)", f.part, f.requested));
		}
	}
	if !requested {
		r.note("--check=kernel: no kernel fast path is requested (--check-kernel tests them all)");
	}
	r.kernel = serde_json::to_value(&report).ok();
}

/// The file limit against the listeners, connections and sessions the options allow.
/// The limit is this process's hard one (the startup raises the soft one to it); the
/// service gets systemd's `LimitNOFILE=` or the container's instead.
fn file_limit(opts: &Options, r: &mut Report) {
	use rproxy_api::core::{budget, quota};
	let nofile = budget::hard_nofile();
	quota::set(opts.max_rules, opts.max_listeners, opts.max_rulesets, nofile);
	let listeners = quota::max_listeners() as u64;
	let sessions = budget::planned(nofile, listeners);
	let limit = match nofile {
		Some(u64::MAX) | None => "unlimited".to_string(),
		Some(n) => n.to_string(),
	};
	r.note(format!(
		"file limit {limit} (of this shell; the service gets LimitNOFILE= or the container's): {listeners} listening socket(s), {} connection(s) and session(s) together",
		if sessions == u64::MAX { "any number of".to_string() } else { sessions.to_string() }
	));
	if let Some(over) = budget::overcommit(nofile, listeners, sessions) {
		r.warning(
			"RPROXY_MAX_LISTENERS",
			format!(
				"the listeners and the connection budget together go {over} past the file limit {limit} less {} kept for the control API, DB and DNS; lower RPROXY_MAX_LISTENERS or raise LimitNOFILE",
				budget::RESERVE
			),
		);
	}
	if opts.udp_max_sessions != 0 && sessions != u64::MAX && opts.udp_max_sessions > sessions {
		r.warning(
			"RPROXY_UDP_MAX_SESSIONS",
			format!(
				"{} sessions per udp rule, but the file limit leaves {sessions} for all connections and sessions",
				opts.udp_max_sessions
			),
		);
	}
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn typos_are_matched_to_the_nearest_variable() {
		let known = known_variables();
		assert_eq!(closest("RPROXY_TOKNE_FILE", &known), Some("RPROXY_TOKEN_FILE"));
		assert_eq!(closest("RPROXY_API_ADDRS", &known), Some("RPROXY_API_ADDR"));
		assert_eq!(closest("RPROXY_SOMETHING_ELSE_ENTIRELY", &known), None);
		assert_eq!(distance("kitten", "sitting"), 3);
	}

	/// Every `RPROXY_*` name in the sources (code, strings and comments) is a variable
	/// rproxy-api reads, so `--check` never calls a real setting unknown (a variable read
	/// outside clap goes into OTHER_VARIABLES).
	#[test]
	fn every_variable_in_the_sources_is_known() {
		let known = known_variables();
		let name = regex::Regex::new("RPROXY_[A-Z0-9_]*").unwrap();
		// names that are not variables rproxy-api reads at run time
		// (RPROXY_XDP: the prefix `config::offload` names `RPROXY_XDP_*` with in its messages)
		let not_variables = ["RPROXY_XDP", "RPROXY_RELEASE_PUBKEY", "RPROXY_DPDK_TEST_EAL", "RPROXY_TRAEFIK_BLESS"];
		let mut missing = vec![];
		let mut dirs = vec![std::path::PathBuf::from(concat!(env!("CARGO_MANIFEST_DIR"), "/src"))];
		while let Some(dir) = dirs.pop() {
			for e in std::fs::read_dir(&dir).unwrap().flatten() {
				let path = e.path();
				if path.is_dir() {
					dirs.push(path);
					continue;
				}
				// this file's tests name typos and the UI's variables on purpose
				if path.extension().is_none_or(|x| x != "rs") || path.ends_with("startup_check.rs") {
					continue;
				}
				let text = std::fs::read_to_string(&path).unwrap();
				for m in name.find_iter(&text) {
					let n = m.as_str();
					// a prefix (`RPROXY_XDP_*`, `RPROXY_API_*_DIR`)
					if n.ends_with('_') || not_variables.contains(&n) || is_ui_variable(n) || known.iter().any(|k| k == n) {
						continue;
					}
					missing.push(format!("{}: {n}", path.display()));
				}
			}
		}
		missing.sort();
		missing.dedup();
		assert!(missing.is_empty(), "add these to startup_check::OTHER_VARIABLES (or not_variables): {missing:?}");
	}

	#[test]
	fn messages_name_their_option() {
		assert_eq!(option_in("--token-warn-days must be 1 or more"), "RPROXY_TOKEN_WARN_DAYS");
		assert_eq!(option_in("RPROXY_UPDATE_SOURCE must be an https:// URL: x"), "RPROXY_UPDATE_SOURCE");
		assert_eq!(option_in("something else"), "");
	}

	#[test]
	fn directories_systemd_makes_are_not_errors() {
		assert!(systemd_creates(Path::new("/run/rproxy")).is_some());
		assert!(systemd_creates(Path::new("/var/log/rproxy")).is_some());
		assert!(systemd_creates(Path::new("/run/rproxy/deeper")).is_none());
		assert!(systemd_creates(Path::new("/opt/rproxy")).is_none());
	}

	#[test]
	fn a_secret_never_shows() {
		assert_eq!(without("bad mysql://u:pw@h/db here", "mysql://u:pw@h/db"), "bad <RPROXY_DATABASE_URL> here");
	}
}
