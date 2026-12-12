//! `rproxy-api --check`: the whole startup configuration (every `RPROXY_*` variable and
//! flag, the token file, the control API's TLS files, the directories and the settings
//! file), checked with the real binary without starting anything: no listener, no
//! file written, no database connection unless `--check=db`.

mod common;

use std::fs;
use std::io::ErrorKind;
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::Command;

use serde_json::Value;
use sha2::{Digest, Sha256};

use common::pki::Pki;
use common::*;

fn workdir(tag: &str) -> PathBuf {
	// keys and secrets written here must pass the owner check (net::files)
	rproxy_api::net::files::private_umask();
	let dir = std::env::temp_dir().join(format!("rproxy-check-all-{tag}-{}", std::process::id()));
	let _ = fs::remove_dir_all(&dir);
	fs::create_dir_all(&dir).unwrap();
	dir
}

/// Runs `rproxy-api --check ARGS` in `dir` with only `env` (no .env from the
/// repository); (exit code, stdout and stderr).
fn check(dir: &Path, args: &[&str], env: &[(&str, &str)]) -> (i32, String) {
	let out =
		Command::new(env!("CARGO_BIN_EXE_rproxy-api")).current_dir(dir).env_clear().envs(env.iter().copied()).args(args).output().unwrap();
	let text = String::from_utf8_lossy(&out.stdout).into_owned() + &String::from_utf8_lossy(&out.stderr);
	(out.status.code().unwrap_or(-1), text)
}

/// The same with `--check-config-format json`, parsed.
fn check_json(dir: &Path, args: &[&str], env: &[(&str, &str)]) -> (i32, Value) {
	let mut all = args.to_vec();
	all.extend(["--check-config-format", "json"]);
	let (code, text) = check(dir, &all, env);
	(code, serde_json::from_str(&text).unwrap_or_else(|e| panic!("{e}: {text}")))
}

/// `option | entry | message` per finding of `kind` (`errors` / `warnings`).
fn findings(v: &Value, kind: &str) -> String {
	v[kind]
		.as_array()
		.unwrap()
		.iter()
		.map(|f| {
			format!("{} | {} | {}\n", f["option"].as_str().unwrap(), f["entry"].as_str().unwrap_or(""), f["message"].as_str().unwrap())
		})
		.collect()
}

fn sha(token: &str) -> String {
	Sha256::digest(token.as_bytes()).iter().map(|b| format!("{b:02x}")).collect()
}

/// Every file under `dir`, to see that the check wrote none.
fn listing(dir: &Path) -> Vec<PathBuf> {
	let mut out = vec![];
	let mut dirs = vec![dir.to_path_buf()];
	while let Some(d) = dirs.pop() {
		for e in fs::read_dir(&d).unwrap().flatten() {
			if e.path().is_dir() {
				dirs.push(e.path());
			}
			out.push(e.path());
		}
	}
	out.sort();
	out
}

#[test]
fn a_whole_configuration_passes_without_side_effects() {
	let dir = workdir("good");
	let pki = Pki::new("check-all-good");
	let api = pki.server("api", &["rproxy.test"]);
	let tokens = dir.join("tokens.yaml");
	fs::write(
		&tokens,
		format!(
			"tokens:\n  - name: ui\n    sha256: {}\n    scopes: [rules:read, rules:write]\n  - name: ci\n    sha256: {}\n    scopes: [metrics:read]\n    expires: 2999-01-01\n",
			sha("u"),
			sha("c")
		),
	)
	.unwrap();
	// ports that are taken: the check must not try to listen on them
	let busy_api = TcpListener::bind("127.0.0.1:0").unwrap();
	let busy_rule = TcpListener::bind("127.0.0.1:0").unwrap();
	let settings = dir.join("rproxy.yaml");
	fs::write(
		&settings,
		format!(
			"version: 1\nrules:\n  - {{protocol: tcp, listen_addr: 127.0.0.1, listen_port: {}, remote_addr: 127.0.0.1, remote_port: 9}}\n",
			busy_rule.local_addr().unwrap().port()
		),
	)
	.unwrap();
	// a "database" that must not be connected to without --check=db
	let db = TcpListener::bind("127.0.0.1:0").unwrap();
	db.set_nonblocking(true).unwrap();
	let db_url = format!("mysql://rproxy:secret-pw@127.0.0.1:{}/rproxy", db.local_addr().unwrap().port());
	let run = dir.join("run");
	fs::create_dir(&run).unwrap();
	let logs = dir.join("logs");
	fs::create_dir(&logs).unwrap();
	let store = dir.join("store").join("certs");
	let before = listing(&dir);
	let api_port = busy_api.local_addr().unwrap().port().to_string();
	let (socket, log_file) = (run.join("api.sock"), logs.join("rproxy.log"));
	let env = [
		("RPROXY_API_ADDR", "127.0.0.1, 0.0.0.0"),
		("RPROXY_API_PORT", api_port.as_str()),
		("RPROXY_API_SOCKET", socket.to_str().unwrap()),
		("RPROXY_TOKEN_FILE", tokens.to_str().unwrap()),
		("RPROXY_TLS_CERT", api.cert_file.as_str()),
		("RPROXY_TLS_KEY", api.key_file.as_str()),
		("RPROXY_CONFIG", settings.to_str().unwrap()),
		("RPROXY_DATABASE_URL", db_url.as_str()),
		("RPROXY_LOG_FILE", log_file.to_str().unwrap()),
		("RPROXY_CERT_STORE", store.to_str().unwrap()),
		("RPROXY_SPLICE", "off"),
		("RPROXY_UDP_SHARDS", "auto"),
	];
	let (code, text) = check(&dir, &["--check"], &env);
	assert_eq!(code, 0, "{text}");
	assert!(text.contains("token file") && text.contains("(yaml): 2 token(s)"), "{text}");
	assert!(text.contains("1 rule(s), 0 error(s)"), "{text}");
	assert!(text.contains("startup options: 0 error(s)") && text.ends_with("— OK\n"), "{text}");
	// the password of the database never shows
	assert!(!text.contains("secret-pw"), "{text}");

	let (code, v) = check_json(&dir, &["--check"], &env);
	assert_eq!(code, 0, "{v}");
	assert_eq!(v["ok"], true);
	assert_eq!(v["errors"], serde_json::json!([]), "{v}");
	assert_eq!((v["tokens"]["format"].as_str(), v["tokens"]["tokens"].as_u64()), (Some("yaml"), Some(2)), "{v}");
	assert_eq!((v["config"]["ok"].as_bool(), v["config"]["rules"].as_u64()), (Some(true), Some(1)), "{v}");
	assert!(v["notes"].to_string().contains("--check=db"), "{v}");

	// nothing was opened, connected to or written
	assert_eq!(db.accept().map(|_| ()).unwrap_err().kind(), ErrorKind::WouldBlock, "the database was connected to");
	assert_eq!(listing(&dir), before, "the check wrote files");
	assert!(!store.exists() && !run.join("api.sock").exists());
	drop((busy_api, busy_rule));
	fs::remove_dir_all(dir).unwrap();
}

/// The papercut: spaces around the commas of RPROXY_API_ADDR (and the other
/// comma-separated variables) are fine.
#[test]
fn spaces_around_commas_are_fine() {
	let dir = workdir("spaces");
	let (code, text) = check(&dir, &["--check"], &[("RPROXY_API_ADDR", "127.0.0.1, ::1 ")]);
	assert_eq!(code, 0, "{text}");
	let (code, text) = check(&dir, &["--check", "--api-addr", " 127.0.0.1 ,::1"], &[]);
	assert_eq!(code, 0, "{text}");
	// still a mistake when one is not an address
	let (code, text) = check(&dir, &["--check"], &[("RPROXY_API_ADDR", "127.0.0.1, localhost")]);
	assert!(code == 1 && text.contains("RPROXY_API_ADDR") && text.contains("localhost"), "{text}");
	fs::remove_dir_all(dir).unwrap();
}

/// Every variable's mistake is reported, each under its name, also when clap would
/// stop at the first; a typo in a name is a warning.
#[test]
fn each_variable_is_reported_by_name() {
	let dir = workdir("vars");
	let env = [
		("RPROXY_API_PORT", "http"),
		("RPROXY_API_ADDR", "1.2.3"),
		("RPROXY_TLS_CLIENT_AUTH", "sometimes"),
		("RPROXY_UDP_SHARDS", "many"),
		("RPROXY_SPLICE_AFTER", "64KiB"),
		("RPROXY_LOG_LEVEL", "[["),
		("RPROXY_WORKERS", "0"),
		("RPROXY_UPDATE_SOURCE", "http://mirror.test"),
		("RPROXY_API_SOCKET", "/nonexistent/api.sock"),
		("RPROXY_TOKNE_FILE", "/etc/rproxy/tokens"),
	];
	let (code, v) = check_json(&dir, &["--check"], &env);
	assert_eq!(code, 1, "{v}");
	assert_eq!(v["ok"], false);
	let errors = findings(&v, "errors");
	for var in [
		"RPROXY_API_PORT",
		"RPROXY_API_ADDR",
		"RPROXY_TLS_CLIENT_AUTH",
		"RPROXY_UDP_SHARDS",
		"RPROXY_SPLICE_AFTER",
		"RPROXY_LOG_LEVEL",
		"RPROXY_WORKERS",
		"RPROXY_UPDATE_SOURCE",
		"RPROXY_API_SOCKET",
	] {
		assert!(errors.lines().any(|l| l.starts_with(&format!("{var} |"))), "{var} missing:\n{errors}");
	}
	assert!(errors.contains("possible values"), "{errors}");
	let warnings = findings(&v, "warnings");
	assert!(
		warnings.contains("RPROXY_TOKNE_FILE |  | not a setting of rproxy-api; ignored (did you mean RPROXY_TOKEN_FILE?)"),
		"{warnings}"
	);

	// only a typo: a warning, which does not fail the check
	let (code, text) = check(&dir, &["--check"], &[("RPROXY_LOG_LEVLE", "debug")]);
	assert_eq!(code, 0, "{text}");
	assert!(text.contains("warning: RPROXY_LOG_LEVLE: not a setting") && text.contains("RPROXY_LOG_LEVEL?"), "{text}");

	// a mistake on the command line is reported too (and stops the reading there)
	let (code, text) = check(&dir, &["--check", "--api-port", "x"], &[]);
	assert!(code == 1 && text.contains("error: --api-port: invalid value 'x'"), "{text}");
	let (code, text) = check(&dir, &["--check=everything"], &[]);
	assert!(code == 1 && text.contains("--check"), "{text}");
	fs::remove_dir_all(dir).unwrap();
}

/// The rules the startup applies across options: the API off a loopback address needs
/// a token file and TLS, a socket when TCP is off, the TLS files together and matching.
#[test]
fn rules_across_options_and_the_tls_files() {
	let dir = workdir("cross");
	let (code, text) = check(&dir, &["--check"], &[("RPROXY_API_ADDR", "0.0.0.0")]);
	assert!(code == 1 && text.contains("RPROXY_API_ADDR: listening on 0.0.0.0 requires --token-file and --tls-cert/--tls-key"), "{text}");
	let (code, text) = check(&dir, &["--check"], &[("RPROXY_API_PORT", "0")]);
	assert!(code == 1 && text.contains("RPROXY_API_PORT: --api-port 0 turns TCP off"), "{text}");

	let pki = Pki::new("check-all-tls");
	let a = pki.server("a", &["a.test"]);
	let b = pki.server("b", &["b.test"]);
	let (code, text) = check(&dir, &["--check"], &[("RPROXY_TLS_CERT", a.cert_file.as_str())]);
	assert!(code == 1 && text.contains("RPROXY_TLS_KEY: --tls-cert and --tls-key must be given together"), "{text}");
	// a key of another certificate
	let (code, text) = check(&dir, &["--check"], &[("RPROXY_TLS_CERT", a.cert_file.as_str()), ("RPROXY_TLS_KEY", b.key_file.as_str())]);
	assert_eq!(code, 1, "{text}");
	assert!(text.contains("error: RPROXY_TLS_"), "{text}");
	// a missing file
	let missing = dir.join("missing.pem");
	let (code, text) =
		check(&dir, &["--check"], &[("RPROXY_TLS_CERT", a.cert_file.as_str()), ("RPROXY_TLS_KEY", missing.to_str().unwrap())]);
	assert!(code == 1 && text.contains("error: RPROXY_TLS_KEY") && text.contains("missing.pem"), "{text}");
	// a certificate close to its end is a warning
	let soon = pki.server_until("soon", &["soon.test"], now_secs() + 3 * 86_400);
	let (code, text) =
		check(&dir, &["--check"], &[("RPROXY_TLS_CERT", soon.cert_file.as_str()), ("RPROXY_TLS_KEY", soon.key_file.as_str())]);
	assert!(code == 0 && text.contains("warning: RPROXY_TLS_CERT") && text.contains("the certificate expires in "), "{text}");
	fs::remove_dir_all(dir).unwrap();
}

fn now_secs() -> i64 {
	std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() as i64
}

/// The token file: every mistake of every entry, with the entry's name and line;
/// what is allowed but probably not meant as warnings.
#[test]
fn every_mistake_of_the_token_file_is_reported_where_it_is() {
	let dir = workdir("tokens");
	let file = dir.join("tokens.yaml");
	fs::write(
		&file,
		format!(
			"tokens:\n\
			 \x20 - name: ui\n\
			 \x20   sha256: {ui}\n\
			 \x20   scopes: [rules:read, rules:wirte]\n\
			 \x20 - name: ci\n\
			 \x20   sha256: abc\n\
			 \x20   scopes: []\n\
			 \x20   allow_listen_ports: 10-1\n\
			 \x20 - name: ci\n\
			 \x20   sha256: {ci}\n\
			 \x20   scopes: [admin]\n\
			 \x20 - name: gw\n\
			 \x20   client_cert: gateway.test\n\
			 \x20   scopes: [rules:write, rules:write]\n\
			 \x20   persist: true\n\
			 \x20   expires: 2001-01-01\n\
			 \x20 - name: copy\n\
			 \x20   sha256: {ci}\n\
			 \x20   scopes: [metrics:read]\n\
			 \x20   colour: blue\n",
			ui = sha("u"),
			ci = sha("c")
		),
	)
	.unwrap();
	let (code, v) = check_json(&dir, &["--check"], &[("RPROXY_TOKEN_FILE", file.to_str().unwrap())]);
	assert_eq!(code, 1, "{v}");
	let errors = findings(&v, "errors");
	let warnings = findings(&v, "warnings");
	let has = |text: &str, entry: &str, part: &str| {
		text.lines().any(|l| l.starts_with(&format!("RPROXY_TOKEN_FILE | {entry} |")) && l.contains(part))
	};
	// an unknown scope, with the ones there are
	assert!(has(&errors, "ui (line 2)", "rules:wirte") && has(&errors, "ui (line 2)", "rules:write"), "{errors}");
	// all mistakes of one entry, not only the first
	assert!(has(&errors, "ci (line 5)", "sha256 must be 64 hex digits"), "{errors}");
	assert!(has(&errors, "ci (line 5)", "scopes must not be empty"), "{errors}");
	assert!(has(&errors, "ci (line 5)", "allow_listen_ports: 10-1"), "{errors}");
	// the second entry of the same name, on its own line
	assert!(has(&errors, "ci (line 9)", "token names must be unique"), "{errors}");
	// client_cert without the control API asking for client certificates
	assert!(has(&errors, "gw (line 12)", "client_cert needs --tls-client-auth"), "{errors}");
	assert!(has(&errors, "copy (line 17)", "unknown field `colour`"), "{errors}");
	assert!(has(&warnings, "gw (line 12)", "scope rules:write is listed twice"), "{warnings}");
	assert!(has(&warnings, "gw (line 12)", "expired on 2001-01-01"), "{warnings}");
	assert!(has(&warnings, "gw (line 12)", "RPROXY_DATABASE_URL is not set"), "{warnings}");
	assert_eq!(v["tokens"]["tokens"], 1, "only gw has no mistake of its own: {v}");

	// the startup stops at the first of the same mistakes
	let out = Command::new(env!("CARGO_BIN_EXE_rproxy-api"))
		.current_dir(&dir)
		.env_clear()
		.env("RPROXY_TOKEN_FILE", &file)
		.env("RPROXY_API_PORT", "0")
		.env("RPROXY_API_SOCKET", dir.join("api.sock"))
		.output()
		.unwrap();
	assert!(!out.status.success() && String::from_utf8_lossy(&out.stdout).contains("rules:wirte"), "{out:?}");

	// the same sha256 twice is a warning
	fs::write(
		&file,
		format!("tokens:\n  - {{name: a, sha256: {0}, scopes: [admin]}}\n  - {{name: b, sha256: {0}, scopes: [admin]}}\n", sha("x")),
	)
	.unwrap();
	let (code, text) = check(&dir, &["--check"], &[("RPROXY_TOKEN_FILE", file.to_str().unwrap())]);
	assert!(code == 0 && text.contains("b (line 3): the same sha256 as a (line 2)"), "{text}");
	fs::remove_dir_all(dir).unwrap();
}

#[test]
fn one_token_per_line_files() {
	let dir = workdir("lines");
	let file = dir.join("tokens");
	let strong = "0123456789abcdef0123456789abcdef";
	fs::write(&file, format!("# the UI\n{strong}\nshort\n{strong}\n- name: ui\n")).unwrap();
	let (code, text) = check(&dir, &["--check"], &[("RPROXY_TOKEN_FILE", file.to_str().unwrap())]);
	assert_eq!(code, 0, "{text}");
	assert!(text.contains("warning: RPROXY_TOKEN_FILE: line 3: short token (5 characters"), "{text}");
	assert!(text.contains("warning: RPROXY_TOKEN_FILE: line 4: the same token as line 2"), "{text}");
	assert!(text.contains("warning: RPROXY_TOKEN_FILE: line 5: looks like YAML"), "{text}");
	assert!(text.contains("(lines): 4 token(s)"), "{text}");

	// plain tokens others may read, and an empty file
	#[cfg(unix)]
	{
		use std::os::unix::fs::PermissionsExt;
		fs::write(&file, format!("{strong}\n")).unwrap();
		fs::set_permissions(&file, fs::Permissions::from_mode(0o644)).unwrap();
		let (code, text) = check(&dir, &["--check"], &[("RPROXY_TOKEN_FILE", file.to_str().unwrap())]);
		assert!(code == 0 && text.contains("anyone may read the tokens"), "{text}");
	}
	fs::write(&file, "# nothing yet\n").unwrap();
	let (code, text) = check(&dir, &["--check"], &[("RPROXY_TOKEN_FILE", file.to_str().unwrap())]);
	assert!(code == 1 && text.contains("error: RPROXY_TOKEN_FILE: no tokens"), "{text}");
	let (code, text) = check(&dir, &["--check"], &[("RPROXY_TOKEN_FILE", dir.join("nope").to_str().unwrap())]);
	assert!(code == 1 && text.contains("error: RPROXY_TOKEN_FILE:") && text.contains("nope"), "{text}");
	fs::remove_dir_all(dir).unwrap();
}

/// The settings file's check is part of it: its mistakes fail `--check` too, and its
/// report is the one `--check-config` gives.
#[test]
fn the_settings_file_is_checked_as_check_config_does() {
	let dir = workdir("settings");
	let file = dir.join("rproxy.yaml");
	fs::write(
		&file,
		"version: 1\nrules:\n  - {protocol: tcp, listen_addr: 127.0.0.1, listen_port: 0, remote_addr: 127.0.0.1, remote_port: 9}\n",
	)
	.unwrap();
	let env = [("RPROXY_CONFIG", file.to_str().unwrap())];
	let (code, v) = check_json(&dir, &["--check"], &env);
	assert_eq!(code, 1, "{v}");
	assert_eq!((v["errors"].as_array().unwrap().len(), v["config"]["ok"].as_bool()), (0, Some(false)), "{v}");
	let (code, config) = check_json(&dir, &["--check-config"], &env);
	assert_eq!(code, 1);
	assert_eq!(v["config"], config, "the same report as --check-config");
	let (_, text) = check(&dir, &["--check"], &env);
	assert!(text.contains("settings file: 1 error(s), 0 warning(s) — NG"), "{text}");
	// --check-config still checks the settings file only
	let (code, text) = check(&dir, &["--check-config"], &[("RPROXY_API_PORT", "0"), ("RPROXY_TOKNE_FILE", "x")]);
	assert!(code == 0 && text.contains("nothing to check"), "{text}");
	fs::remove_dir_all(dir).unwrap();
}

#[test]
fn a_malformed_env_file_is_reported() {
	let dir = workdir("dotenv");
	fs::write(dir.join(".env"), "RPROXY_API_PORT=8080\nnot a line\n").unwrap();
	let (code, text) = check(&dir, &["--check"], &[]);
	assert!(code == 1 && text.contains("error: .env:"), "{text}");
	fs::remove_dir_all(dir).unwrap();
}

/// `--check=db` connects (and only then); a database that does not answer is an error,
/// without the password in the message.
#[test]
fn the_database_is_connected_only_when_asked() {
	let dir = workdir("db");
	let port = free_port();
	let url = format!("mysql://rproxy:secret-pw@127.0.0.1:{port}/rproxy");
	let env = [("RPROXY_DATABASE_URL", url.as_str())];
	let (code, text) = check(&dir, &["--check"], &env);
	assert!(code == 0 && text.contains("--check=db also connects"), "{text}");
	let (code, text) = check(&dir, &["--check=db"], &env);
	assert!(code == 1 && text.contains("error: RPROXY_DATABASE_URL: cannot connect"), "{text}");
	assert!(!text.contains("secret-pw"), "{text}");
	let (code, text) = check(&dir, &["--check=db"], &[]);
	assert!(code == 1 && text.contains("RPROXY_DATABASE_URL is not set"), "{text}");
	let (code, text) = check(&dir, &["--check"], &[("RPROXY_DATABASE_URL", "mysql://[::1")]);
	assert!(code == 1 && text.contains("error: RPROXY_DATABASE_URL: not a mysql://"), "{text}");
	fs::remove_dir_all(dir).unwrap();
}

/// Directories: the certificate store under a trusted directory stops the startup, and
/// one the API may set files in that is not there yet is a warning.
#[test]
fn directories_the_options_name() {
	let dir = workdir("dirs");
	let trusted = dir.join("secrets");
	fs::create_dir(&trusted).unwrap();
	let (code, text) = check(
		&dir,
		&["--check"],
		&[("RPROXY_FILES_TRUSTED_DIRS", trusted.to_str().unwrap()), ("RPROXY_CERT_STORE", trusted.join("certs").to_str().unwrap())],
	);
	assert!(code == 1 && text.contains("error: RPROXY_CERT_STORE") && text.contains("under a trusted directory"), "{text}");
	let (code, text) = check(&dir, &["--check"], &[("RPROXY_FILES_TRUSTED_DIRS", "relative/dir")]);
	assert!(code == 1 && text.contains("error: RPROXY_FILES_TRUSTED_DIRS"), "{text}");
	let (code, text) = check(&dir, &["--check"], &[("RPROXY_API_GEOIP_DIR", dir.join("geoip").to_str().unwrap())]);
	assert!(code == 0 && text.contains("warning: RPROXY_API_GEOIP_DIR") && text.contains("does not exist"), "{text}");
	let (code, text) = check(&dir, &["--check"], &[("RPROXY_LOG_FILE", dir.join("no/such/rproxy.log").to_str().unwrap())]);
	assert!(code == 1 && text.contains("error: RPROXY_LOG_FILE: log directory"), "{text}");
	assert!(!dir.join("secrets/certs").exists());
	fs::remove_dir_all(dir).unwrap();
}
