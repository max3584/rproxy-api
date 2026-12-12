//! Files referenced by rules and the settings (certificates, keys, CA bundles,
//! htpasswd, OIDC and CrowdSec secrets, ACME credentials): rproxy reads only
//! files owned by the user it runs as (owner's decision, security review). A
//! token that may write rules must not be able to make rproxy load (and so use,
//! or probe for) a file that belongs to someone else — another service's key,
//! a root-owned file.
//!
//! `strict` (the default, `global.files.owner_check`):
//! - the file (after symbolic links) is owned by rproxy's effective uid;
//! - it is not writable by the group or others;
//! - a private key or secret is not readable by others (group read is fine: the
//!   UI user `rproxy-ui` is a member of group `rproxy`);
//! - a symbolic link as the last component is owned by rproxy's uid or root
//!   (`/etc/letsencrypt/live/...` style links point into a tree rproxy owns).
//!
//! The checks are made on the opened file (fstat), so what is checked is what is read.
//! `off` turns them off (certbot's root-owned files in place; documented risk).
//!
//! Trusted directories (`global.files.trusted_dirs`, `RPROXY_FILES_TRUSTED_DIRS`): a
//! file whose real path (of the opened file, after every symbolic link, `/proc/self/fd`)
//! is under one of them may be owned by root as well. Kubernetes Secret volumes are
//! root's (group fsGroup, mode 0440, behind root-owned `..data` links); the other
//! checks still apply.

use std::io::{self, Read};
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};

use serde::{Deserialize, Serialize};

/// What a file holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
	/// Certificates, chains, CA bundles: others may read them.
	Public,
	/// Private keys and secrets: not readable by others.
	Secret,
}

/// `global.files.owner_check`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OwnerCheck {
	#[default]
	Strict,
	Off,
}

/// `global.files` of the settings file.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FilesGlobal {
	#[serde(default)]
	pub owner_check: OwnerCheck,
	/// Directories whose files may be root's too (absolute paths).
	#[serde(default, skip_serializing_if = "Vec::is_empty")]
	pub trusted_dirs: Vec<String>,
}

impl FilesGlobal {
	pub fn validate(&self) -> Result<(), String> {
		check_dirs(&self.trusted_dirs).map_err(|e| format!("global.files.trusted_dirs: {e}"))
	}
}

/// Trusted directories must be absolute.
pub fn check_dirs(dirs: &[String]) -> Result<(), String> {
	match dirs.iter().find(|d| !Path::new(d).is_absolute()) {
		Some(d) => Err(format!("{d:?} is not an absolute path")),
		None => Ok(()),
	}
}

/// Whether this process may create files in `dir` (`access(2)` with W_OK and X_OK),
/// without creating one (`rproxy-api --check`).
pub fn writable_dir(dir: &Path) -> io::Result<()> {
	let c = std::ffi::CString::new(dir.as_os_str().as_encoded_bytes()).map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
	// SAFETY: access(2) reads the NUL-terminated path only
	if unsafe { libc::access(c.as_ptr(), libc::W_OK | libc::X_OK) } == 0 {
		Ok(())
	} else {
		Err(io::Error::last_os_error())
	}
}

/// The trusted directories in effect: `global.files.trusted_dirs` when the settings
/// file gives some, else `RPROXY_FILES_TRUSTED_DIRS` (as `global.performance` over
/// the environment).
pub fn effective_trusted_dirs(global: Option<&FilesGlobal>, env: Option<&str>) -> Vec<String> {
	match global.filter(|g| !g.trusted_dirs.is_empty()) {
		Some(g) => g.trusted_dirs.clone(),
		None => env.map(parse_dirs).unwrap_or_default(),
	}
}

/// `RPROXY_FILES_TRUSTED_DIRS`: separated by `:` or `,`.
pub fn parse_dirs(list: &str) -> Vec<String> {
	list.split([':', ',']).map(str::trim).filter(|d| !d.is_empty()).map(str::to_string).collect()
}

static OFF: AtomicBool = AtomicBool::new(false);
static TRUSTED: std::sync::RwLock<Vec<String>> = std::sync::RwLock::new(Vec::new());

/// Sets the trusted directories for the process (at startup).
pub fn set_trusted_dirs(dirs: Vec<String>) {
	*TRUSTED.write().unwrap_or_else(|e| e.into_inner()) = dirs;
}

pub fn trusted_dirs() -> Vec<String> {
	TRUSTED.read().unwrap_or_else(|e| e.into_inner()).clone()
}

/// Whether the real path `real` is under one of `dirs` (each resolved to its real path
/// now; components compared, so `/a/bc` is not under `/a/b` and `..` cannot escape).
pub fn under_trusted(real: &Path, dirs: &[String]) -> bool {
	dirs.iter().filter_map(|d| std::fs::canonicalize(d).ok()).any(|d| real.starts_with(&d) && real != d)
}

/// Sets the policy for the process (at startup, from `global.files`).
pub fn set_owner_check(check: OwnerCheck) {
	OFF.store(check == OwnerCheck::Off, Ordering::Relaxed);
}

pub fn owner_check() -> OwnerCheck {
	if OFF.load(Ordering::Relaxed) {
		OwnerCheck::Off
	} else {
		OwnerCheck::Strict
	}
}

fn euid() -> u32 {
	// SAFETY: geteuid has no preconditions
	unsafe { libc::geteuid() }
}

/// Why `meta` (of a file at `path`) may not be used; None when it may. `trusted`: the
/// file's real path is under a trusted directory (root may own it too).
pub fn problem(path: &Path, link: Option<&std::fs::Metadata>, meta: &std::fs::Metadata, kind: Kind, uid: u32, trusted: bool) -> Option<String> {
	let p = path.display();
	if let Some(link) = link.filter(|l| l.file_type().is_symlink()) {
		if link.uid() != uid && link.uid() != 0 {
			return Some(format!("{p} is a symbolic link owned by uid {}, not rproxy's (uid {uid}) or root", link.uid()));
		}
	}
	if !meta.is_file() {
		return Some(format!("{p} is not a regular file"));
	}
	if meta.uid() != uid && !(trusted && meta.uid() == 0) {
		return Some(format!(
			"{p} is owned by uid {}, not by the user rproxy runs as (uid {uid}): give the file to that user (chown), put it under a trusted directory (global.files.trusted_dirs, RPROXY_FILES_TRUSTED_DIRS; root may own those) or set global.files.owner_check: off",
			meta.uid()
		));
	}
	let mode = meta.mode();
	if mode & 0o022 != 0 {
		return Some(format!("{p} may be written by the group or others (mode {:o}): chmod g-w,o-w", mode & 0o7777));
	}
	if kind == Kind::Secret && mode & 0o004 != 0 {
		return Some(format!("{p} holds a key or secret and may be read by anyone (mode {:o}): chmod o-r (0600 or 0640)", mode & 0o7777));
	}
	None
}

/// The largest certificate, CA bundle, key or secret file rproxy reads (#358): a large CA
/// bundle is a few hundred KiB.
pub const MAX_FILE: u64 = 4 << 20;

/// The largest `users_file` (htpasswd) rproxy reads (#358): some 100 000 users.
pub const MAX_USERS_FILE: u64 = 16 << 20;

/// Reads a file, after the checks of `owner_check`. Only regular files, whatever the owner
/// check (#333): the file is opened without waiting (`O_NONBLOCK`), so a FIFO or a device
/// cannot hold the thread in `open` or in an endless read, and refused before anything is read.
/// At most `MAX_FILE` bytes (#358).
/// It still reads from disk: in async code, `read_async` does it on a blocking thread.
pub fn read(path: impl AsRef<Path>, kind: Kind) -> io::Result<Vec<u8>> {
	read_at_most(path, kind, MAX_FILE)
}

/// `read`, refusing a file of more than `max` bytes (`InvalidData`): the size is checked on
/// the opened file before reading, and the read stops after `max` bytes (a file that grows
/// meanwhile).
pub fn read_at_most(path: impl AsRef<Path>, kind: Kind, max: u64) -> io::Result<Vec<u8>> {
	use std::os::unix::fs::OpenOptionsExt;
	let path = path.as_ref();
	let file = std::fs::OpenOptions::new().read(true).custom_flags(libc::O_NONBLOCK | libc::O_NOCTTY).open(path)?;
	let meta = file.metadata()?;
	if !meta.is_file() {
		return Err(io::Error::new(io::ErrorKind::PermissionDenied, Refused(format!("{} is not a regular file", path.display()))));
	}
	let too_large = || io::Error::new(io::ErrorKind::InvalidData, format!("{} is larger than {max} bytes", path.display()));
	if meta.len() > max {
		return Err(too_large());
	}
	// procfs, sysfs, devices: never a certificate, key or secret (#319), whatever the owner check
	if crate::net::protected::opened_on_kernel_fs(&file) {
		let why = format!("{} is on a kernel filesystem (/proc, /sys, /dev); only regular files on disk", path.display());
		return Err(io::Error::new(io::ErrorKind::PermissionDenied, Refused(why)));
	}
	if owner_check() == OwnerCheck::Strict {
		let meta = file.metadata()?;
		let link = std::fs::symlink_metadata(path).ok();
		let trusted = {
			use std::os::fd::AsRawFd;
			let dirs = trusted_dirs();
			!dirs.is_empty() && std::fs::read_link(format!("/proc/self/fd/{}", file.as_raw_fd())).is_ok_and(|real| under_trusted(&real, &dirs))
		};
		if let Some(why) = problem(path, link.as_ref(), &meta, kind, euid(), trusted) {
			return Err(io::Error::new(io::ErrorKind::PermissionDenied, Refused(why)));
		}
	}
	let mut out = Vec::with_capacity(usize::try_from(meta.len()).unwrap_or(0));
	file.take(max + 1).read_to_end(&mut out)?;
	if out.len() as u64 > max {
		return Err(too_large());
	}
	Ok(out)
}

/// `read` on a blocking thread (`spawn_blocking`), for async code (#333).
pub async fn read_async(path: impl AsRef<Path>, kind: Kind) -> io::Result<Vec<u8>> {
	let path = path.as_ref().to_path_buf();
	tokio::task::spawn_blocking(move || read(path, kind)).await.map_err(io::Error::other)?
}

/// `read_to_string` on a blocking thread.
pub async fn read_to_string_async(path: impl AsRef<Path>, kind: Kind) -> io::Result<String> {
	String::from_utf8(read_async(path, kind).await?).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
}

static DETAILED: AtomicBool = AtomicBool::new(false);

/// `--check-config` (run by the administrator on the host): the errors of files rules name
/// say what is wrong (`rule_file_error`).
pub fn set_detailed_errors(on: bool) {
	DETAILED.store(on, Ordering::Relaxed);
}

/// The error of a file a rule names (`users_file`, certificates, keys…) as the control API
/// answers it (#333): the reason (the owner and mode, whether the file exists, a line of
/// it, such as a user name of an htpasswd file) is for the log, not for whoever holds a
/// token that may write rules and could probe the host's files with it. `--check-config`
/// says it all (`set_detailed_errors`).
pub fn rule_file_error(what: &str, path: &str, detail: &str) -> String {
	rule_file_error_as(what, path, detail, DETAILED.load(Ordering::Relaxed))
}

fn rule_file_error_as(what: &str, path: &str, detail: &str, detailed: bool) -> String {
	let prefix = if what.is_empty() { String::new() } else { format!("{what}: ") };
	if detailed {
		return format!("{prefix}{detail}");
	}
	if newly_failing(path, detail) {
		tracing::warn!(event = "config.file", what, file = path, error = detail, "a file a rule names cannot be used");
	}
	format!(
		"{prefix}{path}: cannot be used (missing, not readable, not allowed by the file owner check or not valid); the reason is in rproxy's log (event config.file) and in --check-config"
	)
}

/// A file a rule names loaded (#333): a later failure of it is logged again.
pub fn rule_file_ok(path: &str) {
	let mut logged = LOGGED.lock().unwrap_or_else(|e| e.into_inner());
	if let Some(i) = logged.iter().position(|(p, _)| p == path) {
		logged.remove(i);
	}
}

static LOGGED: std::sync::Mutex<Vec<(String, String)>> = std::sync::Mutex::new(Vec::new());

/// Whether `path` fails with a reason not logged yet: `config.file` is logged once per file
/// and reason, not on every retry (the certificate store looks again every
/// `RPROXY_CERT_CHECK_SECS`). At most `LOGGED_MAX` files are remembered.
fn newly_failing(path: &str, detail: &str) -> bool {
	const LOGGED_MAX: usize = 1024;
	let mut logged = LOGGED.lock().unwrap_or_else(|e| e.into_inner());
	match logged.iter_mut().find(|(p, _)| p == path) {
		Some((_, d)) if d == detail => false,
		Some((_, d)) => {
			*d = detail.to_string();
			true
		}
		None => {
			if logged.len() >= LOGGED_MAX {
				logged.remove(0);
			}
			logged.push((path.to_string(), detail.to_string()));
			true
		}
	}
}

/// The error of a file the owner check refused (not a permission problem of the environment).
#[derive(Debug)]
struct Refused(String);

impl std::fmt::Display for Refused {
	fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
		f.write_str(&self.0)
	}
}

impl std::error::Error for Refused {}

/// Whether `e` is the owner check's refusal.
pub fn is_refused(e: &io::Error) -> bool {
	e.get_ref().is_some_and(|inner| inner.is::<Refused>())
}

/// Files created from here on are for this user only (umask 077): tests that
/// write keys and secrets, which the owner check refuses when others may read them.
#[doc(hidden)]
pub fn private_umask() {
	// SAFETY: umask has no preconditions
	unsafe { libc::umask(0o077) };
}

/// `read` as text.
pub fn read_to_string(path: impl AsRef<Path>, kind: Kind) -> io::Result<String> {
	read_to_string_at_most(path, kind, MAX_FILE)
}

/// `read_at_most` as text.
pub fn read_to_string_at_most(path: impl AsRef<Path>, kind: Kind, max: u64) -> io::Result<String> {
	String::from_utf8(read_at_most(path, kind, max)?).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
}

/// Runs `f`, which reads files or does other blocking work, from async code (#358): on a
/// multi-threaded runtime the worker thread hands its other tasks over first
/// (`block_in_place`), so the control API and the data plane on it are not held up by a
/// slow disk; elsewhere (a current-thread runtime, no runtime) it just runs.
pub fn blocking<R>(f: impl FnOnce() -> R) -> R {
	match tokio::runtime::Handle::try_current().map(|h| h.runtime_flavor()) {
		Ok(tokio::runtime::RuntimeFlavor::MultiThread) => tokio::task::block_in_place(f),
		_ => f(),
	}
}

#[cfg(test)]
mod tests {
	use super::*;
	use std::os::unix::fs::PermissionsExt;

	#[test]
	fn owner_and_modes_are_checked() {
		let dir = std::env::temp_dir().join(format!("rproxy-files-{}", std::process::id()));
		std::fs::create_dir_all(&dir).unwrap();
		let f = dir.join("key.pem");
		std::fs::write(&f, b"k").unwrap();
		let set = |mode| std::fs::set_permissions(&f, std::fs::Permissions::from_mode(mode)).unwrap();
		set(0o600);
		assert_eq!(read(&f, Kind::Secret).unwrap(), b"k");
		set(0o640);
		assert!(read(&f, Kind::Secret).is_ok(), "group read is fine");
		set(0o644);
		assert!(read(&f, Kind::Secret).unwrap_err().to_string().contains("read by anyone"));
		assert!(read(&f, Kind::Public).is_ok(), "a certificate may be world-readable");
		set(0o664);
		assert!(read(&f, Kind::Public).unwrap_err().to_string().contains("written by the group"));
		set(0o600);
		let meta = std::fs::metadata(&f).unwrap();
		assert!(problem(&f, None, &meta, Kind::Secret, meta.uid() + 1, false).unwrap().contains("not by the user rproxy runs as"));
		// a trusted directory lets root (uid 0) own a file too, and nobody else
		if meta.uid() == 0 {
			assert!(problem(&f, None, &meta, Kind::Secret, 1000, true).is_none());
		} else {
			assert!(problem(&f, None, &meta, Kind::Secret, meta.uid() + 1, true).is_some(), "only root besides rproxy");
		}
		// a symbolic link: the target is checked, and the link's owner
		let link = dir.join("link.pem");
		std::os::unix::fs::symlink(&f, &link).unwrap();
		assert!(read(&link, Kind::Secret).is_ok());
		let lmeta = std::fs::symlink_metadata(&link).unwrap();
		assert!(problem(&link, Some(&lmeta), &meta, Kind::Secret, meta.uid(), false).is_none());
		assert!(problem(&dir, None, &std::fs::metadata(&dir).unwrap(), Kind::Public, meta.uid(), false).unwrap().contains("not a regular file"));
		// a kernel filesystem is refused whatever the owner check (#319)
		let e = read("/proc/self/environ", Kind::Secret).unwrap_err();
		assert!(is_refused(&e) && e.to_string().contains("kernel filesystem"), "{e}");
		// a directory is refused before anything is read (#333)
		let e = read(&dir, Kind::Public).unwrap_err();
		assert!(is_refused(&e) && e.to_string().contains("not a regular file"), "{e}");
		std::fs::remove_dir_all(dir).unwrap();
	}

	#[test]
	fn fifos_are_refused_without_waiting() {
		// a FIFO with no writer would hold open(2) (and a tokio worker) forever (#333);
		// with the owner check off too
		let dir = std::env::temp_dir().join(format!("rproxy-files-fifo-{}", std::process::id()));
		std::fs::create_dir_all(&dir).unwrap();
		let fifo = dir.join("users");
		let c = std::ffi::CString::new(fifo.to_str().unwrap()).unwrap();
		// SAFETY: a valid C string
		assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
		let (tx, rx) = std::sync::mpsc::channel();
		let path = fifo.clone();
		std::thread::spawn(move || {
			let _ = tx.send(read(&path, Kind::Secret).map_err(|e| (is_refused(&e), e.to_string())));
		});
		let result = rx.recv_timeout(std::time::Duration::from_secs(5)).expect("read must not wait for a writer");
		let (refused, message) = result.unwrap_err();
		assert!(refused && message.contains("not a regular file"), "{message}");
		std::fs::remove_dir_all(dir).unwrap();
	}

	#[test]
	fn files_larger_than_the_limit_are_refused() {
		let dir = std::env::temp_dir().join(format!("rproxy-files-size-{}", std::process::id()));
		std::fs::create_dir_all(&dir).unwrap();
		let f = dir.join("cert.pem");
		std::fs::write(&f, b"12345678").unwrap();
		std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o644)).unwrap();
		assert_eq!(read_at_most(&f, Kind::Public, 8).unwrap(), b"12345678");
		let e = read_at_most(&f, Kind::Public, 7).unwrap_err();
		assert_eq!(e.kind(), io::ErrorKind::InvalidData);
		assert!(!is_refused(&e));
		std::fs::remove_dir_all(dir).unwrap();
	}

	#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
	async fn blocking_work_runs_on_any_runtime() {
		assert_eq!(blocking(|| 1), 1);
		assert_eq!(tokio::task::spawn_blocking(|| blocking(|| 2)).await.unwrap(), 2);
	}

	#[tokio::test]
	async fn read_async_reads_on_a_blocking_thread() {
		let dir = std::env::temp_dir().join(format!("rproxy-files-async-{}", std::process::id()));
		std::fs::create_dir_all(&dir).unwrap();
		let f = dir.join("secret");
		std::fs::write(&f, b"s3cret\n").unwrap();
		std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o600)).unwrap();
		assert_eq!(read_to_string_async(&f, Kind::Secret).await.unwrap(), "s3cret\n");
		assert_eq!(read_async(dir.join("none"), Kind::Secret).await.unwrap_err().kind(), io::ErrorKind::NotFound);
		std::fs::remove_dir_all(dir).unwrap();
	}

	#[test]
	fn rule_file_errors_keep_the_reason_for_the_log() {
		let detail = "/srv/users: line 2: user alice appears twice";
		let answer = rule_file_error_as("middleware a: users_file", "/srv/users", detail, false);
		assert!(answer.starts_with("middleware a: users_file: /srv/users: cannot be used"), "{answer}");
		assert!(!answer.contains("alice") && !answer.contains("line 2"), "{answer}");
		// --check-config says it all
		// logged once per file and reason, not on every retry
		assert!(newly_failing("/srv/once", "mode 644"));
		assert!(!newly_failing("/srv/once", "mode 644"));
		assert!(newly_failing("/srv/once", "missing"));
		assert!(newly_failing("/srv/other", "missing"));
		// fixed, then broken again the same way: logged again
		rule_file_ok("/srv/once");
		assert!(newly_failing("/srv/once", "missing"));
		assert!(!newly_failing("/srv/other", "missing"), "only the file that loaded is forgotten");
		let full = rule_file_error_as("middleware a: users_file", "/srv/users", detail, true);
		assert_eq!(full, format!("middleware a: users_file: {detail}"));
	}

	#[test]
	fn trusted_directories_are_matched_by_real_path() {
		let base = std::env::temp_dir().join(format!("rproxy-files-trusted-{}", std::process::id()));
		let certs = base.join("certs");
		let other = base.join("other");
		std::fs::create_dir_all(certs.join("..2026")).unwrap();
		std::fs::create_dir_all(&other).unwrap();
		std::fs::write(certs.join("..2026/a.crt"), b"c").unwrap();
		std::fs::write(other.join("b.crt"), b"c").unwrap();
		std::os::unix::fs::symlink("..2026/a.crt", certs.join("a.crt")).unwrap();
		std::os::unix::fs::symlink(other.join("b.crt"), certs.join("escape.crt")).unwrap();
		let dirs = vec![certs.to_string_lossy().into_owned()];
		let real = |p: &Path| std::fs::canonicalize(p).unwrap();
		assert!(under_trusted(&real(&certs.join("a.crt")), &dirs), "a Secret volume's ..data link");
		assert!(!under_trusted(&real(&certs.join("escape.crt")), &dirs), "a link out of the directory is judged where it points");
		assert!(!under_trusted(&real(&certs.join("../other/b.crt")), &dirs), "`..` does not escape");
		assert!(!under_trusted(&real(&other.join("b.crt")), &dirs));
		// a sibling with the same prefix is not inside
		let sibling = base.join("certs2");
		std::fs::create_dir_all(&sibling).unwrap();
		std::fs::write(sibling.join("c.crt"), b"c").unwrap();
		assert!(!under_trusted(&real(&sibling.join("c.crt")), &dirs));
		// a trusted dir given through a symbolic link (/var/run -> /run) is resolved too
		std::os::unix::fs::symlink(&certs, base.join("via")).unwrap();
		assert!(under_trusted(&real(&certs.join("a.crt")), &[base.join("via").to_string_lossy().into_owned()]));
		assert_eq!(parse_dirs("/a:/b, /c"), ["/a", "/b", "/c"]);
		assert!(check_dirs(&["relative".into()]).is_err());
		std::fs::remove_dir_all(base).unwrap();
	}
}
