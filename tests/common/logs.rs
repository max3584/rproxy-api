//! The log lines of this test binary, as the real binary writes them (JSON with
//! `event`). Tests run in parallel and share them: pick lines by rule or port.

use std::io;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use serde_json::Value;

static LINES: OnceLock<Arc<Mutex<Vec<u8>>>> = OnceLock::new();

#[derive(Clone)]
struct Sink(Arc<Mutex<Vec<u8>>>);

impl io::Write for Sink {
	fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
		self.0.lock().unwrap().extend_from_slice(buf);
		Ok(buf.len())
	}

	fn flush(&mut self) -> io::Result<()> {
		Ok(())
	}
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Sink {
	type Writer = Sink;

	fn make_writer(&'a self) -> Sink {
		self.clone()
	}
}

/// Starts collecting `info` and above (call before the events of interest).
pub fn capture() {
	LINES.get_or_init(|| {
		let buf: Arc<Mutex<Vec<u8>>> = Arc::default();
		tracing_subscriber::fmt()
			.json()
			.flatten_event(true)
			.with_current_span(false)
			.with_span_list(false)
			.with_target(false)
			.with_env_filter("info")
			.with_writer(Sink(buf.clone()))
			.init();
		buf
	});
}

/// Lines so far that `pick` accepts.
pub fn lines(pick: impl Fn(&Value) -> bool) -> Vec<Value> {
	let Some(buf) = LINES.get() else { return vec![] };
	let text = String::from_utf8_lossy(&buf.lock().unwrap()).into_owned();
	text.lines().filter_map(|l| serde_json::from_str::<Value>(l).ok()).filter(|v| pick(v)).collect()
}

/// Waits up to three seconds for a line that `pick` accepts. Lines are written when
/// the event happens, which can be after the answer to the request that caused it
/// (a spawned task, a counter raised before its line): never assert on `lines` right
/// after an action, wait for the line.
pub async fn wait_for(what: &str, pick: impl Fn(&Value) -> bool) -> Value {
	wait_for_count(what, 1, pick).await.pop().unwrap()
}

/// Waits up to three seconds until at least `at_least` lines that `pick` accepts
/// are there, and returns them all (more may follow: check upper bounds on the
/// result, which only grows).
pub async fn wait_for_count(what: &str, at_least: usize, pick: impl Fn(&Value) -> bool) -> Vec<Value> {
	let deadline = Instant::now() + Duration::from_secs(3);
	loop {
		let found = lines(&pick);
		if found.len() >= at_least {
			return found;
		}
		assert!(
			Instant::now() < deadline,
			"{} of {at_least} log lines for {what} after 3 s:\n{}",
			found.len(),
			found.iter().map(Value::to_string).collect::<Vec<_>>().join("\n")
		);
		tokio::time::sleep(Duration::from_millis(20)).await;
	}
}

/// Waits up to `timeout` for the log of another process (`read`: the file it writes,
/// read again each time) to satisfy `done`; returns the log. The real binary writes
/// its log from a background thread, so a line can come after the API answered:
/// never assert on the log right after an action, wait for the line.
pub async fn wait_for_log(what: &str, timeout: Duration, read: impl Fn() -> String, done: impl Fn(&str) -> bool) -> String {
	let deadline = Instant::now() + timeout;
	loop {
		let log = read();
		if done(&log) {
			return log;
		}
		if Instant::now() >= deadline {
			let lines: Vec<&str> = log.lines().collect();
			let tail = lines[lines.len().saturating_sub(40)..].join("\n");
			panic!("no log line for {what} after {timeout:?} ({} lines; the last ones):\n{tail}", lines.len());
		}
		tokio::time::sleep(Duration::from_millis(50)).await;
	}
}
