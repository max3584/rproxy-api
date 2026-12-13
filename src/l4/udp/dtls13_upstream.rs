//! DTLS towards the backend with dtls13 (`tls.upstream.tls`, v0.5.2; whatever `upstream.dtls_engine`
//! says from v0.5.3): rproxy is the client of a terminated DTLS session's backend, on the session's
//! own connected UDP socket (`net::source::udp_upstream`).
//!
//! The connection is sans-I/O (`ClientConnection`): `connect` drives the handshake (datagrams
//! in, `poll_transmit` out, `poll_timeout` for the retransmissions) until `HandshakeComplete`;
//! then the session calls `send` (one application data record per datagram, up to what the
//! protocol allows, `MAX_RECORD_LEN`) and `recv`, which also runs the connection's timers (the
//! retransmission of the final flight until the backend acknowledges it, ACKs, KeyUpdates).
//! `recv` is cancel-safe (the session's `select!` drops it whenever another branch is ready):
//! a datagram is processed at once, in the same poll it is read, and decrypted data that does
//! not fit the caller's call waits in `ready`. The lock is never held across an `.await`.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Instant;

use dtls13::client::{ClientConfig, ClientConnection, Event, MAX_RECORD_LEN};
use tokio::net::UdpSocket;

use super::dtls13::sleep_until_opt;
use crate::net::udpsock::RecvBuf;

/// A DTLS connection to a backend, on its own UDP socket.
pub(super) struct Backend {
	socket: Arc<UdpSocket>,
	state: Mutex<State>,
}

struct State {
	conn: ClientConnection,
	/// One datagram out: room for the largest record.
	out: Vec<u8>,
	/// Datagrams the socket could not take at once, sent before anything else.
	unsent: Outbox,
	/// Application data decrypted but not yet given to the session (several records in one
	/// datagram).
	ready: VecDeque<Vec<u8>>,
	/// Why the connection is over (the backend closed it or it failed).
	ended: Option<String>,
	/// What the failure most likely means (`tls::dtls13::hint`), for the log.
	hint: &'static str,
}

impl State {
	/// Sends what the connection has to send without waiting, keeps what the socket cannot take,
	/// and reads the connection's events. True once the handshake completed (in this call).
	fn flush(&mut self, socket: &UdpSocket) -> bool {
		let now = Instant::now();
		self.unsent.flush(socket);
		while let Some(n) = self.conn.poll_transmit(now, &mut self.out) {
			self.unsent.send_or_keep(socket, &self.out[..n]);
		}
		let mut complete = false;
		while let Some(event) = self.conn.poll_event() {
			match event {
				Event::HandshakeComplete => complete = true,
				Event::PeerClosed => self.ended = Some("the backend closed the DTLS connection".into()),
				Event::Failed(e) => {
					self.hint = crate::tls::dtls13::hint(&e);
					self.ended = Some(format!("backend DTLS: {e}"));
				}
				_ => {}
			}
		}
		if self.ended.is_none() && self.conn.is_closed() {
			self.ended = Some("the backend's DTLS connection is closed".into());
		}
		complete
	}

	/// A datagram from the backend: the application data in it, the first one moved to the start
	/// of `buf` (its length returned), the rest kept in `ready`.
	fn receive(&mut self, buf: &mut [u8], n: usize) -> Option<usize> {
		let base = buf.as_ptr() as usize;
		let mut first = None;
		for data in self.conn.handle_datagram(Instant::now(), &mut buf[..n]) {
			// decrypted in place: the slices are of `buf[..n]` (else, or after the first, a copy)
			let start = (data.as_ptr() as usize).checked_sub(base).filter(|s| s + data.len() <= n);
			match start {
				Some(start) if first.is_none() && self.ready.is_empty() => first = Some((start, data.len())),
				_ => self.ready.push_back(data.to_vec()),
			}
		}
		let (start, len) = first?;
		buf.copy_within(start..start + len, 0);
		Some(len)
	}
}

/// Datagrams for the backend that the socket could not take at once, kept in order: nothing goes out
/// before them (a record of application data sent before the client's Finished, still here after
/// a full socket, would reach the backend first and be dropped by it, RFC 9147 §5.8.1).
#[derive(Default)]
struct Outbox(VecDeque<Vec<u8>>);

impl Outbox {
	/// Sends what is kept, without waiting, as far as the socket takes it.
	fn flush(&mut self, socket: &UdpSocket) {
		while let Some(d) = self.0.front() {
			match socket.try_send(d) {
				Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
				// DTLS sends a lost handshake datagram again on its timer
				_ => {
					self.0.pop_front();
				}
			}
		}
	}

	/// A handshake datagram (or an ACK, an alert): sent now when nothing is kept, else kept after
	/// the rest.
	fn send_or_keep(&mut self, socket: &UdpSocket, d: &[u8]) {
		if self.0.is_empty() {
			match socket.try_send(d) {
				Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
				_ => return,
			}
		}
		self.0.push_back(d.to_vec());
	}

	/// A record of application data: sent now when nothing is kept (Ok(empty)), else the kept
	/// datagrams and then it, all taken out, for the caller to send in this order waiting for the
	/// socket (DTLS does not send application data again, so it is not left for a timer).
	fn record(&mut self, socket: &UdpSocket, d: &[u8]) -> std::io::Result<Vec<Vec<u8>>> {
		self.flush(socket);
		if self.0.is_empty() {
			return match socket.try_send(d) {
				Ok(_) => Ok(vec![]),
				Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => Ok(vec![d.to_vec()]),
				Err(e) => Err(e),
			};
		}
		self.0.push_back(d.to_vec());
		Ok(self.0.drain(..).collect())
	}
}

/// What the handshake agreed on, for the session's `conn.open`.
pub(super) struct Negotiated {
	pub version: &'static str,
	pub group: &'static str,
}

impl Backend {
	/// The handshake with the backend behind `socket` (connected to it), for `name`
	/// (`tls.upstream.server_name`, else the target's host). The caller bounds it in time
	/// (`HANDSHAKE_TIMEOUT`; the connection's own deadline is the same). The error comes with a hint
	/// (`tls::dtls13::hint`, empty when there is none).
	pub(super) async fn connect(socket: Arc<UdpSocket>, config: Arc<ClientConfig>, name: &str) -> Result<Backend, (String, &'static str)> {
		let name = crate::tls::dtls13::server_name(name).map_err(|e| (e, ""))?;
		let conn = ClientConnection::new(config, name, Instant::now()).map_err(|e| (e.to_string(), ""))?;
		let backend = Backend {
			socket,
			state: Mutex::new(State { conn, out: vec![0; MAX_RECORD_LEN], unsent: Outbox::default(), ready: VecDeque::new(), ended: None, hint: "" }),
		};
		// a whole UDP datagram: a backend may pack several records of its flight into one datagram
		// larger than the MTU (on loopback, for one)
		let mut buf = RecvBuf::new();
		loop {
			let (complete, ended, timer, kept) = {
				let mut s = backend.lock();
				let complete = s.flush(&backend.socket);
				(complete, s.ended.clone().map(|e| (e, s.hint)), s.conn.poll_timeout(), !s.unsent.0.is_empty())
			};
			if complete {
				return Ok(backend);
			}
			if let Some(e) = ended {
				return Err(e);
			}
			tokio::select! {
				r = backend.socket.recv(&mut buf) => match r {
					Ok(n) => {
						let mut s = backend.lock();
						// data that comes with the server's last flight (DTLS 1.2) is kept for `recv`
						if let Some(len) = s.receive(&mut buf, n) {
							let data = buf[..len].to_vec();
							s.ready.push_front(data);
						}
					}
					// nothing listens there (ICMP port unreachable): no use waiting for the deadline
					Err(e) if e.kind() == std::io::ErrorKind::ConnectionRefused => return Err((format!("backend DTLS: {e}"), "")),
					Err(_) => {}
				},
				// what the socket could not take goes as soon as it can (`flush` at the top), not on the
				// next retransmission
				_ = backend.socket.writable(), if kept => {}
				_ = sleep_until_opt(timer) => backend.lock().conn.handle_timeout(Instant::now()),
			}
		}
	}

	fn lock(&self) -> MutexGuard<'_, State> {
		// a panic while it was held leaves a connection that is still consistent enough to close
		self.state.lock().unwrap_or_else(|e| e.into_inner())
	}

	/// What the handshake agreed on.
	pub(super) fn negotiated(&self) -> Negotiated {
		let s = self.lock();
		let n = s.conn.negotiated();
		Negotiated { version: crate::tls::dtls13::version_str(s.conn.version()), group: n.and_then(|n| n.group.name()).unwrap_or("") }
	}

	/// One datagram of the client to the backend, as one application data record.
	pub(super) async fn send(&self, data: &[u8]) -> Result<(), String> {
		let held = {
			let mut s = self.lock();
			if let Some(e) = &s.ended {
				return Err(e.clone());
			}
			let State { conn, out, unsent, .. } = &mut *s;
			let n = conn.send(Instant::now(), data, out).map_err(|e| e.to_string())?;
			// after what is still kept (the final flight of the handshake, say), never before it
			unsent.record(&self.socket, &out[..n]).map_err(|e| e.to_string())?
		};
		for d in held {
			self.socket.send(&d).await.map_err(|e| e.to_string())?;
		}
		Ok(())
	}

	/// The next datagram of application data from the backend, into `buf`. Runs the connection's
	/// timers meanwhile. An error once the connection is over (closed by the backend, failed, or
	/// nothing listening any more): the session ends.
	pub(super) async fn recv(&self, buf: &mut [u8]) -> Result<usize, String> {
		loop {
			let (timer, kept) = {
				let mut s = self.lock();
				if let Some(d) = s.ready.pop_front() {
					let n = d.len().min(buf.len());
					buf[..n].copy_from_slice(&d[..n]);
					return Ok(n);
				}
				s.flush(&self.socket);
				if let Some(e) = &s.ended {
					return Err(e.clone());
				}
				(s.conn.poll_timeout(), !s.unsent.0.is_empty())
			};
			tokio::select! {
				r = self.socket.recv(buf) => match r {
					Ok(n) => {
						let mut s = self.lock();
						let got = s.receive(buf, n);
						s.flush(&self.socket);
						if let Some(len) = got {
							return Ok(len);
						}
					}
					Err(e) if e.kind() == std::io::ErrorKind::ConnectionRefused => return Err(e.to_string()),
					Err(_) => {}
				},
				_ = self.socket.writable(), if kept => {}
				_ = sleep_until_opt(timer) => self.lock().conn.handle_timeout(Instant::now()),
			}
		}
	}

	/// Sends close_notify (without waiting for the socket).
	pub(super) fn close(&self) {
		let mut s = self.lock();
		s.conn.close(Instant::now());
		s.flush(&self.socket);
	}
}

#[cfg(test)]
mod tests {
	use super::*;

	async fn pair() -> (UdpSocket, UdpSocket) {
		let (a, b) = (UdpSocket::bind("127.0.0.1:0").await.unwrap(), UdpSocket::bind("127.0.0.1:0").await.unwrap());
		a.connect(b.local_addr().unwrap()).await.unwrap();
		b.connect(a.local_addr().unwrap()).await.unwrap();
		(a, b)
	}

	async fn next(b: &UdpSocket) -> Vec<u8> {
		let mut buf = [0u8; 64];
		let n = tokio::time::timeout(std::time::Duration::from_secs(2), b.recv(&mut buf)).await.unwrap().unwrap();
		buf[..n].to_vec()
	}

	// a record of application data never overtakes a datagram the socket could not take before
	// (the client's Finished, say): the backend would drop data that comes before the Finished
	#[tokio::test]
	async fn application_data_goes_after_what_is_kept() {
		let (a, b) = pair().await;
		// tokio's try_send answers WouldBlock until the socket is known to be writable
		a.writable().await.unwrap();
		let mut out = Outbox::default();
		// as if the socket had been full for the last datagram of the handshake
		out.0.push_back(b"finished".to_vec());
		// the socket takes it now: flushed first, then the record goes at once
		assert!(out.record(&a, b"data").unwrap().is_empty());
		assert_eq!((next(&b).await, next(&b).await), (b"finished".to_vec(), b"data".to_vec()));

		// a handshake datagram while something is kept waits behind it
		let mut out = Outbox::default();
		out.0.push_back(b"one".to_vec());
		out.send_or_keep(&a, b"two");
		assert_eq!(out.0.len(), 2);
		out.flush(&a);
		assert!(out.0.is_empty());
		assert_eq!((next(&b).await, next(&b).await), (b"one".to_vec(), b"two".to_vec()));
	}
}
