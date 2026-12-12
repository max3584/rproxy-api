//! DTLS towards the backend with dtls13 (`tls.upstream.dtls_engine: dtls13`, v0.5.2): rproxy is
//! the client of a terminated DTLS session's backend, on the session's own connected UDP socket
//! (`net::source::udp_upstream`, as the webrtc engine's `DTLSConn`).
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

/// A DTLS connection to a backend, on its own UDP socket.
pub(super) struct Backend {
	socket: Arc<UdpSocket>,
	state: Mutex<State>,
}

struct State {
	conn: ClientConnection,
	/// One datagram out: room for the largest record.
	out: Vec<u8>,
	/// Datagrams the socket could not take at once (sent before anything else).
	unsent: VecDeque<Vec<u8>>,
	/// Application data decrypted but not yet given to the session (several records in one
	/// datagram).
	ready: VecDeque<Vec<u8>>,
	/// Why the connection is over (the backend closed it or it failed).
	ended: Option<String>,
}

impl State {
	/// Sends what the connection has to send without waiting, keeps what the socket cannot take,
	/// and reads the connection's events. True once the handshake completed (in this call).
	fn flush(&mut self, socket: &UdpSocket) -> bool {
		let now = Instant::now();
		while let Some(d) = self.unsent.front() {
			match socket.try_send(d) {
				Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
				// DTLS sends a lost handshake datagram again on its timer
				_ => {
					self.unsent.pop_front();
				}
			}
		}
		while let Some(n) = self.conn.poll_transmit(now, &mut self.out) {
			if !self.unsent.is_empty() {
				self.unsent.push_back(self.out[..n].to_vec());
				continue;
			}
			if let Err(e) = socket.try_send(&self.out[..n]) {
				if e.kind() == std::io::ErrorKind::WouldBlock {
					self.unsent.push_back(self.out[..n].to_vec());
				}
			}
		}
		let mut complete = false;
		while let Some(event) = self.conn.poll_event() {
			match event {
				Event::HandshakeComplete => complete = true,
				Event::PeerClosed => self.ended = Some("the backend closed the DTLS connection".into()),
				Event::Failed(e) => self.ended = Some(format!("backend DTLS: {e}")),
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

/// What the handshake agreed on, for the session's `conn.open`.
pub(super) struct Negotiated {
	pub version: &'static str,
	pub group: &'static str,
}

impl Backend {
	/// The handshake with the backend behind `socket` (connected to it), for `name`
	/// (`tls.upstream.server_name`, else the target's host). The caller bounds it in time
	/// (`HANDSHAKE_TIMEOUT`; the connection's own deadline is the same).
	pub(super) async fn connect(socket: Arc<UdpSocket>, config: Arc<ClientConfig>, name: &str) -> Result<Backend, String> {
		let name = crate::tls::dtls13::server_name(name)?;
		let conn = ClientConnection::new(config, name, Instant::now()).map_err(|e| e.to_string())?;
		let backend = Backend {
			socket,
			state: Mutex::new(State { conn, out: vec![0; MAX_RECORD_LEN], unsent: VecDeque::new(), ready: VecDeque::new(), ended: None }),
		};
		let mut buf = vec![0u8; MAX_RECORD_LEN];
		loop {
			let (complete, ended, timer) = {
				let mut s = backend.lock();
				let complete = s.flush(&backend.socket);
				(complete, s.ended.clone(), s.conn.poll_timeout())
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
					Err(e) if e.kind() == std::io::ErrorKind::ConnectionRefused => return Err(format!("backend DTLS: {e}")),
					Err(_) => {}
				},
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
			let State { conn, out, .. } = &mut *s;
			let n = conn.send(Instant::now(), data, out).map_err(|e| e.to_string())?;
			match self.socket.try_send(&out[..n]) {
				Ok(_) => None,
				Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => Some(out[..n].to_vec()),
				Err(e) => return Err(e.to_string()),
			}
		};
		if let Some(d) = held {
			self.socket.send(&d).await.map_err(|e| e.to_string())?;
		}
		Ok(())
	}

	/// The next datagram of application data from the backend, into `buf`. Runs the connection's
	/// timers meanwhile. An error once the connection is over (closed by the backend, failed, or
	/// nothing listening any more): the session ends.
	pub(super) async fn recv(&self, buf: &mut [u8]) -> Result<usize, String> {
		loop {
			let timer = {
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
				s.conn.poll_timeout()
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
