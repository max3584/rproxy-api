//! DTLS termination with dtls13 (#442; every udp `terminate` rule from v0.5.3), on the shard's socket.
//!
//! The receive loop (`serve`) keeps one stateless `Acceptor` per shard (`Front`). A ClientHello
//! from an address without a session gets a HelloRetryRequest (DTLS 1.3) or HelloVerifyRequest
//! (DTLS 1.2) whose cookie is bound to the client's address and port, and nothing is kept for
//! it (#383): no session, no count of the rule's caps, no descriptor. A ClientHello that brings
//! a valid cookie back is validated (`Acceptor::validate`: the cookie checked, the parameters
//! negotiated, no public-key work) and goes through the same admission as any other session
//! (`admit`: the caps, `limits`, the descriptors, a session not replied to until its handshake
//! is through); only an admitted one has its connection built, by the session's task
//! (`ValidatedHello::build`: the key exchange and the signature), so a refused client costs none.
//! The datagrams of an address with a session go the way `Acceptor::route` says (dtls13's
//! "Routing datagrams safely"; `route` here, with the rules for a connection still being built):
//! to the session, or, for a ClientHello of a new association (RFC 9147 §5.11), to the acceptor
//! with a cookie required, the new session replacing the old one only once the address is proved.
//!
//! The session task builds and drives its connection (sans-I/O): datagrams in, `poll_transmit` out of the
//! shard's socket from the address the client sent to, `poll_timeout` for the retransmissions,
//! and, once the handshake is through, the same backend, idle time (`udp_idle`), `bandwidth`,
//! statistics and logs as the plain sessions (`udp::dtls_backend` for the backend, plain or DTLS).

use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Instant;

use dtls13::server::{Accept, Acceptor, ChooseConfig, Event, Route, ServerConfig, ServerConnection, ValidatedHello, MAX_RECORD_LEN};
use tokio::sync::mpsc;
use tokio::time::sleep_until;
use tracing::{debug, info};

use super::{
	admit, dtls_backend, proxy_header, target_refused, targets_full, with_header, Admitted, Peer, Registered, Shard, Table,
	HANDED_OVER, SESSION_QUEUE, SESSION_QUEUE_BYTES,
};
use crate::core::bandwidth::{Dir, Gate};
use crate::core::limits::Limiter;
use crate::core::proxy::Runtime;
use crate::logging::{throttled, udp_errors};
use crate::net::proxy_in::{self, peer_field};
use crate::net::source;
use crate::net::udpsock::{Listener, Local, RecvBuf};
use crate::tls::config::TlsRuntime;

/// A dtls13 session's connection, shared by its task and its shard's table (the receive loop
/// asks it whether a ClientHello is its own, `Acceptor::route`). The lock is held only for
/// one call into the connection, never across an `.await`.
pub(super) type Link = Arc<Mutex<Slot>>;

/// A session's connection: not built yet (the session's task builds it from the validated
/// ClientHello, whose `random` this keeps), or built.
pub(super) enum Slot {
	Pending([u8; 32]),
	Built(Box<ServerConnection>),
}

fn lock(link: &Link) -> MutexGuard<'_, Slot> {
	link.lock().unwrap_or_else(|e| e.into_inner())
}

/// Where a datagram from the address of a dtls13 session goes (`Route`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Where {
	/// To the session (its own datagrams, its ClientHello resent once built).
	Session,
	/// A ClientHello of a new association (RFC 9147 §5.11): to the acceptor, with a cookie required.
	Acceptor,
	/// The session's ClientHello again while its connection is being built: dropped (the
	/// connection answers the client's next retransmission with its flight).
	Retransmission,
}

/// Where `data`, from the address of the session holding `link`, goes. Cheap for anything but a
/// ClientHello: no lock unless the datagram starts with one.
pub(super) fn route(link: &Link, data: &[u8]) -> Where {
	if !Acceptor::is_client_hello(data) {
		return Where::Session;
	}
	match &*lock(link) {
		Slot::Built(conn) => match Acceptor::route(data, Some(conn)) {
			Route::AcceptRequiringCookie => Where::Acceptor,
			_ => Where::Session,
		},
		Slot::Pending(random) if Acceptor::client_hello_random(data) == Some(*random) => Where::Retransmission,
		Slot::Pending(_) => Where::Acceptor,
	}
}

/// The configuration the acceptor uses for a ClientHello: the rule's, as it is now (a rule
/// changed or its certificates read again takes effect for the next handshake). None when the
/// rule no longer terminates with dtls13: the hello is dropped.
struct RuleConfig(Arc<Runtime>);

impl std::fmt::Debug for RuleConfig {
	fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
		f.debug_tuple("RuleConfig").field(&self.0.key).finish()
	}
}

impl ChooseConfig for RuleConfig {
	fn choose(&self, _hello: &dtls13::cert::ClientHelloInfo<'_>) -> Option<Arc<ServerConfig>> {
		self.0.tls().dtls13_config().cloned()
	}

	fn provider(&self) -> Option<Arc<dyn dtls13::crypto::CryptoProvider>> {
		Some(crate::tls::dtls13::provider())
	}
}

/// A shard's stateless acceptor, made at the first ClientHello it gets (a port range's
/// thousands of shards that never see DTLS keep nothing), with its reply buffer.
pub(super) struct Front {
	ports: u16,
	acceptor: Option<(Acceptor, Vec<u8>)>,
	/// The acceptor's pending ClientHellos last counted in `tls::dtls13::pending_hellos`.
	counted: usize,
}

/// How often the receive loop drops the pending fragmented ClientHellos past their time while
/// it holds some (`Front::expire`). dtls13 does it on each ClientHello too, but after a flood
/// none may come: without the timer the pool's memory (up to its budget) stayed taken.
pub(super) const EXPIRE_EVERY: std::time::Duration = std::time::Duration::from_secs(1);

/// Room for a reply of the acceptor: a HelloRetryRequest or HelloVerifyRequest is at most three
/// times the ClientHello's datagram (RFC 9147 §5.1), which is one datagram of the client.
const REPLY_LEN: usize = 4096;

impl Front {
	pub(super) fn new(ports: u16) -> Self {
		Front { ports, acceptor: None, counted: 0 }
	}

	/// Whether the acceptor holds ClientHellos waiting for more fragments (the receive loop then
	/// runs `expire` every `EXPIRE_EVERY`).
	pub(super) fn pending(&self) -> bool {
		self.acceptor.as_ref().is_some_and(|(a, _)| a.pending_hellos() > 0)
	}

	/// Drops the pending ClientHellos past their time (no new bytes for 5 s, or 20 s old), and
	/// the pool's memory with them (`Acceptor::expire_pending`).
	pub(super) fn expire(&mut self, now: Instant) {
		if let Some((a, _)) = self.acceptor.as_mut() {
			a.expire_pending(now);
		}
		self.count();
	}

	/// Brings `tls::dtls13::pending_hellos` up to date with this acceptor's. Only on the timer
	/// (`expire`, every `EXPIRE_EVERY` while the acceptor holds some, so once more after the last
	/// is gone) and on drop: a datagram never touches the process-wide counter, which the shards
	/// would contend for under a flood. The count lags by up to `EXPIRE_EVERY`.
	fn count(&mut self) {
		let now = self.acceptor.as_ref().map_or(0, |(a, _)| a.pending_hellos());
		crate::tls::dtls13::note_pending(self.counted, now);
		self.counted = now;
	}

	/// A datagram of `peer` for the acceptor: from an address without a session, or a new
	/// association's ClientHello from one with a session (`replacing`). The acceptor's reply is
	/// sent at once; a connection it makes becomes a session, within the rule's admission.
	#[allow(clippy::too_many_arguments)]
	pub(super) fn accept(
		&mut self,
		rt: &Arc<Runtime>,
		shard: &Arc<Shard>,
		map: &mut Table,
		next_id: &AtomicU64,
		peer: Peer,
		data: &[u8],
		limiter: Option<&Limiter>,
		replacing: bool,
	) {
		let client = peer.client();
		// cheap and without the acceptor: what is not a ClientHello takes nothing
		if !Acceptor::is_client_hello(data) {
			rt.stats.dropped();
			debug!(event = "udp.drop", rule = %rt.key, client = %client, reason = "not a DTLS ClientHello");
			return;
		}
		if self.acceptor.is_none() {
			match crate::tls::dtls13::acceptor(Arc::new(RuleConfig(rt.clone())), self.ports) {
				Ok(a) => self.acceptor = Some((a, vec![0; REPLY_LEN])),
				Err(e) => {
					rt.stats.dropped();
					throttled!(udp_errors(), client.ip(), warn, event = "tls.error", rule = %rt.key, client = %client, error = %e, dtls = true,
						dtls_engine = "dtls13");
					return;
				}
			}
		}
		let Some((acceptor, out)) = self.acceptor.as_mut() else { return };
		// the settings the session runs with: read once, before the acceptor picks its configuration
		let tls = rt.tls();
		let now = Instant::now();
		// the cookie is bound to the client's address and port (with `proxy_protocol`, the client the header names)
		let address = client.into();
		// `validate`: the cookie checked and the parameters negotiated, the public-key work left to
		// the session's task once the session is admitted (a refused client costs none)
		let accepted = if replacing {
			acceptor.validate_requiring_cookie(now, &address, data, out)
		} else {
			acceptor.validate(now, &address, data, out)
		};
		match accepted {
			// a HelloRetryRequest / HelloVerifyRequest (or an alert, or an ACK of a fragmented
			// hello): stateless. A full send buffer drops it: the client sends its hello again
			Accept::Reply(n) | Accept::PendingAck(n) => {
				if let Err(e) = shard.listener.try_send_to(&out[..n], peer.from, peer.local) {
					debug!(event = "udp.send_error", rule = %rt.key, client = %client, error = %e);
				}
			}
			Accept::Pending => {}
			Accept::Drop(reason) => {
				rt.stats.dropped();
				debug!(event = "udp.drop", rule = %rt.key, client = %client, reason = ?reason, dtls_engine = "dtls13");
			}
			Accept::Validated(validated) => {
				// never with `validate_requiring_cookie`: the old session stays otherwise
				if replacing && !validated.hello().may_replace_existing() {
					return;
				}
				if targets_full(rt, client) {
					return;
				}
				let Some(admitted) = admit(rt, shard, client, limiter) else { return };
				let link: Link = Arc::new(Mutex::new(Slot::Pending(validated.client_random())));
				let id = next_id.fetch_add(1, Ordering::Relaxed);
				let (tx, rx) = mpsc::channel(SESSION_QUEUE);
				// a session of the same peer this replaces ends when its queue closes
				map.insert(peer, (id, tx, Some(link.clone())));
				let registered = Registered { sessions: shard.sessions.clone(), peer, id };
				let session = session(peer, rx, shard.clone(), rt.clone(), tls, admitted, registered, link, validated);
				rt.tracker.spawn(proxy_in::with_peer(peer.via(), session));
			}
			_ => {}
		}
	}
}

impl Drop for Front {
	fn drop(&mut self) {
		crate::tls::dtls13::note_pending(self.counted, 0);
	}
}

/// What became of the connection after a step.
enum Step {
	Going,
	/// The handshake is through (once).
	Complete,
	/// Closed by the client, failed (the error and its `tls::dtls13::hint`), or closed.
	Ended(Option<(String, &'static str)>),
}

/// A session's connection and the way to its client.
struct Io {
	link: Link,
	listener: Arc<Listener>,
	to: SocketAddr,
	local: Option<Local>,
	/// One datagram out: room for the largest record (`MAX_RECORD_LEN`). Application data goes as
	/// one record of up to what the protocol allows (the client's `record_size_limit`, else 2^14
	/// bytes), not cut to the MTU of the handshake's flights, so a backend's datagram reaches the
	/// client whole (as with the webrtc-rs engine up to v0.5.2); a larger one is dropped, counted.
	out: Vec<u8>,
	/// Datagrams the socket could not take at once, sent after the lock is given back.
	held: Vec<Vec<u8>>,
}

impl Io {
	/// Sends `out[..n]` to the client without waiting; kept for later when the socket is full.
	fn transmit(listener: &Listener, held: &mut Vec<Vec<u8>>, data: &[u8], to: SocketAddr, local: Option<Local>) {
		match listener.try_send_to(data, to, local) {
			Ok(_) => {}
			Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => held.push(data.to_vec()),
			// a send that fails concerns this client only; DTLS sends again on its timer
			Err(e) => debug!(event = "udp.send_error", client = %to, error = %e),
		}
	}

	/// Sends what the connection has to send and reads its events.
	async fn flush(&mut self) -> Step {
		let mut step = Step::Going;
		{
			let now = Instant::now();
			let mut slot = lock(&self.link);
			let Slot::Built(conn) = &mut *slot else { return Step::Ended(None) };
			while let Some(n) = conn.poll_transmit(now, &mut self.out) {
				Self::transmit(&self.listener, &mut self.held, &self.out[..n], self.to, self.local);
			}
			while let Some(event) = conn.poll_event() {
				match event {
					Event::HandshakeComplete => step = Step::Complete,
					Event::PeerClosed => step = Step::Ended(None),
					Event::Failed(e) => step = Step::Ended(Some((e.to_string(), crate::tls::dtls13::hint(&e)))),
					_ => {}
				}
			}
			if matches!(step, Step::Going) && conn.is_closed() {
				step = Step::Ended(None);
			}
		}
		for d in self.held.drain(..) {
			if let Err(e) = self.listener.send_to(&d, self.to, self.local).await {
				debug!(event = "udp.send_error", client = %self.to, error = %e);
			}
		}
		step
	}

	/// The connection's next timer (a retransmission, the handshake's deadline, a linger).
	fn timeout(&self) -> Option<Instant> {
		self.with(|c| c.poll_timeout()).flatten()
	}

	fn timer(&self) {
		self.with(|c| c.handle_timeout(Instant::now()));
	}

	/// A datagram of the client: the application data in it, decrypted in place.
	fn receive<'d>(&self, d: &'d mut [u8]) -> impl Iterator<Item = &'d [u8]> {
		self.with(|c| c.handle_datagram(Instant::now(), d)).into_iter().flatten()
	}

	/// `f` with the connection, once built (it is, from the session's first step on).
	fn with<R>(&self, f: impl FnOnce(&mut ServerConnection) -> R) -> Option<R> {
		match &mut *lock(&self.link) {
			Slot::Built(conn) => Some(f(conn)),
			Slot::Pending(_) => None,
		}
	}

	/// Application data for the client, sealed into one datagram and sent.
	async fn send(&mut self, data: &[u8]) -> Result<(), String> {
		let sent = {
			let mut slot = lock(&self.link);
			let Slot::Built(conn) = &mut *slot else { return Err("no connection".into()) };
			let n = conn.send(Instant::now(), data, &mut self.out).map_err(|e| e.to_string())?;
			match self.listener.try_send_to(&self.out[..n], self.to, self.local) {
				Ok(_) => None,
				Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => Some(self.out[..n].to_vec()),
				Err(e) => return Err(e.to_string()),
			}
		};
		if let Some(d) = sent {
			self.listener.send_to(&d, self.to, self.local).await.map_err(|e| e.to_string())?;
		}
		Ok(())
	}

	/// Queues close_notify and sends it.
	async fn close(&mut self) {
		self.with(|c| c.close(Instant::now()));
		self.flush().await;
	}
}

/// Application data of the client that came before its backend was there (with the last flight
/// of the handshake, or while the backend connects: up to `HANDSHAKE_TIMEOUT` with DTLS towards
/// it), sent once it is. Kept up to `SESSION_QUEUE_BYTES`, what the session's queue would have
/// held: the rest is dropped and counted (`stats.dropped`), as the queue drops what overflows it.
#[derive(Default)]
struct Early {
	held: Vec<Vec<u8>>,
	bytes: usize,
}

impl Early {
	fn keep(&mut self, rt: &Runtime, client: SocketAddr, data: &[u8]) {
		if self.bytes.saturating_add(data.len()) > SESSION_QUEUE_BYTES {
			rt.stats.dropped();
			debug!(event = "udp.drop", rule = %rt.key, client = %client, reason = "early data past the session's queue", dtls_engine = "dtls13");
			return;
		}
		self.bytes += data.len();
		self.held.push(data.to_vec());
	}
}

pub(super) async fn sleep_until_opt(t: Option<Instant>) {
	match t {
		Some(t) => sleep_until(tokio::time::Instant::from_std(t)).await,
		None => std::future::pending().await,
	}
}

/// One client's dtls13 session: its handshake (a session not replied to until it is through,
/// evicted first at the caps; dtls13 ends it after `tls::dtls13::HANDSHAKE_TIMEOUT`), the client
/// certificate checked as TLS does (`TlsRuntime::verify_dtls_client_chain`), then the backend and the relay.
#[allow(clippy::too_many_arguments)]
async fn session(
	peer: Peer,
	mut from_client: mpsc::Receiver<Vec<u8>>,
	shard: Arc<Shard>,
	rt: Arc<Runtime>,
	tls: Arc<TlsRuntime>,
	admitted: Admitted,
	registered: Registered,
	link: Link,
	validated: Box<ValidatedHello>,
) {
	let _registered = registered;
	let (client, local) = (peer.client(), peer.local);
	let (offset, mark) = (shard.offset, &admitted.mark);
	let stop = mark.stop().clone();
	let started = std::time::Instant::now();
	let listen = shard.listener.local_for(local);
	let mut io = Io { link, listener: shard.listener.clone(), to: peer.from, local, out: vec![0; MAX_RECORD_LEN], held: vec![] };

	// replaced by a newer association or evicted before it was built: nothing to build or send
	if stop.is_cancelled() || from_client.is_closed() {
		return;
	}
	// the connection, built here once the session was admitted: the key exchange, the signature,
	// the first flight. What `accept` would have answered otherwise is answered the same way
	crate::tls::dtls13::note_built();
	match validated.build(Instant::now(), &mut io.out) {
		Accept::New { conn, .. } => *lock(&io.link) = Slot::Built(conn),
		Accept::Reply(n) => {
			// an alert (an invalid key share, say): sent, as `accept` would have, and nothing kept
			if let Err(e) = shard.listener.try_send_to(&io.out[..n], peer.from, local) {
				debug!(event = "udp.send_error", rule = %rt.key, client = %client, error = %e);
			}
			return;
		}
		Accept::Drop(reason) => {
			rt.stats.dropped();
			debug!(event = "udp.drop", rule = %rt.key, client = %client, reason = ?reason, dtls_engine = "dtls13");
			return;
		}
		_ => return,
	}

	// the handshake; application data that came with the client's last flight waits in `early`
	let mut early = Early::default();
	loop {
		match io.flush().await {
			Step::Complete => break,
			Step::Ended(error) => {
				let (error, hint) = error.unwrap_or_else(|| ("closed during the handshake".into(), ""));
				rt.stats.tls_failed();
				throttled!(udp_errors(), client.ip(), warn, event = "tls.error", rule = %rt.key, client = %client, error = %error, hint, dtls = true,
					dtls_engine = "dtls13");
				return;
			}
			Step::Going => {}
		}
		let timer = io.timeout();
		tokio::select! {
			_ = stop.cancelled() => return,
			// the client's next flight reaches the new process (#174): this handshake cannot end
			_ = shard.handed_over.cancelled() => return,
			_ = sleep_until_opt(timer) => io.timer(),
			d = from_client.recv() => match d {
				None => return,
				Some(mut d) => {
					for data in io.receive(&mut d) {
						early.keep(&rt, client, data);
					}
				}
			},
		}
	}
	mark.replied();
	let Some((chain, negotiated)) = io.with(|conn| (conn.peer_certificates().map(<[_]>::to_vec).unwrap_or_default(), conn.negotiated()))
	else {
		return;
	};
	if let Err(e) = tls.verify_dtls_client_chain(&chain) {
		rt.stats.tls_failed();
		throttled!(udp_errors(), client.ip(), warn, event = "tls.error", rule = %rt.key, client = %client, error = %e, dtls = true,
			dtls_engine = "dtls13");
		io.close().await;
		return;
	}
	let client_cn = chain.first().and_then(|c| crate::tls::config::common_name(c));
	let client_verify = source::TlsInfo::default().with_client(&chain, tls.client_verified(&chain)).client_verify();

	// the backend (up to `HANDSHAKE_TIMEOUT` with DTLS towards it): meanwhile the client side goes
	// on, so that the connection answers a retransmitted last flight (DTLS 1.2's flight 5, whose
	// flight 6 got lost) and its timers run; data that comes meanwhile waits in `early`
	let backend = dtls_backend(&rt, &tls, client, offset);
	tokio::pin!(backend);
	let backend = loop {
		if let Step::Ended(_) = io.flush().await {
			break None;
		}
		let timer = io.timeout();
		tokio::select! {
			b = &mut backend => break Some(b),
			_ = stop.cancelled() => break None,
			_ = shard.handed_over.cancelled() => break None,
			_ = sleep_until_opt(timer) => io.timer(),
			d = from_client.recv() => match d {
				None => break None,
				Some(mut d) => {
					for data in io.receive(&mut d) {
						early.keep(&rt, client, data);
					}
				}
			},
		}
	};
	let Some(Some((addr, upstream, lease))) = backend else {
		io.close().await;
		return;
	};
	let header = proxy_header(rt.source_ip, client, listen);
	rt.stats.opened();
	let (upstream_dtls_engine, upstream_dtls_version, upstream_dtls_group) = upstream.dtls_fields();
	info!(event = "conn.open", rule = %rt.key, listen = %listen, client = %client, target = %addr, dtls = true,
		client_cn = client_cn.as_deref().unwrap_or(""), client_verify, upstream_dtls = tls.spec.upstream.tls, proxy_peer = peer_field(),
		dtls_engine = "dtls13", dtls_version = crate::tls::dtls13::version_str(negotiated.version), dtls_group = negotiated.group.name().unwrap_or(""),
		upstream_dtls_engine, upstream_dtls_version, upstream_dtls_group);

	let mut idle_rx = rt.udp_idle.clone();
	let mut idle = *idle_rx.borrow_and_update();
	let (mut rx_bytes, mut tx_bytes) = (0u64, 0u64);
	let mut ubuf = RecvBuf::new();
	let (mut up, mut down) = (Gate::new(client.ip(), Dir::Up), Gate::new(client.ip(), Dir::Down));
	let mut deadline = tokio::time::Instant::now() + idle;
	let to_backend = async |data: &[u8], up: &mut Gate, rx_bytes: &mut u64| {
		if !up.admit(&rt.bandwidth, data.len()) {
			rt.stats.bandwidth_dropped();
			return;
		}
		if let Err(e) = upstream.send(&with_header(&header, data)).await {
			rt.stats.dropped();
			debug!(event = "udp.send_error", rule = %rt.key, client = %client, error = %e);
		}
		*rx_bytes += data.len() as u64;
		rt.stats.add_rx(data.len() as u64);
	};
	for d in &early.held {
		to_backend(d, &mut up, &mut rx_bytes).await;
	}
	drop(early);
	let reason = loop {
		if let Step::Ended(error) = io.flush().await {
			if let Some((e, _)) = error {
				debug!(event = "tls.error", rule = %rt.key, client = %client, error = %e, dtls = true, dtls_engine = "dtls13");
			}
			break "closed";
		}
		let timer = io.timeout();
		tokio::select! {
			_ = stop.cancelled() => break mark.stopped(),
			// handed over (#174): close_notify, and the client connects again to the new process
			_ = shard.handed_over.cancelled() => break HANDED_OVER,
			_ = sleep_until(deadline) => break "idle",
			_ = sleep_until_opt(timer) => io.timer(),
			d = from_client.recv() => match d {
				// the shard ended, or a new association of the address replaced this session (RFC 9147 §5.11)
				None => break "closed",
				Some(mut d) => {
					let mut any = false;
					for data in io.receive(&mut d) {
						any = true;
						to_backend(data, &mut up, &mut rx_bytes).await;
					}
					if any {
						deadline = tokio::time::Instant::now() + idle;
					}
				}
			},
			received = upstream.recv(&mut ubuf) => match received {
				Ok(n) if !down.admit(&rt.bandwidth, n) => {
					rt.stats.bandwidth_dropped();
					deadline = tokio::time::Instant::now() + idle;
				}
				Ok(n) => {
					if let Err(e) = io.send(&ubuf[..n]).await {
						rt.stats.dropped();
						debug!(event = "udp.send_error", rule = %rt.key, client = %client, error = %e);
					}
					tx_bytes += n as u64;
					rt.stats.add_tx(n as u64);
					deadline = tokio::time::Instant::now() + idle;
				}
				// a plain backend's ICMP port unreachable comes once; a DTLS backend that closed
				// (or failed) fails every read from now on: the session ends (#354)
				Err((e, refused)) => {
					debug!(event = "udp.recv_error", rule = %rt.key, client = %client, error = %e);
					if upstream.is_dtls() {
						break "backend closed";
					}
					if let Some(refused) = refused {
						target_refused(&rt, lease.as_ref(), &refused);
					}
				}
			},
			changed = idle_rx.changed() => {
				if changed.is_err() {
					break "stopped";
				}
				idle = *idle_rx.borrow_and_update();
				deadline = tokio::time::Instant::now() + idle;
			},
		}
	};
	io.close().await;
	upstream.close().await;
	drop(lease);
	rt.stats.closed();
	info!(event = "conn.close", rule = %rt.key, client = %client, target = %addr, dtls = true,
		rx_bytes, tx_bytes, duration_ms = started.elapsed().as_millis() as u64, reason, proxy_peer = peer_field(), dtls_engine = "dtls13");
}
