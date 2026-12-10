//! DTLS termination with dtls13 (`tls.dtls_engine: dtls13`, #442), on the shard's socket.
//!
//! The receive loop (`serve`) keeps one stateless `Acceptor` per shard (`Front`). A ClientHello
//! from an address without a session gets a HelloRetryRequest (DTLS 1.3) or HelloVerifyRequest
//! (DTLS 1.2) whose cookie is bound to the client's address and port, and nothing is kept for
//! it (#383): no session, no count of the rule's caps, no descriptor. Only a ClientHello that
//! brings a valid cookie back makes a connection, and only then does the session go through
//! the same admission as any other (`admit`: the caps, `limits`, the descriptors, a session not
//! replied to until its handshake is through). The datagrams of an address with a session go
//! the way `Acceptor::route` says (dtls13's "Routing datagrams safely"): to the session, or, for
//! a ClientHello of a new association (RFC 9147 §5.11), to the acceptor with a cookie required,
//! the new connection replacing the session only once the address is proved.
//!
//! The session task drives its connection (sans-I/O): datagrams in, `poll_transmit` out of the
//! shard's socket from the address the client sent to, `poll_timeout` for the retransmissions,
//! and, once the handshake is through, the same backend, idle time (`udp_idle`), `bandwidth`,
//! statistics and logs as the webrtc engine's sessions (`dtls_session`).

use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Instant;

use dtls13::server::{Accept, Acceptor, ChooseConfig, Event, Route, ServerConfig, ServerConnection};
use tokio::sync::mpsc;
use tokio::time::sleep_until;
use tracing::{debug, info};

use super::{
	admit, dtls_backend, proxy_header, target_refused, targets_full, with_header, Admitted, Peer, Registered, Shard, Table, Upstream,
	SESSION_QUEUE,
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
pub(super) type Link = Arc<Mutex<Box<ServerConnection>>>;

fn lock(link: &Link) -> MutexGuard<'_, Box<ServerConnection>> {
	link.lock().unwrap_or_else(|e| e.into_inner())
}

/// Whether `data`, from the address of the session holding `link`, is a ClientHello of a new
/// association (RFC 9147 §5.11), for the acceptor rather than the session. Cheap for anything
/// else: no lock unless the datagram starts with a ClientHello.
pub(super) fn new_association(link: &Link, data: &[u8]) -> bool {
	Acceptor::is_client_hello(data) && Acceptor::route(data, Some(&lock(link))) == Route::AcceptRequiringCookie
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
}

/// The largest datagram a session sends once its handshake is through: one record of the most
/// plaintext DTLS takes (2^14 bytes, RFC 9147 §4) with room for its header and tag. The handshake's
/// flights keep dtls13's MTU (1200 bytes); application data is not cut to it, so that a backend's
/// datagram goes to the client whole as with the webrtc engine (IP fragments what the path cannot
/// carry). Larger ones (and those over the client's `record_size_limit`) are dropped, counted.
const APP_MTU: usize = (1 << 14) + 256;

/// Room for a reply of the acceptor: a HelloRetryRequest or HelloVerifyRequest is at most three
/// times the ClientHello's datagram (RFC 9147 §5.1), which is one datagram of the client.
const REPLY_LEN: usize = 4096;

impl Front {
	pub(super) fn new(ports: u16) -> Self {
		Front { ports, acceptor: None }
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
		let accepted =
			if replacing { acceptor.accept_requiring_cookie(now, &address, data, out) } else { acceptor.accept(now, &address, data, out) };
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
			Accept::New { conn, hello } => {
				// never with `accept_requiring_cookie`: the old session stays otherwise
				if replacing && !hello.may_replace_existing() {
					return;
				}
				if targets_full(rt, client) {
					return;
				}
				let Some(admitted) = admit(rt, shard, client, limiter) else { return };
				let link: Link = Arc::new(Mutex::new(conn));
				let id = next_id.fetch_add(1, Ordering::Relaxed);
				let (tx, rx) = mpsc::channel(SESSION_QUEUE);
				// a session of the same peer this replaces ends when its queue closes
				map.insert(peer, (id, tx, Some(link.clone())));
				let registered = Registered { sessions: shard.sessions.clone(), peer, id };
				let session = session(peer, rx, shard.clone(), rt.clone(), tls, admitted, registered, link);
				rt.tracker.spawn(proxy_in::with_peer(peer.via(), session));
			}
			_ => {}
		}
	}
}

/// What became of the connection after a step.
enum Step {
	Going,
	/// The handshake is through (once).
	Complete,
	/// Closed by the client, failed (the error), or closed.
	Ended(Option<String>),
}

/// A session's connection and the way to its client.
struct Io {
	link: Link,
	listener: Arc<Listener>,
	to: SocketAddr,
	local: Option<Local>,
	out: RecvBuf,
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
			let mut conn = lock(&self.link);
			while let Some(n) = conn.poll_transmit(now, &mut self.out) {
				Self::transmit(&self.listener, &mut self.held, &self.out[..n], self.to, self.local);
			}
			while let Some(event) = conn.poll_event() {
				match event {
					Event::HandshakeComplete => step = Step::Complete,
					Event::PeerClosed => step = Step::Ended(None),
					Event::Failed(e) => step = Step::Ended(Some(e.to_string())),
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
		lock(&self.link).poll_timeout()
	}

	fn timer(&self) {
		lock(&self.link).handle_timeout(Instant::now());
	}

	/// A datagram of the client: the application data in it, decrypted in place.
	fn receive<'d>(&self, d: &'d mut [u8]) -> dtls13::server::Incoming<'d> {
		lock(&self.link).handle_datagram(Instant::now(), d)
	}

	/// Application data for the client, sealed into one datagram and sent.
	async fn send(&mut self, data: &[u8]) -> Result<(), String> {
		let sent = {
			let mut conn = lock(&self.link);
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
		lock(&self.link).close(Instant::now());
		self.flush().await;
	}
}

async fn sleep_until_opt(t: Option<Instant>) {
	match t {
		Some(t) => sleep_until(tokio::time::Instant::from_std(t)).await,
		None => std::future::pending().await,
	}
}

/// One client's dtls13 session: its handshake (a session not replied to until it is through,
/// evicted first at the caps; dtls13 ends it after `tls::dtls13::HANDSHAKE_TIMEOUT`), the client
/// certificate checked as the webrtc engine does, then the backend and the relay.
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
) {
	let _registered = registered;
	let (client, local) = (peer.client(), peer.local);
	let (offset, mark) = (shard.offset, &admitted.mark);
	let stop = mark.stop().clone();
	let started = std::time::Instant::now();
	let listen = shard.listener.local_for(local);
	let mut io = Io { link, listener: shard.listener.clone(), to: peer.from, local, out: RecvBuf::new(), held: vec![] };

	// the handshake; application data that came with the client's last flight waits in `early`
	let mut early: Vec<Vec<u8>> = vec![];
	loop {
		match io.flush().await {
			Step::Complete => break,
			Step::Ended(error) => {
				let error = error.unwrap_or_else(|| "closed during the handshake".into());
				rt.stats.tls_failed();
				throttled!(udp_errors(), client.ip(), warn, event = "tls.error", rule = %rt.key, client = %client, error = %error, dtls = true,
					dtls_engine = "dtls13");
				return;
			}
			Step::Going => {}
		}
		let timer = io.timeout();
		tokio::select! {
			_ = stop.cancelled() => return,
			_ = sleep_until_opt(timer) => io.timer(),
			d = from_client.recv() => match d {
				None => return,
				Some(mut d) => early.extend(io.receive(&mut d).map(<[u8]>::to_vec)),
			},
		}
	}
	mark.replied();
	let (chain, negotiated) = {
		let mut conn = lock(&io.link);
		conn.set_mtu(APP_MTU);
		(conn.peer_certificates().map(<[_]>::to_vec).unwrap_or_default(), conn.negotiated())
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
			_ = sleep_until_opt(timer) => io.timer(),
			d = from_client.recv() => match d {
				None => break None,
				Some(mut d) => early.extend(io.receive(&mut d).map(<[u8]>::to_vec)),
			},
		}
	};
	let Some(Some((addr, upstream, lease))) = backend else {
		io.close().await;
		return;
	};
	let header = proxy_header(rt.source_ip, client, listen);
	rt.stats.opened();
	info!(event = "conn.open", rule = %rt.key, listen = %listen, client = %client, target = %addr, dtls = true,
		client_cn = client_cn.as_deref().unwrap_or(""), client_verify, upstream_dtls = tls.spec.upstream.tls, proxy_peer = peer_field(),
		dtls_engine = "dtls13", dtls_version = crate::tls::dtls13::version_str(negotiated.version), dtls_group = negotiated.group.name().unwrap_or(""));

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
	for d in &early {
		to_backend(d, &mut up, &mut rx_bytes).await;
	}
	drop(early);
	let reason = loop {
		if let Step::Ended(error) = io.flush().await {
			if let Some(e) = error {
				debug!(event = "tls.error", rule = %rt.key, client = %client, error = %e, dtls = true, dtls_engine = "dtls13");
			}
			break "closed";
		}
		let timer = io.timeout();
		tokio::select! {
			_ = stop.cancelled() => break mark.stopped(),
			_ = sleep_until(deadline) => break "idle",
			_ = sleep_until_opt(timer) => io.timer(),
			d = from_client.recv() => match d {
				// the shard ended, or a new association of the address replaced this session (RFC 9147 §5.11)
				None => break "closed",
				Some(mut d) => {
					let incoming = io.receive(&mut d);
					let any = incoming.remaining() > 0;
					for data in incoming {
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
					if matches!(upstream, Upstream::Dtls(_)) {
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
	if let Upstream::Dtls(up) = &upstream {
		let _ = up.close().await;
	}
	drop(lease);
	rt.stats.closed();
	info!(event = "conn.close", rule = %rt.key, client = %client, target = %addr, dtls = true,
		rx_bytes, tx_bytes, duration_ms = started.elapsed().as_millis() as u64, reason, proxy_peer = peer_field(), dtls_engine = "dtls13");
}
