//! A DTLS client and a DTLS echo server of dtls13 for the tests (sans-I/O, driven here on tokio
//! sockets). From v0.5.3 they stand in for the webrtc-rs `dtls` crate the tests used up to
//! v0.5.2 (#442): the client checks the server's chain under a CA for a name (as the webrtc-rs
//! client did), offers DTLS 1.3 and 1.2, and presents a client certificate when asked; the server
//! is a backend that answers each datagram with a tag in front. dimpl (`dimpl_client`) is the
//! other implementation the tests have.

use std::collections::{HashMap, VecDeque};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

use dtls13::cert::pki_types::{CertificateDer, ServerName, UnixTime};
use dtls13::cert::{CertError, CertifiedKey, ServerCertVerified, ServerCertVerifier, WebPkiServerVerifier};
use dtls13::client::{ClientConfig, ClientConnection, Event, MAX_RECORD_LEN};
use dtls13::codec::{DtlsVersion, SignatureScheme};
use dtls13::cookie::{CookieConfig, CookieKeys, CookieSecret};
use dtls13::server::{Accept, Acceptor, CookiePolicy, Route, ServerConfig, ServerConnection};
use tokio::net::UdpSocket;

use super::pki::{Issued, Pki};

/// How a [`Client`] connects.
pub struct Options {
	/// The name the server's certificate is checked for (and sent as server_name).
	pub name: String,
	/// The roots the server's chain is checked under; `None` takes any chain (the server still
	/// proves it holds the key of the certificate it sends).
	pub roots: Option<Vec<CertificateDer<'static>>>,
	/// Presented when the server asks for a certificate.
	pub cert: Option<Arc<CertifiedKey>>,
	/// The versions offered (both: the server picks).
	pub versions: &'static [DtlsVersion],
	/// The signature schemes offered for the server's signature (all of dtls13's by default).
	pub schemes: Option<Vec<SignatureScheme>>,
	/// Bytes put in front of every datagram sent (a PROXY protocol header, say).
	pub prefix: Vec<u8>,
}

impl Options {
	/// Checks the chain under `pki`'s CA for `name`.
	pub fn new(pki: &Pki, name: &str) -> Options {
		Options {
			name: name.to_string(),
			roots: Some(pki.ca_certs()),
			cert: None,
			versions: &[DtlsVersion::Dtls13, DtlsVersion::Dtls12],
			schemes: None,
			prefix: vec![],
		}
	}

	/// Takes any chain (`name` is still sent).
	pub fn insecure(name: &str) -> Options {
		Options {
			name: name.to_string(),
			roots: None,
			cert: None,
			versions: &[DtlsVersion::Dtls13, DtlsVersion::Dtls12],
			schemes: None,
			prefix: vec![],
		}
	}

	pub fn with_cert(mut self, cert: Option<&Issued>) -> Options {
		self.cert = cert.map(|c| c.dtls());
		self
	}

	pub fn with_key(mut self, key: Arc<CertifiedKey>) -> Options {
		self.cert = Some(key);
		self
	}

	pub fn versions(mut self, versions: &'static [DtlsVersion]) -> Options {
		self.versions = versions;
		self
	}

	pub fn schemes(mut self, schemes: Vec<SignatureScheme>) -> Options {
		self.schemes = Some(schemes);
		self
	}

	pub fn prefix(mut self, prefix: Vec<u8>) -> Options {
		self.prefix = prefix;
		self
	}

	fn config(&self) -> Result<Arc<ClientConfig>, String> {
		let provider = rproxy_api::tls::dtls13::provider();
		let verifier: Arc<dyn ServerCertVerifier> = match &self.roots {
			None => Arc::new(dtls13::client::danger::AcceptAnyServerCert::new(provider.clone())),
			Some(roots) => Arc::new(WebPkiServerVerifier::builder(roots.clone(), provider.clone()).build().map_err(|e| e.to_string())?),
		};
		let verifier = match &self.schemes {
			Some(schemes) => Arc::new(Offering { inner: verifier, schemes: schemes.clone() }),
			None => verifier,
		};
		let mut builder = ClientConfig::builder_with_provider(provider).with_server_cert_verifier(verifier).with_versions(self.versions);
		if let Some(key) = &self.cert {
			builder = builder.with_client_cert(key.clone());
		}
		builder.build().map(Arc::new).map_err(|e| e.to_string())
	}
}

/// A verifier that offers only some schemes for the server's signature.
#[derive(Debug)]
struct Offering {
	inner: Arc<dyn ServerCertVerifier>,
	schemes: Vec<SignatureScheme>,
}

impl ServerCertVerifier for Offering {
	fn verify_server_cert(
		&self,
		end_entity: &CertificateDer<'_>,
		intermediates: &[CertificateDer<'_>],
		server_name: &ServerName<'_>,
		now: UnixTime,
	) -> Result<ServerCertVerified, CertError> {
		self.inner.verify_server_cert(end_entity, intermediates, server_name, now)
	}

	fn verify_signature(
		&self,
		version: DtlsVersion,
		message: &[u8],
		end_entity: &CertificateDer<'_>,
		scheme: SignatureScheme,
		signature: &[u8],
	) -> Result<(), CertError> {
		self.inner.verify_signature(version, message, end_entity, scheme, signature)
	}

	fn supported_schemes(&self) -> &[SignatureScheme] {
		&self.schemes
	}
}

/// A dtls13 client over a connected UDP socket.
pub struct Client {
	conn: ClientConnection,
	sock: UdpSocket,
	prefix: Vec<u8>,
	out: Vec<u8>,
	received: VecDeque<Vec<u8>>,
	closed: bool,
	failed: Option<String>,
}

/// A client of the server on `port` (127.0.0.1) from a new socket, checking its chain under
/// `pki`'s CA for `name`, presenting `cert` when asked.
pub async fn connect(pki: &Pki, port: u16, name: &str, cert: Option<&Issued>) -> Result<Client, String> {
	let sock = UdpSocket::bind("127.0.0.1:0").await.map_err(|e| e.to_string())?;
	sock.connect(("127.0.0.1", port)).await.map_err(|e| e.to_string())?;
	Client::connect(sock, Options::new(pki, name).with_cert(cert), Duration::from_secs(5)).await
}

/// The first datagram a dtls13 client sends (its ClientHello, or the first fragment of it),
/// caught on a socket that never answers.
pub async fn first_hello(options: Options) -> Vec<u8> {
	let sink = UdpSocket::bind("127.0.0.1:0").await.unwrap();
	let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
	sock.connect(sink.local_addr().unwrap()).await.unwrap();
	let config = options.config().unwrap();
	let name = ServerName::try_from(options.name.clone()).unwrap();
	let mut conn = ClientConnection::new(config, name, Instant::now()).unwrap();
	let mut out = vec![0u8; MAX_RECORD_LEN];
	let n = conn.poll_transmit(Instant::now(), &mut out).unwrap();
	sock.send(&out[..n]).await.unwrap();
	let mut buf = vec![0u8; 65536];
	let n = tokio::time::timeout(Duration::from_secs(5), sink.recv(&mut buf)).await.unwrap().unwrap();
	buf.truncate(n);
	buf
}

impl Client {
	/// The handshake on `sock` (connected to the server), within `limit`.
	pub async fn connect(sock: UdpSocket, options: Options, limit: Duration) -> Result<Client, String> {
		let config = options.config()?;
		let name = ServerName::try_from(options.name.clone()).map_err(|e| e.to_string())?;
		let conn = ClientConnection::new(config, name, Instant::now()).map_err(|e| e.to_string())?;
		let mut c = Client {
			conn,
			sock,
			prefix: options.prefix,
			out: vec![0; MAX_RECORD_LEN],
			received: VecDeque::new(),
			closed: false,
			failed: None,
		};
		let end = tokio::time::Instant::now() + limit;
		loop {
			if c.flush().await? {
				return Ok(c);
			}
			if let Some(e) = &c.failed {
				return Err(e.clone());
			}
			if c.closed {
				return Err("closed by the server during the handshake".into());
			}
			if !c.wait(end).await? {
				return Err("DTLS handshake timed out".into());
			}
		}
	}

	/// Sends what the connection has to send and reads its events; true once the handshake
	/// completed (in this call).
	async fn flush(&mut self) -> Result<bool, String> {
		let now = Instant::now();
		let mut out = vec![];
		while let Some(n) = self.conn.poll_transmit(now, &mut self.out) {
			out.push([&self.prefix[..], &self.out[..n]].concat());
		}
		for d in out {
			self.sock.send(&d).await.map_err(|e| e.to_string())?;
		}
		let mut complete = false;
		while let Some(event) = self.conn.poll_event() {
			match event {
				Event::HandshakeComplete => complete = true,
				Event::PeerClosed => self.closed = true,
				Event::Failed(e) => self.failed = Some(format!("DTLS: {e}")),
				_ => {}
			}
		}
		if self.conn.is_closed() {
			self.closed = true;
		}
		Ok(complete)
	}

	/// Waits for a datagram or the connection's timer, until `end` at most. False at `end`.
	async fn wait(&mut self, end: tokio::time::Instant) -> Result<bool, String> {
		let timer = self.conn.poll_timeout().map(tokio::time::Instant::from_std).unwrap_or(end).min(end);
		let mut buf = vec![0u8; 65536];
		tokio::select! {
			r = self.sock.recv(&mut buf) => match r {
				Ok(n) => {
					for data in self.conn.handle_datagram(Instant::now(), &mut buf[..n]) {
						self.received.push_back(data.to_vec());
					}
				}
				Err(e) if e.kind() == std::io::ErrorKind::ConnectionRefused => return Err(e.to_string()),
				Err(_) => {}
			},
			_ = tokio::time::sleep_until(timer) => {
				if tokio::time::Instant::now() >= end {
					return Ok(false);
				}
				self.conn.handle_timeout(Instant::now());
			}
		}
		Ok(true)
	}

	/// Sends one datagram of application data.
	pub async fn send(&mut self, data: &[u8]) -> Result<(), String> {
		let n = self.conn.send(Instant::now(), data, &mut self.out).map_err(|e| e.to_string())?;
		let d = [&self.prefix[..], &self.out[..n]].concat();
		self.sock.send(&d).await.map_err(|e| e.to_string())?;
		self.flush().await.map(|_| ())
	}

	/// The next datagram of application data, within `limit`. An error when the server closed
	/// the connection (close_notify), it failed, or nothing came.
	pub async fn recv(&mut self, limit: Duration) -> Result<Vec<u8>, String> {
		let end = tokio::time::Instant::now() + limit;
		loop {
			if let Some(d) = self.received.pop_front() {
				return Ok(d);
			}
			self.flush().await?;
			if let Some(e) = &self.failed {
				return Err(e.clone());
			}
			if self.closed {
				return Err("closed".into());
			}
			if !self.wait(end).await? {
				return Err("timed out".into());
			}
		}
	}

	/// `msg` sent and the answer (within 3 s).
	pub async fn roundtrip(&mut self, msg: &[u8]) -> Result<Vec<u8>, String> {
		self.send(msg).await?;
		self.recv(Duration::from_secs(3)).await
	}

	/// The answer to `msg` as text, or "" when none comes within 2 s.
	pub async fn echo(&mut self, msg: &str) -> String {
		if self.send(msg.as_bytes()).await.is_err() {
			return String::new();
		}
		self.recv(Duration::from_secs(2)).await.map(|d| String::from_utf8_lossy(&d).into_owned()).unwrap_or_default()
	}

	/// Whether the server closed the connection (close_notify) or it failed within `limit`.
	pub async fn ended_within(&mut self, limit: Duration) -> bool {
		matches!(self.recv(limit).await, Err(e) if e != "timed out")
	}

	/// Sends close_notify.
	pub async fn close(&mut self) {
		self.conn.close(Instant::now());
		let _ = self.flush().await;
	}

	/// The connection driven by a task of its own, for sending and receiving at the same time:
	/// datagrams to send in, datagrams received out (the channel ends when the connection does).
	pub fn into_channels(mut self) -> (tokio::sync::mpsc::Sender<Vec<u8>>, tokio::sync::mpsc::Receiver<Vec<u8>>) {
		let (to_send, mut sending) = tokio::sync::mpsc::channel::<Vec<u8>>(64);
		let (received, out) = tokio::sync::mpsc::channel::<Vec<u8>>(1024);
		tokio::spawn(async move {
			let mut buf = vec![0u8; 65536];
			loop {
				while let Some(d) = self.received.pop_front() {
					if received.send(d).await.is_err() {
						return;
					}
				}
				if self.flush().await.is_err() || self.failed.is_some() || self.closed {
					return;
				}
				let timer = self.conn.poll_timeout().map(tokio::time::Instant::from_std);
				let sleep = async {
					match timer {
						Some(t) => tokio::time::sleep_until(t).await,
						None => std::future::pending().await,
					}
				};
				tokio::select! {
					d = sending.recv() => match d {
						Some(d) => {
							if self.send(&d).await.is_err() {
								return;
							}
						}
						None => return,
					},
					r = self.sock.recv(&mut buf) => {
						if let Ok(n) = r {
							for data in self.conn.handle_datagram(Instant::now(), &mut buf[..n]) {
								self.received.push_back(data.to_vec());
							}
						}
					}
					_ = sleep => self.conn.handle_timeout(Instant::now()),
				}
			}
		});
		(to_send, out)
	}

	/// The version agreed on.
	pub fn version(&self) -> DtlsVersion {
		self.conn.version()
	}

	/// The chain the server sent.
	pub fn peer_certificates(&self) -> Vec<CertificateDer<'static>> {
		self.conn.peer_certificates().map(|c| c.to_vec()).unwrap_or_default()
	}

	pub fn local(&self) -> SocketAddr {
		self.sock.local_addr().unwrap()
	}
}

/// A DTLS echo server (dtls13): each datagram comes back with `tag` in front. Every ClientHello
/// without a cookie gets a HelloRetryRequest / HelloVerifyRequest and nothing is kept for it; a
/// new association from an address with a connection replaces it once it brings a cookie back.
pub async fn echo_server(issued: &Issued, tag: &'static str) -> SocketAddr {
	echo_server_answering(issued, tag, None).await
}

/// `echo_server` that closes each connection (close_notify) after `answers` answers.
pub async fn echo_server_answering(issued: &Issued, tag: &'static str, answers: Option<usize>) -> SocketAddr {
	let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
	let addr = sock.local_addr().unwrap();
	let provider = rproxy_api::tls::dtls13::provider();
	let config = Arc::new(ServerConfig::builder_with_provider(provider.clone()).with_single_cert(issued.dtls()).build().unwrap());
	let seed = CookieSecret::generate(&*provider).unwrap();
	let cookies = CookieKeys::with_schedule(provider, CookieConfig::default(), &seed, SystemTime::now().into()).unwrap();
	let acceptor = Acceptor::with_config(config, CookiePolicy::Always(cookies));
	tokio::spawn(serve(sock, acceptor, tag, answers));
	addr
}

async fn serve(sock: UdpSocket, mut acceptor: Acceptor, tag: &'static str, limit: Option<usize>) {
	// each peer's connection and the answers it got
	let mut conns: HashMap<SocketAddr, (Box<ServerConnection>, usize)> = HashMap::new();
	let mut out = vec![0u8; MAX_RECORD_LEN];
	let mut buf = vec![0u8; 65536];
	loop {
		let timer = conns.values().filter_map(|(c, _)| c.poll_timeout()).min();
		let sleep = async {
			match timer {
				Some(t) => tokio::time::sleep_until(tokio::time::Instant::from_std(t)).await,
				None => std::future::pending().await,
			}
		};
		tokio::select! {
			r = sock.recv_from(&mut buf) => {
				let Ok((n, peer)) = r else { continue };
				let now = Instant::now();
				let datagram = &mut buf[..n];
				let route = Acceptor::route(datagram, conns.get(&peer).map(|(c, _)| &**c));
				if route == Route::Connection {
					if let Some((conn, answered)) = conns.get_mut(&peer) {
						let mut answers = vec![];
						for data in conn.handle_datagram(now, datagram) {
							answers.push([tag.as_bytes(), data].concat());
						}
						for a in answers {
							if let Ok(n) = conn.send(now, &a, &mut out) {
								let _ = sock.send_to(&out[..n], peer).await;
							}
							*answered += 1;
							if limit.is_some_and(|l| *answered >= l) {
								conn.close(now);
							}
						}
					}
				} else {
					let result = if route == Route::AcceptRequiringCookie {
						acceptor.validate_requiring_cookie(now, &peer.into(), datagram, &mut out)
					} else {
						acceptor.validate(now, &peer.into(), datagram, &mut out)
					};
					let result = match result {
						Accept::Validated(hello) => hello.build(now, &mut out),
						other => other,
					};
					match result {
						Accept::Reply(n) | Accept::PendingAck(n) => {
							let _ = sock.send_to(&out[..n], peer).await;
						}
						Accept::New { conn, .. } => {
							conns.insert(peer, (conn, 0));
						}
						_ => {}
					}
				}
			}
			_ = sleep => {
				let now = Instant::now();
				for (conn, _) in conns.values_mut() {
					if conn.poll_timeout().is_some_and(|t| t <= now) {
						conn.handle_timeout(now);
					}
				}
			}
		}
		let now = Instant::now();
		for (peer, (conn, _)) in &mut conns {
			while let Some(n) = conn.poll_transmit(now, &mut out) {
				let _ = sock.send_to(&out[..n], *peer).await;
			}
			while conn.poll_event().is_some() {}
		}
		conns.retain(|_, (c, _)| !c.is_closed());
	}
}
