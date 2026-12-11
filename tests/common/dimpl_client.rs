//! A dimpl client (DTLS 1.3 and 1.2, sans-I/O) for the tests of the dtls13 engine (#442).

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use tokio::net::UdpSocket;

/// Which DTLS version a dimpl client offers.
#[derive(Clone, Copy, Debug)]
pub enum Offer {
	Dtls12,
	Dtls13,
	/// A ClientHello for both (dimpl's auto mode): the server picks.
	Both,
}

/// A dimpl client over a UDP socket (dimpl is sans-I/O): the DTLS 1.3 client the tests have.
/// It does not check the server's chain itself; `peer_cert` is the leaf the server sent.
pub struct Dimpl {
	pub dtls: dimpl::Dtls,
	pub sock: UdpSocket,
	pub timer: std::time::Instant,
	pub peer_cert: Option<Vec<u8>>,
	pub connected: bool,
	pub closed: bool,
	pub received: std::collections::VecDeque<Vec<u8>>,
}

impl Dimpl {
	/// A client of the server on `port` from a new socket.
	pub async fn connect(port: u16, offer: Offer) -> Result<Dimpl, String> {
		let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
		sock.connect(("127.0.0.1", port)).await.unwrap();
		Self::connect_on(sock, offer).await
	}

	/// A client on `sock` (a new association from an address that may have one already).
	pub async fn connect_on(sock: UdpSocket, offer: Offer) -> Result<Dimpl, String> {
		let mut c = Self::start(sock, offer);
		c.pump(Duration::from_secs(5), |c| c.connected).await?;
		Ok(c)
	}

	pub fn start(sock: UdpSocket, offer: Offer) -> Dimpl {
		// dimpl needs a certificate of its own, sent only when the server asks for one
		let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
		let cert = rcgen::CertificateParams::new(vec!["client.test".to_string()]).unwrap().self_signed(&key).unwrap();
		let cert = dimpl::DtlsCertificate { certificate: cert.der().to_vec(), private_key: key.serialize_der() };
		let config = Arc::new(dimpl::Config::default());
		let now = std::time::Instant::now();
		let mut dtls = match offer {
			Offer::Dtls12 => dimpl::Dtls::new_12(config, cert, now),
			Offer::Dtls13 => dimpl::Dtls::new_13(config, cert, now),
			Offer::Both => dimpl::Dtls::new_auto(config, cert, now),
		};
		dtls.set_active(true);
		// the first ClientHello comes out on the first timer
		dtls.handle_timeout(now).unwrap();
		Dimpl { dtls, sock, timer: now, peer_cert: None, connected: false, closed: false, received: Default::default() }
	}

	/// Sends what dimpl has to send and takes in its events.
	pub async fn flush(&mut self) -> Result<(), String> {
		let mut buf = vec![0u8; 4096];
		let mut out = vec![];
		loop {
			match self.dtls.poll_output(&mut buf) {
				dimpl::Output::Packet(p) => out.push(p.to_vec()),
				dimpl::Output::BufferTooSmall { needed } => buf.resize(needed, 0),
				dimpl::Output::Timeout(t) => {
					self.timer = t;
					break;
				}
				dimpl::Output::Connected => self.connected = true,
				dimpl::Output::PeerCert(c) => self.peer_cert = Some(c.to_vec()),
				dimpl::Output::ApplicationData(d) => self.received.push_back(d.to_vec()),
				dimpl::Output::CloseNotify => self.closed = true,
				_ => {}
			}
		}
		for p in out {
			self.sock.send(&p).await.map_err(|e| e.to_string())?;
		}
		Ok(())
	}

	/// Runs the client until `done` (or an error, or `limit`).
	pub async fn pump(&mut self, limit: Duration, done: impl Fn(&Dimpl) -> bool) -> Result<(), String> {
		let end = tokio::time::Instant::now() + limit;
		let mut buf = vec![0u8; 65536];
		loop {
			self.flush().await?;
			if done(self) {
				return Ok(());
			}
			let timer = tokio::time::Instant::from_std(self.timer).min(end);
			tokio::select! {
				r = self.sock.recv(&mut buf) => {
					let n = r.map_err(|e| e.to_string())?;
					self.dtls.handle_packet(&buf[..n]).map_err(|e| format!("{e:?}"))?;
				}
				_ = tokio::time::sleep_until(timer) => {
					if tokio::time::Instant::now() >= end {
						return Err(format!("timeout (connected: {})", self.connected));
					}
					self.dtls.handle_timeout(std::time::Instant::now()).map_err(|e| format!("{e:?}"))?;
				}
			}
		}
	}

	pub async fn roundtrip(&mut self, msg: &str) -> String {
		self.dtls.send_application_data(msg.as_bytes()).unwrap();
		self.pump(Duration::from_secs(3), |c| !c.received.is_empty()).await.unwrap();
		String::from_utf8(self.received.pop_front().unwrap()).unwrap()
	}

	/// Sends close_notify.
	pub async fn close(&mut self) {
		self.dtls.close().unwrap();
		self.flush().await.unwrap();
	}

	pub fn version(&self) -> &'static str {
		match self.dtls.protocol_version() {
			Some(dimpl::ProtocolVersion::DTLS1_3) => "1.3",
			Some(dimpl::ProtocolVersion::DTLS1_2) => "1.2",
			_ => "?",
		}
	}

	pub fn local(&self) -> SocketAddr {
		self.sock.local_addr().unwrap()
	}
}
