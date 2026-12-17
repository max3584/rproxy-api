//! Serving `http` rules: HTTP/1.1 and HTTP/2 from clients (after TLS
//! termination, or plain), routed by `match` to services of HTTP/1.1 or HTTP/2
//! (`protocol`, #233) backends.

use std::convert::Infallible;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::task::{ready, Context, Poll};
use std::time::Instant;

use bytes::Bytes;
use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt, Full};
use hyper::body::{Body as _, Incoming};
use hyper::client::conn::http1::SendRequest;
use hyper::header::{self, HeaderMap, HeaderName, HeaderValue};
use hyper::http::uri::PathAndQuery;
use hyper::{Request, Response, StatusCode, Uri, Version};
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use rustls::ClientConfig;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio_util::sync::CancellationToken;
use tracing::{debug, warn};

use super::access::{AccessEntry, NO_ROUTE};
use crate::core::bandwidth::{Dir, Gate};
use super::middleware::auth::{BasicVerdict, ClientForwarded, ForwardAuth};
use super::middleware::ext_authz;
use super::middleware::oidc::{self, Oidc};
use super::backend::{self, Dialer, Sender, ServerHealth, Service};
use super::compress;
use super::middleware::crowdsec::Verdict;
use super::middleware::limit::Hold;
use super::middleware::{self, cache, Blocked, Ctx, HostOverride, Limited, Middleware};
use super::{deadline, mirror};
use super::resilience::{self, RetryPolicy, Ticket};
use super::{HttpSpec, Matcher};
use crate::error::ApiError;
use crate::l7::matcher::RequestInfo;
use crate::core::proxy::Runtime;
use crate::core::resolve::Lookup;
use crate::net::source::TlsInfo;
use crate::tls::config::Upstream;

/// An error of a request or response body: hyper's (HTTP/1.1, HTTP/2) or h3's
/// (HTTP/3). A struct rather than `Box<dyn Error>` itself, which trips the
/// compiler's `Send` checks of the handler's future.
#[derive(Debug)]
pub struct BoxError(Box<dyn std::error::Error + Send + Sync>);

impl BoxError {
	pub fn new(e: impl std::error::Error + Send + Sync + 'static) -> Self {
		BoxError(Box::new(e))
	}
}

impl std::fmt::Display for BoxError {
	fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
		self.0.fmt(f)
	}
}

impl std::error::Error for BoxError {
	fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
		self.0.source()
	}
}

pub type Body = BoxBody<Bytes, BoxError>;

/// Largest request header section taken over HTTP/2 and HTTP/3 (64 KiB). hyper's
/// HTTP/2 default is 16 KiB, which browsers pass with a few sites' worth of cookies
/// (GitLab, Keycloak); larger sections get 431. HTTP/1.1 keeps hyper's limit (about 400 KB).
pub(crate) const MAX_HEADER_SECTION: u32 = 64 * 1024;

fn boxed_error(e: hyper::Error) -> BoxError {
	BoxError::new(e)
}

#[derive(Debug)]
struct Route {
	name: String,
	matcher: Matcher,
	service: Option<Arc<Service>>,
	middlewares: Vec<Arc<Middleware>>,
	/// Names of `middlewares` as in the settings (access log).
	names: Vec<String>,
	/// `timeouts` (#227): the whole request, and one attempt to a backend.
	request_timeout: Option<std::time::Duration>,
	backend_timeout: Option<std::time::Duration>,
	/// Added by the overlay of a static rule (#397): tried after every route of the file.
	overlay: bool,
}

/// The compiled `http` of a rule. Replaced as a whole when the rule changes,
/// so requests always see one consistent version.
pub struct Router {
	routes: Vec<Route>,
	/// `http.pre_routing` (#386): run on every request before the routes are matched.
	pre_routing: Vec<Arc<Middleware>>,
	/// Names of `pre_routing` as in the settings (access log).
	pre_names: Vec<String>,
	default_status: StatusCode,
	default_service: Option<Arc<Service>>,
	/// Every service, for health reports.
	services: Vec<Arc<Service>>,
	dialer: Dialer,
	/// Stops the health checks when this version of the settings is dropped.
	health_stop: CancellationToken,
	/// `oidc` middlewares: their callback and logout paths are answered before routing;
	/// with true, an overlay's (#397), only for requests no file route matched.
	oidc: Vec<(Arc<Oidc>, bool)>,
	/// Middlewares with secret files, re-read on SIGHUP.
	secrets: Vec<Arc<Middleware>>,
	/// Some route looks at headers (`RequestInfo.headers` is filled only then).
	match_headers: bool,
	/// `http.raw_path`: the path is not normalised (#320).
	raw_path: bool,
	/// `http.strict_path`: paths with `%2F`, `%5C`, `%3B`, `%25`, `;` or `\` are refused (#320).
	strict_path: bool,
	/// Headers the rule's authentication middlewares set for the backend (`user_header`,
	/// `oidc`'s, `forward_auth`'s `response_headers`): whatever a client sends under these
	/// names is dropped from every request, on every route (#320).
	identity_headers: Vec<HeaderName>,
	/// `cache` middlewares (#340), for `/metrics`.
	caches: Vec<Arc<cache::Cache>>,
	/// Identity headers of a static rule's overlay middlewares (#397) that the file's do not
	/// set: removed only from requests no file route matched (an overlay route's, `default`).
	overlay_identity: Vec<HeaderName>,
	/// What a rebuild after an overlay change takes over (`compile_reusing`, #397).
	reusable: Reusable,
}

/// The compiled services and middlewares with the settings they came from: a router rebuilt
/// for an overlay change (#397) takes over those whose settings did not change, so a change
/// through the API does not start the file's `rate_limit`, `cache`, health checks and
/// passive health checks from scratch.
#[derive(Default)]
struct Reusable {
	upstream: Upstream,
	services: std::collections::HashMap<String, (super::ServiceSpec, Arc<Service>)>,
	middlewares: std::collections::HashMap<String, (super::MiddlewareSpec, Arc<Middleware>)>,
}

/// Whether a middleware sends to a service (rebuilt with the services, never taken over).
fn sends_to_service(m: &super::MiddlewareSpec) -> bool {
	matches!(m, super::MiddlewareSpec::Mirror { .. } | super::MiddlewareSpec::Errors { .. } | super::MiddlewareSpec::ForwardAuth { service: Some(_), .. })
}

impl Drop for Router {
	fn drop(&mut self) {
		self.health_stop.cancel();
	}
}

impl std::fmt::Debug for Router {
	fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
		f.debug_struct("Router").field("routes", &self.routes).finish_non_exhaustive()
	}
}

impl Router {
	pub fn compile(spec: &HttpSpec, upstream: &Upstream, lookup: Lookup) -> Result<Router, ApiError> {
		Router::compile_reusing(spec, upstream, lookup, None)
	}

	/// `compile`, taking over from `previous` (#397) the services and middlewares whose settings
	/// are the same: a service without per-server middlewares on the same `tls.upstream`, a
	/// middleware that sends to no service. They keep their state (counters, buckets, answers,
	/// health); their health checks run again under the new router.
	pub fn compile_reusing(spec: &HttpSpec, upstream: &Upstream, lookup: Lookup, previous: Option<&Router>) -> Result<Router, ApiError> {
		let previous = previous.map(|p| &p.reusable).filter(|p| p.upstream == *upstream);
		let mut reusable = Reusable { upstream: upstream.clone(), ..Default::default() };
		let mut services = std::collections::HashMap::new();
		// services whose servers copy requests (a server's `mirror`) need the services they copy
		// to: compiled after the others (validation keeps those from copying again)
		let copies = |s: &super::ServiceSpec| super::copies_per_server(s, &spec.middlewares);
		let ordered = spec.services.iter().filter(|(_, s)| !copies(s)).chain(spec.services.iter().filter(|(_, s)| copies(s)));
		for (name, s) in ordered {
			let kept = previous
				.and_then(|p| p.services.get(name))
				.filter(|(was, _)| was == s && s.servers.iter().all(|v| v.middlewares.is_empty()))
				.map(|(_, svc)| svc.clone());
			if let Some(svc) = kept {
				reusable.services.insert(name.clone(), (s.clone(), svc.clone()));
				services.insert(name.clone(), svc);
				continue;
			}
			let mut service = Service::compile_with(name, s, &spec.middlewares, &services)?;
			// HTTP/2 over the rule's tls.upstream: its own ALPN
			if service.tls.is_none() && !service.protocol.is_default() && service.servers.iter().any(|v| v.https) {
				let config = (*crate::tls::config::client_config(upstream)?).clone();
				service.tls = Some(backend::ServiceTls::new(config, service.protocol, upstream.server_name.clone()));
			}
			let service = Arc::new(service);
			reusable.services.insert(name.clone(), (s.clone(), service.clone()));
			services.insert(name.clone(), service);
		}
		let mut middlewares = std::collections::HashMap::new();
		for (name, m) in &spec.middlewares {
			let kept = previous.and_then(|p| p.middlewares.get(name)).filter(|(was, _)| was == m && !sends_to_service(m)).map(|(_, mw)| mw.clone());
			let mw = match kept {
				Some(mw) => mw,
				None => Arc::new(Middleware::errors(name, m, &services)?),
			};
			reusable.middlewares.insert(name.clone(), (m.clone(), mw.clone()));
			middlewares.insert(name.clone(), mw);
		}
		let mut routes = vec![];
		for (i, r) in spec.routes.iter().enumerate() {
			// a middleware runs at most once per request (#386): one of http.pre_routing has run
			// whenever the route's chain runs, so the route skips it (request and response side)
			let names: Vec<String> = r.middlewares.iter().filter(|m| !spec.pre_routing.contains(m)).cloned().collect();
			let chain = names
				.iter()
				.map(|m| middlewares.get(m).cloned().ok_or_else(|| ApiError::invalid(format!("middleware {m:?} is not defined"))))
				.collect::<Result<Vec<_>, _>>()?;
			let matcher = Matcher::parse(&r.rule).map_err(|e| ApiError::invalid(format!("route {}: match: {e}", r.name)))?;
			let service = match (&r.service, &r.to) {
				(Some(s), _) => Some(services.get(s).cloned().ok_or_else(|| ApiError::invalid(format!("service {s:?} is not defined")))?),
				(None, Some(to)) => Some(Arc::new(Service::single(to)?)),
				(None, None) => None,
			};
			let priority = r.priority.unwrap_or_else(|| Matcher::default_priority(&r.rule));
			let timeouts = r.timeouts.clone().unwrap_or_default();
			let overlay = spec.overlay.as_ref().is_some_and(|o| i >= o.first_route);
			routes.push((
				priority,
				i,
				Route {
					overlay,
					name: r.name.clone(),
					matcher,
					service,
					middlewares: chain,
					names,
					request_timeout: deadline::limit(timeouts.request.as_ref()),
					backend_timeout: deadline::limit(timeouts.backend_request.as_ref()),
				},
			));
		}
		let pre_routing = spec
			.pre_routing
			.iter()
			.map(|m| middlewares.get(m).cloned().ok_or_else(|| ApiError::invalid(format!("pre_routing: middleware {m:?} is not defined"))))
			.collect::<Result<Vec<_>, _>>()?;
		// the file's routes before an overlay's (#397), then higher priority first; the order in
		// the settings breaks ties
		routes.sort_by(|a, b| a.2.overlay.cmp(&b.2.overlay).then(b.0.cmp(&a.0)).then(a.1.cmp(&b.1)));
		let default = spec.default.as_ref();
		let default_service = match default.and_then(|d| d.service.as_ref()) {
			Some(s) => Some(services.get(s).cloned().ok_or_else(|| ApiError::invalid(format!("service {s:?} is not defined")))?),
			None => None,
		};
		let default_status = StatusCode::from_u16(default.map(|d| d.status).unwrap_or(404))
			.map_err(|e| ApiError::invalid(format!("default: {e}")))?;
		let mut config: ClientConfig = (*crate::tls::config::client_config(upstream)?).clone();
		config.alpn_protocols = vec![b"http/1.1".to_vec()];
		let dialer = Dialer {
			lookup,
			tls: tokio_rustls::TlsConnector::from(Arc::new(config)),
			server_name: upstream.server_name.clone(),
		};
		let routes: Vec<Route> = routes.into_iter().map(|(_, _, r)| r).collect();
		// services named in settings, plus the single ones of `to`
		let mut all: Vec<Arc<Service>> = services.into_values().collect();
		all.sort_by(|a, b| a.name.cmp(&b.name));
		let health_stop = CancellationToken::new();
		for s in &all {
			backend::start_health_checks(s.clone(), dialer.clone(), health_stop.clone());
		}
		// every service with kept connections: those named, and the single ones of `to`
		let mut pooled: Vec<Arc<Service>> = all.clone();
		for s in routes.iter().filter_map(|r| r.service.as_ref()).chain(default_service.as_ref()) {
			if !pooled.iter().any(|p| Arc::ptr_eq(p, s)) {
				pooled.push(s.clone());
			}
		}
		backend::start_idle_sweep(pooled, health_stop.clone());
		let added = |name: &String| spec.overlay.as_ref().is_some_and(|o| o.middlewares.contains(name));
		let oidc = middlewares
			.iter()
			.filter_map(|(name, m)| if let Middleware::Oidc(o) = m.as_ref() { Some((o.clone(), added(name))) } else { None })
			.collect();
		let secrets = middlewares.values().filter(|m| matches!(m.as_ref(), Middleware::BasicAuth(_) | Middleware::Oidc(_))).cloned().collect();
		let match_headers = routes.iter().any(|r| r.matcher.uses_headers());
		// the file's identity headers go from every request; an overlay's (#397) only from the
		// requests no file route matched
		let identity_headers = identity_headers(middlewares.iter().filter(|(n, _)| !added(n)).map(|(_, m)| m.as_ref()));
		let overlay_identity: Vec<HeaderName> = identity_headers_of(middlewares.iter().filter(|(n, _)| added(n)).map(|(_, m)| m.as_ref()))
			.into_iter()
			.filter(|h| !identity_headers.contains(h))
			.collect();
		let mut caches: Vec<Arc<cache::Cache>> =
			middlewares.values().filter_map(|m| if let Middleware::Cache(c) = m.as_ref() { Some(c.clone()) } else { None }).collect();
		caches.sort_by(|a, b| a.name.cmp(&b.name));
		Ok(Router {
			routes,
			pre_routing,
			pre_names: spec.pre_routing.clone(),
			default_status,
			default_service,
			services: all,
			dialer,
			health_stop,
			oidc,
			secrets,
			match_headers,
			raw_path: spec.raw_path,
			strict_path: spec.strict_path,
			identity_headers,
			caches,
			overlay_identity,
			reusable,
		})
	}

	/// Each `cache` middleware: its name, the answers it keeps and their bytes (#340).
	pub fn cache_usage(&self) -> Vec<(String, usize, u64)> {
		self.caches.iter().map(|c| {
			let (entries, bytes) = c.usage();
			(c.name.clone(), entries, bytes)
		}).collect()
	}

	/// SIGHUP: read the secret files of the authentication middlewares again.
	pub fn reload_secrets(&self) {
		for m in &self.secrets {
			match m.as_ref() {
				Middleware::BasicAuth(b) => b.users.reload(true),
				Middleware::Oidc(o) => o.reload(),
				_ => {}
			}
		}
	}

	/// Health of the servers of services with `health_check`.
	pub fn health(&self) -> std::collections::BTreeMap<String, Vec<ServerHealth>> {
		backend::health_view(self.services.iter())
	}

	fn route(&self, info: &RequestInfo) -> Option<&Route> {
		self.routes.iter().find(|r| r.matcher.matches(info))
	}
}

/// Identity headers set by authentication proxies, which `identity_headers` names for
/// auth servers that pick their own names: oauth2-proxy (X-Auth-Request-*, X-Forwarded-*),
/// Authelia (Remote-*) and Authentik (X-Authentik-*).
const KNOWN_IDENTITY: [&str; 20] = [
	"x-forwarded-user",
	"x-forwarded-email",
	"x-forwarded-groups",
	"x-forwarded-sub",
	"x-forwarded-preferred-username",
	"x-auth-request-user",
	"x-auth-request-email",
	"x-auth-request-groups",
	"x-auth-request-preferred-username",
	"x-auth-request-access-token",
	"remote-user",
	"remote-email",
	"remote-groups",
	"remote-name",
	"x-authentik-username",
	"x-authentik-groups",
	"x-authentik-email",
	"x-authentik-name",
	"x-authentik-uid",
	"x-authentik-jwt",
];

/// Headers a client must not set itself because a middleware of the rule sets them after
/// authenticating: `basic_auth`'s `user_header`, `oidc`'s X-Forwarded-User / -Email /
/// -Groups / -Sub, `forward_auth`'s `response_headers`, and for `forward_auth` with
/// `response_headers: ["*"]` or `protocol: grpc` (the auth server decides the names) the
/// usual names of oauth2-proxy, Authelia and Authentik (`KNOWN_IDENTITY`).
/// Only the credentials the client sends for the authentication itself (`Authorization`,
/// `Proxy-Authorization`, `Cookie`) and `Host` are kept. The names are removed once, before
/// any middleware, so a value a middleware sets (oidc's) still reaches a later forward_auth.
fn identity_headers<'a>(middlewares: impl Iterator<Item = &'a Middleware>) -> Vec<HeaderName> {
	identity_headers_of(middlewares)
}

fn identity_headers_of<'a>(middlewares: impl Iterator<Item = &'a Middleware>) -> Vec<HeaderName> {
	let mut out: Vec<HeaderName> = vec![];
	let mut add = |h: HeaderName| {
		if !out.contains(&h) {
			out.push(h);
		}
	};
	for m in middlewares {
		match m {
			Middleware::BasicAuth(b) => b.user_header.iter().cloned().for_each(&mut add),
			Middleware::Oidc(_) => oidc::IDENTITY_HEADERS.into_iter().map(HeaderName::from_static).for_each(&mut add),
			Middleware::ForwardAuth(fa) => {
				if fa.grpc || fa.all_response_headers {
					KNOWN_IDENTITY.into_iter().map(HeaderName::from_static).for_each(&mut add);
				}
				fa.response_headers.iter().cloned().for_each(&mut add);
			}
			_ => {}
		}
	}
	out.retain(|h| !matches!(h.as_str(), "authorization" | "proxy-authorization" | "cookie" | "host"));
	// what says where the request came from is never a client's identity to remove (#397 M1)
	out.retain(|h| !super::is_forwarding_header(h.as_str()));
	out
}

/// Removes the identity headers of the rule from a client's request: the names themselves,
/// and names that become one of them with `_` read as `-` (CGI / WSGI backends turn both
/// into `HTTP_X_FORWARDED_USER`).
fn strip_identity(headers: &mut HeaderMap, identity: &[HeaderName]) {
	if identity.is_empty() {
		return;
	}
	for h in identity {
		headers.remove(h);
	}
	if !headers.keys().any(|k| k.as_str().contains('_')) {
		return;
	}
	let alike: Vec<HeaderName> = headers
		.keys()
		.filter(|k| k.as_str().contains('_'))
		.filter(|k| {
			let dashed = k.as_str().replace('_', "-");
			identity.iter().any(|h| h.as_str() == dashed)
		})
		.cloned()
		.collect();
	for h in alike {
		headers.remove(h);
	}
}

/// Counts bytes of one client connection into the rule's statistics.
pub struct Metered<S> {
	inner: S,
	rt: Arc<Runtime>,
	/// This connection's bytes from and to the client.
	rx: Arc<AtomicU64>,
	tx: Arc<AtomicU64>,
	/// The rule's `bandwidth` (#166): reads from the client wait for `up`,
	/// writes to it for `down`.
	up: Gate,
	down: Gate,
}

impl<S> Metered<S> {
	pub fn new(inner: S, rt: Arc<Runtime>, client: std::net::IpAddr, rx: Arc<AtomicU64>, tx: Arc<AtomicU64>) -> Self {
		Metered { inner, rt, rx, tx, up: Gate::new(client, Dir::Up), down: Gate::new(client, Dir::Down) }
	}
}

impl<S: AsyncRead + Unpin> AsyncRead for Metered<S> {
	fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
		let this = self.get_mut();
		let (poll, n) = match ready!(this.up.poll_allow(&this.rt.bandwidth, cx)) {
			None => {
				let before = buf.filled().len();
				let poll = Pin::new(&mut this.inner).poll_read(cx, buf);
				(poll, buf.filled().len() - before)
			}
			Some(allow) => {
				let mut part = buf.take(allow.min(buf.remaining()));
				let poll = Pin::new(&mut this.inner).poll_read(cx, &mut part);
				let n = part.filled().len();
				// SAFETY: `part` is the unfilled part of `buf`, and its first `n` bytes were filled
				unsafe { buf.assume_init(n) };
				buf.advance(n);
				this.up.spend(&this.rt.bandwidth, n);
				(poll, n)
			}
		};
		if n > 0 {
			this.rx.fetch_add(n as u64, Ordering::Relaxed);
			this.rt.stats.add_rx(n as u64);
		}
		poll
	}
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Metered<S> {
	fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
		let this = self.get_mut();
		let buf = match ready!(this.down.poll_allow(&this.rt.bandwidth, cx)) {
			None => buf,
			Some(allow) => &buf[..allow.min(buf.len())],
		};
		let poll = Pin::new(&mut this.inner).poll_write(cx, buf);
		if let Poll::Ready(Ok(n)) = poll {
			this.down.spend(&this.rt.bandwidth, n);
			this.tx.fetch_add(n as u64, Ordering::Relaxed);
			this.rt.stats.add_tx(n as u64);
		}
		poll
	}

	fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
		Pin::new(&mut self.get_mut().inner).poll_flush(cx)
	}

	fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
		Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
	}
}

/// One client connection.
pub(super) struct Conn {
	rt: Arc<Runtime>,
	client: SocketAddr,
	local: SocketAddr,
	https: bool,
	/// The terminated TLS session (for the access log).
	tls: Option<TlsInfo>,
	/// Over QUIC (HTTP/3); others get `Alt-Svc` when the rule answers HTTP/3.
	h3: bool,
	/// The front end that sent the connection's PROXY header (`proxy_protocol`, #296);
	/// `client` is then the address it named. For the access log.
	proxy_peer: Option<SocketAddr>,
	/// Upgraded connections (WebSocket) relayed for this one; `serve` waits for them (#356).
	tunnels: tokio_util::task::TaskTracker,
}

const X_FORWARDED_CLIENT_CERT: &str = "x-forwarded-client-cert";
const X_CLIENT_VERIFY: &str = "x-client-verify";

/// `X-Forwarded-Client-Cert` (Envoy's form): `Hash=<SHA-256 hex>;Subject="<RFC 4514>"`.
/// The subject of a certificate that did not verify is left out (anyone can write any).
fn xfcc(t: &TlsInfo) -> Option<HeaderValue> {
	let hash = t.client_sha256.as_ref()?;
	match t.client_subject.as_deref().filter(|_| t.client_verified) {
		Some(subject) => {
			let subject = subject.replace('\\', "\\\\").replace('"', "\\\"");
			crate::l7::header_value(&format!("Hash={hash};Subject=\"{subject}\"")).ok()
		}
		None => crate::l7::header_value(&format!("Hash={hash}")).ok(),
	}
}

impl Conn {
	/// The headers rproxy sets on a request to a backend, shared by the request itself and
	/// `mirror` copies (#238): X-Forwarded-*, X-Real-IP and the client certificate's.
	/// X-Forwarded-* from the client are believed only from trusted proxies
	/// (global.trusted_proxies): then the chain is extended and their Proto / Host / Port are kept.
	/// `trusted`: whether the peer is a trusted proxy, by the request's snapshot of `global` (#342).
	fn forwarding_headers(&self, headers: &mut HeaderMap, client_ip: IpAddr, original_host: Option<&HeaderValue>, host: &str, trusted: bool) {
		let peer = canonical(self.client.ip());
		let set = |headers: &mut HeaderMap, name: &'static str, value: &str| {
			let name = HeaderName::from_static(name);
			if trusted && headers.contains_key(&name) {
				return;
			}
			if let Ok(v) = crate::l7::header_value(value) {
				headers.insert(name, v);
			}
		};
		let chain: Vec<String> = if trusted {
			headers.get_all("x-forwarded-for").iter().filter_map(|v| v.to_str().ok()).map(str::to_string).collect()
		} else {
			vec![]
		};
		let forwarded_for = chain.iter().map(String::as_str).chain([peer.to_string().as_str()]).collect::<Vec<_>>().join(", ");
		if let Ok(v) = crate::l7::header_value(&forwarded_for) {
			headers.insert(HeaderName::from_static("x-forwarded-for"), v);
		}
		if let Ok(v) = crate::l7::header_value(&client_ip.to_string()) {
			headers.insert(HeaderName::from_static("x-real-ip"), v);
		}
		set(headers, "x-forwarded-proto", if self.https { "https" } else { "http" });
		set(headers, "x-forwarded-port", &self.local.port().to_string());
		if let Some(h) = original_host.and_then(|h| h.to_str().ok()) {
			set(headers, "x-forwarded-host", h);
		} else if !host.is_empty() {
			set(headers, "x-forwarded-host", host);
		}
		self.client_cert_headers(headers);
	}

	/// `X-Client-Verify` / `X-Forwarded-Client-Cert` as rproxy saw the client (#238);
	/// none at all (whatever the client sent is dropped) on rules without `client_auth`.
	fn client_cert_headers(&self, headers: &mut HeaderMap) {
		headers.remove(X_FORWARDED_CLIENT_CERT);
		headers.remove(X_CLIENT_VERIFY);
		if !self.client_auth() {
			return;
		}
		if let Some(t) = &self.tls {
			headers.insert(HeaderName::from_static(X_CLIENT_VERIFY), HeaderValue::from_static(t.client_verify()));
			if let Some(v) = xfcc(t) {
				headers.insert(HeaderName::from_static(X_FORWARDED_CLIENT_CERT), v);
			}
		}
	}

	/// `tls.misdirected`: the request's Host is in another group of names than the TLS
	/// server name of this connection. Plain HTTP and connections without SNI are not checked.
	fn misdirected(&self, host: &str) -> bool {
		let Some(server_name) = self.tls.as_ref().and_then(|t| t.server_name.as_deref()) else {
			return false;
		};
		let tls = self.rt.tls();
		tls.spec.misdirected.as_ref().is_some_and(|m| m.misdirected(server_name, host))
	}

	/// The rule asks clients for certificates (`tls.client_auth`, any mode).
	fn client_auth(&self) -> bool {
		self.tls.is_some() && self.rt.tls().spec.client_auth.mode != crate::tls::config::ClientAuthMode::None
	}

	pub(super) fn new(rt: Arc<Runtime>, client: SocketAddr, local: SocketAddr, tls: Option<TlsInfo>, h3: bool) -> Self {
		Conn {
			rt,
			client,
			local,
			https: tls.is_some(),
			tls,
			h3,
			proxy_peer: crate::net::proxy_in::current_peer(),
			tunnels: tokio_util::task::TaskTracker::new(),
		}
	}
}

/// Serves HTTP/1.1 and HTTP/2 (by preface) on an accepted, possibly decrypted, connection.
/// `tls` is the terminated session; None for plain HTTP. `rx` counts the bytes read from
/// the client (`first_byte`). Returns why the connection ended (`conn.close`'s `reason`):
/// `closed`, or a time limit of `global.http.timeouts` (#320).
pub async fn serve<S>(
	stream: S,
	client: SocketAddr,
	local: SocketAddr,
	rt: Arc<Runtime>,
	tls: Option<TlsInfo>,
	rx: Arc<AtomicU64>,
) -> io::Result<&'static str>
where
	S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
	let limits = rt.global.timeouts();
	let conn = Arc::new(Conn::new(rt, client, local, tls, false));
	let stop = conn.rt.stop.clone();
	// upgraded connections (WebSocket) of this connection: it ends with them (#356), so the
	// rule's `limits` keep counting it and `conn.close` comes when the last one ends
	let tunnels = conn.tunnels.clone();
	let stall = super::timeouts::Stall::new();
	let stream = super::timeouts::Stalling::new(stream, stall.clone());
	let activity = super::timeouts::Activity::new();
	let requests = activity.clone();
	let service = hyper::service::service_fn(move |req: Request<Incoming>| {
		let conn = conn.clone();
		// in progress until the response body ends: a connection is idle only without one
		let busy = requests.begin();
		async move {
			let http1 = req.version() < hyper::Version::HTTP_2;
			// request_body_idle: not for gRPC (streams that stay quiet), and only until the
			// response head goes out (from then on the exchange may be bidirectional)
			let watched = limits.request_body_idle.is_some() && !req.body().is_end_stream() && !super::timeouts::is_grpc(req.headers());
			let responded = watched.then(super::timeouts::Responded::default);
			let req = req.map(|b| super::timeouts::IdleBody::new(b, limits.request_body_idle, responded.clone()).boxed());
			let mut resp = conn.handle(req).await;
			if let Some(r) = &responded {
				r.set();
			}
			// stopping (a graceful shutdown's drain, DELETE with drain, a live
			// upgrade): tell HTTP/1.1 clients this connection ends with this
			// response (HTTP/2 gets GOAWAY from graceful_shutdown)
			if http1 && conn.rt.stop.is_cancelled() && resp.status() != StatusCode::SWITCHING_PROTOCOLS {
				resp.headers_mut().insert(header::CONNECTION, HeaderValue::from_static("close"));
			}
			Ok::<_, Infallible>(resp.map(|b| super::timeouts::Tracked::new(b, busy)))
		}
	});
	let mut builder = hyper_util::server::conn::auto::Builder::new(TokioExecutor::new());
	// HTTP/1.1: each request's headers, also the wait for the next one on a kept connection
	builder.http1().timer(TokioTimer::new()).header_read_timeout(limits.request_headers);
	builder
		.http2()
		.timer(TokioTimer::new())
		.max_header_list_size(MAX_HEADER_SECTION)
		// what one stream may hold for a client that does not read, and how many streams one
		// connection may have, each a request to a backend (#356; hyper's 400 KB and 200;
		// `http2_max_streams`, 128 by default)
		.max_send_buf_size(H2_SEND_BUFFER)
		.max_concurrent_streams(limits.http2_max_streams)
		.keep_alive_interval(limits.http2_ping_interval)
		.keep_alive_timeout(limits.http2_ping_timeout);
	let served = builder.serve_connection_with_upgrades(TokioIo::new(stream), service);
	tokio::pin!(served);
	// the rule stops accepting (DELETE with drain, a live upgrade's drain): finish
	// the requests in flight, then close instead of keeping the connection idle;
	// a connection past a time limit (#320) is closed the same way, with a short grace
	let result = tokio::select! {
		r = served.as_mut() => served_end(r, &activity),
		_ = stop.cancelled() => {
			served.as_mut().graceful_shutdown();
			tokio::select! {
				r = served.as_mut() => served_end(r, &activity),
				() = stall.expired(limits.write_stall) => Ok("write_stall"),
			}
		}
		// the client takes nothing of what is written (#356): nothing more can be sent, not even GOAWAY
		() = stall.expired(limits.write_stall) => Ok("write_stall"),
		why = activity.expired(&rx, &limits) => {
			served.as_mut().graceful_shutdown();
			// a request that began meanwhile (within GOAWAY's last stream) is let finish
			if tokio::time::timeout(EXPIRED_GRACE, served.as_mut()).await.is_err() && activity.in_progress() {
				tokio::select! {
					_ = served.as_mut() => {}
					() = stall.expired(limits.write_stall) => {}
				}
			}
			Ok(why)
		}
	};
	tunnels.close();
	tunnels.wait().await;
	result
}

/// How hyper's end of a connection is told: hyper's own HTTP/1 header timeout
/// (`request_headers`) before any request is `request_headers_timeout`, as when rproxy's
/// clock (`Activity::expired`) fires first. Since hyper-util 0.1.22 both run from the accept
/// (hyper's also while it tells HTTP/1 from HTTP/2) and end in the same tick.
fn served_end(r: Result<(), Box<dyn std::error::Error + Send + Sync>>, activity: &super::timeouts::Activity) -> io::Result<&'static str> {
	match r {
		Ok(()) => Ok("closed"),
		Err(e) if activity.none_yet() && e.downcast_ref::<hyper::Error>().is_some_and(hyper::Error::is_timeout) => Ok("request_headers_timeout"),
		Err(e) => Err(io::Error::other(e)),
	}
}

/// What `drain` reads of a body at most, and for how long.
const DRAIN_MAX: usize = 64 * 1024;
const DRAIN_TIME: std::time::Duration = std::time::Duration::from_secs(1);

/// Reads a body to its end, keeping nothing, so its connection can be used again; a body
/// past `DRAIN_MAX` or `DRAIN_TIME` is dropped instead (its connection is not used again).
async fn drain(mut body: Body) {
	let until = tokio::time::Instant::now() + DRAIN_TIME;
	let mut read = 0;
	while let Ok(Some(Ok(frame))) = tokio::time::timeout_at(until, body.frame()).await {
		read += frame.data_ref().map_or(0, Bytes::len);
		if read > DRAIN_MAX {
			return;
		}
	}
}

/// HTTP/2: bytes a stream may have waiting to be sent (#356).
const H2_SEND_BUFFER: usize = 128 * 1024;

/// How long a connection past a time limit may take to close after GOAWAY when no
/// request is in progress (requests in progress are always let finish).
const EXPIRED_GRACE: std::time::Duration = std::time::Duration::from_secs(1);

fn full(status: StatusCode, text: &str) -> Response<Body> {
	let mut resp = Response::new(Full::new(Bytes::from(format!("{text}\n"))).map_err(|never| match never {}).boxed());
	*resp.status_mut() = status;
	resp.headers_mut().insert(header::CONTENT_TYPE, HeaderValue::from_static("text/plain; charset=utf-8"));
	resp
}

fn error_response(status: StatusCode) -> Response<Body> {
	full(status, &status.to_string())
}

/// Marks a 503 for no room in the process's descriptor budget (#373): not the servers' doing,
/// so a `circuit_breaker` does not count it.
#[derive(Clone, Copy, Debug)]
struct BudgetRefused;

fn budget_response() -> Response<Body> {
	let mut resp = error_response(StatusCode::SERVICE_UNAVAILABLE);
	resp.extensions_mut().insert(BudgetRefused);
	resp
}

/// An answer of the `oidc` middleware (sign-in redirect, callback, logout, errors).
fn oidc_response(outcome: oidc::Outcome) -> Response<Body> {
	match outcome {
		oidc::Outcome::Respond { status, headers, body } => {
			let mut resp = full(status, body.trim_end());
			if body.is_empty() {
				*resp.body_mut() = empty_body();
				resp.headers_mut().remove(header::CONTENT_TYPE);
			}
			for (k, v) in headers {
				// the logout page's own Content-Type replaces text/plain
				if k == header::CONTENT_TYPE {
					resp.headers_mut().insert(k, v);
				} else {
					resp.headers_mut().append(k, v);
				}
			}
			resp
		}
		// a signed-in request goes on; only reached for callback / logout paths, which always answer
		oidc::Outcome::Pass { .. } => error_response(StatusCode::NOT_FOUND),
	}
}

/// The authority a request is for: that of the request target when it has one
/// (HTTP/2 and HTTP/3 :authority, an HTTP/1.1 absolute-form target, which
/// RFC 9112 §3.2.2 says replaces the Host field), else the Host field.
fn request_authority(uri: &Uri, headers: &HeaderMap) -> Option<HeaderValue> {
	match uri.authority() {
		Some(a) => crate::l7::header_value(a.as_str()).ok(),
		None => headers.get(header::HOST).cloned(),
	}
}

/// Host of the request without the port (see `request_authority`), in lower case and
/// without a trailing dot (#320: `Host: EXAMPLE.com.` is `example.com` for routes).
fn request_host<B>(req: &Request<B>) -> Option<String> {
	let raw = request_authority(req.uri(), req.headers())?;
	let mut host = strip_port(raw.to_str().ok()?).to_ascii_lowercase();
	host.truncate(super::normalize::host(&host).len());
	Some(host)
}

/// Normalises the path of the request target in place (#320, `normalize::path`); the
/// query stays as sent. Nothing is copied when the path is already normal; otherwise the
/// path as sent comes back (for the access log's `raw_path`).
fn normalize_target(uri: &mut Uri) -> Result<Option<String>, super::normalize::InvalidPath> {
	let normal = match super::normalize::path(uri.path())? {
		std::borrow::Cow::Borrowed(_) => return Ok(None),
		std::borrow::Cow::Owned(p) => p,
	};
	let raw = uri.path().to_string();
	let pq = match uri.query() {
		Some(q) => format!("{normal}?{q}"),
		None => normal,
	};
	let mut parts = std::mem::take(uri).into_parts();
	parts.path_and_query = Some(PathAndQuery::try_from(pq).map_err(|_| super::normalize::InvalidPath)?);
	*uri = Uri::from_parts(parts).map_err(|_| super::normalize::InvalidPath)?;
	Ok(Some(raw))
}

fn strip_port(host: &str) -> &str {
	if let Some(rest) = host.strip_prefix('[') {
		return rest.split(']').next().unwrap_or(rest);
	}
	match host.rsplit_once(':') {
		Some((h, port)) if port.chars().all(|c| c.is_ascii_digit()) => h,
		_ => host,
	}
}

const HOP_BY_HOP: [HeaderName; 9] = [
	header::CONNECTION,
	// h2c's settings (RFC 9113 §3.2.1 had it listed in Connection), never passed on (#333)
	HeaderName::from_static("http2-settings"),
	HeaderName::from_static("keep-alive"),
	HeaderName::from_static("proxy-connection"),
	header::PROXY_AUTHENTICATE,
	header::PROXY_AUTHORIZATION,
	header::TE,
	header::TRAILER,
	header::TRANSFER_ENCODING,
];

/// Removes hop-by-hop headers (and those listed in Connection). `Upgrade` goes too;
/// the caller puts it back for an upgrade it passes through.
fn strip_hop_by_hop(headers: &mut HeaderMap) {
	let listed: Vec<HeaderName> = headers
		.get_all(header::CONNECTION)
		.iter()
		.filter_map(|v| v.to_str().ok())
		.flat_map(|v| v.split(','))
		.filter_map(|n| HeaderName::from_bytes(n.trim().as_bytes()).ok())
		.collect();
	for name in listed.iter().chain(HOP_BY_HOP.iter()) {
		headers.remove(name);
	}
	headers.remove(header::UPGRADE);
}

/// Removes the headers a client lists in `Connection` (RFC 9110 §7.6.1), at the start of a
/// request, so that later only rproxy's own and the middlewares' headers are left (#333):
/// `strip_hop_by_hop` at the backend reads `Connection` again, and would otherwise remove a
/// header a middleware set under a name the client listed (an identity, `headers`).
/// Kept for now, and still listed: `upgrade` (an upgrade is decided when forwarding), the
/// names `strip_hop_by_hop` removes anyway (`TE` says whether trailers are wanted) and `Host`.
fn drop_connection_listed(headers: &mut HeaderMap) {
	if !headers.contains_key(header::CONNECTION) {
		return;
	}
	let mut kept: Vec<String> = vec![];
	let mut listed: Vec<HeaderName> = vec![];
	for token in headers.get_all(header::CONNECTION).iter().filter_map(|v| v.to_str().ok()).flat_map(|v| v.split(',')).map(str::trim) {
		let Ok(name) = HeaderName::from_bytes(token.as_bytes()) else { continue };
		if name == header::UPGRADE || name == header::HOST || HOP_BY_HOP.contains(&name) {
			kept.push(token.to_string());
		} else {
			listed.push(name);
		}
	}
	for name in &listed {
		headers.remove(name);
	}
	match crate::l7::header_value(&kept.join(", ")) {
		Ok(v) if !kept.is_empty() => {
			headers.insert(header::CONNECTION, v);
		}
		_ => {
			headers.remove(header::CONNECTION);
		}
	}
}

/// Joins several `cookie` fields into one, separated by "; ".
/// HTTP/2 (RFC 9113 §8.2.3) and HTTP/3 (RFC 9114 §4.2.1) let clients (Chrome does)
/// send each cookie as its own field, and require joining them this way before
/// passing the request to HTTP/1.1, where a server reads only one Cookie line.
fn join_cookie_fields(headers: &mut HeaderMap) {
	if headers.get_all(header::COOKIE).iter().nth(1).is_none() {
		return;
	}
	let parts: Vec<&[u8]> = headers.get_all(header::COOKIE).iter().map(HeaderValue::as_bytes).collect();
	let joined = parts.join(&b"; "[..]);
	if let Ok(v) = HeaderValue::from_bytes(&joined) {
		// insert replaces every field of that name
		headers.insert(header::COOKIE, v);
	}
}

/// The protocol a client asks to switch to (`Connection: upgrade` + `Upgrade`), without
/// HTTP/2 (`h2c`, and `h2`, which RFC 9113 §3.1 does not allow in Upgrade): rproxy speaks
/// HTTP/2 to clients itself (prior knowledge, ALPN) and would only blindly relay a
/// connection it can no longer see the requests of (#333). A request asking for nothing
/// else goes on as plain HTTP/1.1, as RFC 9110 §7.8 lets a server ignore Upgrade.
fn upgrade_of(headers: &HeaderMap) -> Option<HeaderValue> {
	let wants = headers
		.get_all(header::CONNECTION)
		.iter()
		.filter_map(|v| v.to_str().ok())
		.flat_map(|v| v.split(','))
		.any(|t| t.trim().eq_ignore_ascii_case("upgrade"));
	if !wants {
		return None;
	}
	let value = headers.get(header::UPGRADE)?.to_str().ok()?;
	let http2 = |p: &str| {
		let name = p.split('/').next().unwrap_or("").trim();
		name.eq_ignore_ascii_case("h2c") || name.eq_ignore_ascii_case("h2")
	};
	let kept: Vec<&str> = value.split(',').map(str::trim).filter(|p| !p.is_empty() && !http2(p)).collect();
	if kept.is_empty() {
		return None;
	}
	if kept.len() == value.split(',').filter(|p| !p.trim().is_empty()).count() {
		return headers.get(header::UPGRADE).cloned();
	}
	crate::l7::header_value(&kept.join(", ")).ok()
}

enum Failure {
	/// Could not connect (502) or timed out (504).
	Status(StatusCode, String),
	/// No room in the process's descriptor budget for a connection to the server (#373):
	/// counted and logged already (`limits::refused`, `reason: fd_budget`); a 503, not tried again.
	Budget,
}

/// Whether the client's `TE` asks for trailers (passed on to HTTP/2 backends, #233).
fn te_trailers(headers: &HeaderMap) -> bool {
	headers
		.get_all(header::TE)
		.iter()
		.filter_map(|v| v.to_str().ok())
		.flat_map(|v| v.split(','))
		.any(|t| t.split(';').next().is_some_and(|t| t.trim().eq_ignore_ascii_case("trailers")))
}

/// What `forward_auth` decided.
enum AuthOutcome {
	/// Go on; headers for the client's response (ext_authz's `response_headers_to_add`).
	Allow(Vec<ext_authz::HeaderOption>),
	/// The answer for the client: the auth server's refusal, or an error.
	Deny(Response<Body>),
}

/// What the response side of the chain needs to know about the request.
struct Sent {
	accept_encoding: String,
	head: bool,
	host: HeaderValue,
	/// Admissions through circuit breakers, by position in the chain.
	tickets: Vec<(usize, Ticket)>,
	/// Requests that went past a `cache` (#340), by position in the chain.
	caches: Vec<(usize, Box<cache::Pending>)>,
	/// What the route's `cache` did (its name), for the statistics and the access log.
	cached: Option<(String, cache::Outcome)>,
}

/// What the request side of a middleware works on (`Conn::request_side`): the same for
/// `http.pre_routing` (#386) and the route's chain.
struct Step<'a> {
	router: &'a Router,
	snapshot: &'a crate::l7::access::Snapshot,
	ctx: &'a Ctx,
	client_ip: IpAddr,
	host: &'a str,
	authority: &'a str,
	/// Empty before routing.
	route_name: &'a str,
	log: bool,
	parts: &'a mut hyper::http::request::Parts,
	body: &'a mut Body,
	replay: &'a mut Option<Bytes>,
	retry: &'a mut Option<RetryPolicy>,
	mirrors: &'a mut Vec<mirror::Copy>,
	set_cookies: &'a mut Vec<(usize, HeaderValue)>,
	response_headers: &'a mut Vec<(usize, ext_authz::HeaderOption)>,
	entry: &'a mut AccessEntry,
	sent: &'a mut Sent,
}

/// `Host` and `:authority` as the client sent them (#386): what `http.pre_routing` does to them
/// is undone, so neither routing nor the backend sees it (the Gateway API's listener filters
/// must not change the Host; the listener is not chosen again).
struct KeptHost {
	host: Vec<HeaderValue>,
	authority: Option<hyper::http::uri::Authority>,
}

impl KeptHost {
	fn of(parts: &hyper::http::request::Parts) -> KeptHost {
		KeptHost { host: parts.headers.get_all(header::HOST).iter().cloned().collect(), authority: parts.uri.authority().cloned() }
	}

	fn restore(self, parts: &mut hyper::http::request::Parts) {
		if !parts.headers.get_all(header::HOST).iter().eq(self.host.iter()) {
			debug!(event = "http.pre_routing", "a pre-routing middleware changed Host; the client's is kept");
			parts.headers.remove(header::HOST);
			for v in self.host {
				parts.headers.append(header::HOST, v);
			}
		}
		if parts.uri.authority() != self.authority.as_ref() {
			let mut uri = parts.uri.clone().into_parts();
			uri.authority = self.authority;
			if uri.authority.is_none() {
				uri.scheme = None;
			}
			if let Ok(u) = Uri::from_parts(uri) {
				parts.uri = u;
			}
		}
	}
}

impl Conn {
	pub(super) async fn handle(&self, mut req: Request<Body>) -> Response<Body> {
		// HTTP/2 and HTTP/3 may split the cookie header into several fields; join them
		// before anything reads cookies or the request goes to an HTTP/1.1 backend
		join_cookie_fields(req.headers_mut());
		// client certificate headers are rproxy's alone (#238): whatever a client sends is
		// dropped on every rule, before middlewares (forward_auth) or copies (mirror) see it
		req.headers_mut().remove(X_FORWARDED_CLIENT_CERT);
		req.headers_mut().remove(X_CLIENT_VERIFY);
		// RFC 7239's Forwarded says the same as X-Forwarded-* (#333): believed only from trusted
		// proxies. A client's goes now, before middlewares, so one the rule sets (`headers`, a
		// server's ext_authz) still reaches the backend; forward_auth with trust_forward_header
		// gets the client's value back (`ClientForwarded`). rproxy writes no Forwarded of its own.
		// the global settings in force (#342), the same for the whole request
		let snapshot = self.rt.global.snapshot();
		if req.headers().contains_key(header::FORWARDED) && !snapshot.trusts(canonical(self.client.ip())) {
			let values: Vec<HeaderValue> = req.headers().get_all(header::FORWARDED).iter().cloned().collect();
			req.headers_mut().remove(header::FORWARDED);
			req.extensions_mut().insert(ClientForwarded(values));
		}
		let Some(router) = self.rt.http_router() else {
			return error_response(StatusCode::SERVICE_UNAVAILABLE);
		};
		// identities are set by the rule's authentication middlewares alone (#320): a client's
		// own goes before routing, so a route without authentication cannot receive one either
		strip_identity(req.headers_mut(), &router.identity_headers);
		// names the client lists in Connection go now, before middlewares (#333): removed only
		// at the backend, `Connection: X-Forwarded-User` would take away what a middleware set
		drop_connection_listed(req.headers_mut());
		// the path routes, middlewares and backends see (#320): /%61dmin, //admin and
		// /x/../admin are /admin; a broken percent-encoding (or with http.strict_path a
		// character backends read differently) is answered 400 below
		let mut raw_path = None;
		let bad_path = if router.strict_path && super::normalize::risky(req.uri().path()) {
			Some("strict_path")
		} else if router.raw_path {
			None
		} else {
			match normalize_target(req.uri_mut()) {
				Ok(raw) => {
					raw_path = raw;
					None
				}
				Err(_) => Some("bad_path"),
			}
		};
		// an ACME CA validating HTTP-01 (global.acme): before routes and middlewares, so a
		// redirect to HTTPS or an ip_allow does not get in the way
		if req.uri().path().starts_with(crate::acme::challenge::HTTP_PREFIX) {
			if let Some(answer) = crate::acme::challenge::http_answer(req.uri().path()) {
				tracing::info!(event = "acme.answer", challenge = "http-01", rule = %self.rt.key, client = %self.client, path = req.uri().path());
				return crate::acme::challenge::http_response::<Full<Bytes>>(answer).map(|b| b.map_err(|never| match never {}).boxed());
			}
		}
		let started = Instant::now();
		let host = request_host(&req).unwrap_or_default();
		// the client: the peer, or what a trusted proxy in front says (global.trusted_proxies)
		let peer = canonical(self.client.ip());
		let global = &self.rt.global;
		let client_ip = snapshot.client_ip(peer, req.headers().get_all("x-forwarded-for").iter().filter_map(|v| v.to_str().ok()));
		// tls.misdirected: a coalesced HTTP/2 connection (or any) carrying a request for a name of
		// another group than its TLS server name gets 421, before routing (RFC 9110 §15.5.20)
		let misdirected = self.misdirected(&host);
		let header_text = |name: header::HeaderName| req.headers().get(name).and_then(|v| v.to_str().ok()).unwrap_or("").to_string();
		// the access log line is put together only when it is written (the statistics need just the
		// route, filled in once it is known)
		let log = snapshot.logging();
		let mut entry = if log {
			AccessEntry {
				rule: self.rt.key.to_string(),
				client: client_ip.to_string(),
				method: req.method().to_string(),
				host: host.clone(),
				path: req.uri().path().to_string(),
				query: super::access::redact_query(req.uri().query().unwrap_or("")),
				protocol: format!("{:?}", req.version()),
				bytes_in: header_text(header::CONTENT_LENGTH).parse().unwrap_or(0),
				user_agent: header_text(header::USER_AGENT),
				sni: self.tls.as_ref().and_then(|t| t.server_name.clone()).unwrap_or_default(),
				tls_version: self.tls.as_ref().and_then(|t| t.version.clone()).unwrap_or_default(),
				client_cn: self.tls.as_ref().filter(|_| self.client_auth()).and_then(|t| t.client_cn.clone()).unwrap_or_default(),
				client_verify: self.tls.as_ref().filter(|_| self.client_auth()).map(|t| t.client_verify().to_string()).unwrap_or_default(),
				proxy_peer: self.proxy_peer.map(|p| p.to_string()).unwrap_or_default(),
				raw_path: raw_path.unwrap_or_default(),
				..Default::default()
			}
		} else {
			AccessEntry::default()
		};
		if log {
			if let Some(geo) = global.geo_for_log(client_ip) {
				entry.country = geo.country_str().unwrap_or("").to_string();
				entry.asn = geo.asn;
			}
		}
		let ctx = Ctx {
			client: client_ip,
			https: self.https,
			host: host.clone(),
			origin: req.headers().get(header::ORIGIN).cloned(),
			credentials: req.headers().contains_key(header::COOKIE) || req.headers().contains_key(header::AUTHORIZATION),
			holds: Default::default(),
		};
		let mut sent = Sent {
			accept_encoding: header_text(header::ACCEPT_ENCODING),
			head: req.method() == hyper::Method::HEAD,
			host: request_authority(req.uri(), req.headers())
				.unwrap_or_else(|| crate::l7::header_value(&host).unwrap_or(HeaderValue::from_static("localhost"))),
			tickets: vec![],
			caches: vec![],
			cached: None,
		};
		// request side in the chain's order, until one answers
		let (mut parts, mut body) = req.into_parts();
		// how many of the route's and of http.pre_routing's middlewares ran: u32 each, so the two
		// take the room of the one usize before #386 (they are kept across the backend's await)
		let mut ran: u32 = 0;
		let mut answer = None;
		let mut replay: Option<Bytes> = None;
		let mut retry: Option<RetryPolicy> = None;
		// copies for `mirror` (#232), as the request was at each
		let mut mirrors: Vec<mirror::Copy> = vec![];
		// cookies of the authentication middlewares for the response
		// (#340) by position in the chain: put on the response at that middleware's response side,
		// after a `cache` behind it has kept the backend's answer (they belong to this request)
		let mut set_cookies: Vec<(usize, HeaderValue)> = vec![];
		// headers an ext_authz server adds to the response (`forward_auth`, protocol grpc)
		let mut response_headers: Vec<(usize, ext_authz::HeaderOption)> = vec![];
		let authority = request_authority(&parts.uri, &parts.headers)
			.and_then(|h| h.to_str().ok().map(str::to_string))
			.unwrap_or_else(|| host.clone());
		// which middleware answered (kind, name), for `refused_by` in the access log
		let mut answered_by: Option<(&'static str, &str)> = None;
		if misdirected {
			answer = Some(error_response(StatusCode::MISDIRECTED_REQUEST));
			answered_by = Some(("misdirected", ""));
		} else if let Some(why) = bad_path {
			answer = Some(error_response(StatusCode::BAD_REQUEST));
			answered_by = Some((why, ""));
		}
		// http.pre_routing (#386): every request, before the routes are matched (and before
		// `default`); positions 0.. of the chain, the route's middlewares follow
		let pre = router.pre_routing.as_slice();
		let mut ran_pre: u32 = 0;
		// a route's timeouts.request counts from before them (#227: from receiving the request)
		let received = (!pre.is_empty()).then(tokio::time::Instant::now);
		if !pre.is_empty() && answer.is_none() {
			let kept = KeptHost::of(&parts);
			let path_before = parts.uri.path_and_query().cloned();
			let mut step = Step {
				router: &router,
				snapshot: &snapshot,
				ctx: &ctx,
				client_ip,
				host: &host,
				authority: &authority,
				route_name: "",
				log,
				parts: &mut parts,
				body: &mut body,
				replay: &mut replay,
				retry: &mut retry,
				mirrors: &mut mirrors,
				set_cookies: &mut set_cookies,
				response_headers: &mut response_headers,
				entry: &mut entry,
				sent: &mut sent,
			};
			for (i, m) in pre.iter().enumerate() {
				ran_pre += 1;
				// the plain kinds directly, without the async step (#386: the hot path stays as before)
				let resp = if m.plain() { m.on_request(step.parts, step.ctx) } else { self.request_side(m, i, &mut step).await };
				if let Some(resp) = resp {
					answer = Some(resp);
					answered_by = Some((m.kind(), router.pre_names.get(i).map_or("", String::as_str)));
					break;
				}
			}
			// Host and :authority stay as the client sent them, for routing and the backend
			kept.restore(&mut parts);
			// a path they rewrote is checked and normalised again before routing (#320): a
			// strip_prefix must not make /../admin slip past a route's authentication
			if answer.is_none() && path_before.as_ref().map_or("/", |p| p.path()) != parts.uri.path() {
				let bad = if router.strict_path && super::normalize::risky(parts.uri.path()) {
					Some("strict_path")
				} else if router.raw_path {
					None
				} else {
					normalize_target(&mut parts.uri).err().map(|_| "bad_path")
				};
				if let Some(why) = bad {
					answer = Some(error_response(StatusCode::BAD_REQUEST));
					answered_by = Some((why, ""));
				}
			}
		}
		// routes see the request as the pre-routing middlewares left it, matched once
		let headers: Vec<(String, String)> = if router.match_headers {
			parts.headers.iter().map(|(k, v)| (k.as_str().to_string(), String::from_utf8_lossy(v.as_bytes()).into_owned())).collect()
		} else {
			vec![]
		};
		let info = RequestInfo {
			host: &host,
			path: parts.uri.path(),
			query: parts.uri.query().unwrap_or(""),
			method: parts.method.as_str(),
			headers: &headers,
			client: client_ip,
		};
		// an answer already (421, 400, a pre-routing middleware's) goes out as it is
		let matched = if answer.is_none() { router.route(&info) } else { None };
		// an overlay's identity headers (#397): only where no file route took the request
		if !router.overlay_identity.is_empty() && !matched.is_some_and(|r| !r.overlay) {
			strip_identity(&mut parts.headers, &router.overlay_identity);
		}
		let (route_name, service, chain, names, request_timeout, backend_timeout) = match matched {
			Some(r) => (r.name.as_str(), r.service.clone(), r.middlewares.as_slice(), r.names.as_slice(), r.request_timeout, r.backend_timeout),
			None if answer.is_some() => ("", None, &[][..], &[][..], None, None),
			None => ("", router.default_service.clone(), &[][..], &[][..], None, None),
		};
		// timeouts.request (#227) counts from here (or from before http.pre_routing)
		let deadline = request_timeout.map(|d| received.unwrap_or_else(tokio::time::Instant::now) + d);
		entry.route = if route_name.is_empty() { NO_ROUTE.to_string() } else { route_name.to_string() };
		// the time ran out in http.pre_routing (#386): nothing more goes on, not even to the backend
		if let (Some(_), Some(at)) = (received, deadline) {
			if answer.is_none() && at <= tokio::time::Instant::now() {
				warn!(event = "http.error", rule = %self.rt.key, route = route_name, status = 504,
					error = "request timed out in the middlewares");
				answer = Some(error_response(StatusCode::GATEWAY_TIMEOUT));
				answered_by = Some(("request_timeout", ""));
				// not the backend's doing: a pre-routing circuit_breaker does not count it
				sent.tickets.clear();
			}
		}
		// timeouts.request (#227) covers the middlewares too (#356): reading a body, asking an
		// auth server or an OIDC provider, waiting for a cache's lead
		let chain_run = async {
			// sign-in callbacks and logout of `oidc`, whichever route matched
			// an overlay's (#397) never takes a path from a file route's request
			let file_route = matched.is_some_and(|r| !r.overlay);
			if let Some((o, _)) =
				router.oidc.iter().find(|(o, overlay)| answer.is_none() && !(*overlay && file_route) && o.owns(parts.uri.path()))
			{
				answer = Some(oidc_response(o.handle(&parts, self.https, &authority).await));
				answered_by = Some(("oidc", o.name.as_str()));
			}
			if answer.is_some() || chain.is_empty() {
				return;
			}
			let mut step = Step {
				router: &router,
				snapshot: &snapshot,
				ctx: &ctx,
				client_ip,
				host: &host,
				authority: &authority,
				route_name,
				log,
				parts: &mut parts,
				body: &mut body,
				replay: &mut replay,
				retry: &mut retry,
				mirrors: &mut mirrors,
				set_cookies: &mut set_cookies,
				response_headers: &mut response_headers,
				entry: &mut entry,
				sent: &mut sent,
			};
			for (i, m) in chain.iter().enumerate() {
				ran += 1;
				// the plain kinds directly, without the async step (#386: the hot path stays as before)
				let resp = if m.plain() { m.on_request(step.parts, step.ctx) } else { self.request_side(m, router.pre_routing.len() + i, &mut step).await };
				if let Some(resp) = resp {
					answer = Some(resp);
					answered_by = Some((m.kind(), names.get(i).map_or("", String::as_str)));
					break;
				}
			}
		};
		let in_time = match deadline {
			Some(at) => tokio::time::timeout_at(at, chain_run).await.is_ok(),
			None => {
				chain_run.await;
				true
			}
		};
		if !in_time {
			warn!(event = "http.error", rule = %self.rt.key, route = route_name, status = 504, error = "request timed out in the middlewares");
			answer = Some(error_response(StatusCode::GATEWAY_TIMEOUT));
			answered_by = Some(("request_timeout", ""));
			// not the backend's doing: a `circuit_breaker` before does not count it as a failure
			// (a probe's ticket dropped unrecorded keeps the breaker open for another round)
			sent.tickets.clear();
		}
		// a middleware that refused the request (an error status; not redirects or answers like `respond` 200)
		if log {
			if let (Some(resp), Some((kind, name))) = (&answer, answered_by) {
				if (resp.status().is_client_error() || resp.status().is_server_error()) && kind != "cache" {
					entry.refused_by = kind.to_string();
					entry.middleware = name.to_string();
				}
			}
		}
		let mut req = Request::from_parts(parts, body);
		if let Some(limited) = answer.as_ref().and_then(|r| r.extensions().get::<Limited>()) {
			self.rt.http_stats.limited(route_name, &limited.0);
		}
		if let Some(blocked) = answer.as_ref().and_then(|r| r.extensions().get::<Blocked>()) {
			self.rt.http_stats.blocked(route_name, &blocked.0);
		}
		let mut holds = std::mem::take(&mut *ctx.holds.lock().unwrap());
		let mut resp = match (answer, service) {
			(Some(resp), _) => resp,
			(None, Some(service)) => {
				if log {
					entry.service = service.name.clone();
				}
				if !mirrors.is_empty() {
					// a body read by `buffering` is sent from `replay`; copies get it too
					let copies = match &replay {
						Some(bytes) => (0..mirrors.len()).map(|_| full_body(bytes.clone())).collect(),
						None => {
							let (parts, body) = req.into_parts();
							let (body, copies) = mirror::tee(body, mirrors.len());
							req = Request::from_parts(parts, body);
							copies
						}
					};
					for (copy, body) in mirrors.into_iter().zip(copies) {
						self.mirror(router.clone(), copy, body);
					}
				}
				let trusted = snapshot.trusts(canonical(self.client.ip()));
				let target =
					Target { router: &router, service: &service, route: route_name, host: &host, client_ip, trusted, log, ctx: &ctx, backend_timeout };
				let forwarded = self.forward(target, req, replay, retry, &mut entry.backend, &mut holds);
				match deadline {
					Some(at) => match tokio::time::timeout_at(at, forwarded).await {
						Ok(resp) if resp.status() == StatusCode::SWITCHING_PROTOCOLS => resp,
						Ok(resp) => resp.map(|b| deadline::until(b, at, "request timed out")),
						Err(_) => {
							warn!(event = "http.error", rule = %self.rt.key, route = route_name, service = %service.name, status = 504, error = "request timed out");
							error_response(StatusCode::GATEWAY_TIMEOUT)
						}
					},
					None => forwarded.await,
				}
			}
			(None, None) if route_name.is_empty() => error_response(router.default_status),
			// validation makes such a route end in an answering middleware
			(None, None) => error_response(StatusCode::NOT_FOUND),
		};
		// response side in reverse, also for answers of the middlewares: the route's, then
		// http.pre_routing's (#386)
		// (`pre_routing` read again: locals kept across the backend's await grow the future)
		let pre = router.pre_routing.as_slice();
		for (from, ran) in [(pre.len(), &chain[..ran as usize]), (0, &pre[..ran_pre as usize])] {
			for (i, m) in ran.iter().enumerate().rev() {
				let i = from + i;
				for (_, c) in set_cookies.iter().filter(|(at, _)| *at == i) {
					resp.headers_mut().append(header::SET_COOKIE, c.clone());
				}
				for (_, h) in response_headers.iter().filter(|(at, _)| *at == i) {
					h.apply(resp.headers_mut());
				}
				resp = self.on_response(&router, m, i, resp, &ctx, &mut sent).await;
			}
		}
		if let Some((name, outcome)) = sent.cached.take() {
			self.rt.http_stats.cache(route_name, &name, outcome);
			entry.cache = outcome.as_str();
		}
		entry.status = resp.status().as_u16();
		// tell HTTP/1.1 and HTTP/2 clients that HTTP/3 is answered on the same port
		if !self.h3 && self.https && !resp.headers().contains_key(header::ALT_SVC) {
			if let Some(port) = self.rt.h3.port() {
				if let Ok(v) = crate::l7::header_value(&format!("h3=\":{port}\"; ma=86400")) {
					resp.headers_mut().insert(header::ALT_SVC, v);
				}
			}
		}
		// logged and counted when the response body ends
		let rt = self.rt.clone();
		resp.map(|body| Logged { inner: body, bytes: 0, entry, log, rt, global: snapshot, started, _holds: holds }.boxed())
	}

	/// The request side of one middleware, at position `i` of the chain (`http.pre_routing`'s
	/// first, #386, then the route's). `Some` answers the request without going further.
	async fn request_side(&self, m: &Middleware, i: usize, st: &mut Step<'_>) -> Option<Response<Body>> {
		match m {
			Middleware::BasicAuth(b) => match b.check(&st.parts.headers).await {
				BasicVerdict::Allow(user) => {
					if st.log {
						st.entry.user = user.clone();
					}
					if !b.keep_authorization {
						st.parts.headers.remove(header::AUTHORIZATION);
					}
					if let Some(h) = &b.user_header {
						st.parts.headers.remove(h);
						if let Ok(v) = crate::l7::header_value(&user) {
							st.parts.headers.insert(h.clone(), v);
						}
					}
					None
				}
				BasicVerdict::Deny(why) => {
					if st.log {
						st.entry.auth_error = why.to_string();
					}
					let mut resp = error_response(StatusCode::UNAUTHORIZED);
					resp.headers_mut().insert(header::WWW_AUTHENTICATE, b.challenge());
					Some(resp)
				}
				BasicVerdict::Unavailable => {
					if st.log {
						st.entry.auth_error = "unavailable".into();
					}
					Some(error_response(StatusCode::SERVICE_UNAVAILABLE))
				}
				BasicVerdict::Busy => {
					if st.log {
						st.entry.auth_error = "busy".into();
					}
					let mut resp = error_response(StatusCode::SERVICE_UNAVAILABLE);
					resp.headers_mut().insert(header::RETRY_AFTER, HeaderValue::from_static("1"));
					Some(resp)
				}
			},
			Middleware::ForwardAuth(fa) => {
				match Box::pin(self.forward_auth(st.router, fa, st.parts, st.body, st.replay, st.client_ip, st.host)).await {
					AuthOutcome::Allow(add) => {
						st.response_headers.extend(add.into_iter().map(|h| (i, h)));
						None
					}
					AuthOutcome::Deny(resp) => Some(resp),
				}
			}
			Middleware::Oidc(o) => match Box::pin(o.handle(st.parts, self.https, st.authority)).await {
				oidc::Outcome::Pass { session, set_cookie } => {
					o.pass_identity(&mut st.parts.headers, &session);
					st.set_cookies.extend(set_cookie.into_iter().map(|c| (i, c)));
					None
				}
				answer => Some(oidc_response(answer)),
			},
			Middleware::Crowdsec { name, appsec, block_on_error } => {
				Box::pin(self.crowdsec(st.snapshot, name, *appsec, *block_on_error, st.parts, st.body, st.client_ip, st.host)).await
			}
			// the client as global.trusted_proxies decided; refused like ip_allow
			Middleware::Geoip(policy) => match crate::net::geoip::check(policy, self.rt.global.geoip().as_deref(), st.client_ip) {
				Ok(_) => None,
				Err(info) => {
					if st.log && st.entry.country.is_empty() {
						st.entry.country = info.country_str().unwrap_or("").to_string();
						st.entry.asn = info.asn;
					}
					Some(error_response(StatusCode::FORBIDDEN))
				}
			},
			Middleware::Buffering { max } => {
				let taken = std::mem::replace(st.body, empty_body());
				match resilience::buffer(&st.parts.headers, taken, *max).await {
					Ok(bytes) => {
						*st.body = full_body(bytes.clone());
						*st.replay = Some(bytes);
						None
					}
					Err(true) => Some(error_response(StatusCode::PAYLOAD_TOO_LARGE)),
					Err(false) => Some(error_response(StatusCode::BAD_REQUEST)),
				}
			}
			Middleware::Retry(policy) => {
				*st.retry = Some(policy.clone());
				None
			}
			Middleware::Mirror { name, service: to, share, slots } => {
				if let Some(slot) = share.take().then(|| self.mirror_slot(slots, st.route_name, name)).flatten() {
					st.mirrors.push(mirror::Copy {
						name: name.clone(),
						service: to.clone(),
						method: st.parts.method.clone(),
						uri: st.parts.uri.clone(),
						headers: st.parts.headers.clone(),
						client_ip: st.client_ip,
						host: st.host.to_string(),
						forwarded: false,
						trusted: st.snapshot.trusts(canonical(self.client.ip())),
						slot,
					});
				}
				None
			}
			Middleware::CircuitBreaker(breaker) => match breaker.admit() {
				Some(ticket) => {
					st.sent.tickets.push((i, ticket));
					None
				}
				None => Some(error_response(StatusCode::SERVICE_UNAVAILABLE)),
			},
			Middleware::Cache(c) => {
				// the client certificate is a credential, and part of the key (#340)
				let cert = self.client_auth().then_some(self.tls.as_ref()).flatten().map(|t| {
					let xfcc = xfcc(t).and_then(|v| v.to_str().ok().map(str::to_string)).unwrap_or_default();
					(t.client_cert, format!("{} {xfcc}", t.client_verify()))
				});
				let mut ask = cache::Ask {
					host: st.host,
					route: st.route_name,
					https: self.https,
					port: self.local.port(),
					cert: cert.as_ref().map(|(given, id)| (*given, id.as_str())),
					body_empty: false,
				};
				// a GET or HEAD may still carry DATA frames over HTTP/2 and HTTP/3 (#340); looked
				// for only when the head would let the cache answer
				if c.admits(st.parts, &ask) {
					ask.body_empty = cache::settle(st.body).await;
				}
				match c.request(st.parts, &ask).await {
					Ok((resp, outcome)) => {
						st.sent.cached = Some((c.name.clone(), outcome));
						Some(resp)
					}
					Err(pending) => {
						st.sent.caches.push((i, pending));
						None
					}
				}
			}
			m => m.on_request(st.parts, st.ctx),
		}
	}

	/// The response side of one middleware.
	async fn on_response(
		&self,
		router: &Router,
		m: &Middleware,
		i: usize,
		mut resp: Response<Body>,
		ctx: &Ctx,
		sent: &mut Sent,
	) -> Response<Body> {
		match m {
			Middleware::CircuitBreaker(_) => {
				if let Some(pos) = sent.tickets.iter().position(|(at, _)| *at == i) {
					let (_, ticket) = sent.tickets.swap_remove(pos);
					// a full descriptor budget (#373) proves nothing about the servers: dropped unrecorded
					// (a probe's stays open for another round)
					if resp.extensions().get::<BudgetRefused>().is_none() {
						ticket.record(resp.status().is_server_error());
					}
				}
				resp
			}
			Middleware::Errors { ranges, service, path } => {
				let status = resp.status().as_u16();
				if resp.status() == StatusCode::SWITCHING_PROTOCOLS || !ranges.iter().any(|(a, b)| (*a..=*b).contains(&status)) {
					return resp;
				}
				match self.error_page(router, service, &path.replace("{status}", &status.to_string()), &sent.host).await {
					Some(page) => {
						let (mut parts, body) = page.into_parts();
						parts.status = resp.status();
						// a 503 for the descriptor budget stays one for a `circuit_breaker` before (#373)
						if let Some(mark) = resp.extensions().get::<BudgetRefused>() {
							parts.extensions.insert(*mark);
						}
						Response::from_parts(parts, body)
					}
					None => resp,
				}
			}
			Middleware::Cache(c) => {
				let Some(pos) = sent.caches.iter().position(|(at, _)| *at == i) else { return resp };
				let (_, pending) = sent.caches.swap_remove(pos);
				let (resp, outcome) = c.response(pending, resp).await;
				sent.cached = Some((c.name.clone(), outcome));
				resp
			}
			Middleware::Compress { encodings, min_size } => {
				if !compress::compressible(resp.status(), resp.headers(), *min_size, sent.head) {
					return resp;
				}
				match compress::negotiate(&sent.accept_encoding, encodings) {
					Some(e) => compress::compress(resp, e),
					None => resp,
				}
			}
			m => {
				m.on_response(resp.headers_mut(), ctx);
				resp
			}
		}
	}

	/// The page of an `errors` middleware; None keeps the original response.
	async fn error_page(&self, router: &Router, service: &Arc<Service>, path: &str, host: &HeaderValue) -> Option<Response<Body>> {
		let index = service.pick(None)?;
		let server = &service.servers[index];
		let host = if service.pass_host { host.clone() } else { crate::l7::header_value(&server.authority).ok()? };
		let req = Request::get(format!("{}{path}", server.prefix)).header(header::HOST, host).body(empty_body()).ok()?;
		match self.send(router, service, index, req, None).await {
			Ok(resp) => {
				let mut resp = resp;
				strip_hop_by_hop(resp.headers_mut());
				Some(resp)
			}
			Err(Failure::Status(_, error)) => {
				warn!(event = "http.error", rule = %self.rt.key, service = %service.name, backend = %server.addr(), error = %error,
					"error page not available; the original response is sent");
				None
			}
			Err(Failure::Budget) => None,
		}
	}

	/// `forward_auth`: asks the auth server. `body` and `replay` change when the body is sent
	/// along (`forward_body`): it is read first (as `buffering` does) and sent from memory.
	#[allow(clippy::too_many_arguments)]
	async fn forward_auth(
		&self,
		router: &Router,
		fa: &ForwardAuth,
		parts: &mut hyper::http::request::Parts,
		body: &mut Body,
		replay: &mut Option<Bytes>,
		client: IpAddr,
		host: &str,
	) -> AuthOutcome {
		let along = match fa.forward_body {
			Some(max) => {
				let bytes = match replay.clone() {
					Some(b) => b,
					None => {
						let taken = std::mem::replace(body, empty_body());
						match resilience::buffer(&parts.headers, taken, max).await {
							Ok(b) => {
								*body = full_body(b.clone());
								*replay = Some(b.clone());
								b
							}
							Err(true) => return AuthOutcome::Deny(error_response(StatusCode::PAYLOAD_TOO_LARGE)),
							Err(false) => return AuthOutcome::Deny(error_response(StatusCode::BAD_REQUEST)),
						}
					}
				};
				if bytes.len() as u64 > max {
					return AuthOutcome::Deny(error_response(StatusCode::PAYLOAD_TOO_LARGE));
				}
				Some(bytes)
			}
			None => None,
		};
		let Some(index) = fa.service.pick(None) else {
			warn!(event = "http.error", rule = %self.rt.key, middleware = %fa.name, service = %fa.service.name, error = "no auth server is up");
			return AuthOutcome::Deny(error_response(StatusCode::SERVICE_UNAVAILABLE));
		};
		let server = &fa.service.servers[index];
		let authority = request_authority(&parts.uri, &parts.headers)
			.and_then(|h| h.to_str().ok().map(str::to_string))
			.unwrap_or_else(|| host.to_string());
		if fa.grpc {
			return self.ext_authz(router, fa, index, parts, along, client, &authority, host).await;
		}
		let pq = parts.uri.path_and_query().map(|p| p.as_str()).unwrap_or("/");
		let (method, path) = if fa.client_request {
			(parts.method.clone(), format!("{}{pq}", fa.path.trim_end_matches('/')))
		} else {
			(hyper::Method::GET, fa.path.clone())
		};
		let length = along.as_ref().map_or(0, |b| b.len());
		let Ok(mut req) = Request::builder().method(method).uri(path).body(along.map(full_body).unwrap_or_else(empty_body)) else {
			return AuthOutcome::Deny(error_response(StatusCode::BAD_REQUEST));
		};
		*req.headers_mut() = fa.request_headers(parts, client, self.https, host);
		// the auth server sees the client certificate as rproxy did, never a client's claim (#238)
		self.client_cert_headers(req.headers_mut());
		// Envoy's HTTP ext_authz (client_request): the client's Host, and the length of what is sent
		let host_value = if fa.client_request { crate::l7::header_value(&authority) } else { crate::l7::header_value(&server.authority) };
		let Ok(host_value) = host_value else {
			return AuthOutcome::Deny(error_response(StatusCode::BAD_REQUEST));
		};
		req.headers_mut().insert(header::HOST, host_value);
		if fa.client_request || length > 0 {
			req.headers_mut().insert(header::CONTENT_LENGTH, HeaderValue::from(length));
		}
		match self.send(router, &fa.service, index, req, fa.limit).await {
			Ok(resp) if fa.allows(resp.status().as_u16()) => {
				let (answer, body) = resp.into_parts();
				// read the rest so the connection can be used again: a little, for a moment (#356)
				drain(body).await;
				fa.copy_answer(&answer.headers, parts);
				AuthOutcome::Allow(vec![])
			}
			Ok(mut resp) => {
				strip_hop_by_hop(resp.headers_mut());
				AuthOutcome::Deny(resp)
			}
			Err(Failure::Status(status, error)) => {
				warn!(event = "http.error", rule = %self.rt.key, middleware = %fa.name, backend = %server.addr(), error = %error,
					"the auth server did not answer");
				AuthOutcome::Deny(error_response(if status == StatusCode::GATEWAY_TIMEOUT { status } else { StatusCode::BAD_GATEWAY }))
			}
			Err(Failure::Budget) => AuthOutcome::Deny(budget_response()),
		}
	}

	/// `forward_auth` with `protocol: grpc` (v0.4.3): Envoy's ext_authz v3 Check over HTTP/2.
	#[allow(clippy::too_many_arguments)]
	async fn ext_authz(
		&self,
		router: &Router,
		fa: &ForwardAuth,
		index: usize,
		parts: &mut hyper::http::request::Parts,
		along: Option<Bytes>,
		client: IpAddr,
		authority: &str,
		host: &str,
	) -> AuthOutcome {
		let server = &fa.service.servers[index];
		let pq = parts.uri.path_and_query().map(|p| p.as_str()).unwrap_or("/").to_string();
		let scheme = if self.https { "https" } else { "http" };
		// the client's headers (all, or `request_headers`) without hop-by-hop ones, the same
		// X-Forwarded-* / X-Real-IP (Forwarded) as HTTP forward_auth (#333: the client's only with
		// trust_forward_header), and the client certificate's as rproxy saw it; a name repeated
		// is joined with "," as Envoy does
		let mut picked = fa.request_headers(parts, client, self.https, host);
		// Envoy's CheckRequest has the request's content-length among the headers
		if fa.request_headers.is_empty() || fa.request_headers.contains(&header::CONTENT_LENGTH) {
			if let Some(v) = parts.headers.get(header::CONTENT_LENGTH) {
				picked.insert(header::CONTENT_LENGTH, v.clone());
			}
		}
		self.client_cert_headers(&mut picked);
		let mut headers: Vec<(String, String)> = vec![
			(":authority".into(), authority.to_string()),
			(":method".into(), parts.method.to_string()),
			(":path".into(), pq.clone()),
			(":scheme".into(), scheme.into()),
		];
		for name in picked.keys() {
			let joined = picked.get_all(name).iter().map(|v| String::from_utf8_lossy(v.as_bytes()).into_owned()).collect::<Vec<_>>().join(",");
			headers.push((name.as_str().to_string(), joined));
		}
		let size = along
			.as_ref()
			.map(|b| b.len() as i64)
			.or_else(|| parts.headers.get(header::CONTENT_LENGTH).and_then(|v| v.to_str().ok()).and_then(|v| v.parse().ok()))
			.unwrap_or(-1);
		let protocol = match parts.version {
			Version::HTTP_2 => "HTTP/2",
			Version::HTTP_3 => "HTTP/3",
			Version::HTTP_10 => "HTTP/1.0",
			_ => "HTTP/1.1",
		};
		let attributes = ext_authz::Attributes {
			source: SocketAddr::new(client, self.client.port()),
			destination: self.local,
			id: "",
			method: parts.method.as_str(),
			headers: &headers,
			path: &pq,
			host: authority,
			scheme,
			protocol,
			body: along.as_deref(),
			size,
			time: std::time::SystemTime::now(),
		};
		let message = ext_authz::check_request(&attributes);
		let Ok(mut req) = Request::post(ext_authz::CHECK_PATH)
			.header(header::CONTENT_TYPE, "application/grpc")
			.header(header::HOST, server.authority.as_str())
			.body(full_body(message))
		else {
			return AuthOutcome::Deny(error_response(StatusCode::BAD_REQUEST));
		};
		req.extensions_mut().insert(backend::WantsTrailers);
		let failed = |error: &str| {
			warn!(event = "http.error", rule = %self.rt.key, middleware = %fa.name, backend = %server.addr(), error = %error,
				"the ext_authz server did not answer");
		};
		let resp = match self.send(router, &fa.service, index, req, fa.limit).await {
			Ok(resp) => resp,
			Err(Failure::Status(status, error)) => {
				failed(&error);
				return AuthOutcome::Deny(error_response(if status == StatusCode::GATEWAY_TIMEOUT { status } else { StatusCode::BAD_GATEWAY }));
			}
			Err(Failure::Budget) => return AuthOutcome::Deny(budget_response()),
		};
		let (head, body) = resp.into_parts();
		let collected = match http_body_util::Limited::new(body, ext_authz::MAX_RESPONSE).collect().await {
			Ok(c) => c,
			Err(e) => {
				failed(&e.to_string());
				return AuthOutcome::Deny(error_response(StatusCode::FORBIDDEN));
			}
		};
		let grpc_status = collected
			.trailers()
			.and_then(|t| t.get("grpc-status"))
			.or_else(|| head.headers.get("grpc-status"))
			.and_then(|v| v.to_str().ok())
			.map(str::to_string);
		if head.status != StatusCode::OK || grpc_status.as_deref() != Some("0") {
			failed(&format!("HTTP {} grpc-status {}", head.status.as_u16(), grpc_status.as_deref().unwrap_or("none")));
			// a broken auth server lets nothing through (Envoy's status_on_error)
			return AuthOutcome::Deny(error_response(StatusCode::FORBIDDEN));
		}
		let answer = match ext_authz::check_response(&collected.to_bytes()) {
			Ok(a) => a,
			Err(e) => {
				failed(&e);
				return AuthOutcome::Deny(error_response(StatusCode::FORBIDDEN));
			}
		};
		if answer.code == 0 {
			for name in &answer.ok_remove {
				// the request's own identity stays rproxy's
				if *name != header::HOST {
					parts.headers.remove(name);
				}
			}
			for h in answer.ok_headers.iter().filter(|h| h.name != header::HOST) {
				h.apply(&mut parts.headers);
			}
			return AuthOutcome::Allow(answer.ok_response_headers);
		}
		let status = StatusCode::from_u16(answer.denied_status).ok().filter(|s| s.as_u16() >= 200).unwrap_or(StatusCode::FORBIDDEN);
		let mut resp = Response::new(full_body(answer.denied_body));
		*resp.status_mut() = status;
		for h in &answer.denied_headers {
			h.apply(resp.headers_mut());
		}
		strip_hop_by_hop(resp.headers_mut());
		AuthOutcome::Deny(resp)
	}

	/// The `crowdsec` middleware: the LAPI's decisions, then AppSec. `Some` refuses the request.
	#[allow(clippy::too_many_arguments)]
	async fn crowdsec(
		&self,
		global: &crate::l7::access::Snapshot,
		name: &str,
		appsec: bool,
		block_on_error: bool,
		parts: &hyper::http::request::Parts,
		body: &mut Body,
		client: IpAddr,
		host: &str,
	) -> Option<Response<Body>> {
		let Some(bouncer) = global.crowdsec() else {
			// validation requires global.crowdsec; a rule restored without it fails closed or open as asked
			return block_on_error.then(|| middleware::blocked(name));
		};
		let fail = || block_on_error.then(|| middleware::blocked(name));
		match bouncer.check_ip(client) {
			Verdict::Block => return Some(middleware::blocked(name)),
			// the LAPI has not answered yet; the pulling task logs why
			Verdict::Error(_) => return fail(),
			Verdict::Allow => {}
		}
		if !appsec {
			return None;
		}
		match bouncer.check_appsec(parts, body, client, host).await {
			Verdict::Allow => None,
			Verdict::Block => Some(middleware::blocked(name)),
			Verdict::Error(e) => {
				warn!(event = "crowdsec.error", rule = %self.rt.key, middleware = name, client = %client, error = %e,
					action = if block_on_error { "block" } else { "allow" });
				fail()
			}
		}
	}

	/// Sends the request to a server of the service: again on another server
	/// (as `retry` allows) when a backend cannot be reached, does not answer, or
	/// answers a status `retry` names (#231).
	async fn forward(
		&self,
		target: Target<'_>,
		mut req: Request<Body>,
		mut replay: Option<Bytes>,
		retry: Option<RetryPolicy>,
		backend: &mut String,
		holds: &mut Vec<Hold>,
	) -> Response<Body> {
		let Target { router, service, route, host, client_ip, trusted, log, ctx, backend_timeout } = target;
		let upgrade = if req.version() == Version::HTTP_11 { upgrade_of(req.headers()) } else { None };
		let client_upgrade = upgrade.is_some().then(|| hyper::upgrade::on(&mut req));
		let original_host = request_authority(req.uri(), req.headers());
		// replace_host of the route (#228); a server's own may replace it again
		let host_override = req.extensions().get::<HostOverride>().map(|h| h.0.clone());
		let sticky = service.sticky_value(req.headers());
		// a body can be sent again when it was buffered or there is none
		let replayable = replay.is_some() || req.body().is_end_stream();
		let attempts = match &retry {
			Some(p) if upgrade.is_none() && replayable && resilience::idempotent(req.method()) => p.attempts,
			_ => 1,
		};
		let trailers = te_trailers(req.headers());

		let (mut parts, body) = req.into_parts();
		strip_hop_by_hop(&mut parts.headers);
		if let Some(u) = &upgrade {
			parts.headers.insert(header::CONNECTION, HeaderValue::from_static("upgrade"));
			parts.headers.insert(header::UPGRADE, u.clone());
		}
		self.forwarding_headers(&mut parts.headers, client_ip, original_host.as_ref(), host, trusted);
		let path_and_query = parts.uri.path_and_query().cloned().unwrap_or_else(|| PathAndQuery::from_static("/"));
		// kept for further attempts only
		let again = (attempts > 1).then(|| (parts.method.clone(), parts.headers.clone()));
		let mut first = Some((parts, body));

		let mut attempt = 0;
		// a server's `mirror` copies once, on the first attempt that reaches such a server
		let mut mirrored = false;
		// headers a server's ext_authz adds to the response
		let mut server_headers: Vec<ext_authz::HeaderOption> = vec![];
		let (mut resp, index, counted) = loop {
			attempt += 1;
			// counted while in progress, for `balance: least_conn` and `max_connections` (#341):
			// a server filled by another request since `pick` is passed over
			let mut picked = None;
			if !service.capped() {
				picked = service.pick(sticky.as_deref()).map(|index| (index, Hold::counting(service.servers[index].inflight.clone())));
			} else {
				for _ in 0..=service.servers.len() {
					let Some(index) = service.pick(sticky.as_deref()) else { break };
					if let Some(counted) = service.servers[index].admit() {
						picked = Some((index, counted));
						break;
					}
				}
			}
			let Some((index, counted)) = picked else {
				if service.is_full() {
					// counted and logged as `limits` refusals (`conn.limited` with `reason: target_full`, at most
					// `Throttle`'s rate per client: a flood of 503s must not flood the log); `http.access` has the 503
					crate::core::limits::refused(&self.rt, SocketAddr::new(client_ip, self.client.port()), crate::core::limits::Reason::TargetFull, "http");
				} else {
					warn!(event = "http.error", rule = %self.rt.key, route, service = %service.name, status = 503, error = "no server is up");
				}
				return error_response(StatusCode::SERVICE_UNAVAILABLE);
			};
			let server = &service.servers[index];
			if log {
				*backend = if server.status.is_some() { server.url.clone() } else { server.addr() };
			}
			let again_after = |status: StatusCode| retry.as_ref().is_some_and(|p| p.retries(status.as_u16())) && attempt < attempts;
			// a `status` entry answers itself (#235)
			if let Some(status) = server.status {
				if again_after(status) {
					// its place is not held while waiting to try again
					drop(counted);
					if let Some(p) = &retry {
						tokio::time::sleep(p.wait(attempt + 1)).await;
					}
					continue;
				}
				break (error_response(status), index, counted);
			}
			let (mut p, mut body) = match first.take() {
				Some((p, body)) => (p, match &replay {
					Some(bytes) => full_body(bytes.clone()),
					None => body,
				}),
				None => {
					let Some((method, headers)) = &again else {
						return error_response(StatusCode::BAD_GATEWAY);
					};
					let mut req = Request::new(replay.clone().map(full_body).unwrap_or_else(empty_body));
					*req.method_mut() = method.clone();
					*req.headers_mut() = headers.clone();
					req.into_parts()
				}
			};
			p.uri = Uri::from(path_and_query.clone());
			p.version = Version::HTTP_11;
			// the server's own middlewares (#229), after the route's; a server's `mirror`
			// (v0.4.3) copies the request as it is at that point, once per request
			let mut copies = vec![];
			let mut answered = None;
			for m in &server.middlewares {
				// a server's forward_auth (v0.4.3, the Gateway API's ExternalAuth on a backendRef)
				if let Middleware::ForwardAuth(fa) = m.as_ref() {
					match self.forward_auth(router, fa, &mut p, &mut body, &mut replay, client_ip, host).await {
						AuthOutcome::Allow(add) => server_headers.extend(add),
						AuthOutcome::Deny(resp) => {
							answered = Some(resp);
							break;
						}
					}
					continue;
				}
				if let Middleware::Mirror { name, service: to, share, slots } = m.as_ref() {
					if let Some(slot) = (!mirrored && share.take()).then(|| self.mirror_slot(slots, route, name)).flatten() {
						let mut headers = p.headers.clone();
						if let Some(h) = &original_host {
							headers.insert(header::HOST, h.clone());
						}
						copies.push(mirror::Copy {
							name: name.clone(),
							service: to.clone(),
							method: p.method.clone(),
							uri: p.uri.clone(),
							headers,
							client_ip,
							host: host.to_string(),
							forwarded: true,
							trusted: false,
							slot,
						});
					}
					continue;
				}
				if let Some(answer) = m.on_request(&mut p, ctx) {
					answered = Some(answer);
					break;
				}
			}
			if let Some(answer) = answered {
				break (answer, index, counted);
			}
			if !copies.is_empty() {
				mirrored = true;
				let bodies = match &replay {
					Some(bytes) => (0..copies.len()).map(|_| full_body(bytes.clone())).collect(),
					None => {
						let (main, bodies) = mirror::tee(body, copies.len());
						body = main;
						bodies
					}
				};
				for (copy, b) in copies.into_iter().zip(bodies) {
					self.mirror(router.clone(), copy, b);
				}
			}
			if !server.prefix.is_empty() {
				let pq = p.uri.path_and_query().map(|v| v.as_str()).unwrap_or("/");
				match format!("{}{pq}", server.prefix).parse() {
					Ok(u) => p.uri = u,
					Err(_) => return error_response(StatusCode::BAD_REQUEST),
				}
			}
			let host_value = match (p.extensions.get::<HostOverride>().map(|h| h.0.clone()).or_else(|| host_override.clone()), &original_host, service.pass_host) {
				(Some(h), _, _) => h,
				(None, Some(h), true) => h.clone(),
				_ => crate::l7::header_value(&server.authority).unwrap_or(HeaderValue::from_static("localhost")),
			};
			p.headers.insert(header::HOST, host_value);
			if trailers {
				p.extensions.insert(backend::WantsTrailers);
			}
			let req = Request::from_parts(p, body);
			match self.send(router, service, index, req, backend_timeout).await {
				Ok(resp) if again_after(resp.status()) => {
					warn!(event = "http.error", rule = %self.rt.key, route, service = %service.name, backend = %server.addr(),
						status = resp.status().as_u16(), error = "status to retry", attempt, attempts);
					drop(resp);
					drop(counted);
					if let Some(p) = &retry {
						tokio::time::sleep(p.wait(attempt + 1)).await;
					}
				}
				Ok(resp) => break (resp, index, counted),
				// counted and logged (throttled) where it was refused; another server needs a descriptor too
				Err(Failure::Budget) => return budget_response(),
				Err(Failure::Status(status, error)) => {
					warn!(event = "http.error", rule = %self.rt.key, route, service = %service.name, backend = %server.addr(),
						status = status.as_u16(), error = %error, attempt, attempts);
					// the client's body failed (`send`): another server would not get it either
					if attempt >= attempts || status == StatusCode::BAD_REQUEST {
						return error_response(status);
					}
					drop(counted);
					if let Some(p) = &retry {
						tokio::time::sleep(p.wait(attempt + 1)).await;
					}
				}
			}
		};
		holds.push(counted);
		let server = &service.servers[index];
		if server.status.is_some() {
			return resp;
		}
		// a client pinned to a server that is up but was full just now (#341) keeps its pin
		let pinned = service.capped() && sticky.as_deref().is_some_and(|id| service.servers.iter().any(|s| s.id == id && s.is_up()));
		if sticky.as_deref() != Some(server.id.as_str()) && !pinned {
			if let Some(cookie) = service.sticky_cookie(server, self.https) {
				resp.headers_mut().append(header::SET_COOKIE, cookie);
			}
		}

		if resp.status() == StatusCode::SWITCHING_PROTOCOLS {
			if let Some(client_upgrade) = client_upgrade {
				let backend_upgrade = hyper::upgrade::on(&mut resp);
				let rt = self.rt.clone();
				let client_read = if self.https { crate::l4::relay::TLS_READ_SIZE } else { crate::l4::relay::BUFFER_SIZE };
				let idle = rt.global.timeouts().upgraded_idle;
				// an upgraded connection keeps its in_flight places until it ends, and its client
				// connection (the rule's `limits`) through `tunnels` (#356)
				let holds = std::mem::take(holds);
				self.rt.tracker.spawn(self.tunnels.track_future(async move {
					let _holds = holds;
					let (client, backend) = tokio::select! {
						_ = rt.kill.cancelled() => return,
						r = async { tokio::try_join!(client_upgrade, backend_upgrade) } => match r {
							Ok(both) => both,
							Err(_) => return,
						},
					};
					let (mut client, moved) = super::timeouts::Counted::new(TokioIo::new(client));
					let mut backend = TokioIo::new(backend);
					let relay = crate::l4::relay::bidirectional_reading(&mut client, &mut backend, client_read, crate::l4::relay::BUFFER_SIZE);
					tokio::select! {
						_ = rt.kill.cancelled() => {}
						_ = relay => {}
						() = super::timeouts::quiet(&moved, idle) => {
							debug!(event = "http.upgraded", rule = %rt.key, reason = "upgraded_idle", "nothing relayed; closed");
						}
					}
				}));
				return resp;
			}
		}
		strip_hop_by_hop(resp.headers_mut());
		for m in server.middlewares.iter().rev() {
			m.on_response(resp.headers_mut(), ctx);
		}
		for h in &server_headers {
			h.apply(resp.headers_mut());
		}
		resp
	}

	/// A place for a copy of a `mirror` (#356); none when it has `mirror::MAX_IN_FLIGHT` being
	/// sent: then the copy is not sent, and counted.
	fn mirror_slot(&self, slots: &Arc<mirror::Slots>, route: &str, name: &str) -> Option<mirror::Slot> {
		let slot = slots.take();
		if slot.is_none() {
			self.rt.http_stats.mirror_dropped(route, name);
			debug!(event = "http.mirror", rule = %self.rt.key, middleware = %name, error = "too many copies being sent; not sent");
		}
		slot
	}

	/// A copy of the request for `mirror` (#232), sent on its own; its answer is dropped.
	fn mirror(&self, router: Arc<Router>, copy: mirror::Copy, body: Body) {
		let conn = Conn {
			rt: self.rt.clone(),
			client: self.client,
			local: self.local,
			https: self.https,
			tls: self.tls.clone(),
			h3: self.h3,
			proxy_peer: self.proxy_peer,
			tunnels: self.tunnels.clone(),
		};
		self.rt.tracker.spawn(async move {
			let kill = conn.rt.kill.clone();
			let name = copy.name.clone();
			tokio::select! {
				_ = kill.cancelled() => {}
				r = tokio::time::timeout(mirror::TIMEOUT, conn.send_mirror(&router, copy, body)) => if r.is_err() {
					debug!(event = "http.mirror", rule = %conn.rt.key, middleware = %name, error = "timed out");
				}
			}
		});
	}

	async fn send_mirror(&self, router: &Router, copy: mirror::Copy, body: Body) {
		let service = &copy.service;
		let Some(index) = service.pick(None) else {
			debug!(event = "http.mirror", rule = %self.rt.key, middleware = %copy.name, service = %service.name, error = "no server is up");
			return;
		};
		let server = &service.servers[index];
		if server.status.is_some() {
			return;
		}
		let pq = copy.uri.path_and_query().map(|p| p.as_str()).unwrap_or("/");
		let Ok(uri) = format!("{}{pq}", server.prefix).parse::<Uri>() else { return };
		let host = match (request_authority(&copy.uri, &copy.headers), service.pass_host) {
			(Some(h), true) => h,
			_ => crate::l7::header_value(&server.authority).unwrap_or(HeaderValue::from_static("localhost")),
		};
		let trailers = te_trailers(&copy.headers);
		let original_host = request_authority(&copy.uri, &copy.headers);
		let mut headers = copy.headers;
		strip_hop_by_hop(&mut headers);
		// the same X-Forwarded-* and client certificate headers as the request to the backend (#238);
		// a server's copy has them already
		if !copy.forwarded {
			self.forwarding_headers(&mut headers, copy.client_ip, original_host.as_ref(), &copy.host, copy.trusted);
		}
		headers.insert(header::HOST, host);
		let mut req = Request::new(body);
		*req.method_mut() = copy.method;
		*req.uri_mut() = uri;
		*req.headers_mut() = headers;
		if trailers {
			req.extensions_mut().insert(backend::WantsTrailers);
		}
		match self.send(router, service, index, req, None).await {
			Ok(resp) => {
				let status = resp.status().as_u16();
				// read to the end (frame by frame, nothing kept) so the connection can be used
				// again; `mirror::TIMEOUT` bounds the whole exchange
				let mut body = resp.into_body();
				while let Some(Ok(_)) = body.frame().await {}
				debug!(event = "http.mirror", rule = %self.rt.key, middleware = %copy.name, service = %service.name, backend = %server.addr(), status);
			}
			Err(Failure::Status(status, error)) => {
				debug!(event = "http.mirror", rule = %self.rt.key, middleware = %copy.name, service = %service.name, backend = %server.addr(),
					status = status.as_u16(), error = %error);
			}
			Err(Failure::Budget) => {}
		}
	}

	/// One request to one server, on a kept connection when there is one. The
	/// connection goes back to the server's pool once the response body has been read.
	/// `per_try` is the route's `timeouts.backend_request` (#227).
	async fn send(
		&self,
		router: &Router,
		service: &Arc<Service>,
		index: usize,
		req: Request<Body>,
		per_try: Option<std::time::Duration>,
	) -> Result<Response<Body>, Failure> {
		// a request that fails because the client's body did (cut short, too slow, not what its
		// Content-Length said) is not the server's failure (#355)
		let (req, client_failed) = watch_client_body(req);
		let result = match per_try {
			Some(limit) => {
				let at = tokio::time::Instant::now() + limit;
				match tokio::time::timeout_at(at, self.send_once(router, service, index, req, true)).await {
					Ok(Ok(resp)) if resp.status() == StatusCode::SWITCHING_PROTOCOLS => Ok(resp),
					Ok(Ok(resp)) => Ok(resp.map(|b| deadline::until(b, at, "backend request timed out"))),
					Ok(Err(e)) => Err(e),
					Err(_) => Err(Failure::Status(StatusCode::GATEWAY_TIMEOUT, "backend request timed out".into())),
				}
			}
			None => self.send_once(router, service, index, req, false).await,
		};
		if result.is_err() && client_failed.as_ref().is_some_and(|f| f.load(Ordering::Relaxed)) {
			return Err(Failure::Status(StatusCode::BAD_REQUEST, "the request body failed".into()));
		}
		// outlier_detection (#170): 5xx answers, connection failures and timeouts count against the server;
		// no room in the process's descriptor budget (#373) is not the server's doing
		if service.outlier.is_some() && !matches!(result, Err(Failure::Budget)) {
			let outcome = match &result {
				Ok(resp) => crate::core::outlier::HttpOutcome::of_status(resp.status().as_u16()),
				Err(_) => crate::core::outlier::HttpOutcome::Gateway,
			};
			service.observe(index, outcome, self.rt.key);
		}
		result
	}

	/// `limited`: the caller times the whole attempt (`timeouts.backend_request`), so
	/// the service's `timeouts.response` does not apply.
	async fn send_once(&self, router: &Router, service: &Arc<Service>, index: usize, req: Request<Body>, limited: bool) -> Result<Response<Body>, Failure> {
		let response_limit = if limited { super::MAX_DURATION } else { service.response };
		if service.speaks_h2(index) {
			return self.send_h2(router, service, index, req, response_limit).await;
		}
		let server = &service.servers[index];
		// connections from the client's address (transparent) are not shared
		let pooled = self.rt.bind_as(self.client).is_none();
		let keep = pooled && !req.headers().contains_key(header::UPGRADE);
		// timeouts.response counts from the end of the request body: large uploads
		// may take longer than the backend then needs to answer
		let (mut req, sent) = until_sent(req);
		let timed_out = || Failure::Status(StatusCode::GATEWAY_TIMEOUT, "response timed out".into());
		if let Some(mut sender) = pooled.then(|| server.checkout()).flatten() {
			match within(response_limit, sent.clone(), sender.try_send_request(req)).await {
				None => return Err(timed_out()),
				Some(Ok(resp)) => return Ok(self.returning(resp, sender, service, index, keep)),
				// the kept connection closed before the request went out: use a new one
				Some(Err(mut e)) => match e.take_message() {
					Some(r) => req = r,
					None => return Err(Failure::Status(StatusCode::BAD_GATEWAY, e.into_error().to_string())),
				},
			}
		}
		let mut sender = match self.connect(router, service, index).await? {
			Sender::Http1(s) => s,
			// protocol: auto, and the server picked HTTP/2 by ALPN
			Sender::Http2(h2) => {
				let hold = pooled.then(|| server.h2_add(h2.clone()));
				return self.h2_request(h2, server, req, sent, response_limit, service.connect, hold).await;
			}
		};
		let resp = within(response_limit, sent, sender.send_request(req))
			.await
			.ok_or_else(timed_out)?
			.map_err(|e| Failure::Status(StatusCode::BAD_GATEWAY, e.to_string()))?;
		Ok(self.returning(resp, sender, service, index, keep))
	}

	/// A request to an HTTP/2 server (#233), on its shared connection.
	async fn send_h2(&self, router: &Router, service: &Arc<Service>, index: usize, req: Request<Body>, limit: std::time::Duration) -> Result<Response<Body>, Failure> {
		let server = &service.servers[index];
		if req.headers().contains_key(header::UPGRADE) {
			return Err(Failure::Status(StatusCode::BAD_GATEWAY, "an upgrade cannot go to an HTTP/2 backend".into()));
		}
		// connections from the client's address (transparent) are not shared
		let (sender, hold) = if self.rt.bind_as(self.client).is_none() {
			match server.h2_take() {
				backend::H2Pick::Use(s, hold) => (s, Some(hold)),
				// one opens at a time; the others look again once it is there. Requests with
				// room on a kept connection never wait for this (security review L15)
				backend::H2Pick::Open => {
					let _opening = server.h2_opening.lock().await;
					match server.h2_take() {
						backend::H2Pick::Use(s, hold) => (s, Some(hold)),
						backend::H2Pick::Open => {
							let s = self.connect_h2(router, service, index).await?;
							let hold = server.h2_add(s.clone());
							(s, Some(hold))
						}
					}
				}
			}
		} else {
			(self.connect_h2(router, service, index).await?, None)
		};
		let (req, sent) = until_sent(req);
		self.h2_request(sender, server, req, sent, limit, service.connect, hold).await
	}

	async fn connect_h2(&self, router: &Router, service: &Service, index: usize) -> Result<hyper::client::conn::http2::SendRequest<Body>, Failure> {
		match self.connect(router, service, index).await? {
			Sender::Http2(s) => Ok(s),
			Sender::Http1(_) => Err(Failure::Status(StatusCode::BAD_GATEWAY, "the server picked HTTP/1.1, not h2 (ALPN)".into())),
		}
	}

	/// One request on an HTTP/2 connection. A request with a body must get a stream
	/// (its body starts being read) within `stream_wait`: on a connection whose streams
	/// are all taken it would wait for ever, and the response clock (`within`) only
	/// starts once the body has been sent (security review M6).
	#[allow(clippy::too_many_arguments)]
	async fn h2_request(
		&self,
		mut sender: hyper::client::conn::http2::SendRequest<Body>,
		server: &backend::Server,
		req: Request<Body>,
		sent: Option<tokio::sync::watch::Receiver<bool>>,
		limit: std::time::Duration,
		stream_wait: std::time::Duration,
		hold: Option<Hold>,
	) -> Result<Response<Body>, Failure> {
		let trailers = req.extensions().get::<backend::WantsTrailers>().is_some();
		let req = backend::to_h2(req, server.https, trailers);
		let (req, started) = if req.body().is_end_stream() {
			(req, None)
		} else {
			let (tx, rx) = tokio::sync::watch::channel(false);
			(req.map(|inner| StartSignal { inner, started: Some(tx) }.boxed()), Some(rx))
		};
		let fut = async {
			tokio::time::timeout(stream_wait, sender.ready())
				.await
				.map_err(|_| Failure::Status(StatusCode::GATEWAY_TIMEOUT, "the HTTP/2 connection did not get ready".into()))?
				.map_err(|e| Failure::Status(StatusCode::BAD_GATEWAY, e.to_string()))?;
			sender.send_request(req).await.map_err(|e| Failure::Status(StatusCode::BAD_GATEWAY, e.to_string()))
		};
		tokio::pin!(fut);
		if let Some(mut started) = started {
			tokio::select! {
				out = &mut fut => return out.map(|resp| hold_body(resp, hold)),
				waited = tokio::time::timeout(stream_wait, started.wait_for(|s| *s)) => {
					if waited.is_err() {
						return Err(Failure::Status(StatusCode::GATEWAY_TIMEOUT, "no HTTP/2 stream became free".into()));
					}
				}
			}
		}
		let resp = within(limit, sent, fut).await.ok_or_else(|| Failure::Status(StatusCode::GATEWAY_TIMEOUT, "response timed out".into()))??;
		Ok(hold_body(resp, hold))
	}

	fn returning(&self, resp: Response<Incoming>, sender: SendRequest<Body>, service: &Arc<Service>, index: usize, keep: bool) -> Response<Body> {
		if !keep || resp.status() == StatusCode::SWITCHING_PROTOCOLS {
			return resp.map(|b| b.map_err(boxed_error).boxed());
		}
		let service = service.clone();
		resp.map(|inner| Pooled { inner, back: Some((sender, service, index)) }.boxed())
	}

	async fn connect(&self, router: &Router, service: &Service, index: usize) -> Result<Sender, Failure> {
		let server = &service.servers[index];
		// the socket's place in the process's descriptor budget (#373), kept as long as it is open
		let Some(ticket) = crate::core::budget::Ticket::take(1) else {
			crate::core::limits::refused(&self.rt, self.client, crate::core::limits::Reason::FdBudget, "http");
			return Err(Failure::Budget);
		};
		let dial = router.dialer.dial(server, self.rt.bind_as(self.client), service.tls.as_ref(), Some(ticket));
		let (stream, picked_h2) = tokio::time::timeout(service.connect, dial)
			.await
			.map_err(|_| Failure::Status(StatusCode::GATEWAY_TIMEOUT, "connect timed out".into()))?
			.map_err(|e| Failure::Status(StatusCode::BAD_GATEWAY, e))?;
		let h2 = match service.protocol {
			super::UpstreamProtocol::H2 if !picked_h2 => {
				return Err(Failure::Status(StatusCode::BAD_GATEWAY, "the server did not pick h2 (ALPN)".into()));
			}
			super::UpstreamProtocol::H2 | super::UpstreamProtocol::H2c => true,
			super::UpstreamProtocol::Auto => {
				if server.https {
					server.set_picked(picked_h2);
				}
				picked_h2
			}
			super::UpstreamProtocol::Http1 => false,
		};
		let tracker = self.rt.tracker.clone();
		backend::handshake(stream, h2, self.rt.kill.clone(), move |f| {
			tracker.spawn(f);
		})
		.await
		.map_err(|e| Failure::Status(StatusCode::BAD_GATEWAY, e.to_string()))
	}
}

/// Where `forward` sends a request.
struct Target<'a> {
	router: &'a Arc<Router>,
	service: &'a Arc<Service>,
	route: &'a str,
	host: &'a str,
	client_ip: IpAddr,
	/// Whether the peer is a trusted proxy (the request's snapshot of `global`, #342).
	trusted: bool,
	/// The access log needs the backend's address.
	log: bool,
	/// For the servers' own middlewares (#229).
	ctx: &'a Ctx,
	/// `timeouts.backend_request` of the route (#227).
	backend_timeout: Option<std::time::Duration>,
}

fn empty_body() -> Body {
	http_body_util::Empty::<Bytes>::new().map_err(|never| match never {}).boxed()
}

/// Tells (through the returned receiver) when the request body has been sent to the end.
/// None for a request without a body (most of them), which is sent already.
/// `req` with a body that notes when it fails (none for a request without a body).
fn watch_client_body(req: Request<Body>) -> (Request<Body>, Option<Arc<std::sync::atomic::AtomicBool>>) {
	if req.body().is_end_stream() {
		return (req, None);
	}
	let failed = Arc::new(std::sync::atomic::AtomicBool::new(false));
	(req.map(|inner| ClientBody { inner, failed: failed.clone() }.boxed()), Some(failed))
}

struct ClientBody {
	inner: Body,
	failed: Arc<std::sync::atomic::AtomicBool>,
}

impl hyper::body::Body for ClientBody {
	type Data = Bytes;
	type Error = BoxError;

	fn poll_frame(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Result<hyper::body::Frame<Bytes>, BoxError>>> {
		let poll = Pin::new(&mut self.inner).poll_frame(cx);
		if matches!(poll, Poll::Ready(Some(Err(_)))) {
			self.failed.store(true, Ordering::Relaxed);
		}
		poll
	}

	fn is_end_stream(&self) -> bool {
		self.inner.is_end_stream()
	}

	fn size_hint(&self) -> hyper::body::SizeHint {
		self.inner.size_hint()
	}
}

fn until_sent(req: Request<Body>) -> (Request<Body>, Option<tokio::sync::watch::Receiver<bool>>) {
	if req.body().is_end_stream() {
		return (req, None);
	}
	let (tx, rx) = tokio::sync::watch::channel(false);
	(req.map(|inner| EndSignal { inner, done: Some(tx) }.boxed()), Some(rx))
}

/// `fut` (the backend's response headers), allowed `limit` once the request body has
/// been sent; None when that runs out. While the body is still going up, no limit.
async fn within<T>(
	limit: std::time::Duration,
	sent: Option<tokio::sync::watch::Receiver<bool>>,
	fut: impl std::future::Future<Output = T>,
) -> Option<T> {
	tokio::pin!(fut);
	if let Some(mut sent) = sent {
		tokio::select! {
			out = &mut fut => return Some(out),
			// sent to the end, or the body is gone (hyper dropped it): the clock starts
			_ = sent.wait_for(|done| *done) => {}
		}
	}
	tokio::time::timeout(limit, fut).await.ok()
}

/// An HTTP/2 response whose body keeps `hold` (the stream counted on its connection) until it ends.
fn hold_body(resp: Response<Incoming>, hold: Option<Hold>) -> Response<Body> {
	match hold {
		Some(hold) => resp.map(|b| Holding { inner: b.map_err(boxed_error).boxed(), _hold: hold }.boxed()),
		None => resp.map(|b| b.map_err(boxed_error).boxed()),
	}
}

struct Holding {
	inner: Body,
	_hold: Hold,
}

impl hyper::body::Body for Holding {
	type Data = Bytes;
	type Error = BoxError;

	fn poll_frame(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Result<hyper::body::Frame<Bytes>, BoxError>>> {
		Pin::new(&mut self.inner).poll_frame(cx)
	}

	fn is_end_stream(&self) -> bool {
		self.inner.is_end_stream()
	}

	fn size_hint(&self) -> hyper::body::SizeHint {
		self.inner.size_hint()
	}
}

/// A request body that signals when it is first read (its HTTP/2 stream is open).
struct StartSignal {
	inner: Body,
	started: Option<tokio::sync::watch::Sender<bool>>,
}

impl hyper::body::Body for StartSignal {
	type Data = Bytes;
	type Error = BoxError;

	fn poll_frame(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Result<hyper::body::Frame<Bytes>, BoxError>>> {
		if let Some(tx) = self.started.take() {
			let _ = tx.send(true);
		}
		Pin::new(&mut self.inner).poll_frame(cx)
	}

	fn is_end_stream(&self) -> bool {
		self.inner.is_end_stream()
	}

	fn size_hint(&self) -> hyper::body::SizeHint {
		self.inner.size_hint()
	}
}

/// A request body that signals when it has been read to the end.
struct EndSignal {
	inner: Body,
	done: Option<tokio::sync::watch::Sender<bool>>,
}

impl hyper::body::Body for EndSignal {
	type Data = Bytes;
	type Error = BoxError;

	fn poll_frame(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Result<hyper::body::Frame<Bytes>, BoxError>>> {
		let poll = Pin::new(&mut self.inner).poll_frame(cx);
		if matches!(poll, Poll::Ready(None) | Poll::Ready(Some(Err(_)))) || self.inner.is_end_stream() {
			if let Some(done) = self.done.take() {
				let _ = done.send(true);
			}
		}
		poll
	}

	fn is_end_stream(&self) -> bool {
		self.inner.is_end_stream()
	}

	fn size_hint(&self) -> hyper::body::SizeHint {
		self.inner.size_hint()
	}
}

fn full_body(bytes: Bytes) -> Body {
	Full::new(bytes).map_err(|never| match never {}).boxed()
}

/// A backend's response body; its connection is kept for the next request once
/// the body has been read to the end.
struct Pooled {
	inner: Incoming,
	back: Option<(SendRequest<Body>, Arc<Service>, usize)>,
}

impl hyper::body::Body for Pooled {
	type Data = Bytes;
	type Error = BoxError;

	fn poll_frame(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Result<hyper::body::Frame<Bytes>, BoxError>>> {
		let poll = Pin::new(&mut self.inner).poll_frame(cx).map_err(boxed_error);
		if matches!(poll, Poll::Ready(None)) || self.inner.is_end_stream() {
			if let Some((sender, service, index)) = self.back.take() {
				service.servers[index].checkin(sender);
			}
		}
		poll
	}

	fn is_end_stream(&self) -> bool {
		self.inner.is_end_stream()
	}

	fn size_hint(&self) -> hyper::body::SizeHint {
		self.inner.size_hint()
	}
}

/// A response body that writes the access log line and counts the request once
/// it has been sent completely (or the client went away).
struct Logged {
	inner: Body,
	bytes: u64,
	entry: AccessEntry,
	/// The entry is complete and the line is written (`HttpGlobal::logging` when the request came).
	log: bool,
	rt: Arc<Runtime>,
	/// The global settings the request was handled with (its access log).
	global: Arc<crate::l7::access::Snapshot>,
	started: Instant,
	/// `in_flight` places, freed with the response.
	_holds: Vec<Hold>,
}

impl hyper::body::Body for Logged {
	type Data = Bytes;
	type Error = BoxError;

	fn poll_frame(
		mut self: Pin<&mut Self>,
		cx: &mut Context<'_>,
	) -> Poll<Option<Result<hyper::body::Frame<Bytes>, BoxError>>> {
		let poll = Pin::new(&mut self.inner).poll_frame(cx);
		if let Poll::Ready(Some(Ok(frame))) = &poll {
			if let Some(data) = frame.data_ref() {
				self.bytes += data.len() as u64;
			}
		}
		poll
	}

	fn is_end_stream(&self) -> bool {
		self.inner.is_end_stream()
	}

	fn size_hint(&self) -> hyper::body::SizeHint {
		self.inner.size_hint()
	}
}

impl Drop for Logged {
	fn drop(&mut self) {
		let elapsed = self.started.elapsed();
		self.entry.duration_ms = elapsed.as_millis() as u64;
		self.entry.bytes_out = self.bytes;
		self.rt.http_stats.record(&self.entry.route, self.entry.status, elapsed);
		if self.log {
			self.global.log(&self.entry);
		}
	}
}

/// IPv4-mapped IPv6 clients as IPv4, like `allow_from`.
fn canonical(ip: IpAddr) -> IpAddr {
	match ip {
		IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(ip),
		v4 => v4,
	}
}

#[cfg(test)]
mod tests {
	use super::*;

	fn router(yaml: &str) -> Router {
		let spec: HttpSpec = serde_json::from_value(crate::config::yaml::<serde_json::Value>(yaml).unwrap()).unwrap();
		spec.validate().unwrap();
		Router::compile(&spec, &Upstream::default(), crate::core::resolve::system_lookup()).unwrap()
	}

	fn route<'a>(r: &'a Router, host: &str, path: &str) -> &'a str {
		let info = RequestInfo { host, path, query: "", method: "GET", headers: &[], client: "10.0.0.1".parse().unwrap() };
		r.route(&info).map(|r| r.name.as_str()).unwrap_or("")
	}

	#[test]
	fn longer_matches_win_unless_a_priority_is_given() {
		let r = router(
			"routes:\n- {name: all, match: 'Host(`a.example`)', to: 'http://127.0.0.1:1'}\n- {name: api, match: 'Host(`a.example`) && PathPrefix(`/api/`)', to: 'http://127.0.0.1:1'}\n- {name: forced, match: 'Path(`/x`)', priority: 1000, to: 'http://127.0.0.1:1'}\n",
		);
		assert_eq!(route(&r, "a.example", "/"), "all");
		assert_eq!(route(&r, "a.example", "/api/v4"), "api");
		assert_eq!(route(&r, "a.example", "/x"), "forced");
		assert_eq!(route(&r, "b.example", "/"), "");
	}

	#[test]
	fn default_service_and_health_report() {
		let r = router("routes: []\nservices:\n  s: {servers: [{url: 'http://10.0.0.1'}], health_check: {path: /health}}\n  t: {servers: [{url: 'http://10.0.0.2'}]}\ndefault: {service: s}\n");
		assert_eq!(r.default_service.as_ref().unwrap().name, "s");
		let health = r.health();
		assert_eq!(health.keys().collect::<Vec<_>>(), ["s"], "only services with health_check");
		assert_eq!(
			health["s"],
			[ServerHealth { url: "http://10.0.0.1".into(), up: true, ejected: false, max_connections: None, in_flight: None, full: None }],
			"up until a check fails"
		);
	}

	#[test]
	fn cookie_fields_are_joined() {
		let mut h = HeaderMap::new();
		h.append(header::COOKIE, HeaderValue::from_static("a=1"));
		h.append(header::COOKIE, HeaderValue::from_static("_gitlab_session=xyz"));
		h.append(header::COOKIE, HeaderValue::from_static("b=2; c=3"));
		join_cookie_fields(&mut h);
		let all: Vec<&str> = h.get_all(header::COOKIE).iter().map(|v| v.to_str().unwrap()).collect();
		assert_eq!(all, ["a=1; _gitlab_session=xyz; b=2; c=3"]);
		// one field (HTTP/1.1, curl) and none are left alone
		let mut one = HeaderMap::new();
		one.insert(header::COOKIE, HeaderValue::from_static("a=1; b=2"));
		join_cookie_fields(&mut one);
		assert_eq!(one[header::COOKIE], "a=1; b=2");
		let mut none = HeaderMap::new();
		join_cookie_fields(&mut none);
		assert!(none.is_empty());
	}

	#[test]
	fn hosts_and_hop_by_hop_headers() {
		assert_eq!(strip_port("a.example:8080"), "a.example");
		assert_eq!(strip_port("[2001:db8::1]:443"), "2001:db8::1");
		assert_eq!(strip_port("a.example"), "a.example");
		let mut h = HeaderMap::new();
		h.insert(header::CONNECTION, HeaderValue::from_static("keep-alive, x-secret"));
		h.insert("x-secret", HeaderValue::from_static("1"));
		h.insert("keep-alive", HeaderValue::from_static("timeout=5"));
		h.insert(header::UPGRADE, HeaderValue::from_static("websocket"));
		h.insert("x-kept", HeaderValue::from_static("1"));
		assert!(upgrade_of(&h).is_none(), "Connection does not ask for an upgrade");
		strip_hop_by_hop(&mut h);
		assert_eq!(h.keys().map(|k| k.as_str()).collect::<Vec<_>>(), ["x-kept"]);
	}
}
