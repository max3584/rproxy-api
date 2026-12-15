use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::str::FromStr;
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::core::balance::{self, Balance, HealthCheckSpec, TargetSpec};
use crate::core::bandwidth::BandwidthSpec;
use crate::core::limits::LimitsSpec;
use crate::core::outlier::L4OutlierSpec;
use crate::core::ruleset::Labels;
use crate::net::geoip::GeoipSpec;
use crate::net::cidr::{self, Cidr};
use crate::net::proxy_in::{ProxyProtocol, ProxyProtocolSpec};
use crate::error::ApiError;
use crate::l7::HttpSpec;
use crate::tls::config::{self as tlsconf, StartTls, TlsMode, TlsSpec};

pub const DEFAULT_UDP_IDLE_SECS: u64 = 30;
pub const DEFAULT_MAX_RANGE_PORTS: u16 = 20_000;
const MAX_UDP_IDLE_SECS: u64 = 86_400;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Protocol {
	Tcp,
	Udp,
}

impl FromStr for Protocol {
	type Err = ApiError;

	fn from_str(s: &str) -> Result<Self, Self::Err> {
		match s.to_ascii_lowercase().as_str() {
			"tcp" => Ok(Protocol::Tcp),
			"udp" => Ok(Protocol::Udp),
			_ => Err(ApiError::invalid(format!("unknown protocol: {s}"))),
		}
	}
}

impl<'de> Deserialize<'de> for Protocol {
	fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
		let s = String::deserialize(d)?;
		s.parse().map_err(|e: ApiError| serde::de::Error::custom(e.message))
	}
}

impl fmt::Display for Protocol {
	fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
		f.write_str(match self {
			Protocol::Tcp => "tcp",
			Protocol::Udp => "udp",
		})
	}
}

/// How the client's address is passed on to the backend.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SourceIp {
	/// Backend sees the proxy's own address.
	#[default]
	Proxy,
	ProxyV1,
	ProxyV2,
	/// Connect from the client's own address (IP_TRANSPARENT).
	Transparent,
}

impl SourceIp {
	pub fn as_str(&self) -> &'static str {
		match self {
			SourceIp::Proxy => "proxy",
			SourceIp::ProxyV1 => "proxy_v1",
			SourceIp::ProxyV2 => "proxy_v2",
			SourceIp::Transparent => "transparent",
		}
	}
}

impl FromStr for SourceIp {
	type Err = ApiError;

	fn from_str(s: &str) -> Result<Self, Self::Err> {
		serde_json::from_value(serde_json::Value::String(s.to_string()))
			.map_err(|_| ApiError::invalid(format!("unknown source_ip: {s}")))
	}
}

/// Identity of a rule: only one listener may exist per protocol and address.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Key {
	pub protocol: Protocol,
	pub listen: SocketAddr,
}

impl fmt::Display for Key {
	fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
		write!(f, "{}/{}", self.protocol, self.listen)
	}
}

/// What this process can do; limits checked while validating rules.
#[derive(Clone, Copy, Debug)]
pub struct Caps {
	/// IP_TRANSPARENT (IPv4 and IPv4-mapped clients)
	pub transparent: bool,
	/// IPV6_TRANSPARENT
	pub transparent_ipv6: bool,
	pub max_range_ports: u16,
	/// Settings whose shape exists (v0.3 / v0.4) and which this build can run.
	pub features: Features,
}

impl Default for Caps {
	fn default() -> Self {
		Caps {
			transparent: false,
			transparent_ipv6: false,
			max_range_ports: DEFAULT_MAX_RANGE_PORTS,
			features: Features::CURRENT,
		}
	}
}

/// Which of the v0.3 / v0.4 settings (docs/DESIGN-v0.3.md, docs/DESIGN-v0.4.md)
/// this build can run. Reported in `GET /capabilities` as `features`; a rule
/// that uses anything else is refused with `unsupported`. The implementation
/// of each item turns its flag on.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub struct Features {
	/// L7 routing (`http` in a rule)
	pub http: bool,
	pub http3: bool,
	/// `acme` certificates
	pub acme: bool,
	/// `tls.options`
	pub tls_options: bool,
	/// Middleware kinds (`http.middlewares`) that can run
	pub middlewares: &'static [&'static str],
	/// Options of `http.services` that can run (`health_check`, `sticky`, `balance`, `outlier_detection`,
	/// `protocol`, `tls`)
	pub services: &'static [&'static str],
	/// Other `http` options for the Gateway API (#224, #226-#235): `headers_add`, `redirect_status`,
	/// `route_timeouts`, `server_middlewares`, `server_status`, `retry_status`; `misdirected`
	/// (`tls.misdirected`, v0.4.3); `path_normalize` (paths and hosts normalised before routing),
	/// `raw_path` (`http.raw_path`, to turn it off), `strict_path` (`http.strict_path`), `identity_headers` (identity headers of the
	/// rule's authentication middlewares dropped from every request) and `http_timeouts`
	/// (`global.http.timeouts`), all v0.4.17 (#320); `pre_routing` (`http.pre_routing`, v0.4.22, #386)
	pub http_options: &'static [&'static str],
	/// Middleware kinds that `servers[].middlewares` may use (#229; `cors`, `redirect_scheme`,
	/// `redirect_regex` and `mirror` since v0.4.3)
	pub server_middleware_kinds: &'static [&'static str],
	/// Middleware kinds that `http.pre_routing` may use (v0.4.22, #386)
	pub pre_routing_kinds: &'static [&'static str],
	/// Options of `forward_auth` (v0.4.3, the Gateway API's ExternalAuth): `service`, `grpc`,
	/// `client_request`, `allow_status`, `forward_body`, `all_response_headers`
	pub forward_auth: &'static [&'static str],
	/// `targets` and `balance` of `tls.routes[]` (#234)
	pub tls_route_targets: bool,
	/// `upstream` of `tls.routes[]` (v0.4.7, the Gateway API's BackendTLSPolicy on a TLSRoute terminated by rproxy)
	pub tls_route_upstream: bool,
	/// Modes of `tls.client_auth` that can run (`optional_no_verify`, #238)
	pub client_auth_modes: &'static [&'static str],
	// v0.4 (docs/DESIGN-v0.4.md)
	/// `PUT /rulesets/{name}` and the other rule set endpoints (#28)
	pub rulesets: bool,
	/// `labels` of a rule (#28, #166)
	pub labels: bool,
	/// `conditions` in the rule view (#28)
	pub conditions: bool,
	/// `GET /readyz` (#28)
	pub readyz: bool,
	/// `limits` of a rule (#165)
	pub limits: bool,
	/// `bandwidth` of a rule (#166)
	pub bandwidth: bool,
	/// `geoip` of a rule and `global.geoip` (#168; the middleware is in `middlewares`)
	pub geoip: bool,
	/// `outlier_detection` of an L4 rule (#170; services' is in `services`)
	pub outlier_detection: bool,
	/// `dry_run`, `POST /config/plan`, `--check-config --diff` (#169)
	pub dry_run: bool,
	/// Storing API-created rules in `rproxy_rules` (#144)
	pub persistence: bool,
	/// Client certificates for the control API (#167)
	pub client_cert_auth: bool,
	/// `token.expiring` / `token.expired` (#167)
	pub token_expiry: bool,
	/// Locking out sources that keep failing authentication (#167)
	pub api_lockout: bool,
	/// Live upgrade by handing the sockets over (#174)
	pub handoff: bool,
	/// Container self-update (#174)
	pub self_update: bool,
	/// Keys of `global.performance` applied from the settings file (#194, #184)
	pub performance: &'static [&'static str],
	/// `RPROXY_SHUTDOWN_DELAY` / `RPROXY_SHUTDOWN_DRAIN` (v0.4.1, docs/DESIGN-v0.4.x.md 2.)
	pub graceful_shutdown: bool,
	/// Stored certificates: `PUT /certs/{name}`, `{"cert": name}` in rules (v0.4.2, #240)
	pub cert_store: bool,
	/// Rule sets of `persist: true` tokens kept in `rproxy_rule_sets` (v0.4.2, #241)
	pub ruleset_persistence: bool,
	/// The token file is re-read when it changes, without SIGHUP
	/// (`RPROXY_TOKENS_CHECK_SECS`; v0.4.2, #253)
	pub tokens_reload: bool,
	/// `listen_freebind` of a rule: listening on an address not on the host yet (IP_FREEBIND; v0.4.3)
	pub listen_freebind: bool,
	/// `connect_timeout` of an L4 tcp rule: how long a connection to a target may take (v0.4.3)
	pub connect_timeout: bool,
	/// `proxy_protocol` of a tcp rule: PROXY v1 / v2 headers read from trusted front ends (#296)
	pub proxy_protocol_in: bool,
	/// `source_ip` of `tls.routes[]` relayed at L4 (passthrough routes, routes of `sni`; #297)
	pub route_source_ip: bool,
	/// `proxy_protocol` of a udp rule: PROXY v2 (DGRAM) headers in front of each datagram from trusted front ends (#312)
	pub proxy_protocol_in_udp: bool,
	/// Rules from the API may not name files of the certificate store, the ACME storage or the
	/// settings' secrets, `allow_certs` tokens no file at all, and an OIDC client secret file
	/// keeps to one use (`403 protected_file`, `403 file_not_allowed`, `409 secret_reuse`; #319)
	pub protected_files: bool,
	/// A token may not name a key or secret file a rule of another owner names (another
	/// token's, a rule set's of another token, the settings file's) without `admin`
	/// (`409 file_in_use`; #323)
	pub file_owners: bool,
	/// Rules restored from the database that do not validate are shown in `GET /rules` as
	/// failed with the reason; `DELETE` removes them, `PATCH` fixes them (#327)
	pub invalid_restored: bool,
	/// `GET` / `PATCH /config/global`: the `global` items the settings file leaves out are
	/// set through the API, stored with the rules and put in force while running (#342)
	pub global_api: bool,
	/// `max_connections` of L4 `targets[]` (also of `tls.routes[]`) and of `http` services'
	/// `servers[]`: a full target is skipped by every `balance`, all full is refused
	/// (`reason: target_full`); `stats.targets[].full` (#341)
	pub target_max_connections: bool,
	/// All `cache` middlewares of the process together keep at most `RPROXY_CACHE_MAX_MEMORY`
	/// (`global.cache_max_memory` in `GET /config/global`, live); `rproxy_http_cache_memory_bytes` (#349)
	pub cache_process_memory: bool,
	/// `idle_timeout` (default 1h) and `half_close_timeout` (default 1 min) of an L4 tcp rule
	/// (`0s` none), TCP keepalive on both sockets and a 30 s connect timeout by default (#353)
	pub tcp_idle_timeout: bool,
	/// The control API's limits (#358): `max_rules` / `max_rulesets` of the token file,
	/// `RPROXY_MAX_RULES` / `_LISTENERS` / `_RULESETS` (`409 limit`), `listen_freebind` for
	/// `admin`, `allow_freebind` and (rule sets) `allow_rulesets` tokens, route, middleware and
	/// service names the API is sent without control characters, white space, `"`, `\` and the like
	pub control_limits: bool,
	/// Limits on what one client can hold of an `http` rule (#356): `global.http.timeouts`'s
	/// `write_stall`, `upgraded_idle` and `http2_max_streams`, `mirror`'s `max_in_flight`, upgraded connections in the rule's `limits`,
	/// `timeouts.request` over the middlewares, `stats.http.mirror_dropped`
	pub http_stream_limits: bool,
	/// `connect_timeout` in the `options` of rows of the UI's database (`forward_rules`) is restored
	/// (#379, the UI's #184); before, such a row was refused (unknown key) and not restored
	pub db_connect_timeout: bool,
	/// `global.geoip` through `PATCH /config/global` and a reload of the settings file, while
	/// running: the databases are opened again and swapped (#345); removing a database the
	/// rules' geoip lists need is `409 in_use`; databases set through the API are files right
	/// in `RPROXY_API_GEOIP_DIR`
	pub global_api_geoip: bool,
	/// `global.acme` through `PATCH /config/global` (only over the Unix socket by default) and a
	/// reload of the settings file, while running (#345): rebuilt and swapped (orders in flight
	/// give up and remove their TXT records); taking away a resolver or names the rules use is
	/// `409 in_use`; files only right in `RPROXY_API_ACME_DIR`, no inline secret, no `key_file`;
	/// `http01_listen` within `RPROXY_MAX_LISTENERS`
	pub global_api_acme: bool,
	/// `GET` / `PUT` / `DELETE /rules/{key}/overlay`: routes, services, middlewares and
	/// `tls.routes` added through the API on a static rule's listener, tried after the file's
	/// (the file wins on names); stored in `rproxy_rule_overlays` (#397)
	pub static_overlay: bool,
	/// An overlay on a static `http` rule with `terminate` takes `tls.routes` that are all
	/// `passthrough: true` (v0.5.5, docs/DESIGN-v0.5.md 9.5): names relayed as raw TLS before
	/// http; the names the settings file serves (`tls.routes`, `Host(...)`, its certificates)
	/// stay the file's, `*` is refused, wildcards are refused with a `HostRegexp` in the file
	pub overlay_http_passthrough: bool,
	/// A token other than `admin` changes and deletes only the rules and overlays it made
	/// (`403 not_owner`); rules whose creator is not known only with the token's
	/// `allow_restored` (#401)
	pub rule_owners: bool,
	/// `group` of a token in the token file: the tokens of a group change and delete what the
	/// others made, too (rules, rule sets, overlays; v0.5.5)
	pub token_groups: bool,
	/// A rule's `etag` (its settings) in the view and the `ETag` of `GET /rules/{key}`;
	/// `If-Match` of `PATCH` / `DELETE /rules/{key}` (`412 precondition_failed`); `updated_by`
	/// and `updated_at` in the view (v0.5.5)
	pub rule_etag: bool,
	/// `global.acme.key_type`: `p256` (the default) or `p384` for the certificates ACME
	/// obtains; DTLS takes ECDSA P-384 keys too (#432)
	pub acme_key_type: bool,
	/// `key_exchange` (`post_quantum` / `classic`) of `tls.upstream`, `tls.routes[].upstream`
	/// and a service's `tls`, and `global.tls_client.key_exchange`: the key exchange where
	/// rproxy is the TLS client; X25519MLKEM768 by default (#439)
	pub tls_key_exchange: bool,
	/// Values of `tls.dtls_engine` (a udp `terminate` rule's DTLS implementation) to choose
	/// from: `dtls13` (DTLS 1.3 and 1.2, X25519MLKEM768, stateless cookies; #442). `webrtc`
	/// up to v0.5.2; from v0.5.3 it is in `dtls_engines_deprecated` instead
	pub dtls_engines: &'static [&'static str],
	/// The `tls.dtls_engine` of a rule that leaves it out: `dtls13` (from v0.5.0; `webrtc`
	/// only when written, up to v0.5.2)
	pub dtls_engine_default: &'static str,
	/// Values of `tls.upstream.dtls_engine` (the DTLS implementation towards the backend of a
	/// udp `terminate` rule with `upstream.tls`) to choose from: `dtls13` (v0.5.2; `webrtc`
	/// too up to v0.5.2)
	pub dtls_upstream_engines: &'static [&'static str],
	/// The `tls.upstream.dtls_engine` of a rule that leaves it out: `dtls13` from v0.5.3
	/// (`webrtc` in v0.5.2)
	pub dtls_upstream_engine_default: &'static str,
	/// Values of `tls.dtls_engine` and `tls.upstream.dtls_engine` that are still read (and
	/// shown as written) but deprecated: they run the default (`dtls13`), with a warning
	/// (`rule.deprecated`). `webrtc` from v0.5.3 (the webrtc-rs `dtls` crate is gone)
	pub dtls_engines_deprecated: &'static [&'static str],
}

/// Every name of `Features::dtls_engines` and `Features::dtls_upstream_engines`.
const DTLS_ENGINES: &[&str] = &["dtls13"];

/// Every name of `Features::dtls_engines_deprecated` (`DtlsEngine::DEPRECATED`).
const DTLS_ENGINES_DEPRECATED: &[&str] = &["webrtc"];

/// `Features::dtls_engine_default`: what a rule without `tls.dtls_engine` runs.
const DTLS_ENGINE_DEFAULT: &str = crate::tls::config::DtlsEngine::DEFAULT.as_str();

/// `Features::dtls_upstream_engine_default`: what `tls.upstream` without `dtls_engine` runs.
const DTLS_UPSTREAM_ENGINE_DEFAULT: &str = crate::tls::config::DtlsEngine::UPSTREAM_DEFAULT.as_str();

/// Every name of `Features::forward_auth`.
const FORWARD_AUTH: &[&str] = &["service", "grpc", "client_request", "allow_status", "forward_body", "all_response_headers"];

/// Every name of `Features::http_options`.
const HTTP_OPTIONS: &[&str] =
	&[
		"headers_add", "redirect_status", "route_timeouts", "server_middlewares", "server_status", "retry_status", "misdirected",
		"path_normalize", "raw_path", "identity_headers", "http_timeouts", "strict_path",
		"pre_routing",
	];

/// `features.performance`: the `global.performance` keys this build applies;
/// `dpdk` only in builds with the `dpdk` feature (#261).
#[cfg(not(feature = "dpdk"))]
const PERFORMANCE: &[&str] = &["workers", "udp_shards", "cpu_affinity", "busy_poll_usecs", "splice", "xdp"];
#[cfg(feature = "dpdk")]
const PERFORMANCE: &[&str] = &["workers", "udp_shards", "cpu_affinity", "busy_poll_usecs", "splice", "xdp", "dpdk"];

impl Features {
	pub const CURRENT: Features =
		Features {
		http: true,
		http3: true,
		acme: true,
		tls_options: true,
		middlewares: &[
			"redirect_scheme", "redirect_regex", "ip_allow", "headers", "strip_prefix", "add_prefix", "replace_path",
			"replace_path_regex", "respond", "rate_limit", "in_flight", "crowdsec", "compress", "buffering", "retry",
			"circuit_breaker", "errors", "basic_auth", "forward_auth", "oidc", "geoip", "cors", "mirror",
			"replace_host", "cache",
		],
		services: &["health_check", "sticky", "balance", "outlier_detection", "protocol", "tls"],
		http_options: HTTP_OPTIONS,
		server_middleware_kinds: crate::l7::SERVER_MIDDLEWARES,
		pre_routing_kinds: crate::l7::PRE_ROUTING_MIDDLEWARES,
		forward_auth: FORWARD_AUTH,
		tls_route_targets: true,
		tls_route_upstream: true,
		client_auth_modes: &["none", "optional", "required", "optional_no_verify"],
		rulesets: true,
		labels: true,
		conditions: true,
		readyz: true,
		limits: true,
		bandwidth: true,
		geoip: true,
		outlier_detection: true,
		dry_run: true,
		persistence: true,
		client_cert_auth: true,
		token_expiry: true,
		api_lockout: true,
		handoff: true,
		self_update: true,
		performance: PERFORMANCE,
		graceful_shutdown: true,
		cert_store: true,
		ruleset_persistence: true,
		tokens_reload: true,
		listen_freebind: crate::net::listen::FREEBIND,
		connect_timeout: true,
		proxy_protocol_in: true,
		route_source_ip: true,
		proxy_protocol_in_udp: true,
		protected_files: true,
		file_owners: true,
		invalid_restored: true,
		global_api: true,
		target_max_connections: true,
		cache_process_memory: true,
		tcp_idle_timeout: true,
		control_limits: true,
		http_stream_limits: true,
		db_connect_timeout: true,
		global_api_geoip: true,
		global_api_acme: true,
		static_overlay: true,
		overlay_http_passthrough: true,
		rule_owners: true,
		token_groups: true,
		rule_etag: true,
		acme_key_type: true,
		tls_key_exchange: true,
		dtls_engines: DTLS_ENGINES,
		dtls_engine_default: DTLS_ENGINE_DEFAULT,
		dtls_upstream_engines: DTLS_ENGINES,
		dtls_upstream_engine_default: DTLS_UPSTREAM_ENGINE_DEFAULT,
		dtls_engines_deprecated: DTLS_ENGINES_DEPRECATED,
	};

	/// Everything the settings can describe; for registering a startup rule
	/// that this build cannot run as failed, with the reason.
	pub const ALL: Features = Features {
		http: true,
		http3: true,
		acme: true,
		tls_options: true,
		middlewares: &[
			"redirect_scheme", "redirect_regex", "rate_limit", "in_flight", "crowdsec", "ip_allow", "headers",
			"forward_auth", "oidc", "basic_auth", "strip_prefix", "add_prefix", "replace_path", "replace_path_regex",
			"compress", "buffering", "retry", "circuit_breaker", "errors", "respond", "geoip", "cors", "mirror",
			"replace_host", "cache",
		],
		services: &["health_check", "sticky", "balance", "outlier_detection", "protocol", "tls"],
		http_options: HTTP_OPTIONS,
		server_middleware_kinds: crate::l7::SERVER_MIDDLEWARES,
		pre_routing_kinds: crate::l7::PRE_ROUTING_MIDDLEWARES,
		forward_auth: FORWARD_AUTH,
		tls_route_targets: true,
		tls_route_upstream: true,
		client_auth_modes: &["none", "optional", "required", "optional_no_verify"],
		rulesets: true,
		labels: true,
		conditions: true,
		readyz: true,
		limits: true,
		bandwidth: true,
		geoip: true,
		outlier_detection: true,
		dry_run: true,
		persistence: true,
		client_cert_auth: true,
		token_expiry: true,
		api_lockout: true,
		handoff: true,
		self_update: true,
		performance: &["workers", "udp_shards", "cpu_affinity", "busy_poll_usecs", "splice", "xdp", "dpdk"],
		graceful_shutdown: true,
		cert_store: true,
		ruleset_persistence: true,
		tokens_reload: true,
		listen_freebind: true,
		connect_timeout: true,
		proxy_protocol_in: true,
		route_source_ip: true,
		proxy_protocol_in_udp: true,
		protected_files: true,
		file_owners: true,
		invalid_restored: true,
		global_api: true,
		target_max_connections: true,
		cache_process_memory: true,
		tcp_idle_timeout: true,
		control_limits: true,
		http_stream_limits: true,
		db_connect_timeout: true,
		global_api_geoip: true,
		global_api_acme: true,
		static_overlay: true,
		overlay_http_passthrough: true,
		rule_owners: true,
		token_groups: true,
		rule_etag: true,
		acme_key_type: true,
		tls_key_exchange: true,
		dtls_engines: DTLS_ENGINES,
		dtls_engine_default: DTLS_ENGINE_DEFAULT,
		dtls_upstream_engines: DTLS_ENGINES,
		dtls_upstream_engine_default: DTLS_UPSTREAM_ENGINE_DEFAULT,
		dtls_engines_deprecated: DTLS_ENGINES_DEPRECATED,
	};

	/// The first setting in `tls` / `http` that this build cannot run.
	pub fn check(&self, tls: &TlsSpec, http: Option<&HttpSpec>) -> Result<(), ApiError> {
		let missing = |what: &str| {
			Err(ApiError::unsupported(format!("{what} is not available in this version (see GET /capabilities features)")))
		};
		if !self.acme && tls.certificates.iter().any(|c| c.acme.is_some()) {
			return missing("an acme certificate");
		}
		if !self.tls_options && tls.options.is_some() {
			return missing("tls.options");
		}
		if let Some(h) = http {
			if !self.http {
				return missing("http (L7 routing)");
			}
			if h.http3 && !self.http3 {
				return missing("http3");
			}
			if let Some(kind) = h.middleware_kinds().find(|k| !self.middlewares.contains(k)) {
				return missing(&format!("the {kind} middleware"));
			}
			for (name, s) in &h.services {
				for (option, used) in [
					("health_check", s.health_check.is_some()),
					("sticky", s.sticky.is_some()),
					("outlier_detection", s.outlier_detection.is_some()),
					("protocol", !s.protocol.is_default()),
					("tls", s.tls.is_some()),
				] {
					if used && !self.services.contains(&option) {
						return missing(&format!("service {name}: {option}"));
					}
				}
			}
			if let Some(option) = h.options_used().into_iter().find(|o| !self.http_options.contains(o)) {
				return missing(&format!("http option {option}"));
			}
			if let Some(option) = h.forward_auth_used().into_iter().find(|o| !self.forward_auth.contains(o)) {
				return missing(&format!("forward_auth option {option}"));
			}
		}
		if tls.misdirected.is_some() && !self.http_options.contains(&"misdirected") {
			return missing("tls.misdirected");
		}
		if !self.tls_route_targets && tls.routes.iter().any(|r| !r.targets.is_empty()) {
			return missing("targets of tls.routes");
		}
		if !self.tls_route_upstream && tls.routes.iter().any(|r| r.upstream.is_some()) {
			return missing("upstream of tls.routes");
		}
		if !self.route_source_ip && tls.routes.iter().any(|r| r.source_ip.is_some()) {
			return missing("source_ip of tls.routes");
		}
		let route_kx = tls.routes.iter().any(|r| r.upstream.as_ref().is_some_and(|u| u.key_exchange.is_some()));
		let service_kx = http.is_some_and(|h| h.services.values().any(|s| s.tls.as_ref().is_some_and(|t| t.key_exchange.is_some())));
		if !self.tls_key_exchange && (tls.upstream.key_exchange.is_some() || route_kx || service_kx) {
			return missing("key_exchange of the TLS towards the backends");
		}
		// a deprecated value still loads (it runs the default, v0.5.3)
		let known = |e: &&str, list: &[&str]| list.contains(e) || self.dtls_engines_deprecated.contains(e);
		if let Some(engine) = tls.dtls_engine.map(|e| e.as_str()).filter(|e| !known(e, self.dtls_engines)) {
			return missing(&format!("tls.dtls_engine {engine}"));
		}
		if let Some(engine) = tls.upstream.dtls_engine.map(|e| e.as_str()).filter(|e| !known(e, self.dtls_upstream_engines)) {
			return missing(&format!("tls.upstream.dtls_engine {engine}"));
		}
		let mode = serde_json::to_value(tls.client_auth.mode).ok();
		if let Some(m) = mode.as_ref().and_then(|v| v.as_str()).filter(|m| !self.client_auth_modes.contains(m)) {
			return missing(&format!("tls.client_auth.mode {m}"));
		}
		Ok(())
	}

	/// The first v0.4 setting of a rule (docs/DESIGN-v0.4.md) that this build cannot run.
	pub fn check_v04(&self, spec: &RuleSpec) -> Result<(), ApiError> {
		for (what, used, available) in [
			("listen_freebind (IP_FREEBIND: Linux)", spec.listen_freebind, self.listen_freebind),
			("connect_timeout", spec.connect_timeout.is_some(), self.connect_timeout),
			("idle_timeout", spec.idle_timeout.is_some(), self.tcp_idle_timeout),
			("half_close_timeout", spec.half_close_timeout.is_some(), self.tcp_idle_timeout),
			("proxy_protocol", spec.proxy_protocol.is_some(), self.proxy_protocol_in),
			("proxy_protocol of a udp rule", spec.proxy_protocol.is_some() && spec.key.protocol == Protocol::Udp, self.proxy_protocol_in_udp),
			("labels", !spec.labels.is_empty(), self.labels),
			("limits", spec.limits.is_some(), self.limits),
			("bandwidth", spec.bandwidth.is_some(), self.bandwidth),
			("geoip", spec.geoip.is_some(), self.geoip),
			("outlier_detection", spec.outlier_detection.is_some(), self.outlier_detection),
		] {
			if used && !available {
				return Err(ApiError::unsupported(format!(
					"{what} is not available in this version (see GET /capabilities features)"
				)));
			}
		}
		Ok(())
	}
}

/// The v0.4 settings of a rule (docs/DESIGN-v0.4.md), validated; `{}` (no
/// limits, no lists) becomes `None`.
#[derive(Clone, Debug, Default)]
pub struct V04Settings {
	pub limits: Option<LimitsSpec>,
	pub bandwidth: Option<BandwidthSpec>,
	pub geoip: Option<GeoipSpec>,
	pub outlier_detection: Option<L4OutlierSpec>,
}

impl V04Settings {
	pub fn validate(self, protocol: Protocol, http: bool, labels: &Labels) -> Result<V04Settings, ApiError> {
		crate::core::ruleset::validate_labels(labels)?;
		let limits = self.limits.filter(|l| !l.is_empty());
		if let Some(l) = &limits {
			l.validate(protocol)?;
		}
		let bandwidth = self.bandwidth.filter(|b| !b.is_empty());
		if let Some(b) = &bandwidth {
			b.validate()?;
		}
		let geoip = self.geoip.filter(|g| !g.is_empty());
		if let Some(g) = &geoip {
			g.validate("geoip")?;
		}
		let outlier_detection = self.outlier_detection.filter(|o| !o.is_empty());
		if let Some(o) = &outlier_detection {
			if http {
				return Err(ApiError::invalid(
					"outlier_detection of a rule is not used with http; use http.services.<name>.outlier_detection",
				));
			}
			o.validate()?;
		}
		Ok(V04Settings { limits, bandwidth, geoip, outlier_detection })
	}
}

/// A rule as accepted from the API or the database.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct RuleRequest {
	pub protocol: Protocol,
	pub listen_addr: String,
	pub listen_port: u16,
	/// Last port of a range; ports map one to one onto `remote_port` upwards.
	pub listen_port_end: Option<u16>,
	/// More addresses to listen on with the same port or range, e.g. an IPv6
	/// address next to an IPv4 `listen_addr` (#99).
	#[serde(default)]
	pub extra_listen_addrs: Vec<String>,
	/// Listen even while the addresses are not on the host (IP_FREEBIND / IPV6_FREEBIND), such as
	/// a VIP another node holds now (v0.4.3).
	#[serde(default)]
	pub listen_freebind: bool,
	/// The backend; left out on `http` rules, whose backends are `http.services`,
	/// and on rules with `targets`.
	#[serde(default)]
	pub remote_addr: String,
	#[serde(default)]
	pub remote_port: u16,
	/// Several backends instead of `remote_addr` / `remote_port` (#98).
	#[serde(default)]
	pub targets: Vec<TargetSpec>,
	/// How connections are spread over `targets`.
	#[serde(default)]
	pub balance: Balance,
	/// TCP connection checks of the backends.
	#[serde(default)]
	pub health_check: Option<HealthCheckSpec>,
	/// How long a connection to a target may take before the next one is tried (tcp, not http;
	/// v0.4.3). Left out: 5 s with other targets to fall back on, else the OS's.
	#[serde(default)]
	pub connect_timeout: Option<String>,
	/// How long a relayed connection may move nothing either way (tcp, not http; #353).
	/// Left out: 1h; `0s`: no limit.
	#[serde(default)]
	pub idle_timeout: Option<String>,
	/// After one side has finished sending (a half-close), how long the other may move
	/// nothing (tcp, not http; #353). Left out: 1 min; `0s`: only `idle_timeout`.
	#[serde(default)]
	pub half_close_timeout: Option<String>,
	#[serde(default)]
	pub source_ip: SourceIp,
	pub udp_idle_secs: Option<u64>,
	pub tls: Option<TlsSpec>,
	pub starttls: Option<StartTls>,
	pub starttls_required: Option<bool>,
	/// Client addresses allowed to connect (CIDR or single IP); empty means everyone.
	#[serde(default)]
	pub allow_from: Vec<String>,
	/// PROXY v1 / v2 headers to read from the front ends in `from` (tcp; #296).
	#[serde(default)]
	pub proxy_protocol: Option<ProxyProtocolSpec>,
	/// L7 routing (v0.3): routes, services and middlewares.
	#[serde(default)]
	pub http: Option<HttpSpec>,
	/// Refuse clients blocked by the CrowdSec decisions (`global.crowdsec`) right
	/// after accepting them, before TLS (UDP: drop their datagrams).
	#[serde(default)]
	pub crowdsec: bool,
	/// Free-form marks (owner, tenant, controller) shown in logs and `/metrics` (#28, #166).
	#[serde(default)]
	pub labels: Labels,
	/// Connection / datagram limits, whole rule and per source (#165).
	#[serde(default)]
	pub limits: Option<LimitsSpec>,
	/// Bandwidth limits, whole rule and per source (#166).
	#[serde(default)]
	pub bandwidth: Option<BandwidthSpec>,
	/// Country / ASN allow and deny lists, checked right after accepting (#168).
	#[serde(default)]
	pub geoip: Option<GeoipSpec>,
	/// Passive health checks of the targets (#170).
	#[serde(default)]
	pub outlier_detection: Option<L4OutlierSpec>,
}

/// Where a rule came from.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Origin {
	/// Created through the API or restored from the database.
	#[default]
	Dynamic,
	/// From the static rules file; the API cannot change it.
	Static,
	/// Created through the API and stored in rproxy's own table (#144, v0.4).
	Api,
}

/// A validated rule.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuleSpec {
	pub key: Key,
	/// Number of consecutive ports, 1 for a single port.
	pub port_count: u16,
	/// More addresses listening with the same ports as `key.listen`.
	pub extra_listen: Vec<IpAddr>,
	/// `listen_freebind`: the sockets bind addresses that are not on the host (yet).
	pub listen_freebind: bool,
	/// The backend; with `targets`, the first target (for logs and older clients).
	pub remote_host: String,
	pub remote_port: u16,
	/// Several backends; empty when the rule has just `remote_addr` / `remote_port`.
	pub targets: Vec<TargetSpec>,
	pub balance: Balance,
	pub health_check: Option<HealthCheckSpec>,
	/// `connect_timeout` (tcp rules without http).
	pub connect_timeout: Option<Duration>,
	/// `idle_timeout` (tcp rules without http): `None` left out (the default), zero no limit.
	pub idle_timeout: Option<Duration>,
	/// `half_close_timeout`, as `idle_timeout`.
	pub half_close_timeout: Option<Duration>,
	pub source_ip: SourceIp,
	pub udp_idle: Duration,
	pub tls: TlsSpec,
	pub starttls: Option<StartTls>,
	pub starttls_required: bool,
	pub allow_from: Vec<Cidr>,
	/// `proxy_protocol` (tcp, udp): whose PROXY headers are read.
	pub proxy_protocol: Option<ProxyProtocol>,
	pub http: Option<HttpSpec>,
	pub crowdsec: bool,
	pub labels: Labels,
	pub limits: Option<LimitsSpec>,
	pub bandwidth: Option<BandwidthSpec>,
	pub geoip: Option<GeoipSpec>,
	pub outlier_detection: Option<L4OutlierSpec>,
	pub origin: Origin,
	/// The rule set (`PUT /rulesets/{name}`) that owns the rule (#28); such a
	/// rule is changed only through its set.
	pub ruleset: Option<String>,
}

impl RuleSpec {
	/// Every address the rule listens on: `key.listen`'s first, then `extra_listen`.
	pub fn listen_ips(&self) -> Vec<IpAddr> {
		std::iter::once(self.key.listen.ip()).chain(self.extra_listen.iter().copied()).collect()
	}

	/// Whether IPv6 listeners take `IPV6_V6ONLY`: with more than one address, so
	/// `0.0.0.0` and `::` can listen side by side. A lone `::` keeps the OS default.
	pub fn v6only(&self) -> bool {
		!self.extra_listen.is_empty()
	}

	/// The TLS settings to run with: an `http` rule that terminates TLS offers
	/// HTTP/2 and HTTP/1.1 by ALPN unless `alpn` says otherwise.
	pub fn runtime_tls(&self) -> TlsSpec {
		let mut tls = self.tls.clone();
		if self.http.is_some() && tls.mode == TlsMode::Terminate && tls.alpn.is_empty() {
			tls.alpn = vec!["h2".into(), "http/1.1".into()];
		}
		tls
	}

	/// Some target (`targets`, `tls.routes[].targets`) or `http` server has `max_connections` (#341).
	pub fn has_target_caps(&self) -> bool {
		self.targets.iter().chain(self.tls.routes.iter().flat_map(|r| &r.targets)).any(|t| t.max_connections.is_some())
			|| self.http.as_ref().is_some_and(|h| h.services.values().flat_map(|s| &s.servers).any(|s| s.max_connections.is_some()))
	}

	/// The backends to spread connections over: `targets`, or the single
	/// `remote_addr` / `remote_port`; none for `http` rules.
	pub fn members(&self) -> Vec<TargetSpec> {
		if !self.targets.is_empty() {
			return self.targets.clone();
		}
		if self.http.is_some() || self.remote_host.is_empty() {
			return vec![];
		}
		vec![TargetSpec { addr: self.remote_host.clone(), port: self.remote_port, weight: None, backup: false, max_connections: None }]
	}

	pub fn remote(&self) -> String {
		match self.remote_host.parse::<IpAddr>() {
			Ok(IpAddr::V6(ip)) => SocketAddr::new(IpAddr::V6(ip), self.remote_port).to_string(),
			_ => format!("{}:{}", self.remote_host, self.remote_port),
		}
	}
}

pub fn parse_listen(addr: &str, port: u16) -> Result<SocketAddr, ApiError> {
	let ip: IpAddr = addr
		.trim_matches(|c| c == '[' || c == ']')
		.parse()
		.map_err(|_| ApiError::invalid(format!("listen_addr must be an IP address: {addr}")))?;
	if port == 0 {
		return Err(ApiError::invalid("listen_port must be 1-65535"));
	}
	Ok(SocketAddr::new(ip, port))
}

pub fn validate_remote(host: &str, port: u16) -> Result<String, ApiError> {
	let host = host.trim().trim_matches(|c| c == '[' || c == ']');
	if host.is_empty() || host.len() > 253 || host.contains(char::is_whitespace) || host.contains('/') {
		return Err(ApiError::invalid(format!("invalid remote_addr: {host}")));
	}
	if port == 0 {
		return Err(ApiError::invalid("remote_port must be 1-65535"));
	}
	Ok(host.to_string())
}

/// The backend of a rule: `remote_addr` / `remote_port`, or nothing for `http` rules.
pub fn validate_target(host: &str, port: u16, http: bool) -> Result<String, ApiError> {
	if !http {
		return validate_remote(host, port);
	}
	if !host.trim().is_empty() || port != 0 {
		return Err(ApiError::invalid("remote_addr / remote_port are not used with http; put the backends in http.services"));
	}
	Ok(String::new())
}

/// The backends of a rule: `remote_addr` / `remote_port` or `targets` (exactly
/// one of them), none for `http` rules. Returns the host and port shown as the
/// rule's `remote_addr` / `remote_port` (the first target with `targets`).
pub fn validate_backends(
	host: &str,
	port: u16,
	targets: &mut [TargetSpec],
	http: bool,
	port_count: u16,
) -> Result<(String, u16), ApiError> {
	if targets.is_empty() {
		let host = validate_target(host, port, http)?;
		return Ok((host, port));
	}
	if http {
		return Err(ApiError::invalid("targets are not used with http; put the backends in http.services"));
	}
	if !host.trim().is_empty() || port != 0 {
		return Err(ApiError::invalid("give remote_addr / remote_port or targets, not both"));
	}
	balance::validate_targets(targets, port_count)?;
	Ok((targets[0].addr.clone(), targets[0].port))
}

/// What an `http` rule cannot combine with: the backend is chosen per request.
pub fn check_http_tls(tls: &TlsSpec, source_ip: SourceIp, http: &HttpSpec) -> Result<(), ApiError> {
	if http.http3 && tls.mode != TlsMode::Terminate {
		return Err(ApiError::tls_config("http3 needs tls mode terminate (QUIC is always encrypted)"));
	}
	if http.http3 && source_ip == SourceIp::Transparent {
		return Err(ApiError::unsupported("http3 cannot be combined with source_ip transparent"));
	}
	if tls.routes.iter().any(|r| !r.passthrough) {
		return Err(ApiError::tls_config(
			"http rules route by match; only passthrough tls.routes are used (use Host(...) in http.routes)",
		));
	}
	if tls.unmatched == crate::tls::config::Unmatched::Reject {
		return Err(ApiError::tls_config("http rules answer unmatched names with http.default; unmatched: reject is not used"));
	}
	if tls.upstream.tls {
		return Err(ApiError::tls_config("http rules pick TLS towards a backend by its URL (https://); tls.upstream.tls is not used"));
	}
	if matches!(source_ip, SourceIp::ProxyV1 | SourceIp::ProxyV2) {
		return Err(ApiError::invalid("http rules send the client address in X-Forwarded-For; source_ip proxy_v1 / proxy_v2 is not used"));
	}
	Ok(())
}

/// Most extra listen addresses a rule may have.
pub const MAX_EXTRA_LISTEN: usize = 16;

/// `extra_listen_addrs`: IP addresses, none twice and none equal to `listen_addr`.
pub fn validate_extra_listen(primary: IpAddr, addrs: &[String]) -> Result<Vec<IpAddr>, ApiError> {
	if addrs.len() > MAX_EXTRA_LISTEN {
		return Err(ApiError::invalid(format!("extra_listen_addrs takes at most {MAX_EXTRA_LISTEN} addresses")));
	}
	let mut out: Vec<IpAddr> = vec![];
	for a in addrs {
		let ip: IpAddr = a
			.trim()
			.trim_matches(|c| c == '[' || c == ']')
			.parse()
			.map_err(|_| ApiError::invalid(format!("extra_listen_addrs must be IP addresses: {a}")))?;
		if ip == primary || out.contains(&ip) {
			return Err(ApiError::invalid(format!("{ip} is listed twice (listen_addr and extra_listen_addrs)")));
		}
		out.push(ip);
	}
	Ok(out)
}

/// With `transparent`, the connection to the backend is made from the client's
/// address, so each extra listening family needs a backend of that family.
/// Backends given by name are resolved later and not checked here.
pub fn check_transparent_families(extra: &[IpAddr], members: &[TargetSpec], caps: &Caps) -> Result<(), ApiError> {
	let literals: Vec<IpAddr> = members.iter().filter_map(|m| m.addr.trim_matches(|c| c == '[' || c == ']').parse().ok()).collect();
	for ip in extra {
		if ip.is_ipv6() && !caps.transparent_ipv6 {
			return Err(ApiError::unsupported(format!(
				"transparent over IPv6 ({ip} in extra_listen_addrs) is not available (needs IPV6_TRANSPARENT: Linux, CAP_NET_ADMIN and IPv6)"
			)));
		}
		if !members.is_empty() && literals.len() == members.len() && !literals.iter().any(|t| t.is_ipv6() == ip.is_ipv6()) {
			return Err(ApiError::invalid(format!(
				"transparent needs a backend of the same address family as each listen address; {ip} has none"
			)));
		}
	}
	Ok(())
}

/// The shortest and longest `connect_timeout`.
pub const CONNECT_TIMEOUT_RANGE: (Duration, Duration) = (Duration::from_millis(100), Duration::from_secs(600));

/// `connect_timeout`: a duration (`100ms`-`10m`) of a tcp rule without `http`; `0s` (or left out)
/// is none (the default).
pub fn validate_connect_timeout(v: Option<&str>, protocol: Protocol, http: bool) -> Result<Option<Duration>, ApiError> {
	let Some(s) = v else { return Ok(None) };
	let d = crate::l7::parse_duration(s.trim()).map_err(|e| ApiError::invalid(format!("connect_timeout: {e}")))?;
	if d.is_zero() {
		return Ok(None);
	}
	if protocol != Protocol::Tcp {
		return Err(ApiError::invalid("connect_timeout is for tcp rules (udp does not connect)"));
	}
	if http {
		return Err(ApiError::invalid("connect_timeout of a rule is not used with http; use http.services.<name>.timeouts.connect"));
	}
	let (min, max) = CONNECT_TIMEOUT_RANGE;
	if d < min || d > max {
		return Err(ApiError::invalid("connect_timeout must be 100ms-10m"));
	}
	Ok(Some(d))
}

/// The shortest `idle_timeout` / `half_close_timeout` other than `0s` (none).
pub const MIN_RELAY_TIMEOUT: Duration = Duration::from_secs(1);

/// `idle_timeout` / `half_close_timeout` (`what`): `0s` (no limit) or a duration of at least
/// 1s of a tcp rule without `http` (#353; `http` rules have `global.http.timeouts`). Left out
/// is the default (`None`).
pub fn validate_relay_timeout(what: &str, v: Option<&str>, protocol: Protocol, http: bool) -> Result<Option<Duration>, ApiError> {
	let Some(s) = v else { return Ok(None) };
	let d = crate::l7::parse_duration(s.trim()).map_err(|e| ApiError::invalid(format!("{what}: {e}")))?;
	if protocol != Protocol::Tcp {
		return Err(ApiError::invalid(format!("{what} is for tcp rules (udp has udp_idle_secs)")));
	}
	if http {
		return Err(ApiError::invalid(format!("{what} of a rule is not used with http; use global.http.timeouts")));
	}
	if !d.is_zero() && d < MIN_RELAY_TIMEOUT {
		return Err(ApiError::invalid(format!("{what} must be 0s (no limit) or at least 1s")));
	}
	Ok(Some(d))
}

/// A duration as `connect_timeout` shows it: `2s`, `1500ms`.
pub fn show_duration(d: Duration) -> String {
	let ms = d.as_millis();
	if ms.is_multiple_of(1000) { format!("{}s", ms / 1000) } else { format!("{ms}ms") }
}

pub fn validate_udp_idle(secs: Option<u64>) -> Result<Duration, ApiError> {
	let secs = secs.unwrap_or(DEFAULT_UDP_IDLE_SECS);
	if secs == 0 || secs > MAX_UDP_IDLE_SECS {
		return Err(ApiError::invalid(format!("udp_idle_secs must be 1-{MAX_UDP_IDLE_SECS}")));
	}
	Ok(Duration::from_secs(secs))
}

pub fn port_count(start: u16, end: Option<u16>, remote_port: u16, caps: &Caps) -> Result<u16, ApiError> {
	let Some(end) = end else { return Ok(1) };
	if end < start {
		return Err(ApiError::invalid("listen_port_end must not be below listen_port"));
	}
	let count = end - start + 1;
	if count > caps.max_range_ports {
		return Err(ApiError::invalid(format!("a range may hold at most {} ports", caps.max_range_ports)));
	}
	if u32::from(remote_port) + u32::from(count) - 1 > 65_535 {
		return Err(ApiError::invalid("remote_port + range length exceeds 65535"));
	}
	Ok(count)
}

impl RuleRequest {
	pub fn validate(self, caps: &Caps) -> Result<RuleSpec, ApiError> {
		let transparent_available = caps.transparent;
		let listen = parse_listen(&self.listen_addr, self.listen_port)?;
		let extra_listen = validate_extra_listen(listen.ip(), &self.extra_listen_addrs)?;
		let udp_idle = validate_udp_idle(self.udp_idle_secs)?;
		// every target's port must leave room for the range
		let highest = self.targets.iter().map(|t| t.port).max().unwrap_or(self.remote_port);
		let port_count = port_count(self.listen_port, self.listen_port_end, highest, caps)?;
		let mut targets = self.targets;
		let (remote_host, remote_port) =
			validate_backends(&self.remote_addr, self.remote_port, &mut targets, self.http.is_some(), port_count)?;
		if let Some(h) = &self.health_check {
			if self.http.is_some() {
				return Err(ApiError::invalid("health_check of a rule is not used with http; use http.services.<name>.health_check"));
			}
			h.validate(self.protocol)?;
		}
		let connect_timeout = validate_connect_timeout(self.connect_timeout.as_deref(), self.protocol, self.http.is_some())?;
		let idle_timeout = validate_relay_timeout("idle_timeout", self.idle_timeout.as_deref(), self.protocol, self.http.is_some())?;
		let half_close_timeout =
			validate_relay_timeout("half_close_timeout", self.half_close_timeout.as_deref(), self.protocol, self.http.is_some())?;
		let allow_from = cidr::parse_list(&self.allow_from)?;
		let proxy_protocol = crate::net::proxy_in::validate(self.proxy_protocol)?;
		let tls = self.tls.unwrap_or_default();
		tlsconf::validate_range(self.protocol, &tls, self.starttls, port_count)?;
		if tls.misdirected.is_some() && self.http.is_none() {
			return Err(ApiError::tls_config("tls.misdirected needs http (it answers HTTP requests with 421)"));
		}
		if self.starttls.is_none() && self.starttls_required == Some(false) {
			return Err(ApiError::invalid("starttls_required needs starttls"));
		}
		if let Some(http) = &self.http {
			if self.protocol != Protocol::Tcp {
				return Err(ApiError::invalid("http needs protocol tcp (HTTP/3 is http.http3 on the same rule)"));
			}
			if tls.mode == TlsMode::Sni {
				return Err(ApiError::tls_config("http needs tls mode terminate (or no TLS for plain HTTP)"));
			}
			if self.starttls.is_some() {
				return Err(ApiError::invalid("http and starttls cannot be combined"));
			}
			if port_count > 1 {
				return Err(ApiError::invalid("http rules take a single port"));
			}
			check_http_tls(&tls, self.source_ip, http)?;
			http.validate()?;
		}
		let v04 = V04Settings {
			limits: self.limits,
			bandwidth: self.bandwidth,
			geoip: self.geoip,
			outlier_detection: self.outlier_detection,
		}
		.validate(self.protocol, self.http.is_some(), &self.labels)?;
		caps.features.check(&tls, self.http.as_ref())?;
		match (self.protocol, self.source_ip) {
			(Protocol::Udp, SourceIp::ProxyV1) => {
				return Err(ApiError::unsupported("PROXY protocol v1 is text over tcp; use proxy_v2 for udp"));
			}
			// the header would end up inside the backend's DTLS
			(Protocol::Udp, SourceIp::ProxyV2) if tls.upstream.tls => {
				return Err(ApiError::unsupported("proxy_v2 over udp cannot be combined with upstream.tls (DTLS to the backend)"));
			}
			(_, SourceIp::Transparent) if !transparent_available => {
				return Err(ApiError::unsupported(
					"transparent is not available (needs Linux and CAP_NET_ADMIN)",
				));
			}
			(_, SourceIp::Transparent) if !listen.is_ipv4() && !caps.transparent_ipv6 => {
				return Err(ApiError::unsupported(
					"transparent over IPv6 is not available (needs IPV6_TRANSPARENT: Linux, CAP_NET_ADMIN and IPv6)",
				));
			}
			_ => {}
		}
		let spec = RuleSpec {
			key: Key { protocol: self.protocol, listen },
			port_count,
			extra_listen,
			listen_freebind: self.listen_freebind,
			remote_host,
			remote_port,
			targets,
			balance: self.balance,
			health_check: self.health_check,
			connect_timeout,
			idle_timeout,
			half_close_timeout,
			source_ip: self.source_ip,
			udp_idle,
			tls,
			starttls: self.starttls,
			// only SMTP may continue without TLS
			starttls_required: self.starttls != Some(StartTls::Smtp) || self.starttls_required.unwrap_or(true),
			allow_from,
			proxy_protocol,
			http: self.http,
			crowdsec: self.crowdsec,
			labels: self.labels,
			limits: v04.limits,
			bandwidth: v04.bandwidth,
			geoip: v04.geoip,
			outlier_detection: v04.outlier_detection,
			origin: Origin::Dynamic,
			ruleset: None,
		};
		if spec.source_ip == SourceIp::Transparent {
			check_transparent_families(&spec.extra_listen, &spec.members(), caps)?;
		}
		caps.features.check_v04(&spec)?;
		Ok(spec)
	}
}

#[derive(Clone, Debug, Deserialize)]
pub struct UpdateRequest {
	#[serde(default)]
	pub remote_addr: String,
	#[serde(default)]
	pub remote_port: u16,
	/// Several targets instead of remote_addr / remote_port. The backends
	/// (remote_addr or targets, balance, health_check) are replaced as a whole:
	/// `balance` left out is round_robin, `health_check` left out is none.
	#[serde(default)]
	pub targets: Vec<TargetSpec>,
	pub balance: Option<Balance>,
	pub health_check: Option<HealthCheckSpec>,
	/// Replaces `connect_timeout` when present (`0s` removes it; left out keeps it).
	pub connect_timeout: Option<String>,
	/// Replaces `idle_timeout` when present (`0s`: no limit; left out keeps it).
	pub idle_timeout: Option<String>,
	/// Replaces `half_close_timeout` when present (`0s`: only `idle_timeout`; left out keeps it).
	pub half_close_timeout: Option<String>,
	pub udp_idle_secs: Option<u64>,
	pub source_ip: Option<SourceIp>,
	/// Cannot change; accepted only if it matches (like `source_ip`).
	pub listen_freebind: Option<bool>,
	/// Replaces the TLS settings (with `starttls` / `starttls_required`) when present.
	pub tls: Option<TlsSpec>,
	pub starttls: Option<StartTls>,
	pub starttls_required: Option<bool>,
	/// The range cannot change; accepted only if it matches.
	pub listen_port_end: Option<u16>,
	/// Replaces the allowed client addresses when present.
	pub allow_from: Option<Vec<String>>,
	/// Replaces `proxy_protocol` when present (`{}` removes it).
	pub proxy_protocol: Option<ProxyProtocolSpec>,
	/// Replaces the L7 routing when present (v0.3).
	pub http: Option<HttpSpec>,
	/// Turns the CrowdSec check at accept time on or off when present.
	pub crowdsec: Option<bool>,
	/// Replaces the extra listen addresses when present (`[]` removes them all).
	pub extra_listen_addrs: Option<Vec<String>>,
	/// v0.4: each replaces the current value when present (`{}` removes it).
	pub labels: Option<Labels>,
	pub limits: Option<LimitsSpec>,
	pub bandwidth: Option<BandwidthSpec>,
	pub geoip: Option<GeoipSpec>,
	pub outlier_detection: Option<L4OutlierSpec>,
}

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum State {
	Running,
	Failed,
}

/// Counters since the rule started (for dashboards).
#[derive(Clone, Debug, Default, Serialize)]
pub struct RuleStats {
	pub total_connections: u64,
	pub rx_bytes: u64,
	pub tx_bytes: u64,
	pub tls_failures: u64,
	/// Refused by allow_from, `crowdsec` or `unmatched: reject` (UDP: datagrams).
	pub denied: u64,
	/// UDP datagrams rproxy dropped (a session's queue full, or sending failed).
	pub dropped: u64,
	/// Connections / datagrams refused by `limits` (#165, v0.4).
	#[serde(skip_serializing_if = "Option::is_none")]
	pub limited: Option<u64>,
	/// When these counters started, in Unix seconds; kept over a handoff (#166, v0.4).
	#[serde(skip_serializing_if = "Option::is_none")]
	pub counters_since: Option<u64>,
	/// Requests of an `http` rule, in total and by route.
	#[serde(skip_serializing_if = "Option::is_none")]
	pub http: Option<crate::l7::access::HttpStatsView>,
	/// State of each backend, for rules with `targets` or `health_check` (or a target's `max_connections`).
	#[serde(skip_serializing_if = "Vec::is_empty")]
	pub targets: Vec<balance::TargetStatus>,
	/// State of the targets of `tls.routes[]` with several `targets` or a `max_connections` (#341),
	/// in the order of `tls.routes`.
	#[serde(skip_serializing_if = "Vec::is_empty")]
	pub tls_routes: Vec<RouteTargetsStatus>,
}

/// The targets of one `tls.routes[]` entry (`stats.tls_routes`, #341).
#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct RouteTargetsStatus {
	/// The route's names (`server_name` or `server_names`), lower-cased.
	pub server_names: Vec<String>,
	pub targets: Vec<balance::TargetStatus>,
}

/// A rule as returned by the API.
#[derive(Clone, Debug, Serialize)]
pub struct RuleView {
	pub protocol: Protocol,
	pub listen_addr: String,
	pub listen_port: u16,
	pub listen_port_end: Option<u16>,
	#[serde(skip_serializing_if = "Vec::is_empty")]
	pub extra_listen_addrs: Vec<String>,
	/// Shown only when true (v0.4.3).
	#[serde(skip_serializing_if = "std::ops::Not::not")]
	pub listen_freebind: bool,
	pub remote_addr: String,
	pub remote_port: u16,
	#[serde(skip_serializing_if = "Vec::is_empty")]
	pub targets: Vec<TargetSpec>,
	/// Shown with `targets`.
	#[serde(skip_serializing_if = "Option::is_none")]
	pub balance: Option<Balance>,
	#[serde(skip_serializing_if = "Option::is_none")]
	pub health_check: Option<HealthCheckSpec>,
	#[serde(skip_serializing_if = "Option::is_none")]
	pub connect_timeout: Option<String>,
	/// Shown when set (left out: the default, 1h).
	#[serde(skip_serializing_if = "Option::is_none")]
	pub idle_timeout: Option<String>,
	/// Shown when set (left out: the default, 1 min).
	#[serde(skip_serializing_if = "Option::is_none")]
	pub half_close_timeout: Option<String>,
	pub source_ip: &'static str,
	pub udp_idle_secs: u64,
	pub tls: TlsSpec,
	pub starttls: Option<StartTls>,
	pub starttls_required: bool,
	pub allow_from: Vec<String>,
	#[serde(skip_serializing_if = "Option::is_none")]
	pub proxy_protocol: Option<ProxyProtocolSpec>,
	#[serde(skip_serializing_if = "Option::is_none")]
	pub http: Option<HttpSpec>,
	#[serde(skip_serializing_if = "std::ops::Not::not")]
	pub crowdsec: bool,
	#[serde(skip_serializing_if = "Labels::is_empty")]
	pub labels: Labels,
	#[serde(skip_serializing_if = "Option::is_none")]
	pub limits: Option<LimitsSpec>,
	#[serde(skip_serializing_if = "Option::is_none")]
	pub bandwidth: Option<BandwidthSpec>,
	#[serde(skip_serializing_if = "Option::is_none")]
	pub geoip: Option<GeoipSpec>,
	#[serde(skip_serializing_if = "Option::is_none")]
	pub outlier_detection: Option<L4OutlierSpec>,
	pub origin: Origin,
	/// A static rule's overlay added through the API (#397): whether it applies, what it adds.
	#[serde(skip_serializing_if = "Option::is_none")]
	pub overlay: Option<crate::core::overlay::OverlaySummary>,
	/// The rule set (`PUT /rulesets/{name}`) the rule belongs to (#28, v0.4).
	#[serde(skip_serializing_if = "Option::is_none")]
	pub ruleset: Option<String>,
	/// Gateway API style conditions (#28, v0.4).
	#[serde(skip_serializing_if = "Vec::is_empty")]
	pub conditions: Vec<crate::core::ruleset::Condition>,
	/// Whether the rule is stored in `rproxy_rules`, by whom and when (#144, v0.4).
	#[serde(skip_serializing_if = "Option::is_none")]
	pub persisted: Option<bool>,
	#[serde(skip_serializing_if = "Option::is_none")]
	pub created_by: Option<String>,
	#[serde(skip_serializing_if = "Option::is_none")]
	pub created_at: Option<u64>,
	/// The token that changed the rule last, and when (v0.5.5): `api` rules and `dynamic` ones a
	/// token made, as `created_by`.
	#[serde(skip_serializing_if = "Option::is_none")]
	pub updated_by: Option<String>,
	#[serde(skip_serializing_if = "Option::is_none")]
	pub updated_at: Option<u64>,
	/// The etag of the rule's settings (v0.5.5, `features.rule_etag`; `config::plan::etag`):
	/// what `If-Match` of a `PATCH` / `DELETE` is compared with.
	#[serde(skip_serializing_if = "Option::is_none")]
	pub etag: Option<String>,
	pub state: State,
	pub error: Option<String>,
	pub resolved: Vec<String>,
	pub connections: u64,
	/// Every target is down (#115): rules with several targets or a health check
	/// (`stats.targets`). False for other rules and while failed.
	pub all_targets_down: bool,
	/// `http` services with `health_check` that have no server up (#115).
	#[serde(skip_serializing_if = "Vec::is_empty")]
	pub down_services: Vec<String>,
	pub stats: RuleStats,
	/// When the listener started, in Unix seconds (null while failed).
	pub started_at: Option<u64>,
	/// Expiry of the certificates the rule uses (terminate); filled in by the registry.
	#[serde(skip_serializing_if = "Vec::is_empty")]
	pub cert_status: Vec<crate::tls::certstore::CertStatusView>,
	/// State of the rule's ACME certificates (`tls.certificates[].acme`); filled in by the registry.
	#[serde(skip_serializing_if = "Vec::is_empty")]
	pub acme: Vec<crate::acme::CertStatus>,
}

/// The body a PATCH (`UpdateRequest`) makes of a rule's body that did not validate
/// (#327): each field the PATCH has replaces the body's, the backends (`remote_addr` /
/// `targets`, `balance`, `health_check`) as a whole as in every PATCH. Nothing runs, so
/// `source_ip`, `listen_freebind` and `listen_port_end` may change too.
pub fn patched_request(mut body: RuleRequest, req: UpdateRequest) -> RuleRequest {
	body.remote_addr = req.remote_addr;
	body.remote_port = req.remote_port;
	body.targets = req.targets;
	body.balance = req.balance.unwrap_or_default();
	body.health_check = req.health_check;
	if req.connect_timeout.is_some() {
		body.connect_timeout = req.connect_timeout;
	}
	if req.idle_timeout.is_some() {
		body.idle_timeout = req.idle_timeout;
	}
	if req.half_close_timeout.is_some() {
		body.half_close_timeout = req.half_close_timeout;
	}
	if req.udp_idle_secs.is_some() {
		body.udp_idle_secs = req.udp_idle_secs;
	}
	if let Some(s) = req.source_ip {
		body.source_ip = s;
	}
	if let Some(f) = req.listen_freebind {
		body.listen_freebind = f;
	}
	if req.listen_port_end.is_some() {
		body.listen_port_end = req.listen_port_end;
	}
	if req.tls.is_some() {
		body.tls = req.tls;
		body.starttls = req.starttls;
		body.starttls_required = req.starttls_required;
	}
	if let Some(list) = req.allow_from {
		body.allow_from = list;
	}
	if let Some(pp) = req.proxy_protocol {
		// `{}` removes it (as in a PATCH of a running rule: an empty one is none)
		body.proxy_protocol = Some(pp);
	}
	if req.http.is_some() {
		body.http = req.http;
	}
	if let Some(on) = req.crowdsec {
		body.crowdsec = on;
	}
	if let Some(list) = req.extra_listen_addrs {
		body.extra_listen_addrs = list;
	}
	if let Some(labels) = req.labels {
		body.labels = labels;
	}
	if req.limits.is_some() {
		body.limits = req.limits;
	}
	if req.bandwidth.is_some() {
		body.bandwidth = req.bandwidth;
	}
	if req.geoip.is_some() {
		body.geoip = req.geoip;
	}
	if req.outlier_detection.is_some() {
		body.outlier_detection = req.outlier_detection;
	}
	body
}

impl RuleView {
	/// A rule restored that did not validate (#327): failed with the reason, its body
	/// as stored (what it leaves out at the defaults of a new rule).
	pub fn invalid(req: &RuleRequest, key: Key, origin: Origin, error: String) -> Self {
		RuleView {
			protocol: key.protocol,
			listen_addr: key.listen.ip().to_string(),
			listen_port: key.listen.port(),
			listen_port_end: req.listen_port_end,
			extra_listen_addrs: req.extra_listen_addrs.clone(),
			listen_freebind: req.listen_freebind,
			remote_addr: req.remote_addr.clone(),
			remote_port: req.remote_port,
			targets: req.targets.clone(),
			balance: (!req.targets.is_empty()).then_some(req.balance),
			health_check: req.health_check.clone(),
			connect_timeout: req.connect_timeout.clone(),
			idle_timeout: req.idle_timeout.clone(),
			half_close_timeout: req.half_close_timeout.clone(),
			source_ip: req.source_ip.as_str(),
			udp_idle_secs: req.udp_idle_secs.unwrap_or(DEFAULT_UDP_IDLE_SECS),
			tls: req.tls.clone().unwrap_or_default(),
			starttls: req.starttls,
			starttls_required: req.starttls != Some(StartTls::Smtp) || req.starttls_required.unwrap_or(true),
			allow_from: req.allow_from.clone(),
			proxy_protocol: req.proxy_protocol.clone(),
			http: req.http.clone(),
			crowdsec: req.crowdsec,
			labels: req.labels.clone(),
			limits: req.limits.clone(),
			bandwidth: req.bandwidth.clone(),
			geoip: req.geoip.clone(),
			outlier_detection: req.outlier_detection.clone(),
			origin,
			ruleset: None,
			overlay: None,
			conditions: vec![],
			persisted: None,
			created_by: None,
			created_at: None,
			updated_by: None,
			updated_at: None,
			etag: None,
			state: State::Failed,
			error: Some(error),
			resolved: vec![],
			connections: 0,
			all_targets_down: false,
			down_services: vec![],
			stats: RuleStats::default(),
			started_at: None,
			cert_status: vec![],
			acme: vec![],
		}
	}

	pub fn new(spec: &RuleSpec, state: State, error: Option<String>, resolved: &[SocketAddr], connections: u64) -> Self {
		RuleView {
			protocol: spec.key.protocol,
			listen_addr: spec.key.listen.ip().to_string(),
			listen_port: spec.key.listen.port(),
			listen_port_end: (spec.port_count > 1).then(|| spec.key.listen.port() + spec.port_count - 1),
			extra_listen_addrs: spec.extra_listen.iter().map(|ip| ip.to_string()).collect(),
			listen_freebind: spec.listen_freebind,
			remote_addr: spec.remote_host.clone(),
			remote_port: spec.remote_port,
			targets: spec.targets.clone(),
			balance: (!spec.targets.is_empty()).then_some(spec.balance),
			health_check: spec.health_check.clone(),
			connect_timeout: spec.connect_timeout.map(show_duration),
			idle_timeout: spec.idle_timeout.map(show_duration),
			half_close_timeout: spec.half_close_timeout.map(show_duration),
			source_ip: spec.source_ip.as_str(),
			udp_idle_secs: spec.udp_idle.as_secs(),
			tls: spec.tls.clone(),
			starttls: spec.starttls,
			starttls_required: spec.starttls_required,
			allow_from: spec.allow_from.iter().map(|c| c.to_string()).collect(),
			proxy_protocol: spec.proxy_protocol.as_ref().map(|p| p.view()),
			http: spec.http.clone(),
			crowdsec: spec.crowdsec,
			labels: spec.labels.clone(),
			limits: spec.limits.clone(),
			bandwidth: spec.bandwidth.clone(),
			geoip: spec.geoip.clone(),
			outlier_detection: spec.outlier_detection.clone(),
			origin: spec.origin,
			ruleset: spec.ruleset.clone(),
			overlay: None,
			conditions: vec![],
			persisted: None,
			created_by: None,
			created_at: None,
			updated_by: None,
			updated_at: None,
			etag: None,
			state,
			error,
			resolved: resolved.iter().map(|a| a.to_string()).collect(),
			connections,
			all_targets_down: false,
			down_services: vec![],
			stats: RuleStats::default(),
			started_at: None,
			cert_status: vec![],
			acme: vec![],
		}
	}
}

#[cfg(test)]
mod tests {
	use super::*;

	/// v0.5.3: `features` lists the DTLS values to choose (`dtls13`) apart from the deprecated
	/// ones (`webrtc`, `DtlsEngine::DEPRECATED`), and both still pass the check of this build
	#[test]
	fn deprecated_dtls_engines_still_load() {
		use crate::tls::config::DtlsEngine;
		let names: Vec<&str> = DtlsEngine::DEPRECATED.iter().map(|e| e.as_str()).collect();
		assert_eq!(Features::CURRENT.dtls_engines_deprecated, names.as_slice());
		assert_eq!(Features::CURRENT.dtls_engines, ["dtls13"]);
		assert_eq!(Features::CURRENT.dtls_upstream_engines, ["dtls13"]);
		assert_eq!((Features::CURRENT.dtls_engine_default, Features::CURRENT.dtls_upstream_engine_default), ("dtls13", "dtls13"));
		for engine in ["webrtc", "dtls13"] {
			let tls: TlsSpec = serde_json::from_value(serde_json::json!({
				"mode": "terminate", "dtls_engine": engine, "upstream": {"tls": true, "dtls_engine": engine}
			}))
			.unwrap();
			assert!(Features::CURRENT.check(&tls, None).is_ok(), "{engine}");
			let deprecated = tls.deprecated_dtls_engines();
			let fields: Vec<&str> = deprecated.iter().map(|(f, _)| *f).collect();
			if engine == "webrtc" {
				assert_eq!(fields, ["tls.dtls_engine", "tls.upstream.dtls_engine"]);
			} else {
				assert!(fields.is_empty());
			}
			// shown as written
			assert_eq!(serde_json::to_value(&tls).unwrap()["dtls_engine"], engine);
			assert_eq!(tls.dtls_engine.map(DtlsEngine::effective), Some(DtlsEngine::Dtls13));
		}
	}

	/// #327: a PATCH over a stored body that did not validate: the fields it has, the
	/// targets as a whole, `{}` removing `proxy_protocol`.
	#[test]
	fn a_patch_over_a_stored_body() {
		let mut body = req();
		body.allow_from = vec!["not-an-address".into()];
		body.udp_idle_secs = Some(0);
		body.labels = serde_json::from_value(serde_json::json!({"team": "a"})).unwrap();
		body.proxy_protocol = serde_json::from_value(serde_json::json!({"from": ["10.0.0.1"]})).unwrap();
		let patch: UpdateRequest = serde_json::from_value(serde_json::json!({
			"remote_addr": "10.0.0.2", "remote_port": 81, "allow_from": [], "proxy_protocol": {}, "source_ip": "proxy_v2"
		}))
		.unwrap();
		let out = patched_request(body, patch);
		assert_eq!((out.remote_addr.as_str(), out.remote_port), ("10.0.0.2", 81));
		assert!(out.allow_from.is_empty());
		assert_eq!(out.udp_idle_secs, Some(0), "left as stored");
		assert_eq!(out.labels.len(), 1, "left as stored");
		assert_eq!(out.source_ip, SourceIp::ProxyV2);
		let caps = Caps { transparent: false, transparent_ipv6: false, max_range_ports: 100, features: Features::CURRENT };
		assert!(out.clone().validate(&caps).unwrap_err().message.contains("udp_idle_secs"));
		let fixed = patched_request(out, serde_json::from_value(serde_json::json!({"remote_addr": "10.0.0.2", "remote_port": 81, "udp_idle_secs": 30})).unwrap());
		let spec = fixed.validate(&caps).unwrap();
		assert!(spec.proxy_protocol.is_none(), "{{}} removed it");
	}

	fn req() -> RuleRequest {
		RuleRequest {
			protocol: Protocol::Tcp,
			listen_addr: "127.0.0.1".into(),
			listen_port: 8888,
			listen_port_end: None,
			extra_listen_addrs: vec![],
			listen_freebind: false,
			remote_addr: "example.com".into(),
			remote_port: 80,
			targets: vec![],
			balance: Balance::RoundRobin,
			health_check: None,
			connect_timeout: None,
			idle_timeout: None,
			half_close_timeout: None,
			source_ip: SourceIp::Proxy,
			udp_idle_secs: None,
			tls: None,
			starttls: None,
			starttls_required: None,
			allow_from: vec![],
			proxy_protocol: None,
			http: None,
			crowdsec: false,
			labels: Default::default(),
			limits: None,
			bandwidth: None,
			geoip: None,
			outlier_detection: None,
		}
	}

	#[test]
	fn protocol_is_case_insensitive() {
		let r: RuleRequest = serde_json::from_str(
			r#"{"protocol":"TCP","listen_addr":"0.0.0.0","listen_port":1,"remote_addr":"a","remote_port":2}"#,
		)
		.unwrap();
		assert_eq!(r.protocol, Protocol::Tcp);
		assert_eq!(r.source_ip, SourceIp::Proxy);
	}

	#[test]
	fn defaults_udp_idle() {
		let spec = req().validate(&Caps::default()).unwrap();
		assert_eq!(spec.udp_idle, Duration::from_secs(DEFAULT_UDP_IDLE_SECS));
	}

	#[test]
	fn rejects_hostname_listen_and_zero_ports() {
		let mut r = req();
		r.listen_addr = "localhost".into();
		assert_eq!(r.validate(&Caps::default()).unwrap_err().code, "invalid");
		let mut r = req();
		r.remote_port = 0;
		assert_eq!(r.validate(&Caps::default()).unwrap_err().code, "invalid");
	}

	#[test]
	fn extra_listen_addresses_and_transparent_families() {
		let mut r = req();
		r.remote_addr = "10.0.0.1".into();
		r.extra_listen_addrs = vec!["[2001:db8::5]".into(), "0.0.0.0".into()];
		let spec = r.clone().validate(&Caps::default()).unwrap();
		assert_eq!(spec.extra_listen, vec!["2001:db8::5".parse::<IpAddr>().unwrap(), "0.0.0.0".parse().unwrap()]);
		assert!(spec.v6only());
		assert_eq!(spec.listen_ips().len(), 3);

		// transparent: the IPv6 address has no IPv6 backend
		let caps = Caps { transparent: true, transparent_ipv6: true, ..Default::default() };
		r.source_ip = SourceIp::Transparent;
		assert_eq!(r.clone().validate(&caps).unwrap_err().code, "invalid");
		r.targets = vec![
			TargetSpec { addr: "10.0.0.1".into(), port: 80, weight: None, backup: false, max_connections: None },
			TargetSpec { addr: "2001:db8::10".into(), port: 80, weight: None, backup: false, max_connections: None },
		];
		r.remote_addr = String::new();
		r.remote_port = 0;
		assert!(r.clone().validate(&caps).is_ok());
		let no_v6 = Caps { transparent: true, transparent_ipv6: false, ..Default::default() };
		assert_eq!(r.clone().validate(&no_v6).unwrap_err().code, "unsupported");
		// a backend given by name is not checked here
		r.targets = vec![TargetSpec { addr: "backend.local".into(), port: 80, weight: None, backup: false, max_connections: None }];
		assert!(r.validate(&caps).is_ok());
	}

	#[test]
	fn http_rules_take_their_backends_from_services() {
		let caps = Caps { features: Features::ALL, ..Default::default() };
		let http = || -> HttpSpec {
			serde_json::from_value(serde_json::json!({
				"routes": [{"name": "a", "match": "PathPrefix(`/`)", "service": "s"}],
				"services": {"s": {"servers": [{"url": "http://10.0.0.1"}]}}
			}))
			.unwrap()
		};
		let mut r = req();
		r.remote_addr = String::new();
		r.remote_port = 0;
		assert_eq!(r.clone().validate(&caps).unwrap_err().code, "invalid");
		r.http = Some(http());
		assert_eq!(r.clone().validate(&caps).unwrap().remote_host, "");
		let mut r = req();
		r.http = Some(http());
		let e = r.validate(&caps).unwrap_err();
		assert!(e.message.contains("http.services"), "{}", e.message);
	}

	#[test]
	fn udp_takes_proxy_v2_but_not_v1() {
		let mut r = req();
		r.protocol = Protocol::Udp;
		r.source_ip = SourceIp::ProxyV1;
		assert_eq!(r.clone().validate(&Caps::default()).unwrap_err().code, "unsupported");
		r.source_ip = SourceIp::ProxyV2;
		assert!(r.clone().validate(&Caps::default()).is_ok());
		// the header would end up inside the DTLS to the backend
		let tls = serde_json::from_value(serde_json::json!({"mode": "terminate",
			"certificates": [{"cert_file": "/c.pem", "key_file": "/c.key"}], "upstream": {"tls": true}})).unwrap();
		r.tls = Some(tls);
		assert_eq!(r.validate(&Caps::default()).unwrap_err().code, "unsupported");
	}

	#[test]
	fn transparent_needs_the_capability_of_the_family() {
		let mut r = req();
		r.source_ip = SourceIp::Transparent;
		assert_eq!(r.clone().validate(&Caps::default()).unwrap_err().code, "unsupported");
		assert!(r.clone().validate(&Caps { transparent: true, ..Caps::default() }).is_ok());
		r.listen_addr = "::1".into();
		assert_eq!(r.clone().validate(&Caps { transparent: true, ..Caps::default() }).unwrap_err().code, "unsupported");
		let both = Caps { transparent: true, transparent_ipv6: true, ..Caps::default() };
		assert!(r.validate(&both).is_ok(), "IPv6 with IPV6_TRANSPARENT");
	}

	#[test]
	fn starttls_required_is_only_optional_for_smtp() {
		let terminate = || {
			Some(TlsSpec {
				mode: crate::tls::config::TlsMode::Terminate,
				certificates: vec![crate::tls::config::CertFiles { cert_file: "a".into(), chain_file: None, key_file: "b".into(), ..Default::default() }],
				..Default::default()
			})
		};
		let mut r = req();
		r.tls = terminate();
		r.starttls = Some(StartTls::Imap);
		r.starttls_required = Some(false);
		assert!(r.clone().validate(&Caps::default()).unwrap().starttls_required, "IMAP always requires STARTTLS");
		r.starttls = Some(StartTls::Smtp);
		assert!(!r.clone().validate(&Caps::default()).unwrap().starttls_required);
		r.starttls = None;
		assert_eq!(r.validate(&Caps::default()).unwrap_err().code, "invalid", "starttls_required without starttls");
	}

	#[test]
	fn allow_from_is_parsed() {
		let mut r = req();
		r.allow_from = vec!["172.16.0.0/16".into(), "10.0.0.5".into()];
		let spec = r.clone().validate(&Caps::default()).unwrap();
		assert_eq!(spec.allow_from.len(), 2);
		r.allow_from = vec!["nope".into()];
		assert_eq!(r.validate(&Caps::default()).unwrap_err().code, "invalid");
	}

	#[test]
	fn port_ranges() {
		let mut r = req();
		r.listen_port_end = Some(8899);
		assert_eq!(r.clone().validate(&Caps::default()).unwrap().port_count, 12);
		r.listen_port_end = Some(8000);
		assert_eq!(r.clone().validate(&Caps::default()).unwrap_err().code, "invalid");
		r.listen_port_end = Some(9000);
		let small = Caps { max_range_ports: 10, ..Caps::default() };
		assert_eq!(r.clone().validate(&small).unwrap_err().code, "invalid");
		r.listen_port_end = Some(8889);
		r.remote_port = 65_535;
		assert_eq!(r.validate(&Caps::default()).unwrap_err().code, "invalid");
	}

	#[test]
	fn ipv6_remote_is_bracketed() {
		let mut r = req();
		r.remote_addr = "::1".into();
		assert_eq!(r.validate(&Caps::default()).unwrap().remote(), "[::1]:80");
	}
}
