use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use axum::body::Bytes;
use axum::extract::{ConnectInfo, Extension, Path, Query, Request, State};
use axum::http::{header, Method, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::de::DeserializeOwned;
use serde_json::json;
use tracing::info;

use crate::control::auth::{Principal, Scope, Tokens};
use crate::config::check::Finding;
use crate::config::reload::{ConfigReloader, Outcome};
use crate::error::ApiError;
use crate::logging::Throttle;
use crate::core::registry::Registry;
use crate::core::rule::{parse_listen, Features, Key, Origin, RuleRequest, RuleView, SourceIp, UpdateRequest};

pub struct AppState {
	pub registry: Arc<Registry>,
	pub tokens: Arc<Tokens>,
	/// The settings file (`RPROXY_CONFIG`), for `POST /config/reload`; None when there is none.
	pub reloader: Option<Arc<ConfigReloader>>,
	/// `POST /config/reload` only over the Unix socket (`RPROXY_API_RELOAD_UNIX_ONLY`).
	pub reload_unix_only: bool,
}

/// How a request reached the control API. The Unix socket's router carries
/// `Transport::UnixSocket` as an extension; TCP requests have none.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Transport {
	UnixSocket,
}

type AppResult<T> = Result<T, ApiError>;

/// Who sent a request, for the audit log: the peer's IP address (TCP; the server
/// must give `ConnectInfo<SocketAddr>`), `unix` (the Unix socket) or `unknown`.
#[derive(Clone, Debug)]
pub struct Client(pub String);

impl Client {
	fn of(req: &Request) -> Client {
		if req.extensions().get::<Transport>().is_some() {
			return Client("unix".into());
		}
		match req.extensions().get::<ConnectInfo<SocketAddr>>() {
			Some(ConnectInfo(addr)) => Client(crate::l7::access::canonical(addr.ip()).to_string()),
			None => Client("unknown".into()),
		}
	}
}

/// State of the token check: the app, and the refusals logged per client.
type Guard = (Arc<AppState>, Arc<Throttle<String>>);

pub fn router(state: Arc<AppState>) -> Router {
	let protected = Router::new()
		.route("/capabilities", get(capabilities))
		.route("/openapi.json", get(openapi))
		.route("/config", get(config_status))
		.route("/config/reload", post(config_reload))
		// v0.4.19 (#342): global through the API
		.route("/config/global", get(global_view).patch(global_patch))
		.route("/interfaces", get(interfaces))
		.route("/rules", get(list).post(create))
		.route("/rules/{protocol}/{listen_addr}/{listen_port}", get(get_rule).patch(update).delete(delete))
		.route("/rules/{protocol}/{listen_addr}/{listen_port}/overlay", get(get_overlay).put(put_overlay).delete(delete_overlay))
		.route("/metrics", get(metrics))
		.route("/acme", get(super::acme_api::view))
		.route("/acme/renew", post(super::acme_api::renew))
		.route("/acme/revoke", post(super::acme_api::revoke))
		.route("/acme/accounts/{name}/register", post(super::acme_api::register))
		.route("/acme/accounts/{name}/deactivate", post(super::acme_api::deactivate))
		// v0.4 (docs/DESIGN-v0.4.md): rule sets (#28), plan (#169), upgrade / update (#174)
		.route("/rulesets", get(super::ruleset_api::list))
		.route("/rulesets/{*name}", get(super::ruleset_api::get).put(super::ruleset_api::put).delete(super::ruleset_api::delete).layer(axum::extract::DefaultBodyLimit::max(crate::core::ruleset::MAX_BODY)))
		.route("/config/plan", post(config_plan))
		// v0.4.2 (#240): stored certificates
		.route("/certs", get(super::cert_api::list))
		.route("/certs/{name}", get(super::cert_api::get).put(super::cert_api::put).delete(super::cert_api::delete).layer(axum::extract::DefaultBodyLimit::max(crate::tls::named::MAX_BODY)))
		.route("/admin/upgrade", post(super::upgrade::upgrade))
		.route("/admin/update", get(super::upgrade::update_status).post(super::upgrade::update_now))
		.route("/admin/update/bad", axum::routing::delete(super::upgrade::clear_bad))
		.route_layer(middleware::from_fn_with_state((state.clone(), Arc::new(Throttle::default().under(&crate::logging::CONTROL, "audit"))), require_token));

	Router::new()
		.route("/healthz", get(|| async { "ok" }))
		.route("/readyz", get(super::ruleset_api::readyz))
		.merge(protected)
		.fallback(|| async { ApiError::not_found("no such endpoint") })
		.with_state(state)
}

/// The scope an endpoint needs; `None` for those any accepted token may use.
fn required_scope(method: &Method, path: &str) -> Option<Scope> {
	match path {
		"/capabilities" | "/openapi.json" => None,
		"/metrics" => Some(Scope::MetricsRead),
		// re-reads files on the host: only for administrators
		"/config/reload" | "/config/plan" => Some(Scope::Admin),
		// process-wide settings (#342), some naming secrets: only for administrators
		"/config/global" => Some(Scope::Admin),
		_ if path.starts_with("/admin/") => Some(Scope::Admin),
		// stored certificates (#240): certs:read / certs:write
		"/certs" => Some(Scope::CertsRead),
		_ if path.starts_with("/certs/") && method == Method::GET => Some(Scope::CertsRead),
		_ if path.starts_with("/certs/") => Some(Scope::CertsWrite),
		// the handlers check acme:write (and the Unix socket) themselves, to answer why
		_ if path.starts_with("/acme/") && method == Method::POST => None,
		_ if method == Method::GET => Some(Scope::RulesRead),
		_ => Some(Scope::RulesWrite),
	}
}

/// Checks the bearer token or client certificate, and the scope. Refusals are
/// logged as `event = "audit"` with the client (never the token), at most
/// `Throttle`'s rate per client. Over TCP, sources that keep failing are locked
/// out for a while (#167; never over the Unix socket).
async fn require_token(State((state, refusals)): State<Guard>, mut req: Request, next: Next) -> Response {
	let client = Client::of(&req);
	// the source counted by the lockout: TCP only
	let source = match req.extensions().get::<Transport>() {
		Some(_) => None,
		None => req.extensions().get::<ConnectInfo<SocketAddr>>().map(|ConnectInfo(a)| a.ip()),
	};
	// a connection with a verified client certificate (mTLS) is not locked out: no one
	// guessing tokens from the same address (NAT, a shared /64) has one (security review M4)
	let verified_cert = req.extensions().get::<crate::control::hardening::ClientCert>().is_some_and(|c| !c.names().is_empty());
	if let Some(left) =
		source.filter(|_| state.tokens.enabled() && !verified_cert).and_then(|ip| state.tokens.lockout().locked(ip))
	{
		if let Some(suppressed) = refusals.check(&client.0) {
			info!(event = "audit", client = %client.0, method = %req.method(), path = %req.uri().path(),
				outcome = "locked_out", suppressed);
		}
		let secs = left.as_secs() + u64::from(left.subsec_nanos() > 0);
		let mut res =
			ApiError::locked_out("too many failed authentications from this address; try again later").into_response();
		res.headers_mut().insert(header::RETRY_AFTER, header::HeaderValue::from(secs.max(1)));
		return res;
	}
	let header = req.headers().get(header::AUTHORIZATION).and_then(|v| v.to_str().ok());
	let cert = req.extensions().get::<crate::control::hardening::ClientCert>().cloned().unwrap_or_default();
	let principal = match state.tokens.check_with(header, cert.names()) {
		Ok(p) => p,
		Err(reason) => {
			if let Some(suppressed) = refusals.check(&client.0) {
				info!(event = "audit", client = %client.0, method = %req.method(), path = %req.uri().path(),
					outcome = "unauthorized", reason, suppressed);
			}
			if let Some(ip) = source {
				state.tokens.lockout().failed(ip);
			}
			return ApiError::unauthorized().into_response();
		}
	};
	if let Some(scope) = required_scope(req.method(), req.uri().path()) {
		if !principal.has(scope) {
			if let Some(suppressed) = refusals.check(&client.0) {
				info!(event = "audit", token = %principal.name, auth = principal.auth, client = %client.0, method = %req.method(),
					path = %req.uri().path(), outcome = "forbidden", scope = scope.as_str(), suppressed);
			}
			return ApiError::forbidden(format!("this token lacks the {} scope", scope.as_str())).into_response();
		}
	}
	req.extensions_mut().insert(principal);
	req.extensions_mut().insert(client);
	next.run(req).await
}

/// Refuses a change to rules outside the token's `allow_listen_ports`.
fn check_ports(principal: &Principal, first: u16, last: Option<u16>) -> AppResult<()> {
	let last = last.unwrap_or(first).max(first);
	if principal.may_use_ports(first, last) {
		return Ok(());
	}
	Err(ApiError::forbidden(format!("this token may not use listen port {first}-{last}")))
}

/// `event = "audit"`: who changed which rule, and how it went.
fn audit<T>(principal: &Principal, client: &Client, action: &str, rule: &str, result: &AppResult<T>) {
	audit_of(principal, client, action, rule, result, None);
}

/// `audit` of a change of something a token owns (v0.5.5): with the token's `group` and, when it
/// was another token's, its owner (`created_by`).
fn audit_of<T>(principal: &Principal, client: &Client, action: &str, rule: &str, result: &AppResult<T>, owner: Option<&str>) {
	let (outcome, code) = match result {
		Ok(_) => ("ok", ""),
		// refused by the token's allow_listen_ports, allow_certs, a protected file (#319), or
		// another token's rule (#401, `not_owner`)
		Err(e) if e.status == StatusCode::FORBIDDEN => ("forbidden", e.code),
		Err(e) => ("error", e.code),
	};
	let created_by = owner.filter(|o| !o.is_empty() && *o != principal.name);
	info!(event = "audit", token = %principal.name, auth = principal.auth, client = %client.0, action, rule, outcome, code,
		group = principal.group(), created_by);
}

/// Whose rule, rule set or overlay a change touched (v0.5.5, the audit's `created_by`): noted by
/// the owner checks, also those under the rules lock.
#[derive(Default)]
pub(crate) struct Whose(std::sync::Mutex<Option<String>>);

impl Whose {
	pub(crate) fn note(&self, owner: &str) {
		*self.0.lock().unwrap_or_else(|e| e.into_inner()) = Some(owner.to_string());
	}

	pub(crate) fn get(&self) -> Option<String> {
		self.0.lock().unwrap_or_else(|e| e.into_inner()).clone()
	}
}

/// Parses a JSON body, reporting failures in the API's own error format.
fn parse_body<T: DeserializeOwned>(body: &Bytes) -> AppResult<T> {
	serde_json::from_slice(body).map_err(|e| ApiError::invalid(format!("invalid body: {e}")))
}

fn parse_key(protocol: &str, listen_addr: &str, listen_port: &str) -> AppResult<Key> {
	let port: u16 = listen_port.parse().map_err(|_| ApiError::invalid(format!("invalid port: {listen_port}")))?;
	Ok(Key { protocol: protocol.parse()?, listen: parse_listen(listen_addr, port)? })
}

async fn capabilities(State(state): State<Arc<AppState>>) -> impl IntoResponse {
	let transparent = state.registry.transparent_available();
	let mut source_ip = vec![SourceIp::Proxy, SourceIp::ProxyV1, SourceIp::ProxyV2];
	if transparent {
		source_ip.push(SourceIp::Transparent);
	}
	let names: Vec<&str> = source_ip.iter().map(SourceIp::as_str).collect();
	Json(json!({
		// the release of this build (Cargo.toml); the UI compares it with the
		// oldest rproxy-api it supports (docs/RELEASING.md)
		"version": env!("CARGO_PKG_VERSION"),
		"source_ip": names,
		"transparent": transparent,
		"transparent_ipv6": state.registry.transparent_ipv6_available(),
		"tls_modes": ["passthrough", "sni", "terminate"],
		"dtls": true,
		"starttls": ["smtp", "imap", "pop3"],
		"max_range_ports": state.registry.caps().max_range_ports,
		// v0.3 / v0.4 settings this build can run (docs/DESIGN-v0.3.md, docs/DESIGN-v0.4.md)
		"features": state.registry.caps().features,
		// the kernel fast paths (#260): requested, in use, why not
		"performance": crate::net::offload::probe::capabilities(),
		// the running binary (#174)
		"build": super::upgrade::build_view(),
	}))
}

/// The OpenAPI definition of this API (docs/openapi.json).
const OPENAPI: &str = include_str!("../../docs/openapi.json");

async fn openapi() -> impl IntoResponse {
	([(header::CONTENT_TYPE, "application/json")], OPENAPI)
}

/// How the settings file (`RPROXY_CONFIG`) was last read.
async fn config_status(State(state): State<Arc<AppState>>) -> impl IntoResponse {
	let mut v = match state.registry.config_status() {
		Some(status) => {
			let mut v = serde_json::to_value(status).unwrap_or_default();
			v["configured"] = json!(true);
			v
		}
		None => json!({"configured": false}),
	};
	// global.crowdsec: whether the LAPI answers now (#115)
	if let Some(b) = state.registry.http_global().crowdsec() {
		v["crowdsec"] = serde_json::to_value(b.status()).unwrap_or_default();
	}
	Json(v)
}

/// Applies the settings file again now and answers what happened (the same as
/// the file watcher and SIGHUP do, but the caller learns the result).
async fn config_reload(
	State(state): State<Arc<AppState>>,
	Extension(principal): Extension<Principal>,
	Extension(client): Extension<Client>,
	transport: Option<Extension<Transport>>,
	Query(query): Query<HashMap<String, String>>,
) -> Response {
	let audit = |outcome: &str, code: &str| {
		info!(event = "audit", token = %principal.name, auth = principal.auth, client = %client.0, action = "config.reload", rule = "", outcome, code);
	};
	if state.reload_unix_only && transport.is_none() {
		audit("forbidden", "unix_only");
		return ApiError::forbidden(
			"POST /config/reload is accepted only over the Unix socket (RPROXY_API_SOCKET); set RPROXY_API_RELOAD_UNIX_ONLY=false to allow it over TCP",
		)
		.into_response();
	}
	let Some(reloader) = &state.reloader else {
		audit("error", "no_config");
		return (StatusCode::CONFLICT, Json(json!({"code": "no_config", "error": "no settings file (RPROXY_CONFIG) is configured"})))
			.into_response();
	};
	match crate::config::plan::dry_run(&query) {
		Ok(false) => {}
		Ok(true) => {
			let doc = match crate::config::ConfigDoc::load(reloader.path()) {
				Ok(doc) => doc,
				Err(e) => {
					let (errors, warnings) = reloader.findings().await;
					let error = e.to_string();
					let errors = if errors.is_empty() { vec![Finding { rule: String::new(), message: error.clone() }] } else { errors };
					return plan_failed(crate::config::plan::PlanError { error, errors, warnings });
				}
			};
			return config_plan_answer(&state, reloader.base(), &doc).await;
		}
		Err(e) => return e.into_response(),
	}
	match reloader.reload(true).await {
		Outcome::Applied(applied) => {
			audit("ok", "");
			let (errors, warnings) = reloader.findings().await;
			// applied anyway (e.g. a rule registered as failed): report them as warnings
			let warnings: Vec<_> = errors.into_iter().chain(warnings).collect();
			let mut v = serde_json::to_value(&applied).unwrap_or_default();
			v["warnings"] = json!(warnings);
			(StatusCode::OK, Json(v)).into_response()
		}
		Outcome::Failed(error) => {
			audit("error", "invalid");
			let (errors, warnings) = reloader.findings().await;
			let errors = if errors.is_empty() { vec![Finding { rule: String::new(), message: error.clone() }] } else { errors };
			(StatusCode::BAD_REQUEST, Json(json!({"code": "invalid", "error": error, "errors": errors, "warnings": warnings})))
				.into_response()
		}
		// forced reloads always read the files
		Outcome::Unchanged => (StatusCode::OK, Json(json!({}))).into_response(),
	}
}

/// Refuses a strong operation that did not come over the Unix socket while
/// `RPROXY_API_RELOAD_UNIX_ONLY` is on.
pub(crate) fn unix_only(state: &AppState, over_unix: bool, what: &str) -> AppResult<()> {
	if state.reload_unix_only && !over_unix {
		return Err(ApiError::forbidden(format!(
			"{what} is accepted only over the Unix socket (RPROXY_API_SOCKET); set RPROXY_API_RELOAD_UNIX_ONLY=false to allow it over TCP"
		)));
	}
	Ok(())
}

/// `400 invalid` for settings that would not apply, with what `--check-config` finds.
fn plan_failed(e: crate::config::plan::PlanError) -> Response {
	(StatusCode::BAD_REQUEST, Json(json!({"code": "invalid", "error": e.error, "errors": e.errors, "warnings": e.warnings})))
		.into_response()
}

async fn config_plan_answer(state: &AppState, base: &crate::config::ConfigDoc, doc: &crate::config::ConfigDoc) -> Response {
	match crate::config::plan::plan_config(&state.registry, base, doc).await {
		Ok(plan) => (StatusCode::OK, Json(plan)).into_response(),
		Err(e) => plan_failed(e),
	}
}

/// `POST /config/plan` (#169): the settings in the body against what runs.
async fn config_plan(
	State(state): State<Arc<AppState>>,
	transport: Option<Extension<Transport>>,
	body: Bytes,
) -> AppResult<Response> {
	unix_only(&state, transport.is_some(), "POST /config/plan")?;
	let doc: serde_json::Value = parse_body(&body)?;
	let doc = crate::config::ConfigDoc::from_value(doc).map_err(ApiError::invalid)?;
	let none = crate::config::ConfigDoc::default();
	let base = state.reloader.as_ref().map(|r| r.base()).unwrap_or(&none);
	Ok(config_plan_answer(&state, base, &doc).await)
}

/// `GET /config/global` (#342): every `global` item, its value in force, where it comes
/// from and whether the API may change it.
async fn global_view(State(state): State<Arc<AppState>>) -> impl IntoResponse {
	Json(state.registry.global().view())
}

/// `PATCH /config/global` (#342): sets (null: clears) the API's values of the items the
/// settings file and the environment leave out; the live ones are in force for the next
/// request, connection or session. Stored in `rproxy_global` before the answer.
async fn global_patch(
	State(state): State<Arc<AppState>>,
	Extension(principal): Extension<Principal>,
	Extension(client): Extension<Client>,
	transport: Option<Extension<Transport>>,
	Query(query): Query<HashMap<String, String>>,
	body: Bytes,
) -> AppResult<Response> {
	let body: serde_json::Value = parse_body(&body)?;
	let Some(body) = body.as_object().cloned() else {
		return Err(ApiError::invalid("the body is an object in the shape of global (an item set to null clears it)"));
	};
	let dry_run = crate::config::plan::dry_run(&query)?;
	let secret = crate::config::global::unix_only_items(&body);
	if !secret.is_empty() {
		// the message does not suggest turning the guard off (RPROXY_API_RELOAD_UNIX_ONLY, docs/API.md)
		if state.reload_unix_only && transport.is_none() {
			let e = ApiError::forbidden(format!(
				"{} can be changed only over the Unix socket (RPROXY_API_SOCKET)",
				secret.iter().map(|i| format!("global.{i}")).collect::<Vec<_>>().join(", ")
			));
			info!(event = "audit", token = %principal.name, auth = principal.auth, client = %client.0, action = "config.global", rule = "",
				outcome = "forbidden", code = "unix_only", dry_run);
			return Err(e);
		}
	}
	to_the_end(async move {
		let audit = |outcome: &str, code: &str| {
			info!(event = "audit", token = %principal.name, auth = principal.auth, client = %client.0, action = "config.global", rule = "",
				outcome, code, dry_run);
		};
		// a dry run changes nothing: no turn among the changes to wait for
		let _change = if dry_run { None } else { changing(&state).await? };
		let registry = state.registry.clone();
		let result = registry.global().patch(&registry, &body, &principal.name, dry_run).await;
		let refused = |status: StatusCode, code: &str, error: String, items: Option<&Vec<String>>| {
			let mut v = json!({"code": code, "error": error});
			if let Some(items) = items {
				v["items"] = json!(items);
			}
			(status, Json(v)).into_response()
		};
		use crate::config::global::PatchError;
		let (answer, code) = match result {
			Ok(patched) if dry_run => {
				(Json(json!({"dry_run": true, "changes": patched.changes, "applied": patched.applied})).into_response(), "")
			}
			Ok(patched) => {
				if let Some(store) = registry.persist().filter(|s| s.enabled()) {
					store.save_global(&registry, &principal.name).await;
				}
				let mut v = registry.global().view();
				v["changes"] = json!(patched.changes);
				v["applied"] = json!(patched.applied);
				(Json(v).into_response(), "")
			}
			Err(PatchError::Invalid(e)) => (ApiError::invalid(e).into_response(), "invalid"),
			Err(PatchError::Protected(e)) => (ApiError::protected_file(e).into_response(), "protected_file"),
			Err(PatchError::InUse(e)) => (refused(StatusCode::CONFLICT, "in_use", e, None), "in_use"),
			Err(PatchError::Unavailable(e)) => (refused(StatusCode::BAD_GATEWAY, "crowdsec_unavailable", e, None), "crowdsec_unavailable"),
			Err(PatchError::Limit(e)) => (ApiError::limit(e).into_response(), "limit"),
			Err(PatchError::NotLoaded) => {
				let e = "the stored global values could not be read yet (the database); try again after the next check".to_string();
				(refused(StatusCode::SERVICE_UNAVAILABLE, "not_loaded", e, None), "not_loaded")
			}
			Err(PatchError::Static(items)) => {
				let e = format!("the settings file (or the environment) sets {}; change it there", items.join(", "));
				(refused(StatusCode::CONFLICT, "static", e, Some(&items)), "static")
			}
			Err(PatchError::RestartOnly(items)) => {
				let e = format!("{} are read only at the start; set them in the settings file and restart", items.join(", "));
				(refused(StatusCode::CONFLICT, "restart_only", e, Some(&items)), "restart_only")
			}
		};
		audit(if code.is_empty() { "ok" } else { "error" }, code);
		Ok::<_, ApiError>(answer)
	})
	.await
}

/// Addresses of this host that rules can listen on, and the ones rproxy keeps for itself.
async fn interfaces(State(state): State<Arc<AppState>>) -> AppResult<impl IntoResponse> {
	let mut list: Vec<serde_json::Value> = if_addrs::get_if_addrs()
		.map_err(|e| ApiError::internal(format!("cannot list interfaces: {e}")))?
		.into_iter()
		.filter(|i| i.is_oper_up())
		.map(|i| {
			let ip = i.ip();
			json!({
				"name": i.name,
				"addr": ip.to_string(),
				"family": if ip.is_ipv4() { "ipv4" } else { "ipv6" },
				"loopback": i.is_loopback(),
				"link_local": i.is_link_local(),
			})
		})
		.collect();
	list.sort_by_key(|v| (v["loopback"].as_bool(), v["family"] != "ipv4", v["name"].as_str().map(String::from)));
	let reserved: Vec<serde_json::Value> = state
		.registry
		.reserved()
		.iter()
		.map(|a| json!({"protocol": "tcp", "addr": a.ip().to_string(), "port": a.port(), "purpose": "control API"}))
		// global.acme.http01_listen in force (#345)
		.chain(state.registry.http01_listen().iter().map(|a| {
			json!({"protocol": "tcp", "addr": a.ip().to_string(), "port": a.port(), "purpose": "acme http01_listen"})
		}))
		.collect();
	Ok(Json(json!({ "interfaces": list, "reserved": reserved })))
}

async fn list(State(state): State<Arc<AppState>>) -> impl IntoResponse {
	Json(state.registry.list().await)
}

async fn get_rule(
	State(state): State<Arc<AppState>>,
	Path((protocol, addr, port)): Path<(String, String, String)>,
) -> AppResult<impl IntoResponse> {
	let key = parse_key(&protocol, &addr, &port)?;
	let view = state.registry.get(&key).await?;
	Ok((rule_etag_header(&view), Json(view)))
}

/// A rule's `ETag` (v0.5.5): its `etag` in quotes.
fn rule_etag_header(view: &RuleView) -> [(header::HeaderName, header::HeaderValue); 1] {
	etag_header(&format!("\"{}\"", view.etag.as_deref().unwrap_or_default()))
}

async fn create(
	State(state): State<Arc<AppState>>,
	Extension(principal): Extension<Principal>,
	Extension(client): Extension<Client>,
	Query(query): Query<HashMap<String, String>>,
	body: Bytes,
) -> AppResult<impl IntoResponse> {
	let req: RuleRequest = parse_body(&body)?;
	if let Some(h) = &req.http {
		h.check_names()?;
	}
	if crate::config::plan::dry_run(&query)? {
		check_ports(&principal, req.listen_port, req.listen_port_end)?;
		check_limits(&state, &principal, &req).await?;
		super::acme_api::check_rule_scope(&principal, Some(&req), None)?;
		drop(super::rule_files::check_create(&state.registry, &principal, &req).await?);
		return Ok((StatusCode::OK, Json(crate::config::plan::plan_create(&state.registry, req).await?)).into_response());
	}
	let rule = parse_listen(&req.listen_addr, req.listen_port).map_or_else(|_| req.listen_addr.clone(), |a| a.to_string());
	let rule = format!("{}/{rule}", req.protocol);
	// #144: rules of a persist: true token are stored in rproxy_rules
	let store = state.registry.persist().filter(|_| principal.persist && Features::CURRENT.persistence).cloned();
	let origin = if store.is_some() { Origin::Api } else { Origin::Dynamic };
	to_the_end(async move {
		let _change = changing(&state).await?;
		let result = async {
			check_ports(&principal, req.listen_port, req.listen_port_end)?;
			check_limits(&state, &principal, &req).await?;
			super::acme_api::check_rule_scope(&principal, Some(&req), None)?;
			// the files are counted by other checks until the change is made (#319)
			let _files = super::rule_files::check_create(&state.registry, &principal, &req).await?;
			state.registry.create_by(req, origin, &principal.name).await
		}
		.await;
		audit(&principal, &client, "create", &rule, &result);
		let view = persisted(&state, store.as_deref(), result?, &principal).await;
		Ok((StatusCode::CREATED, rule_etag_header(&view), Json(view)).into_response())
	})
	.await
}

/// The limits of #358 for a new rule (the process's are checked again as it goes into
/// the table): who may ask for `listen_freebind`, and the token's `max_rules`.
async fn check_limits(state: &AppState, principal: &Principal, req: &RuleRequest) -> AppResult<()> {
	crate::core::quota::check_freebind(req.listen_freebind, principal.may_freebind(false))?;
	if principal.max_rules.is_some() {
		let usage = state.registry.usage(&principal.name).await;
		crate::core::quota::check_token("rules", usage.owned + 1, 1, principal.max_rules)?;
	}
	Ok(())
}

/// What a PATCH adds to the listening sockets (`extra_listen_addrs`, `http.http3`) within
/// `RPROXY_MAX_LISTENERS` (#358).
async fn check_update_limits(state: &AppState, key: &Key, req: &UpdateRequest) -> AppResult<()> {
	let Ok((old, new, _, _)) = state.registry.updated_spec(key, req.clone()).await else { return Ok(()) };
	let added = crate::core::quota::sockets(&new).saturating_sub(crate::core::quota::sockets(&old));
	if added > 0 {
		let usage = state.registry.usage("").await;
		crate::core::quota::check_process(usage.rules, 0, usage.sockets + added, added)?;
	}
	Ok(())
}

/// Runs a change to its end in a task of its own: a client that goes away (or
/// a front's timeout) drops the handler's future, but never a change half way
/// through (a rule changed and its row not written, nor recorded as not
/// written, #144).
pub(crate) async fn to_the_end<T, E>(change: impl std::future::Future<Output = Result<T, E>> + Send + 'static) -> Result<T, E>
where
	T: Send + 'static,
	E: From<ApiError> + Send + 'static,
{
	tokio::spawn(change).await.unwrap_or_else(|e| Err(ApiError::internal(format!("the change did not finish: {e}")).into()))
}

/// Held by a change to rules or rule sets from before it changes the registry
/// until the row is written: the periodic check of the stored rules waits for
/// none of them (`persist::Store::reconcile`), and a live upgrade takes its
/// snapshot only once they are done (`persist::Store::freeze`).
///
/// A change that gets it after a live upgrade started is refused with `503
/// upgrading` before it changes anything (#305): it passed `upgrade::guard`
/// before the upgrade started, and made now it would run only in this
/// process, after the snapshot the new process starts from.
pub(crate) async fn changing(state: &AppState) -> Result<Option<tokio::sync::OwnedRwLockReadGuard<()>>, ApiError> {
	let guard = match state.registry.persist() {
		Some(store) => Some(store.changing().await),
		None => None,
	};
	if super::upgrade::handoff::active() {
		return Err(super::upgrade::upgrading(
			"a live upgrade started while this change waited; it was not made: send it again in a moment",
		));
	}
	Ok(guard)
}

/// Writes an `api` rule's row after a change and answers its view with `persisted`.
async fn persisted(state: &AppState, store: Option<&crate::config::persist::Store>, view: RuleView, principal: &Principal) -> RuleView {
	let Some(store) = store.filter(|_| view.origin == Origin::Api) else { return view };
	let Ok(listen) = parse_listen(&view.listen_addr, view.listen_port) else { return view };
	let key = Key { protocol: view.protocol, listen };
	store.save(&state.registry, &key, &principal.name).await;
	state.registry.get(&key).await.unwrap_or(view)
}

/// Checks a change to an existing rule against the token's ports (the whole range).
async fn check_rule_ports(state: &AppState, principal: &Principal, key: &Key) -> AppResult<()> {
	if principal.may_use_ports(1, 65535) {
		return Ok(());
	}
	let view = state.registry.get(key).await?;
	check_ports(principal, view.listen_port, view.listen_port_end)
}

/// A change or deletion of a rule by a token other than `admin` (#401): only of its own rules
/// (`created_by`, or the creator rproxy remembers for `dynamic` ones), and of rules whose
/// creator is not known (restored from the UI's `forward_rules`, older rows) only with
/// `allow_restored`. Otherwise `403 not_owner`. A key without a rule passes (the change
/// answers `404`), as do static rules and rules of sets (`409 static`, `409 owned`).
///
/// This early check answers before the other checks and for dry runs; the change itself is
/// checked again under the rules lock (`owner_check`, `Registry::take_as` / `update_as`), so a
/// rule another token makes on the key in between is not changed.
async fn check_rule_owner(state: &AppState, principal: &Principal, key: &Key) -> AppResult<()> {
	match state.registry.rule_owner(key).await {
		Some(owner) => may_change(principal, key, &owner),
		None => Ok(()),
	}
}

/// `403 not_owner` unless the token may change a rule of `owner` (#401; also the tokens of its
/// group, v0.5.5).
fn may_change(principal: &Principal, key: &Key, owner: &crate::net::protected::Owner) -> AppResult<()> {
	if principal.may_change(owner) {
		return Ok(());
	}
	let whose = match owner {
		crate::net::protected::Owner::Restored => {
			"its creator is not known (restored from the UI's database or an older version); only an admin token or one with allow_restored may change it"
		}
		// neither the owner nor who is in which group
		_ if principal.group().is_some() => {
			"it belongs to another token (outside this token's group); only it, its group or an admin token may change it"
		}
		_ => "it belongs to another token; only it or an admin token may change it",
	};
	Err(ApiError::not_owner(format!("{key}: {whose}")))
}

/// The owner check the registry runs under the rules lock (#401), noting whose the rule is for
/// the audit (`whose`).
fn owner_check<'a>(principal: &'a Principal, key: &'a Key, whose: &'a Whose) -> impl Fn(&crate::net::protected::Owner) -> AppResult<()> + Sync + 'a {
	move |owner: &crate::net::protected::Owner| {
		if let crate::net::protected::Owner::Token(by) = owner {
			whose.note(by);
		}
		may_change(principal, key, owner)
	}
}

/// `If-Match` of a rule's `PATCH` / `DELETE` (v0.5.5, `features.rule_etag`), after the owner:
/// for the answer before the other checks and for dry runs (the change compares again under
/// the rules lock). Static rules and rules of sets are left to their `409`.
async fn check_rule_if_match(state: &AppState, key: &Key, if_match: Option<&str>) -> AppResult<()> {
	let Some(header) = if_match else { return Ok(()) };
	match state.registry.get(key).await {
		Ok(v) if v.origin == Origin::Static || v.ruleset.is_some() => Ok(()),
		Ok(v) => crate::core::registry::if_match(key, header, v.etag.as_deref()),
		Err(_) => crate::core::registry::if_match(key, header, None),
	}
}

/// The preconditions of a rule's `PATCH` / `DELETE` (v0.5.5): `If-Match`; `If-None-Match` is
/// `400 invalid` (no use there, as for an overlay's `DELETE`).
fn rule_preconditions(headers: &axum::http::HeaderMap) -> AppResult<Option<String>> {
	if headers.contains_key(header::IF_NONE_MATCH) {
		return Err(ApiError::invalid("If-None-Match does not apply to a PATCH or DELETE of a rule; send If-Match"));
	}
	if_match(headers)
}

/// The ports and scopes of a PATCH. A PATCH of a restored rule that did not validate
/// (#327) starts the rule it makes as a new one: that body is checked as a `POST`.
async fn check_update_scope(state: &AppState, principal: &Principal, key: &Key, req: &UpdateRequest) -> AppResult<()> {
	match state.registry.invalid_patched(key, req) {
		Some(body) => {
			check_ports(principal, body.listen_port, body.listen_port_end)?;
			super::acme_api::check_rule_scope(principal, Some(&body), None)
		}
		None => {
			check_rule_ports(state, principal, key).await?;
			super::acme_api::check_rule_scope(principal, None, Some(req))
		}
	}
}

async fn update(
	State(state): State<Arc<AppState>>,
	Extension(principal): Extension<Principal>,
	Extension(client): Extension<Client>,
	Path((protocol, addr, port)): Path<(String, String, String)>,
	Query(query): Query<HashMap<String, String>>,
	headers: axum::http::HeaderMap,
	body: Bytes,
) -> AppResult<impl IntoResponse> {
	let key = parse_key(&protocol, &addr, &port)?;
	let req: UpdateRequest = parse_body(&body)?;
	if let Some(h) = &req.http {
		h.check_names()?;
	}
	let if_match = rule_preconditions(&headers)?;
	if crate::config::plan::dry_run(&query)? {
		check_rule_owner(&state, &principal, &key).await?;
		check_rule_if_match(&state, &key, if_match.as_deref()).await?;
		check_update_scope(&state, &principal, &key, &req).await?;
		drop(super::rule_files::check_update(&state.registry, &principal, &key, &req).await?);
		return Ok(Json(crate::config::plan::plan_update(&state.registry, &key, req).await?).into_response());
	}
	to_the_end(async move {
		let _change = changing(&state).await?;
		let whose = Whose::default();
		let result = async {
			check_rule_owner(&state, &principal, &key).await?;
			check_rule_if_match(&state, &key, if_match.as_deref()).await?;
			check_update_scope(&state, &principal, &key, &req).await?;
			check_update_limits(&state, &key, &req).await?;
			let _files = super::rule_files::check_update(&state.registry, &principal, &key, &req).await?;
			let owner = owner_check(&principal, &key, &whose);
			let check = crate::core::registry::ChangeCheck {
				owner: Some(&owner),
				if_match: if_match.as_deref(),
				by: Some(&principal.name),
				..Default::default()
			};
			state.registry.update_checked(&key, req, check).await
		}
		.await;
		audit_of(&principal, &client, "update", &key.to_string(), &result, whose.get().as_deref());
		let store = state.registry.persist().filter(|_| Features::CURRENT.persistence).cloned();
		let view = persisted(&state, store.as_deref(), result?, &principal).await;
		Ok((rule_etag_header(&view), Json(view)).into_response())
	})
	.await
}

async fn delete(
	State(state): State<Arc<AppState>>,
	Extension(principal): Extension<Principal>,
	Extension(client): Extension<Client>,
	Path((protocol, addr, port)): Path<(String, String, String)>,
	Query(query): Query<HashMap<String, String>>,
	headers: axum::http::HeaderMap,
) -> AppResult<impl IntoResponse> {
	let key = parse_key(&protocol, &addr, &port)?;
	let if_match = rule_preconditions(&headers)?;
	if crate::config::plan::dry_run(&query)? {
		check_rule_owner(&state, &principal, &key).await?;
		check_rule_if_match(&state, &key, if_match.as_deref()).await?;
		check_rule_ports(&state, &principal, &key).await?;
		return Ok(Json(crate::config::plan::plan_delete(&state.registry, &key).await?).into_response());
	}
	let drain = drain_query(&query)?;
	to_the_end(async move {
		let change = changing(&state).await?;
		// #144: the row of an api rule goes with it
		let stored = match state.registry.persist() {
			Some(store) if state.registry.get(&key).await.is_ok_and(|v| v.origin == Origin::Api) => Some(store.clone()),
			_ => None,
		};
		if let Some(store) = &stored {
			store.check_backlog(principal.has(Scope::Admin))?;
		}
		let whose = Whose::default();
		let result = async {
			check_rule_owner(&state, &principal, &key).await?;
			check_rule_if_match(&state, &key, if_match.as_deref()).await?;
			check_rule_ports(&state, &principal, &key).await?;
			let owner = owner_check(&principal, &key, &whose);
			let check = crate::core::registry::ChangeCheck {
				owner: Some(&owner),
				if_match: if_match.as_deref(),
				by: Some(&principal.name),
				..Default::default()
			};
			state.registry.take_checked(&key, check).await
		}
		.await;
		audit_of(&principal, &client, "delete", &key.to_string(), &result, whose.get().as_deref());
		let taken = result?;
		// the row's deletion is queued now, before a new rule with the key can queue its row
		let queued = match &stored {
			Some(store) => store.begin_remove(&state.registry, &key, &principal.name).await,
			None => None,
		};
		// the drain holds up no other change (nor the end of a live upgrade)
		drop(change);
		state.registry.stop_taken(taken, drain).await;
		if let (Some(store), Some(queued)) = (stored, queued) {
			store.finish_remove(queued).await;
		}
		Ok(StatusCode::NO_CONTENT.into_response())
	})
	.await
}

/// `If-Match` of an overlay change (#397).
fn if_match(headers: &axum::http::HeaderMap) -> AppResult<Option<String>> {
	text_header(headers, header::IF_MATCH)
}

fn text_header(headers: &axum::http::HeaderMap, name: header::HeaderName) -> AppResult<Option<String>> {
	headers.get(&name).map(|v| v.to_str().map(str::to_string).map_err(|_| ApiError::invalid(format!("{name} is not text")))).transpose()
}

/// `If-Match` and `If-None-Match` of an overlay `PUT` (#399): `If-None-Match: *` creates only.
/// Both at once is `400 invalid` (no use for an overlay, and easy to get wrong).
fn put_preconditions(headers: &axum::http::HeaderMap) -> AppResult<(Option<String>, Option<String>)> {
	let (if_match, if_none_match) = (if_match(headers)?, text_header(headers, header::IF_NONE_MATCH)?);
	if if_match.is_some() && if_none_match.is_some() {
		return Err(ApiError::invalid("send If-Match or If-None-Match, not both"));
	}
	Ok((if_match, if_none_match))
}

fn etag_header(etag: &str) -> [(header::HeaderName, header::HeaderValue); 1] {
	[(header::ETAG, crate::l7::header_value(etag).unwrap_or(header::HeaderValue::from_static("\"\"")))]
}

/// Whether the token may change an overlay `created_by` made (#401; its group's too, v0.5.5),
/// noting whose it is for the audit.
fn overlay_owner<'a>(principal: &'a Principal, whose: &'a Whose) -> impl Fn(&str) -> bool + Sync + 'a {
	move |created_by: &str| {
		whose.note(created_by);
		principal.may_change(&crate::net::protected::Owner::Token(created_by.to_string()))
	}
}

/// Whether the overlay a token puts is stored (#397; v0.5.5: a token of the owner's group keeps
/// it as it is).
fn overlay_storing(principal: &Principal) -> crate::core::registry::Storing {
	use crate::core::registry::Storing;
	if principal.has(Scope::Admin) { Storing::Admin(principal.persist) } else { Storing::Token(principal.persist) }
}

/// The ports of an overlay change (#397), looked at by the registry in turn with reloads: the
/// static rule's whole range, or the key's port once the rule is gone.
fn overlay_ports(principal: &Principal) -> impl Fn(u16, u16) -> Result<(), ApiError> + Sync + '_ {
	move |first, last| check_ports(principal, first, Some(last))
}

/// Writes an overlay's row (#397) when there is a database and the overlay is stored (`stored`:
/// made by a `persist: true` token or read from the table, as `api` rules), also its deletion.
async fn persist_overlay(state: &AppState, key: &Key, by: &str, stored: bool) {
	if let Some(store) = state.registry.persist().filter(|s| s.enabled() && stored && Features::CURRENT.persistence) {
		store.save_overlay(&state.registry, key, by).await;
	}
}

async fn get_overlay(
	State(state): State<Arc<AppState>>,
	Path((protocol, addr, port)): Path<(String, String, String)>,
) -> AppResult<impl IntoResponse> {
	let key = parse_key(&protocol, &addr, &port)?;
	let view = state.registry.overlay_view(&key).await?;
	Ok((etag_header(&view.etag), Json(view)))
}

async fn put_overlay(
	State(state): State<Arc<AppState>>,
	Extension(principal): Extension<Principal>,
	Extension(client): Extension<Client>,
	Path((protocol, addr, port)): Path<(String, String, String)>,
	Query(query): Query<HashMap<String, String>>,
	headers: axum::http::HeaderMap,
	body: Bytes,
) -> AppResult<Response> {
	let key = parse_key(&protocol, &addr, &port)?;
	let spec: crate::core::overlay::OverlaySpec = parse_body(&body)?;
	let (if_match, if_none_match) = put_preconditions(&headers)?;
	// the key's port first (the rule's whole range again in turn with reloads, `overlay_ports`)
	check_ports(&principal, key.listen.port(), None)?;
	if crate::config::plan::dry_run(&query)? {
		drop(super::rule_files::check_overlay(&state.registry, &principal, &key, &spec).await?);
		let ports = overlay_ports(&principal);
		let whose = Whose::default();
		let may = overlay_owner(&principal, &whose);
		return Ok(Json(
			state
				.registry
				.put_overlay(&key, spec, &principal.name, &may, overlay_storing(&principal), &ports, if_match.as_deref(), if_none_match.as_deref(), true)
				.await?,
		)
		.into_response());
	}
	to_the_end(async move {
		let _change = changing(&state).await?;
		let whose = Whose::default();
		let result = async {
			let _files = super::rule_files::check_overlay(&state.registry, &principal, &key, &spec).await?;
			let ports = overlay_ports(&principal);
			let may = overlay_owner(&principal, &whose);
			state
				.registry
				.put_overlay(&key, spec, &principal.name, &may, overlay_storing(&principal), &ports, if_match.as_deref(), if_none_match.as_deref(), false)
				.await
		}
		.await;
		audit_of(&principal, &client, "overlay.put", &key.to_string(), &result, whose.get().as_deref());
		let change = result?;
		let stored = state.registry.overlay(&key).is_some_and(|o| o.stored);
		persist_overlay(&state, &key, &principal.name, stored).await;
		let view = state.registry.overlay_view(&key).await?;
		let status = if change.action == "create" { StatusCode::CREATED } else { StatusCode::OK };
		Ok((status, etag_header(&view.etag), Json(view)).into_response())
	})
	.await
}

async fn delete_overlay(
	State(state): State<Arc<AppState>>,
	Extension(principal): Extension<Principal>,
	Extension(client): Extension<Client>,
	Path((protocol, addr, port)): Path<(String, String, String)>,
	Query(query): Query<HashMap<String, String>>,
	headers: axum::http::HeaderMap,
) -> AppResult<Response> {
	let key = parse_key(&protocol, &addr, &port)?;
	let if_match = if_match(&headers)?;
	if crate::config::plan::dry_run(&query)? {
		let ports = overlay_ports(&principal);
		let whose = Whose::default();
		let may = overlay_owner(&principal, &whose);
		return Ok(Json(state.registry.delete_overlay(&key, &principal.name, &may, &ports, if_match.as_deref(), true).await?).into_response());
	}
	to_the_end(async move {
		let _change = changing(&state).await?;
		// a stored overlay's row goes with it
		let stored = state.registry.overlay(&key).is_some_and(|o| o.stored);
		let whose = Whose::default();
		let result = async {
			let ports = overlay_ports(&principal);
			let may = overlay_owner(&principal, &whose);
			state.registry.delete_overlay(&key, &principal.name, &may, &ports, if_match.as_deref(), false).await
		}
		.await;
		audit_of(&principal, &client, "overlay.delete", &key.to_string(), &result, whose.get().as_deref());
		result?;
		persist_overlay(&state, &key, &principal.name, stored).await;
		Ok(StatusCode::NO_CONTENT.into_response())
	})
	.await
}

/// The longest drain of a `DELETE` (`drain_secs`, #358): a longer one is cut to it.
pub(crate) const MAX_DRAIN: Duration = Duration::from_secs(3600);

/// `drain_secs` of a `DELETE` (0 or none: no drain), at most `MAX_DRAIN`.
pub(crate) fn drain_query(query: &HashMap<String, String>) -> AppResult<Option<Duration>> {
	match query.get("drain_secs") {
		Some(s) => {
			let secs: u64 = s.parse().map_err(|_| ApiError::invalid(format!("invalid drain_secs: {s}")))?;
			Ok((secs > 0).then(|| Duration::from_secs(secs).min(MAX_DRAIN)))
		}
		None => Ok(None),
	}
}

async fn metrics(State(state): State<Arc<AppState>>) -> impl IntoResponse {
	let mut text = state.registry.metrics().await;
	text.push_str(&crate::control::hardening::metrics(&state.tokens));
	text.push_str(&super::upgrade::metrics());
	text.push_str(&crate::core::supervise::metrics());
	([(header::CONTENT_TYPE, "text/plain; version=0.0.4")], text)
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn drains_are_cut_to_an_hour() {
		let q = |v: &str| HashMap::from([("drain_secs".to_string(), v.to_string())]);
		assert_eq!(drain_query(&HashMap::new()).unwrap(), None);
		assert_eq!(drain_query(&q("0")).unwrap(), None);
		assert_eq!(drain_query(&q("30")).unwrap(), Some(Duration::from_secs(30)));
		assert_eq!(drain_query(&q("86400")).unwrap(), Some(MAX_DRAIN));
		assert!(drain_query(&q("x")).is_err());
	}

	/// Every route of the router, with its methods, is in docs/openapi.json and
	/// the document lists nothing else.
	#[test]
	fn openapi_covers_every_route() {
		let doc: serde_json::Value = serde_json::from_str(OPENAPI).unwrap();
		let mut documented: Vec<String> = vec![];
		for (path, item) in doc["paths"].as_object().unwrap() {
			for method in ["get", "post", "patch", "delete", "put"] {
				if item.get(method).is_some() {
					documented.push(format!("{method} {path}"));
				}
			}
		}
		let source = include_str!("api.rs");
		let mut routed: Vec<String> = vec![];
		for line in source.lines().map(str::trim).filter(|l| l.starts_with(".route(\"")) {
			// a wildcard segment ({*name}) is documented as {name}
			let path = line.split('"').nth(1).unwrap().replace("{*", "{");
			for method in ["get", "post", "patch", "delete", "put"] {
				if line.contains(&format!("{method}(")) {
					routed.push(format!("{method} {path}"));
				}
			}
		}
		documented.sort();
		routed.sort();
		assert!(!routed.is_empty());
		assert_eq!(documented, routed);
		// every $ref points to a schema that exists
		let schemas = doc["components"]["schemas"].as_object().unwrap();
		for r in OPENAPI.split("\"$ref\": \"#/components/schemas/").skip(1) {
			let name = r.split('"').next().unwrap();
			assert!(schemas.contains_key(name), "missing schema {name}");
		}
	}
}
