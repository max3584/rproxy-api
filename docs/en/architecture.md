日本語: [architecture/README.md](../architecture/README.md)

# Architecture diagrams

## Summary (v0.5.5)

How rproxy-api, TCP-UDP-rproxy-ui, rproxy-gateway and dtls13 fit together, and the path one connection takes inside rproxy. The "Detailed diagrams" below also follow the code of v0.5.5. The labels in the diagrams are in Japanese.

![How the four repositories connect](../architecture/system.svg)

- User traffic only follows the thick blue lines. The UI and rproxy-gateway only call rproxy's control API; they are not on the data path.
- rproxy holds no VIP; that is left to the platform (keepalived, MetalLB, a cloud LB and so on).
- **rproxy-api**: one process runs the data path and the control API (TCP and a Unix socket). Reloading the settings file or a live upgrade (SIGUSR2) does not cut open connections.
- **TCP-UDP-rproxy-ui**: keeps rules in MariaDB's `forward_rules` and sends them to each node through the control API. rproxy reads this table (a per-node view with several nodes) at startup to restore them.
- **rproxy-gateway**: turns the Kubernetes Gateway API into rule sets and sends them to each Pod with `PUT /rulesets`. It shows the Pods to the UI through a discovery Secret (read-only from the UI). For reading Traefik settings it uses rproxy-api's `crates/rproxy-traefik` through a git tag.
- **dtls13** ([max3584/dtls13](https://github.com/max3584/dtls13)): the DTLS 1.3 / 1.2 library published on crates.io (0.1.0). rproxy-api uses it to terminate DTLS on udp and for DTLS towards the backends (dtls13 only from v0.5.3, the crates.io release from v0.5.4). On the data path it runs inside rproxy-api, not as a process of its own.

![The path of one connection inside rproxy](../architecture/request-path.svg)

Refused connections are dropped as early as possible (allow_from and limits before TLS is decrypted). A target at its cap isn't chosen; when all are at their caps, TCP is closed, UDP is dropped and HTTP gets 503. A `cache` HIT is answered in the middleware and doesn't reach the service. When a `terminate` http rule has passthrough routes (from an overlay too, v0.5.5), the ClientHello is read first and passthrough names are relayed at L4. The settings file's names (`Host` and ACME names in `Routes.file_names`, and the certificates' names) are never taken by an overlay (`Runtime::select`), and HTTP/3 closes connections for passthrough names.

### Where settings are changed

| What | Changed in | Stored in | Takes effect |
|---|---|---|---|
| Fixed rules | Settings file (`RPROXY_CONFIG`) | File | On reload |
| UI rules | UI (`origin: dynamic`) | UI database `forward_rules` | At once |
| API rules | Control API `POST /rules` (`origin: api`) | `rproxy_rules` | At once |
| Rule sets | rproxy-gateway `PUT /rulesets` | `rproxy_rule_sets` | At once, as a whole |
| Overlays on fixed rules | Control API `PUT /rules/{key}/overlay` (v0.4.23, #397; matched after the file's routes) | `rproxy_rule_overlays` | At once |
| global (changing values) | Control API `PATCH /config/global`, the UI's global page | `rproxy_global` | At once (`trusted_proxies`, `access_log`, `crowdsec`, `http.timeouts`, the UDP session cap, `cache_max_memory`) |
| global (fixed values) | Settings file, environment (wins over the API) | File, environment | Some need a restart (`acme`, `geoip`, `performance`, `files`, the control API listener) |
| Tokens | Token file | File | Re-read on change |

## Detailed diagrams (v0.5.5)

Diagrams of the current architecture (v0.5.5, SVG). The diagrams are edited as SVG directly (no PlantUML sources are kept in the repository). Update them when modules or states change. The labels in the diagrams are in Japanese.

| Diagram | Content |
|---|---|
| [system.svg](../architecture/system.svg) | How the four repositories connect (the summary above). dtls13 is a crates.io library rproxy-api uses through Cargo. MariaDB's `rproxy_rules`, `_rule_sets`, `_rule_overlays` and `_global` |
| [request-path.svg](../architecture/request-path.svg) | The path of one connection inside rproxy (the summary above): the descriptor budget at the listener; http rules matched after `pre_routing`, the file's routes before an overlay's; passthrough names from overlays and HTTP/3. DTLS termination on udp with crates.io's `dtls13` 0.1.0 (cookie → admission → session); towards the backend plain or DTLS (dtls13) |
| [overview.svg](../architecture/overview.svg) | Overall. Inside rproxy-api: the control API (rules, overlays, global, rule sets, certificates, ACME, quotas), the Registry (`registry.rs`, `ruleset.rs`, `overlay.rs`, `proxy.rs`), persistence and handoff (`persist.rs`, `db.rs`, `reload.rs`, `upgrade/`), the data plane (admission checks, L4 TCP / UDP, DTLS through dtls13, L7 with cache and middlewares, optional AF_XDP and DPDK) and common parts (certificate store, ACME, GeoIP, CrowdSec). Outside: the UI, MariaDB, rproxy-gateway, Keycloak, the token / settings / certificate files, releases, dtls13 (crates.io), CrowdSec, OIDC, the ACME CA and DNS, targets |
| [internals.svg](../architecture/internals.svg) | Module structure of rproxy-api: startup and background tasks (`main.rs`, `startup_check.rs`, `performance.rs`, `shutdown.rs`, `supervise.rs`); control plane (`api.rs`, token groups in `auth.rs`, `ruleset_api.rs`, `cert_api.rs`, `acme_api.rs`, `rule_files.rs`, `upgrade/`, `quota.rs`); configuration and persistence (`check.rs`, the etag in `plan.rs`, `global.rs`, `reload.rs`, `db.rs`, `persist.rs`, `offload.rs`); Registry (owners, invalid, overlays and `ChangeCheck` in `registry.rs`; `overlay.rs`, `ruleset.rs`, `proxy.rs`, `budget.rs`); admission checks and targets; L4 (`udp/dtls13.rs`, `udp/dtls13_upstream.rs`, `dpdk.rs`, `net/offload/`); TLS (`tls/dtls13.rs`, `certstore.rs`, `chain.rs`, `named.rs`); common; outside crates (dtls13, `crates/rproxy-dpdk`, `crates/rproxy-traefik`); L7 |
| [connection.svg](../architecture/connection.svg) | Flow of a single TCP connection: the descriptor budget (`Ticket`) -> the PROXY header from a `proxy_protocol` front end (`proxy_in::read`) -> allow_from -> GeoIP -> CrowdSec -> full targets -> limits. A `terminate` rule with passthrough routes: `read_client_hello` -> `Runtime::select` (the file's routes, then an overlay's; `file_names` and certificate names go to http) -> `relay_hello` for passthrough names, otherwise terminated from the bytes read. http rules: `accept_tls` -> `Conn::handle`; L4: `connect` (in `balance` order, full targets skipped), outlier_detection, relaying. Notes on HTTP/3 and STARTTLS |
| [rule_state.svg](../architecture/rule_state.svg) | Rule states (rproxy's running / failed, failed (invalid) for restored rules that do not validate, the UI's paused / missing / unknown). The order of the checks of `PATCH` and `DELETE` (key -> owner: the creating token, its group, admin, `allow_restored` -> `If-Match` against the etag -> ports, files, quotas -> `updated_by` written), overlays on static rules (applied / not_applied), owner and storage by origin, conditions, dry run and handoff |

![Overall](../architecture/overview.svg)
![Modules](../architecture/internals.svg)
![Connection flow](../architecture/connection.svg)
![Rule states](../architecture/rule_state.svg)
