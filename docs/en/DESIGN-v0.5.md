日本語: [DESIGN-v0.5.md](../DESIGN-v0.5.md)

Earlier designs: [DESIGN-v0.4.x.md](DESIGN-v0.4.x.md) (v0.4.1 to v0.4.25), [DESIGN-v0.4.md](DESIGN-v0.4.md) (v0.4.0)

# v0.5 design: dtls13 becomes the default for DTLS termination

> **Agreed design (2026-12-11, the owner's decision).** v0.5.0 is not a minor that redecides the shape of things; it is a minor for one default switch. The detailed design is in sections 28 (`tls.dtls_engine`) and 28.1 (dtls13 becomes the default) of docs/en/DESIGN-v0.4.x.md and is not moved here.

## 1. What changes in v0.5.0

- A udp rule with `terminate` that leaves out `tls.dtls_engine` runs on `dtls13` ([max3584/dtls13](https://github.com/max3584/dtls13): DTLS 1.3 and 1.2, X25519MLKEM768, stateless cookies). The webrtc-rs DTLS 1.2 of v0.4 and earlier is used only when `dtls_engine: webrtc` is written (#452, section 28.1 of DESIGN-v0.4.x.md).
- `tls.dtls_engine` (#450) and `features.dtls_engines` and `features.dtls_engine_default` of `GET /capabilities` ship in v0.5.0 too (they reached master after v0.4.25 and were not in any v0.4 patch).
- The shape of the other settings, the control API, the database and the handoff state is the same as in v0.4.25. Stored rules hold only the values written, so nothing is migrated ("Shape" in 28.1).

## 2. Why a minor

The rule of "After v0.4.0" in docs/en/RELEASING.md: changes that only add shape ship in patches, and anything that changes how existing settings behave (switching a default) waits for the next minor. DTLS termination rules that do not write `tls.dtls_engine` behave differently, so this ships as v0.5.0, not v0.4.26 (the owner's decision).

- Milestone v0.5.0: #450 (`tls.dtls_engine` as an opt-in), #451 (an added Interop case), #452 (dtls13 as the default).
- The unreleased v0.4.26 milestone was closed, and the v0.4.x milestone was renamed v0.5.x.

## 3. Upgrading

- **Upgrading from v0.4.x to v0.5.0 is a restart.** A live handover (handoff) works only within a minor: the new process refuses another major.minor (docs/en/UPGRADE.md). The .deb `postinst` restarts the service. Open connections and sessions are cut.
- **The container self-update** (`rproxy-api launch`) follows only the same X.Y, so a v0.4.x image never moves to v0.5.0 by itself (change the image to v0.5). Automatic rollbacks after moving to v0.5 stay within v0.5 too.
- Going back to v0.4.x (removing `dtls_engine` first): "Opting out" in 28.1 and "The DTLS implementation (`dtls_engine`)" in docs/en/API.md. Keeping the earlier behaviour (webrtc-rs DTLS 1.2) with `dtls_engine: webrtc` was possible up to v0.5.2 (7.).

## 4. How v0.5.x goes on

After v0.5.0 the rules of "After v0.4.0" (docs/en/RELEASING.md) stay: changes that only add shape are patches (v0.5.1, v0.5.2, ...), default switches and breaking changes go to the next minor. Live upgrades within one minor are still guaranteed. Designs added in v0.5.x are appended to this document.

## 5. v0.5.1

No change of shape; fixes found after dtls13 became the default (details in DESIGN-v0.4.x.md 28.):

- A bound on the client's data while its backend connects (`SESSION_QUEUE_BYTES`, #455).
- On a live upgrade (handoff within the minor), the DTLS sessions the old process terminates (both engines) end at once with a close_notify, so the clients reconnect to the new process right away (up to v0.5.0 they looked dead until `udp_idle`; docs/en/UPGRADE.md).
- The memory of fragmented ClientHellos is given back once they are past their time, without waiting for the next ClientHello (a timer of the receive loop).

## 6. v0.5.2

Shape added (left out, everything behaves as in v0.5.1):

- `tls.upstream.dtls_engine` (`webrtc` / `dtls13`, left out `webrtc`) chooses the dtls13 client (DTLS 1.3 and 1.2, X25519MLKEM768) for DTLS towards the backend (`upstream.tls` of udp `terminate`), with `features.dtls_upstream_engines` and `features.dtls_upstream_engine_default` of `GET /capabilities`. Opt-in by the owner's decision (2026-12-12); making dtls13 the default and removing webrtc was planned for a later minor (v0.6.0), and the owner's decision of 2026-12-13 brought it forward to v0.5.3 (7.). Details in DESIGN-v0.4.x.md 28.2.

## 7. v0.5.3: removing webrtc-rs DTLS

> **Decided design (2026-12-13, the owner's decision).** The webrtc-rs `dtls` (the vendored and patched `vendor/dtls`, #432) goes; DTLS, termination and re-encryption towards the backend alike, is dtls13 only. It ships as a **v0.5.x patch**, not v0.6.0 (all the work of moving to dtls13 stays in v0.5.x so that the release notes read as one story). Closes #442. Details in DESIGN-v0.4.x.md 28.3.

- **Why**: one DTLS implementation to test, run in Interop and maintain. No vendored crate (`vendor/dtls` and `[patch.crates-io]`, waiting for an upstream PR) and no advisory exceptions that came with its dependencies (RUSTSEC-2026-0441 and RUSTSEC-2026-0620 in `deny.toml`). dtls13 has been the termination's default since v0.5.0 and has had a client since v0.5.2, so nothing needs `webrtc` any more.
- **No change of shape (only additions)**: `webrtc` in `tls.dtls_engine` and `tls.upstream.dtls_engine` stays as a **deprecated value**, read from the settings file, database rows, handover state and the API alike, and shown as written (`GET /rules`). What runs is dtls13 (`DtlsEngine::effective`). Each time such a rule starts, a `warn` line `rule.deprecated` (`field`, `value`, `runs`); `--check-config` and `--check` warn for each field. The handover state keeps its shape (live upgrades work both ways with v0.5.2).
- **`GET /capabilities`**: `features.dtls_engines` and `dtls_upstream_engines` list the values to choose, `["dtls13"]` (`webrtc` taken out, so that the UI does not offer it). The new flag `features.dtls_engines_deprecated: ["webrtc"]` lists values still read but deprecated, which run the default implementation. The UI keeps a current value missing from `features.dtls_engines` among its choices (`dtlsEngineChoices`), so a rule with `webrtc` saves as it is. rproxy-gateway reads none of the DTLS flags.
- **A change (a default switched)**: the default of `tls.upstream.dtls_engine` (`features.dtls_upstream_engine_default`) moves from `webrtc` to `dtls13`. DTLS towards the backend of rules that leave it out moves from webrtc-rs (DTLS 1.2, classical key exchange) to dtls13 (DTLS 1.3 and 1.2, X25519MLKEM768 first by default). By RELEASING.md a default switch goes to the next minor, but removing the webrtc implementation leaves dtls13 as the only possible default, and the owner decided to put it in v0.5.x (an exception for this patch). Backends that take a ClientHello in one datagram only keep working with `key_exchange: classic` (DTLS 1.2-only backends get 1.2). The release notes list it under "Changed".
- **Removed**: `vendor/dtls`, `[patch.crates-io]` at the root and in `fuzz/`, the dependencies `dtls`, `webrtc-util` and `async-trait`, `src/tls/dtls.rs` (`SessionConn`, `opens_handshake`, `hellos_are_safe`; udp `sni` reads ClientHellos with rproxy's own `tls::sni` and `tls::udp_sni`, nothing shared), the webrtc session of `l4/udp.rs` (`dtls_session`, the 5 s cookie wait) and `Upstream::Dtls`, `dtls_server_config` and `dtls_client_config` of `TlsRuntime`, `tls::install_default_provider` (only `dtls` turned on rustls' `ring` feature; rustls is built with aws-lc-rs alone, checked with `cargo tree -e features -i rustls`), `dtls_private_key` (DTLS keys are checked by dtls13's `CertifiedKey::from_der`, `KeyedCert::dtls`).
- **Keys**: the same keys are taken (PKCS#8 ECDSA P-256, P-384, Ed25519; RSA refused with the message of #433). They are checked by dtls13 now, so a certificate whose keyUsage lacks `digitalSignature`, or a chain that is too long, is `tls_config` on a termination rule with `webrtc` and in `upstream.cert_file` of DTLS towards the backend (left out or `webrtc`) too (the rule is `failed`, `--check-config` reports an error).
- **Peers that can no longer connect (a change)**: the RSA certificates (RSA signatures, ECDHE_RSA) and CBC cipher suites webrtc-rs took are not in dtls13 (DTLS does not use RSA, the owner's policy). Such backends, and such clients of a termination rule with `webrtc`, fail every handshake after the upgrade. The fix is an ECDSA P-256, P-384 or Ed25519 certificate on the peer. Failures carry a `hint`. Details in DESIGN-v0.4.x.md 28.3.
- **Tests**: the tests that used webrtc-rs clients and servers moved to dtls13's client and DTLS backend (`tests/common/dtls.rs`), dimpl and rproxy's own termination. Tests of what only the webrtc implementation did (`dtls_sessions_start_with_a_client_hello_and_need_a_second`, the unit tests of `tls::dtls`) are gone. Interop's `dtls.sh` and `media.sh` check that a rule with `webrtc` runs dtls13 (and the warning). webrtc-rs is not kept as a dev-dependency to interoperate with (other DTLS 1.2 implementations are covered by dimpl, OpenSSL, coturn and browsers (`webrtc.sh`)).

## 8. v0.5.4: dtls13 0.1.0 from crates.io

No change of shape. dtls13 moves from a pinned git revision (32abec7) to 0.1.0 from crates.io (`sources.allow-git` leaves `deny.toml`; `Cargo.lock` at the root and in `fuzz/`).

- On dtls13's side: the library crates became one crate (`dtls13`; the public paths are the same). The public API was trimmed (dtls13 #32) and the internals are behind the `unstable-internals` feature. rproxy builds on the public API alone and does not turn on `unstable-internals` (outside semver).
- Fixed (fixes in dtls13): in the DTLS 1.2 handshake towards the backend, forged handshake messages could crowd out the real server's flight 4 and fail the handshake (dtls13 #29). In DTLS 1.3 a handshake message out of order is refused with unexpected_message before its body is parsed (found by state-machine learning).
- Within the same minor, so the upgrade is a live handover.

## 9. Token groups, `updated_by`, `If-Match` on rules, passthrough overlays on http rules (planned for v0.5.5)

> **Design (decided, implemented in v0.5.5)** (2026-12-15, the owner's request and decisions; the implementation of 9.2–9.4 is in 9.9, of 9.5 in 9.5.3). All four only add shape and ship as a v0.5.x patch with no default change (a token without `group`, a client that sends no `If-Match` and an overlay without passthrough routes on an http rule behave exactly as in v0.5.4). The owner's decisions are in 9.8.

| Item | Shape | `features` | Default |
|---|---|---|---|
| Token groups (9.2) | `group` (one) on each token of the token file | `token_groups` | none (the creating token alone owns, as today) |
| The token that actually changed (9.3) | `updated_by` and `updated_at` in the rule view (rule sets, overlays and the `rproxy_*` tables have them already) | `rule_etag` | — |
| Rule `ETag` (9.4) | `ETag` on `GET /rules/{key}` and `etag` in the view; optional `If-Match` on `PATCH` / `DELETE /rules/{key}`; `412 precondition_failed` on a mismatch | `rule_etag` | no `If-Match`: as today |
| Passthrough overlays on http rules (9.5) | `tls.routes`, all `passthrough: true`, in the overlay of a static `http` rule with `terminate` | `overlay_http_passthrough` | refused today (`tls.routes cannot be added to an http rule`) |

### 9.1 The use case (CloudServer)

- CloudServer has one token per environment (`dev`, `prod`). It has one global IP, so both environments add routes to the same gate rules:
  - custom domains of its users, in the overlay of the static (settings file) `http` rule on 443 (9.5);
  - each environment's domains, as `tls.routes` (`PATCH`) of a TLS (`sni`) rule opened through the API.
- Today the owner of an overlay, a rule or a rule set is the single token that created it (`created_by`, #401); any other token gets `403 not_owner`. `prod` cannot change what `dev` created.
- With this design: `dev` and `prod` join the same group (say `gate`) and both change the same overlay and rules (9.2). When they change at the same time, `If-Match` gives the later one a `412` and it reads again (overlays today, rules with 9.4). Who changed what stays in `updated_by` and the audit log (9.3).

### 9.2 Groups (`group`)

```yaml
tokens:
  - name: cloudserver-dev
    sha256: 2c26b46b...
    scopes: [rules:read, rules:write]
    allow_listen_ports: "443"
    group: gate                  # v0.5.5: may also change what tokens of the same group created
  - name: cloudserver-prod
    sha256: fcde2b2e...
    scopes: [rules:read, rules:write]
    allow_listen_ports: "443"
    group: gate
```

| Item | Shape | Default |
|---|---|---|
| `group` of a token | one group name (`[A-Za-z0-9._-]{1,64}`) | none (in no group) |

- **The owner stays the creating token** (`created_by` for rules and `rproxy_rules`, `owner` for rule sets, `created_by` for overlays). No column stores a group. Whether a token may change something is decided with the token file the request was authenticated with:

  `Principal::may_change(owner)` = `admin` / the owner is this token / **the owning token has the same `group` as this token** (both have one) / `Owner::Restored` with `allow_restored` (as today).

  `Principal` carries its `group` and that version's table "token name → group" (an `Arc`). The check again under the rules lock (#401's `OwnerCheck`: `take_as`, `update_as`, `put_overlay`, a set's `check_owner`) uses the same table, so a reload in the middle cannot change the answer within one request.
- One group per token (the shape the owner wrote). Several groups would need a way to choose a group when creating, a column to store it and a way to move things. No strong reason for them turned up (someone who works on two environments' sets can have two tokens).
- A group changes only **whose things a token may change**. What it may do is still decided by the limits of **the token that makes the change**: `scopes`, `allow_listen_ports` (also the current range of a rule changed, M2), `allow_rulesets`, `allow_certs`, `allow_freebind`, `acme:write`. `max_rules` and `max_rulesets` are still counted per creating token (changing another member's rule moves no count). No group-wide limit (decision 4 of 9.8).
- Rule sets and overlays are decided the same way. A set's `allow_rulesets` is checked against the changing token's name prefixes. When a rule has no overlay, any token with `rules:write` and the port may create one, as today (it becomes that token's).
- **Membership comes only from the token file.** It is read again like the tokens (SIGHUP, `RPROXY_TOKENS_CHECK_SECS`; a version with mistakes is not taken). No API or database changes it. Only whoever can write the token file (root, operations) changes membership; an `admin` token cannot either (it may change everything anyway).
- Joining, leaving and removing (nothing about ownership is stored, so it always follows the current token file):
  - When a token joins a group later, what it created before becomes changeable by the group at once (the owner's "created by any token of that group"; decision 1 of 9.8).
  - When it leaves, its things are its own (and `admin`'s) again.
  - When a token is removed from the file, its things are `admin`'s only even if its group remains (as today: the group of a removed token is not known; decision 2 of 9.8). Rotation keeps the name and replaces `sha256`, as today.
- Secret files (#323, `409 file_in_use`): things of tokens of the same group compare as **one owner** (the same table goes to `protected::Owner::is`). Within a group keys and secrets may be shared; things of other groups and of tokens without a group are refused as today (9.7).
- Errors: `403 not_owner` as before. The message says "another token's (outside this token's group)" and names neither the other token nor its group.
- No new endpoint such as `GET /groups` (a group is one field of the token file; nothing needs a list of members through the API).
- `rproxy-api --check` (`control::auth::check_file`, `entry_problems`): a malformed `group` is an error; `group` on an `admin` token is a note (no effect); a group with a single member is a note. `--check-config` reads only the settings file and does not change.
- Persistence and handover: nothing added (the group lives in the token file only). No database migration.
- Going back: v0.5.4 and earlier refuse a whole token file with a field they do not know (`deny_unknown_fields`, as with `allow_restored`), so take `group` out first.
- Audit (`event: "audit"`): `group` when the changing token has one, and `created_by` (the owner) when the owner is not the changing token.

### 9.3 `updated_by` (the token that actually changed)

`created_by` stays the creating token; `updated_by` is the last token that changed it.

| Where | Today | v0.5.5 |
|---|---|---|
| The rule view (`GET /rules`, `GET /rules/{key}`, answers of changes) | `created_by` and `created_at` on `api` rules only | `created_by`, `created_at`, `updated_by`, `updated_at` on `api` rules and on `dynamic` rules made through the API. Not on rules restored from `forward_rules` (creator unknown), static rules or rules of sets (the set has its `updated_by`) |
| `rproxy_rules` | has `updated_by` and `updated_at` and writes the changing token | unchanged (the view reads them) |
| Rule sets (view, `rproxy_rule_sets`) | `updated_by`, `updated_at`; the owner is `owner` | unchanged |
| Overlays (view, `rproxy_rule_overlays`) | `created_by`, `created_at`, `updated_by`, `updated_at` | unchanged |
| Audit log | `token` (the token that actually changed) | `token` stays (it is the `updated_by`; renaming it would break log readers, and a second field with the same value is not added). Plus `created_by` and `group` of 9.2 |
| `db/` of the UI repository | — | **no migration** (all three tables have `updated_by` already) |

- The creating and changing tokens and times of `dynamic` rules live in memory (`Registry.owners` widened to key → `{created_by, created_at, updated_by, updated_at}`). `RuleOwner` of the handover state's `owners` gains `created_at`, `updated_by`, `updated_at` (`#[serde(default)]`, additions only; empty and not shown when from an older process). For `api` rules, `persist::Meta` gains `updated_by` and `updated_at` (read from the row), and they reach the handover state in the view's shape.
- The fields added to the view (`updated_by`, `updated_at`, `etag`) join the list `config::plan::shape` strips (view-only fields of `rule::RuleView`), so the body shape, diffs and rule-set etags do not change.
- UI: `updated_by?`, `updated_at?` and `etag?` on `RproxyRule` in `components/rproxy.ts`. The "API rules" screen may show them (later).

### 9.4 `ETag` and `If-Match` on rules

- `etag`: `r-` and the first 16 hex digits of the SHA-256 of the canonical JSON of the rule's body shape (`config::plan::shape`, the shape of `POST /rules` = `rproxy_rules.spec`), e.g. `"r-3f2a…"`. State, statistics, owner and times are not in it (the same settings give the same value). Neither stored nor handed over (always made from the body). A restored rule that did not validate (#327) takes it from its stored body.
- The `ETag` header of `GET /rules/{key}`, `etag` in the view (the list too), and `ETag` on the answers of `POST` and `PATCH`.
- `If-Match` on `PATCH` / `DELETE /rules/{key}` (dry runs too): **optional**. When given, it is compared with the current `etag` under the rules lock (`update_as`, `take_as`, where the owner is checked), and a mismatch is `412 precondition_failed` (the `code` of rule sets and overlays). `*` means "if the rule exists"; no rule gives `412`. Values are taken quoted or as the view's `etag`, with `W/` and comma lists (read as for rule sets). `If-None-Match` on `PATCH` / `DELETE` is `400` (as for overlays; it means nothing there).
- Order: `404`, `409 static` / `409 owned` → owner (`403 not_owner`) → `412` → ports, files, limits. A token that is not an owner does not learn whether an `etag` matches.
- ABA (A → B → A) passes (the body is the same, so the change applies to what was read).
- Not required of group members (stays optional; decision 5 of 9.8). Older clients, the UI and rproxy-gateway send none and behave as today.
- Static rules get an `ETag` too (`PATCH` stays `409 static`; overlays have their own `ETag`).

### 9.5 Passthrough `tls.routes` in overlays of http rules

> **Implemented (v0.5.5, `features.overlay_http_passthrough`).** Changes made in the implementation are in 9.5.3. Documented in API.md ("Overlays on a static rule's listener") and the GUIDE's 17.5. Tests: `tests/static_overlay.rs` (passthrough on http rules; the file's `Host`, `tls.routes` and certificate names; wildcards; `HostRegexp`; `*`; non-passthrough routes; reloads; dry runs), `tests/http3.rs` (closed over HTTP/3) and the unit tests of `core::overlay`.

- Today: `merge` in `core/overlay.rs` refuses `tls.routes` overlaid on a static `terminate` rule with `http`: `tls.routes cannot be added to an http rule (they would skip its routes)`. A settings file may write `passthrough: true` `tls.routes` on an `http` rule (`rule::check_http_tls` refuses only non-passthrough ones).
- Wanted: allow an overlay's `tls.routes` when **all** of them are `passthrough: true`. One non-passthrough route keeps the refusal. Rules with `tls.client_auth` stay refused (passthrough skips the client certificate check too).

#### 9.5.1 Checking the claim (what the code does)

- **SNI routing comes before http**: `handle` in `l4/tcp.rs`, for `terminate` with `rt.has_passthrough()`, reads the ClientHello first with `sni::read_client_hello`; when `Runtime::select` returns a passthrough target the connection is relayed at L4 (`relay_hello`). Otherwise the bytes read go through `Prefixed` to `handle_http` → `accept_tls` → `http::serve`. A connection for a passthrough name passes none of the http routes and middlewares (authentication, `ip_allow`, `rate_limit`, the `crowdsec` middleware, the `http.access` log). The rule's `allow_from`, `geoip`, `limits`, `bandwidth` and `proxy_protocol` come earlier in `handle` and still apply.
- **The overlay's names are matched second**: `Runtime::select` runs `best_match` over the file's routes first (`RouteTarget.overlay` false, at the front) and only then over the overlay's. `merge` drops overlay names the file's `tls.routes` cover (`covers`, `shadowed`).
- **But "only names the file does not have" holds only for the file's `tls.routes`.** On an `http` rule the file's names are mostly in the `match` of `http.routes` (`Host(...)`) and in its certificates; its `tls.routes` are often empty (and `http.default` answers every other name). `covers` looks at none of those, so allowing passthrough as the code stands would let an overlay's `admin.example`, `**.example` or `*` take TLS connections away before http, even where the file puts authentication middlewares on `Host(admin.example)` (skipping authentication, taking names). **Allowing it as is would not be safe.**
- The fix (design): only when the overlay has passthrough routes, the file's names are put at the front of `routes` (the file's side) as "the file's terminating routes", whose target is http (`Target.passthrough` false; `tcp.rs` goes down today's http path). `select` looks at the file's side first, so even an overlapping overlay wildcard leaves the file's names to the file (`**.example` overlaid, `admin.example` still goes to http). The file's names are:
  1. the file's `tls.routes` (as today);
  2. the names of `Host(...)` in the `match` of each route of `http.routes` (anywhere in the expression, inside `!` too; a route without `Host` has no names);
  3. the names of the rule's certificates (DNS SANs of `tls.certificates` files, stored certificates and ACME; rebuilt when certificates change on reload or renewal). A name rproxy holds a certificate for counts as a name the file means to terminate.
  - `HostRegexp` cannot become a list of names, so when the file has a `HostRegexp`, the overlay's passthrough wildcards (`*.`, `**.`) are dropped (`shadowed`, reason `the settings file matches hosts by regexp`); exact names are dropped when the regexp matches them.
  - `*` (any name) in an overlay is a shape error (`400 invalid`).
  - Within one overlay, a name both in its own `http.routes` `Host` and in a passthrough route would never reach http (passthrough comes first): a shape error (`409 overlay_conflict`).
  - Names fully covered by the file's names are dropped as `shadowed`, as today. A wildcard that overlaps some file names is kept, and the view's `shadowed` says those names stay the file's (`reason: the settings file serves some such names`).
  - When a reload adds names to the file, the file's terminating routes are rebuilt, so the file wins (today's overlay rule "the file first").
- **Names that are not the file's**: routes without `Host` (paths only) and `http.default` answer any name but name none. A passthrough overlay may take such names (new custom domains). That is the CloudServer use (adding users' domains the file does not know), and the names taken were never named by the file (decision 6 of 9.8).
- **HTTP/3**: after the QUIC handshake, `l7/h3.rs` closes connections whose name `select` sends to a passthrough route (`0x0100`, `passthrough name`). Passthrough is TCP only. The same holds for overlay names (the file's names are the file's terminating routes and are answered over h3). Hence:
  - Clients that try QUIC for such a name (an HTTPS DNS record with `alpn=h3`, or `Alt-Svc: h3=":443"` sent by the backend behind passthrough in its own responses) are closed and fall back to TCP (a delay; browsers remember that Alt-Svc as broken). rproxy's own `Alt-Svc` goes only on http answers rproxy gives, so never on passthrough names.
  - The QUIC handshake runs with rproxy's certificate before the close (without a certificate for that name the handshake fails; closed either way).
  - The behaviour does not change; API.md will say: on an `http3` rule, backends of passthrough names must not advertise h3 on the same port, and HTTPS records of those names must not list h3.
- **Effect on connections for the file's names**: with passthrough in the overlay, every TCP connection of the rule reads the ClientHello first (`has_passthrough`). The file's names are terminated by rustls from the bytes read (the same path as passthrough routes written in a settings file, which has tests). A broken ClientHello closes with `conn.error` before rustls.

#### 9.5.2 Shape and persistence

- The overlay's shape (`OverlaySpec`) does not change (`tls.routes` exists). Neither does the database (`rproxy_rule_overlays`) nor the handover state.
- `targets`, `balance` and `source_ip` (#297) of passthrough routes are as in a settings file. A route's `upstream` is not allowed on passthrough (today's validation).
- No ports are added (the static rule's port). No secret files.
- Errors: a non-passthrough route → `400 tls_config` (`only passthrough tls.routes can be added to an http rule`); a rule with `client_auth` → today's message; `*` → `400 invalid`; a name also in the overlay's own http → `409 overlay_conflict`.
- Going back: v0.5.4 and earlier restore such a stored overlay with a shape refusal (`not_applied`, `shape`) and run the file's part only (the overlay is kept: today's rule "if it does not apply, run the file's part").

#### 9.5.3 Changes from the design in the implementation

- **The file-terminated routes**: not routes at the head of `routes`, but `Routes.file_names` in `Runtime.routes` (the file's `Host(...)` names, also of ``Header(`Host`, …)`` and ``HeaderRegexp(`Host`, …)``, which match HTTP/1.1's `Host` as a header, and ACME `domains`, `overlay::FileNames`) and `TlsRuntime.names` (the DNS names of the certificates read). When a name matches no file route but an overlay route, `Runtime::select` takes the way it takes without a route (http) if the name matches either. The behaviour is the design's "the file's side is looked at first"; route indexes (`stats.tls_routes`, `route_upstreams`) do not shift, and certificate names follow renewals (ACME, SIGHUP) per connection. `file_names` is held only by http rules whose overlay has `tls.routes` (`select` does not change for other rules). It is replaced in the same value as the routes (`Routes`, one `Arc`), so whenever `select` looks at an overlay's routes it sees the names guarding them from the same version (no window where an overlay removed or `not_applied` loses its names first; when the names change, `apply_as` replaces the routes too). Certificate names are read per connection from `TlsRuntime` (a rebuild swaps TLS before the routes).
- **Names left out**: names covered by the file's `tls.routes`, `Host`s, ACME `domains` or `HostRegexp` are left out by `merge` (as before). Names covered by a certificate's names are added to `shadowed` once the certificates are read (`Merged::certificates`), and `PUT` and dry runs answer `409 overlay_conflict`. On a reload the route stays, but `select` sends its names to http, which is the same as leaving it out. The `shadowed` view is made when the rule is built (a reload, an overlay change, a restart): when a certificate renewal alone adds names, connections become the file's at once and the view shows it at the next build.
- **Wildcards that overlap in part**: `Shadowed` gets a `partly` that is not shown, to tell them from items left out (no `PUT` refusal, not counted in the rule view's `overlay.shadowed` or `tls_routes`, logged at `info`). `GET …/overlay` lists them in `shadowed` with the design's `reason`. Partial overlaps with certificate names too.
- **Reloads**: when only the file's `http` changes, the `tls.routes` are installed again if the overlay has any (`apply_as`; so that a route left out by a new `Host` goes, and passthrough routes of an overlay that no longer applies do not stay).
- **The error for a non-passthrough route** carries both today's `tls.routes cannot be added to an http rule` and the design's `only passthrough tls.routes can be added to an http rule`, naming the route; on a reload it is `not_applied` (`shape`). Rules with `client_auth` are refused first, with or without http (today's message).
- **Overlap with the overlay's own `Host`**: `409 overlay_conflict` only when a passthrough name takes **all** of that `Host`'s names (`covers`). Passing through one name inside its own ``Host(`**.x`)`` is allowed, since only some names become unreachable.
- **`*`**: `400 invalid` from `OverlaySpec::check` (first in `PUT`, dry runs too), also for overlays on sni rules and rules without http (`*` was already a malformed `tls.routes` name).

### 9.6 Compatibility and release

- v0.5.5 (a patch that only adds shape). Three `features`: `token_groups`, `rule_etag`, `overlay_http_passthrough`. No default changes.
- Tokens without `group` are decided as before. Changes without `If-Match` work as before. Overlays without passthrough are as before.
- Fields added to the view (`etag`, `updated_by`, `updated_at`; `created_by` and `created_at` on `dynamic` rules) are additions; the UI and rproxy-gateway skip fields they do not know.
- No database migration. The handover state only gains fields of `RuleOwner` (live upgrades work both ways within the minor).
- Going back: take `group` out of the token file first. A stored passthrough overlay does not apply on an older version (and is not removed).
- rproxy-gateway: unaffected (one token, rule sets only, and it already uses `If-Match` on sets).
- Tests: more in `tests/rule_owners.rs` (change and delete within a group, `not_owner` outside, joining and leaving on a token file reload, removed tokens, secret files within and across groups, rule sets, overlays), `tests/rule_etag.rs` (`ETag`, `412`, `*`, the check under the rules lock, `400` for `If-None-Match`, `updated_by`, handover), `tests/static_overlay.rs` (passthrough on http rules; the file's `Host`, certificate names and `HostRegexp` win; wildcards; HTTP/3 closes; reloads), `tests/check_all.rs` (`--check`).

### 9.7 Security review

- **Membership comes from the token file only**: no token can put itself in a group; only those who can write the token file change membership. A group holds no secret; revocation, rotation, expiry and `client_cert` stay per token. Removing the one stolen token leaves the other members and the group's things (what that token created becomes `admin`'s only).
- **What a stolen member token can do**: change and delete the rules, rule sets and overlays created by tokens of its group, within its own scopes, ports and file limits (point targets at itself, delete). Name the group's secret files in its own rules (no API reads their contents). It cannot touch other groups' things or things of tokens without a group, change membership, or go past its own ports and limits. The audit's `token` shows what it did.
- **Secret files of other groups (#323)**: the owner comparison only widens from "the same token" to "the same token or the same group". Keys and secrets named by rules of tokens of another group stay `409 file_in_use`. Sharing within a group serves the owner's request (changing the same gate rules together). Putting tokens in one group also shares their secrets (to be documented).
- **Tokens that join later**: what they created before becomes the group's when they join (9.2). A token whose earlier things should stay apart is not put in the group (to be documented).
- **Ports and freebind**: decided by the changing token's limits, so a group widens nothing. A rule made by a member with wide ports cannot be changed by a member with narrow ports (today's M2 check).
- **Races**: the owner is decided with the token file table of the request's authentication, and again under the rules lock (#401). `If-Match` is compared under the same lock, so a change never overwrites what another member changed between the check and the change.
- **Passthrough**: as in 9.5.1, the file's terminating routes take the file's names (`tls.routes`, `Host`, certificates) first, so an overlay cannot skip the http routes or their authentication. It takes only names the file does not name; `*` is refused. The rule's `allow_from`, `geoip`, `limits` and `bandwidth` still apply to passthrough connections.

### 9.8 Decisions (2026-12-15, owner)

> The owner answered the questions of 9.8, all as recommended.

1. **What a token created before joining a group**: becomes changeable by the group at once. The current token file decides; no owning group is stored.
2. **What a token removed from the file created**: the group's members cannot change it (`admin` only, as today; the creator is known, so `allow_restored` does not apply either). Rotate by replacing `sha256` under the same name.
3. **An API to move rules between groups**: none (a token without `admin` cannot move anything).
4. **`max_rules`**: per token as today (counted against the creating token). No group-wide limit.
5. **`If-Match`**: optional for group members too; `412 precondition_failed` on a mismatch.
6. **Names answered only by routes without `Host` and `http.default`**: a passthrough overlay may take them. `*` is refused, and the file's `tls.routes`, `Host` and certificate names stay the file's.
7. **Certificate names**: count as the file's names.

### 9.9 As implemented (9.2 to 9.4, v0.5.5)

> **9.2 (groups), 9.3 (`updated_by`) and 9.4 (a rule's `ETag` and `If-Match`) are implemented** (`features.token_groups`, `rule_etag`). 9.5 (passthrough overlays on http rules) was implemented in another PR (9.5.3). Where the implementation departs from the design, and what it decided:

- **The owner decision**: `Principal` has `group` and the token file version's table "name → group" (`Arc`). `Principal::same_owner` (itself, or the same group) is used by `may_change`, the comparison of secret files (`rule_files::owners`), overlays (`may_change` of `Registry::put_overlay` / `delete_overlay`) and rule sets (`PutOptions::group`, `take_ruleset`). The `group` of an `admin` token is dropped when the file is read (it is not in the table): what `admin` made stays `admin`'s alone, which is 9.2's "no effect" made concrete.
- **Under the rules lock**: `Registry::update_checked` and `take_checked` take a `ChangeCheck { owner, if_match, by, base }` (the owner, then `If-Match`; `update_as` and `take_as` stay, without `if_match`). The etag for `If-Match` is made from the rule under the lock (from the stored body for a restored rule that did not validate).
- **The rule a change is made from (ABA)**: a `PATCH` lays its body over the rule read outside the lock (the current shape from `updated_spec`; the stored body of a rule that did not validate). With `If-Match`, the rule under the lock must also still be that rule (`ChangeCheck::base`, its etag), else `412`. So after A → B (another token) → A, a change made from B cannot match `If-Match` A and put B back. A change without `If-Match` is as before (not compared).
- **`updated_by` with the change**: `updated_by` and `updated_at` are written in `apply_as` (and in `create_spec_in` for a fix of a rule that did not validate) while the rules lock is held. Of two `PATCH`es of one rule, the one that took the lock later is left in `updated_by`.
- **Groups as of the request's acceptance (TOCTOU, decided)**: a group is judged by the table of the token file version the request was accepted with, and the check under the lock uses the same table. Re-reading the token file during a request does not change that request's answer (as #401's owner check and the handling of deleted tokens; requests after the reload get the new table).
- **`If-Match` without a rule (deviation)**: 9.4's order puts `404` first, but the same section's "no rule: `412`" (as RFC 9110's `If-Match`) is what was taken. A `PATCH` / `DELETE` (dry runs too) with `If-Match` on a key without a rule is `412`; without `If-Match` it is `404` as before. So a client learns that the rule it read was deleted or re-created as "changed".
- **`max_rules` (decided)**: a `PUT` of another member's rule set checks the set's rules (the set owner's) together with the owner's other rules against **both the changing token's and the owner's `max_rules`** (only when it adds). Decision 4 of 9.8 counts them to the owner; "limits are per token" is read conservatively: the changing token makes the owner hold no more than it may itself, and a member never takes the owner past the owner's limit (the owner's `max_rules` comes from the token file table of the request's acceptance: `Principal::member_max_rules`, `ruleset::Member`). `admin` is not checked, as before.
- **`persist` does not widen in a group (decided)**: when a token without `admin` changes another member's overlay or rule set, whether it is stored (`stored`; for a set, whether it has a row) stays as it is (neither widened nor narrowed). A `persist: true` member changing a `persist: false` member's object does not store it, and a `persist: false` member changing a stored one does not stop storing it (so the owner is never left unable to undo it). Overlays: `registry::Storing` (`Token` / `Admin`); sets: `ruleset_api::persist_set`. `admin` is as before (stores with `persist: true`). Rules get their `origin` (`api` / `dynamic`) when created and a change does not alter it, so they never widened.
- **Refusal messages**: `not_owner` to a token with a group says "another token's (outside this token's group)" without names. A rule set's refusal to a token without a group still names the owner, as before. The overlays' refusal now mentions "its group" for tokens without a group too (the `code` is the same).
- **Audit**: `group` and `created_by` are present only with a value (absent from the line otherwise). `created_by` is also logged when `admin` changed it (when the owner is not the changing token). The owner is what the check under the lock saw (`api::Whose`).
- **`updated_by`**: a `dynamic` rule has `updated_by` = its creator from its creation (as the `rproxy_rules` rows). `Registry.owners` holds `Made { created_by, created_at, updated_by, updated_at }`. `update_checked` answers with the view read again by `get` (with `updated_by`). The handoff state has `created_at`, `updated_by` and `updated_at` in `RuleOwner` and `updated_by` and `updated_at` in `InvalidSnapshot` (all `#[serde(default)]`).
- **ETag**: the view's `etag` is unquoted (as for rule sets), the header quoted. The `POST` answer (201) has an `ETag` too. `etag`, `updated_by` and `updated_at` are in the lists left out by `config::plan::shape` and the rule sets' `spec_json` (dry-run diffs, rule-set etags and `rproxy_rules.spec` do not change).
- **Other**: the `rule.overlay` line (`action: delete`) got `token` (as `put`; the overlay owner check no longer uses the name).
- **Tests**: `tests/rule_owners.rs` (changes, deletes and dry runs within a group, outside it, ports and `max_rules`, rule sets and overlays, joining, leaving and removed tokens on a reload of the token file, the check under the lock, the audit, `features`), `tests/rule_etag.rs`, `tests/cert_api.rs` (key files within a group), `tests/check_all.rs` (`--check`), `tests/handoff_freeze.rs` (handoff), `tests/persist.rs` (`updated_by` with MariaDB), unit tests of `control::auth` and of `core::registry` (`ChangeCheck`'s `base`). `tests/rule_owners.rs` also covers the owner's `max_rules` and that `persist` does not widen. The order of `updated_by` writes is set under the lock, but there is no hook to interleave two `PATCH`es in a fixed order, so the test covers only the result of a `PATCH` through the place it is written (`apply_as`).
