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
