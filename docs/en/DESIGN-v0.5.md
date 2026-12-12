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
- Keeping the earlier behaviour (webrtc-rs DTLS 1.2) or going back to v0.4.x (when to write `dtls_engine: webrtc`, removing it before going back): "Opting out" in 28.1 and "The DTLS implementation (`dtls_engine`)" in docs/en/API.md.

## 4. How v0.5.x goes on

After v0.5.0 the rules of "After v0.4.0" (docs/en/RELEASING.md) stay: changes that only add shape are patches (v0.5.1, v0.5.2, ...), default switches and breaking changes go to the next minor. Live upgrades within one minor are still guaranteed. Designs added in v0.5.x are appended to this document.

## 5. v0.5.1

No change of shape; fixes found after dtls13 became the default (details in DESIGN-v0.4.x.md 28.):

- A bound on the client's data while its backend connects (`SESSION_QUEUE_BYTES`, #455).
- On a live upgrade (handoff within the minor), the DTLS sessions the old process terminates (both engines) end at once with a close_notify, so the clients reconnect to the new process right away (up to v0.5.0 they looked dead until `udp_idle`; docs/en/UPGRADE.md).
- The memory of fragmented ClientHellos is given back once they are past their time, without waiting for the next ClientHello (a timer of the receive loop).

## 6. v0.5.2

Shape added (left out, everything behaves as in v0.5.1):

- `tls.upstream.dtls_engine` (`webrtc` / `dtls13`, left out `webrtc`) chooses the dtls13 client (DTLS 1.3 and 1.2, X25519MLKEM768) for DTLS towards the backend (`upstream.tls` of udp `terminate`), with `features.dtls_upstream_engines` and `features.dtls_upstream_engine_default` of `GET /capabilities`. Opt-in by the owner's decision (2026-12-12); making dtls13 the default and removing webrtc is for a later minor (v0.6.0), with no hurry. Details in DESIGN-v0.4.x.md 28.2.
