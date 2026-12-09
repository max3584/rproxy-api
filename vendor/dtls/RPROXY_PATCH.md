# dtls 0.17.3 with ECDSA P-384 keys (rproxy-api #432)

This directory is the `dtls` crate **0.17.3** from crates.io (webrtc-rs, MIT OR
Apache-2.0; see `LICENSE-MIT` and `LICENSE-APACHE`) with one upstream change
applied, used through `[patch.crates-io]` in the root `Cargo.toml` and in
`fuzz/Cargo.toml`.

- Upstream pull request: <https://github.com/webrtc-rs/webrtc/pull/988>
  (`[v0.17.x] dtls: support ECDSA P-384 certificate keys`, commit
  `778ac64923b99b19bc1016a8bda2599944c591d3` on `max3584/webrtc`
  `dtls-ecdsa-p384-key`). It backports webrtc-rs/rtc#354.
- `src/` is byte for byte that commit's `dtls/src/`. crates.io 0.17.3 and the
  `v0.17.x` branch it was based on (`7eda0368`) have the same `dtls/src/`, so
  nothing else from upstream comes in. The other files are the published 0.17.3
  package (its `.cargo_vcs_info.json`, `.cargo-ok` and `Cargo.lock` left out).
- Do not edit `src/` here. Changes go to the upstream pull request first and are
  copied back, so this stays the same as upstream.

**Remove when upstream releases it**: once a dtls 0.17.x release on crates.io
contains the change, drop this directory, both `[patch.crates-io]` entries and
the `exclude` in the root workspace, and update `Cargo.lock` and
`fuzz/Cargo.lock`.
