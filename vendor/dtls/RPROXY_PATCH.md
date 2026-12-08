# Patched dtls 0.17.3 (rproxy-api #432)

This directory is the `dtls` crate **0.17.3** from crates.io (webrtc-rs,
<https://github.com/webrtc-rs/webrtc/tree/master/dtls>, MIT OR Apache-2.0; see
`LICENSE-MIT` and `LICENSE-APACHE`), used through `[patch.crates-io]` in the root
`Cargo.toml` and in `fuzz/Cargo.toml`.

**Remove when upstream releases it**: once a dtls release can sign with ECDSA
P-384 keys, drop this directory, both `[patch.crates-io]` entries and the
`exclude` in the root workspace, and update `Cargo.lock` and `fuzz/Cargo.lock`.

## Why

dtls 0.17.3 verifies P-384 signatures and does ECDHE on P-384, but a server (or
client) key could only be Ed25519, ECDSA P-256 or RSA (`CryptoPrivateKeyKind`).
rproxy-api terminates DTLS with the rule's certificate, and certificates with
P-384 keys (from ACME's `key_type: p384`, or from elsewhere) must work there.

## What changed

Every change is marked with `// rproxy: P-384 server keys (#432)`. Nothing else
differs from the published crate (the packaging files `.cargo_vcs_info.json`,
`.cargo-ok` and `Cargo.lock` were left out).

- `src/crypto/mod.rs`: `CryptoPrivateKeyKind::Ecdsa384(EcdsaKeyPair)` (ring,
  `ECDSA_P384_SHA384_ASN1_SIGNING`); handled in `PartialEq` and `Clone` of
  `CryptoPrivateKey`, in `CryptoPrivateKey::from_key_pair` (rcgen
  `PKCS_ECDSA_P384_SHA384`), and in `generate_key_signature` and
  `generate_certificate_verify` (signed like P-256, with SHA-384).
- `src/signature_hash_algorithm/mod.rs`: `is_compatible` takes a P-384 key only
  for ECDSA with SHA-384 (`ecdsa_secp384r1_sha384`), so `select_signature_scheme`
  picks that pair, or fails with `ErrNoAvailableSignatureSchemes` when the
  configured list does not have it.
- `src/config.rs`: `validate_config` accepts a certificate with a P-384 key.
  RSA is unchanged (still refused there, as in 0.17.3).
- Tests: `test_select_signature_scheme_ecdsa_p384`,
  `test_server_certificate_ecdsa_p384` (a handshake: works with the default
  schemes and with only `ecdsa_secp384r1_sha384`; a client offering only
  `ecdsa_secp256r1_sha256` fails with `ErrNoAvailableSignatureSchemes`) and a
  P-384 case in `test_certificate_verify`.

As in 0.17.3, the server chooses from its own `signature_schemes` (the defaults
unless configured), not from the client's `signature_algorithms`; the client
refuses a pair it did not offer. The same change, without the markers, is
offered upstream as a pull request.

Run the crate's tests with
`cargo test --manifest-path vendor/dtls/Cargo.toml` (it is not a member of the
root workspace).
