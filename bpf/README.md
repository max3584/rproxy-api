# eBPF programs (#260)

Standalone crates built for the BPF target, like `fuzz/` they are **not** part of
the top-level `cargo build` / `test` / `deny` (own `Cargo.toml`, own workspace, own pinned toolchain).

## `xdp-redirect/`

The AF_XDP redirect program for L4 UDP (`global.performance.xdp`). The compiled
object is checked in at `src/net/offload/bpf_obj/xdp_redirect.bpf.o` and loaded
by `aya` at run time (under the `kernel-offload` cargo feature), so the default
build and the 6 release targets need no BPF toolchain.

Rebuild it after changing `xdp-redirect/src/` or `xdp-redirect/Cargo.lock`, with
the pinned toolchain:

- **nightly `nightly-2026-10-17`** with `rust-src` — pinned in
  `bpf/rust-toolchain.toml`, which rustup picks up when you run cargo inside
  `bpf/` (`rustc 1.101.0-nightly (5d8fec066 2026-10-16)`; the object was
  first built with a later nightly, `8006091eb`, which gives the same bytes);
- **`bpf-linker` 0.11.1** — the release binary
  `bpf-linker-x86_64-unknown-linux-musl.tar.zst` (statically linked, LLVM
  inside; sha256 of the archive
  `e058a6aecc9e65fa4c977b298a8e4b738424d7629769fd352eed409fb57e16e8`), the one
  CI uses. `cargo install bpf-linker --version 0.11.1 --locked` builds the same
  version from source but needs a system LLVM, which may emit different bytes.

```sh
cd bpf/xdp-redirect
rustup toolchain install          # installs the toolchain of bpf/rust-toolchain.toml
curl -fsSLO https://github.com/aya-rs/bpf-linker/releases/download/v0.11.1/bpf-linker-x86_64-unknown-linux-musl.tar.zst
echo "e058a6aecc9e65fa4c977b298a8e4b738424d7629769fd352eed409fb57e16e8  bpf-linker-x86_64-unknown-linux-musl.tar.zst" | sha256sum -c -
tar --zstd -xf bpf-linker-x86_64-unknown-linux-musl.tar.zst -C ~/.cargo/bin bpf-linker
rm bpf-linker-x86_64-unknown-linux-musl.tar.zst
cargo build --locked --release --target bpfel-unknown-none -Z build-std=core
cp target/bpfel-unknown-none/release/xdp-redirect \
  ../../src/net/offload/bpf_obj/xdp_redirect.bpf.o   # or $CARGO_TARGET_DIR/... if set
```

### Reproducibility check (CI)

`.github/workflows/bpf.yml` (job `bpf object (reproducible)`) rebuilds the
object with exactly this toolchain and compares it byte for byte (`cmp`) with
the committed file. It runs on pull requests and pushes that touch `bpf/**`,
`src/net/offload/bpf_obj/**` or the workflow, every week, and on demand. On a
mismatch it fails and uploads the rebuilt object as the artifact
`xdp_redirect.bpf.o`.

Rules:

- Changing `xdp-redirect/src/`, `xdp-redirect/Cargo.lock` (including
  Renovate's lock file maintenance) or `Cargo.toml`: rebuild the object and
  commit it in the same PR.
- Bumping the nightly (`bpf/rust-toolchain.toml`) or bpf-linker (the version
  and sha256 in `.github/workflows/bpf.yml` and in this file): rebuild the
  object and commit it in the same PR, even if the bytes turn out unchanged
  (the check proves that they are).

BPF bytecode is endian-specific but architecture-independent; `bpfel` (little
endian) covers all six release targets (x86_64, aarch64, armv7 are all LE).
