# BasePass Coding Agent Conventions

This file defines mandatory workspace conventions and local build discipline for coding agents working in `/Users/sky/Develop/skymoore/basepass`.

## Machine & Git Rules (Shared Mac `333`)

- **Cargo concurrency & target dir:** Always set `CARGO_BUILD_JOBS=4` and `CARGO_TARGET_DIR=/Users/sky/Develop/skymoore/basepass/target` for every `cargo` command.
- **One build at a time:** Never run parallel `cargo` builds in this workspace, and never run whole-workspace `--release` builds on this shared host.
- **No build lock:** Do not wait on `/tmp/theuth-build.lock`.
- **Process hygiene:** Never kill processes you did not start.
- **Git repo boundary:** `/Users/sky/Develop/skymoore/basepass` has its own `.git` repository inside a parent dotfiles repo at `/Users/sky`. Never run git commands that touch `/Users/sky`, never push to remotes, and never create GitHub repos unless explicitly instructed.
- **Parallel asset work:** Do not touch `xtask/` or `assets/` unless your task explicitly owns brand-asset automation.

## Workspace Layout & Architecture Boundaries

- **BasePass ships no server:** BasePass is a fully Private Base-based client application. Do **not** add a backend crate, custom relay, hosted API, or server deployment in CI. All sync, storage, auth, sharing, and agent seats come from Private Base's client SDK crates. `basepass-mcp` is strictly a local process on the user's own machine (`stdio`, optionally loopback HTTP only).
- **Edition & MSRV:** Rust `edition = "2024"`, `resolver = "3"`, `rust-version = "1.94"` (note that pinned `anomalyco/rune` requires `stable` / Rust 1.99+).
- **Isolate Rune:** Keep `rune` dependencies confined to `basepass-app` (and future Rune UI adapters in `basepass-theme`). `basepass-core`, `basepass-crypto`, `basepass-store`, `basepass-cli`, `basepass-ffi`, `basepass-wasm`, `basepass-agent`, and `basepass-mcp` must remain 100% Rune-free.
- **`#![forbid(unsafe_code)]`:** Required on all pure-Rust crates (`basepass-core`, `basepass-crypto`, `basepass-store`, `basepass-ipc`, `basepass-theme`, `basepass-agent`, `basepass-mcp`, `basepass-app`, `basepass-cli`, `basepass-native-host`, `basepass-wasm`). Only OS/FFI boundary crates (`basepass-platform`, `basepass-ffi`, `basepass-win-plugin`) may contain unsafe code, with `unsafe_op_in_unsafe_fn = "deny"` and `clippy::undocumented_unsafe_blocks = "deny"`.
- **Brand Palette:** Use canonical tokens from `crates/basepass-theme` (Faience turquoise `#44c4c0` dark / `#0b5d63` light, Dark Ink `#12100e`, Obsidian Ink `#1a1612`, Bone `#e8dcc8`). Do not introduce Carnelian brand accents.

## Cryptography & Security Rules

- **Never reinvent cryptography:** Always wrap audited crates (`chacha20poly1305`, `blake3`, `argon2`, `zeroize`, `passkey-authenticator`, etc.) and Private Base's `sealed-envelope` / `device-keys` / `privatebase` crates. Never write custom ciphers, KDFs, MACs, or CBOR/COSE/WebAuthn signature encoders.
- **Reuse Private Base `agent-seat` + `rmcp`:** `basepass-agent` and `basepass-mcp` must build on Private Base's `agent-seat` crate and `rmcp` (`=3.17.0`), reusing `agent-seat::mcp` transports and auth policies rather than hand-rolling JSON-RPC or HTTP MCP servers.
- **No silent stubs:** Do not commit `todo!()` or fake implementations that pretend to perform cryptographic, storage, or authentication operations.

## Dependency Pinning (`BaseDatum/privatebase` & `anomalyco/rune`)

- Both `https://github.com/BaseDatum/privatebase.git` and `https://github.com/anomalyco/rune.git` must each be pinned to **one exact git `rev`** in root `[workspace.dependencies]`. Never mix multiple revisions of either repository across workspace crates.
- Align shared crate versions (`rmcp`, `uniffi`, `wasm-bindgen`, `clap`, `tokio`, `serde`, `uuid`, `zeroize`, `chacha20poly1305`, `blake3`, etc.) with Private Base's root `Cargo.toml` to keep `cargo tree -d` clean.
- Verify changes with:
  ```bash
  CARGO_BUILD_JOBS=4 CARGO_TARGET_DIR=/Users/sky/Develop/skymoore/basepass/target cargo check --workspace
  CARGO_BUILD_JOBS=4 CARGO_TARGET_DIR=/Users/sky/Develop/skymoore/basepass/target cargo fmt --all -- --check
  ```
