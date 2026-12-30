# CiphArx

**CiphArx** is the showcase, local-first, end-to-end-encrypted password manager built on [Private Base](https://github.com/BaseDatum/privatebase) with a cross-platform GPU GUI powered by [`anomalyco/rune`](https://github.com/anomalyco/rune), a Rune-free `cx` CLI, mobile UniFFI extensions, a browser extension WASM core, and scoped AI agent access via MCP.

**CiphArx ships no server.** CiphArx is a fully Private Base-based application: there is no backend crate, no custom relay, no hosted API, and no server deployment in CI. All sync, storage, authentication, sharing, and agent seats come from Private Base's client SDK crates, and all Send and Request links resolve through `https://link.cipharx.com` (overridable in config for tests; `cipharx.com` is the separate marketing website). `cipharx-mcp` is a local process on the user's own machine (`stdio`, or optionally loopback HTTP only).

## Platform Matrix

| Platform | App / Shell | Autofill & Passkeys | Sync & Storage |
| :--- | :--- | :--- | :--- |
| **macOS** | `cipharx-app` (Rune Metal GPU) + `cx` CLI | Native `ASCredentialProviderViewController` via `cipharx-ffi` (UniFFI) | Private Base encrypted SQLite + CRDT sync |
| **Linux** | `cipharx-app` (Rune Vulkan) + `cx` CLI | Browser extension + Quick Access overlay + OpenSSH agent | Private Base encrypted SQLite + CRDT sync |
| **Windows** | `cipharx-app` (Rune DX12) + `cx` CLI | Windows 11 Passkey Plugin (`cipharx-win-plugin`) + Browser extension | Private Base encrypted SQLite + CRDT sync |
| **iOS** | Embedded Rune host (`platforms/apple`) | `ASCredentialProviderViewController` extension via `cipharx-ffi` | Private Base encrypted SQLite + CRDT sync |
| **Android** | Embedded Rune host (`platforms/android`) | `AutofillService` + API 34+ `CredentialProviderService` via `cipharx-ffi` | Private Base encrypted SQLite + CRDT sync |
| **Browsers** | MV3 / Safari Web Extension (`cipharx-wasm`) | Native messaging bridge (`cipharx-native-host`) + standalone WASM | Paired via `cipharx-ipc` or `privatebase-wasm` |

## Workspace Crate Map

| Crate | Kind | `forbid(unsafe_code)` | Role |
| :--- | :---: | :---: | :--- |
| `crates/cipharx-core` | lib | yes | Portable, I/O-free domain model: vaults, items, logins, passkeys, TOTP, SSH keys, notes |
| `crates/cipharx-crypto` | lib | yes | Thin wrappers over audited crates (`chacha20poly1305`, `blake3`, `sealed-envelope`, `zeroize`) |
| `crates/cipharx-store` | lib | yes | Encrypted local-first persistence, secret columns, blobs, Sends/Requests, and CRDT sync via `privatebase` |
| `crates/cipharx-platform` | lib | no | OS keychains, biometric unlock gates, and autofill hooks aligned with `device-keys` |
| `crates/cipharx-ipc` | lib | yes | Versioned authenticated local IPC protocol between desktop app, CLI, native host, and plugins |
| `crates/cipharx-theme` | lib | yes | Canonical Faience turquoise (`#44c4c0` / `#0b5d63`), Dark Ink (`#12100e`), Obsidian Ink (`#1a1612`), and Bone (`#e8dcc8`) tokens |
| `crates/cipharx-agent` | lib | yes | Scoped, expiring, revocable AI agent access built on Private Base's `agent-seat` |
| `crates/cipharx-mcp` | bin | yes | Built-in CiphArx MCP server reusing `agent-seat::mcp` and `rmcp` (stdio & loopback Streamable HTTP) |
| `crates/cipharx-app` | bin | yes | Cross-platform Rune GPU application |
| `crates/cipharx-cli` | bin (`cx`) | yes | Rune-free `clap` CLI for vault operations, secret injection, and headless workflows |
| `crates/cipharx-ffi` | lib | no | UniFFI (`0.31`) facade for iOS and Android hosts and autofill/passkey extensions |
| `crates/cipharx-native-host` | bin | yes | WebExtension native messaging host (`stdin`/`stdout` u32-LE JSON to `cipharx-ipc`) |
| `crates/cipharx-wasm` | lib | yes | `wasm32-unknown-unknown` browser extension core (zero Rune dependencies) |
| `crates/cipharx-win-plugin` | lib | no | Windows 11 `WebAuthNPluginAddAuthenticator` passkey plugin COM host boundary |
| `xtask` | bin | — | Workspace automation tasks (invoked via `cargo xtask`) |

## Agent Access & Built-In MCP Server

CiphArx supports controlled, least-privilege AI agent workflows through `cipharx-agent` and `cipharx-mcp`, built directly on Private Base's `agent-seat` runtime and `rmcp`:

- **Zero master-key exposure:** An agent seat holds only its own seat keypair and per-scope share keys — never the account root secret, master password, or unscoped vault keys.
- **Expiring, revocable grants:** Access is scoped to specific items/tables, bounded by rate and row limits, and revocable at any time.
- **Local process only:** `cipharx-mcp` runs strictly as a local process on the user's own machine over `stdio` (or optionally loopback-only Streamable HTTP), reusing `agent-seat`'s `rmcp`-based `SeatMcpHandler`, bearer-token authentication policy, `serve_stdio`, and `serve_http` — never as a hosted server or custom JSON-RPC implementation.

## Building

CiphArx targets Rust edition 2024 (`rust-version = "1.94"`, with `anomalyco/rune` currently requiring Rust 1.99+ / `stable`).

```bash
# Check the entire workspace
cargo check --workspace

# Format check and lints
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings

# Run tests
cargo test --workspace

# Check the browser WASM core
cargo check --target wasm32-unknown-unknown -p cipharx-wasm

# Inspect duplicate dependency versions
cargo tree -d
```

## License

Dual-licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or [MIT License](LICENSE-MIT) at your option.
