# Arxiph

**Arxiph** is the showcase, local-first, end-to-end-encrypted password manager built on [Private Base](https://github.com/BaseDatum/privatebase) with a cross-platform GPU GUI powered by [`anomalyco/rune`](https://github.com/anomalyco/rune), a Rune-free `arx` CLI, mobile UniFFI extensions, a browser extension WASM core, and scoped AI agent access via MCP.

**Arxiph ships no server.** Arxiph is a fully Private Base-based application: there is no backend crate, no custom relay, no hosted API, and no server deployment in CI. All sync, storage, authentication, sharing, and agent seats come from Private Base's client SDK crates, and all Send and Request links resolve through `https://link.arxiph.com` (overridable in config for tests; `arxiph.com` is the separate marketing website). `arxiph-mcp` is a local process on the user's own machine (`stdio`, or optionally loopback HTTP only).

## Platform Matrix

| Platform | App / Shell | Autofill & Passkeys | Sync & Storage |
| :--- | :--- | :--- | :--- |
| **macOS** | `arxiph-app` (Rune Metal GPU) + `arx` CLI | Native `ASCredentialProviderViewController` via `arxiph-ffi` (UniFFI) | Private Base encrypted SQLite + CRDT sync |
| **Linux** | `arxiph-app` (Rune Vulkan) + `arx` CLI | Browser extension + Quick Access overlay + OpenSSH agent | Private Base encrypted SQLite + CRDT sync |
| **Windows** | `arxiph-app` (Rune DX12) + `arx` CLI | Windows 11 Passkey Plugin (`arxiph-win-plugin`) + Browser extension | Private Base encrypted SQLite + CRDT sync |
| **iOS** | Embedded Rune host (`platforms/apple`) | `ASCredentialProviderViewController` extension via `arxiph-ffi` | Private Base encrypted SQLite + CRDT sync |
| **Android** | Embedded Rune host (`platforms/android`) | `AutofillService` + API 34+ `CredentialProviderService` via `arxiph-ffi` | Private Base encrypted SQLite + CRDT sync |
| **Browsers** | MV3 / Safari Web Extension (`arxiph-wasm`) | Native messaging bridge (`arxiph-native-host`) + standalone WASM | Paired via `arxiph-ipc` or `privatebase-wasm` |

## Workspace Crate Map

| Crate | Kind | `forbid(unsafe_code)` | Role |
| :--- | :---: | :---: | :--- |
| `crates/arxiph-core` | lib | yes | Portable, I/O-free domain model: vaults, items, logins, passkeys, TOTP, SSH keys, notes |
| `crates/arxiph-crypto` | lib | yes | Thin wrappers over audited crates (`chacha20poly1305`, `blake3`, `sealed-envelope`, `zeroize`) |
| `crates/arxiph-store` | lib | yes | Encrypted local-first persistence, secret columns, blobs, Sends/Requests, and CRDT sync via `privatebase` |
| `crates/arxiph-platform` | lib | no | OS keychains, biometric unlock gates, and autofill hooks aligned with `device-keys` |
| `crates/arxiph-ipc` | lib | yes | Versioned authenticated local IPC protocol between desktop app, CLI, native host, and plugins |
| `crates/arxiph-theme` | lib | yes | Canonical Faience turquoise (`#44c4c0` / `#0b5d63`), Dark Ink (`#12100e`), Obsidian Ink (`#1a1612`), and Bone (`#e8dcc8`) tokens |
| `crates/arxiph-agent` | lib | yes | Scoped, expiring, revocable AI agent access built on Private Base's `agent-seat` |
| `crates/arxiph-mcp` | bin | yes | Built-in Arxiph MCP server reusing `agent-seat::mcp` and `rmcp` (stdio & loopback Streamable HTTP) |
| `crates/arxiph-app` | bin | yes | Cross-platform Rune GPU application |
| `crates/arxiph-cli` | bin (`arx`) | yes | Rune-free `clap` CLI for vault operations, secret injection, and headless workflows |
| `crates/arxiph-ffi` | lib | no | UniFFI (`0.31`) facade for iOS and Android hosts and autofill/passkey extensions |
| `crates/arxiph-native-host` | bin | yes | WebExtension native messaging host (`stdin`/`stdout` u32-LE JSON to `arxiph-ipc`) |
| `crates/arxiph-wasm` | lib | yes | `wasm32-unknown-unknown` browser extension core (zero Rune dependencies) |
| `crates/arxiph-win-plugin` | lib | no | Windows 11 `WebAuthNPluginAddAuthenticator` passkey plugin COM host boundary |
| `xtask` | bin | — | Workspace automation tasks (invoked via `cargo xtask`) |

## Agent Access & Built-In MCP Server

Arxiph supports controlled, least-privilege AI agent workflows through `arxiph-agent` and `arxiph-mcp`, built directly on Private Base's `agent-seat` runtime and `rmcp`:

- **Zero master-key exposure:** An agent seat holds only its own seat keypair and per-scope share keys — never the account root secret, master password, or unscoped vault keys.
- **Expiring, revocable grants:** Access is scoped to specific items/tables, bounded by rate and row limits, and revocable at any time.
- **Local process only:** `arxiph-mcp` runs strictly as a local process on the user's own machine over `stdio` (or optionally loopback-only Streamable HTTP), reusing `agent-seat`'s `rmcp`-based `SeatMcpHandler`, bearer-token authentication policy, `serve_stdio`, and `serve_http` — never as a hosted server or custom JSON-RPC implementation.

## Downloads & Updates

Desktop builds are published on [GitHub Releases](https://github.com/BaseDatum/arxiph/releases)
by the tag-driven release workflow. The newest stable build is always at
`https://github.com/BaseDatum/arxiph/releases/latest/download/<asset>`:

| Platform | Asset |
| :--- | :--- |
| macOS (Apple Silicon) | `Arxiph-macos-arm64.dmg` (signed & notarized) |
| Linux x86_64 / aarch64 | `Arxiph-linux-x86_64.AppImage`, `Arxiph-linux-aarch64.AppImage`, or the `.tar.gz` |
| Windows x86_64 / ARM64 | `Arxiph-windows-x86_64.zip`, `Arxiph-windows-aarch64.zip` |

The desktop app updates itself from the same releases only (`crates/arxiph-update`): on launch
and every 6 hours (Settings > About > Software Update) it fetches `latest.json`, which is signed
with both minisign (Ed25519) and ML-DSA-65 and accepted only when both signatures verify under
the public keys compiled into the app (`crates/arxiph-update/keys/`). Only a strictly newer
version is downloaded; the payload streams to disk with progress, connect/idle timeouts and
retries, and must match its signed size, SHA-256, SHA-512 and both payload signatures before it
is staged. "Restart to update" then swaps it in:

| Platform | Update payload | Install |
| :--- | :--- | :--- |
| macOS | `Arxiph-macos-arm64.app.tar.gz` | Developer ID (team `8H548FVL95`) + Gatekeeper check, atomic bundle swap (`renamex_np(RENAME_SWAP)`), relaunch |
| Linux AppImage | `Arxiph-linux-<arch>.AppImage` | replaces the running AppImage (`$APPIMAGE`) |
| Linux tarball | `Arxiph-linux-<arch>.tar.gz` | replaces `arxiph-app` / `arx` in place; distro/Flatpak/Snap installs are left to the package manager |
| Windows | `Arxiph-windows-<arch>.zip` | at restart the running exe is renamed aside and the new one moved in |

`SHA256SUMS` is signed the same way (`SHA256SUMS.minisig`, `SHA256SUMS.mldsa65.sig`); check
the classical half with `minisign -Vm SHA256SUMS -P <key from crates/arxiph-update/keys/minisign.pub>`
or both halves with `arxiph-release verify-release --dist <dir>`. **Windows and Linux builds are
unsigned for now**, so Windows SmartScreen may warn on first launch. iOS builds ship through
TestFlight. See [`packaging/PUBLISHING.md`](packaging/PUBLISHING.md) for the release process.

## Building

Arxiph targets Rust edition 2024 (`rust-version = "1.94"`, with `anomalyco/rune` currently requiring Rust 1.99+ / `stable`).

```bash
# Check the entire workspace
cargo check --workspace

# Format check and lints
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings

# Run tests
cargo test --workspace

# Check the browser WASM core
cargo check --target wasm32-unknown-unknown -p arxiph-wasm

# Inspect duplicate dependency versions
cargo tree -d
```

## License

Dual-licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or [MIT License](LICENSE-MIT) at your option.
