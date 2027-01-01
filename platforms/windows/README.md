<!-- SPDX-FileCopyrightText: 2026 BaseDatum -->
<!-- SPDX-License-Identifier: Apache-2.0 OR MIT -->

# Arxiph Windows 11 Passkey Plugin & Dev MSIX

Arxiph integrates with Windows 11's native third-party passkey manager architecture via
`crates/arxiph-win-plugin` (`arxiph-win-plugin.exe`) packaged alongside the desktop GUI
(`arxiph-app.exe`) inside an MSIX container.

## Architecture

- **Zero Server Component:** All sync, vault storage, and auth remain 100% client-side in
  Arxiph desktop over Private Base. `arxiph-win-plugin` never reads vault SQLite files
  directly.
- **Post-Quantum Local IPC:** Every passkey registration (`MakeCredential`), assertion
  (`GetAssertion`), and lock-status query is forwarded to `arxiph-app` over a user-SID
  protected-DACL Windows named pipe (`\\.\pipe\arxiph-ipc-<CURRENT_USER_SID>`) using
  `arxiph-ipc`'s **X-Wing (`X25519 + ML-KEM-768`)** mutual handshake and
  **XChaCha20-Poly1305** encrypted session framing. Pairing credentials persist in
  `%APPDATA%\arxiph\win-plugin-ipc-pairing.json` with protected user-only ACLs.
- **Dynamic `webauthn.dll` Loader (`windows = "0.62.2"`):** Loads `webauthn.dll` strictly
  from `System32` (`LOAD_LIBRARY_SEARCH_SYSTEM32`) and resolves all 8 Windows 11 24H2+
  `WebAuthNPlugin*` exports dynamically via `GetProcAddress`, degrading cleanly with
  `WinPluginError::UnsupportedWindowsBuild` on Windows Server 2025 CI runners or older
  Windows builds.
- **Out-of-Process COM LocalServer:** Exposes `IPluginAuthenticator`
  (`IID {d26bcf6f-b54c-43ff-9f06-d5bf148625f7}`) under CLSID
  `{6e8b9c42-4f1a-4b7d-9a2e-3c5d7e9f1b04}` (declared verbatim in
  [AppxManifest.xml](AppxManifest.xml)).
- **Hardened CTAP2 CBOR Parser (`FUZZ-12`):** Enforces strict WebAuthn RP ID syntax
  validation via `arxiph_core::uri::is_valid_rp_id_syntax` (rejecting public suffixes,
  IPv4/IPv6 literals, ports, schemes, percent-encoding, whitespace, and malformed dots),
  recursive duplicate-key rejection across all nested CBOR maps, and a strict
  `MAX_CTAP_CBOR_DEPTH = 16` nesting cap.
- **Post-Quantum Website Passkeys:** `authenticatorGetInfo` advertises NIST FIPS 204
  **ML-DSA-65** (`-49`) and **ML-DSA-44** (`-48`) ahead of classical **ES256** (`-7`),
  **EdDSA** (`-8`), and **RS256** (`-257`) fallbacks, alongside CTAP2 `hmac-secret` /
  WebAuthn `prf` support.

## Requirements

- Windows 11 24H2 (OS build `10.0.26100.0`) or newer for live passkey plugin registration.
- Windows 11 SDK (`10.0.26100.0+`) providing `MakeAppx.exe` and `signtool.exe`.
- Rust `1.94+` (workspace toolchain pinned in `rust-toolchain.toml`).
- PowerShell 7 (`pwsh`) and Windows Developer Mode for local self-signed sideloading.

> **Why MSIX is mandatory:** Windows 11 enforces MSIX package identity for
> `WebAuthNPluginAddAuthenticator` and activates the plugin via the manifest's declarative
> `<com:Extension Category="windows.comServer">` entry. Unpackaged `.exe` installs are
> rejected by `webauthn.dll`.

## Local Dev Packaging & Sideloading

> **Dev-Only Identity:** `AppxManifest.xml` uses `Name="basedatum.arxiph"` and
> `Publisher="CN=BaseDatum Dev"`. Production EV / Azure Trusted Signing and Microsoft Store
> submission are intentionally out of scope (T37).

1. Build and pack an **unsigned** dev MSIX (default CI / development flow; outputs
   `target/windows/Arxiph-dev-<arch>.msix`):
   ```powershell
   pwsh -File platforms/windows/scripts/build-dev-msix.ps1 -Configuration debug -Arch x64
   ```
   Supported parameters:
   - `-Configuration debug|release` (default: `debug`)
   - `-Arch x64|arm64` (default: `x64`)
   - `-OutputPath <path>` (default: `target/windows/Arxiph-dev-<arch>.msix`)
   - `-SkipBuild` (package prebuilt `arxiph-app.exe` and `arxiph-win-plugin.exe`)
   - `-Sign` (optional local self-signed dev certificate in `Cert:\CurrentUser\My`)
2. For local Developer Mode sideloading, pass `-Sign`, trust the generated local dev
   certificate (elevated PowerShell), and install the MSIX using the exact commands printed
   by the script (`Export-Certificate`, `Import-Certificate`, `Add-AppxPackage`).
3. Pair the Windows passkey plugin with the running Arxiph desktop app (confirm the
   6-digit X-Wing SAS code in Arxiph desktop):
   ```powershell
   arxiph-win-plugin.exe --pair
   ```
4. Register the authenticator with Windows 11 `webauthn.dll` and enable **Arxiph** under
   **Settings -> Accounts -> Passkeys -> Advanced options**:
   ```powershell
   arxiph-win-plugin.exe --register
   arxiph-win-plugin.exe --status
   ```
5. To remove registration cleanly:
   ```powershell
   arxiph-win-plugin.exe --unregister
   ```

## Local network (LAN discovery)

Arxiph finds the account's other devices on the local network with Private Base LAN discovery
(multicast DNS, service `_privatebase._udp`). Windows Defender Firewall (or any third-party
firewall) must allow **inbound and outbound UDP 5353** for `arxiph.exe`; otherwise
Settings > Devices & sync shows *Local network: Limited* and devices sync over the relay instead.
The dev MSIX has no installer step that adds firewall rules. Windows normally asks on first run;
to add the rule by hand (elevated PowerShell):

```powershell
New-NetFirewallRule -DisplayName "Arxiph LAN discovery (mDNS)" -Direction Inbound -Protocol UDP -LocalPort 5353 -Action Allow
```

## Cross-Platform Verification

The pure-Rust CTAP2 CBOR codec, ceremony handler, cancellation state machine, X-Wing IPC
bridge, and `AppxManifest.xml` CLSID/manifest parity tests compile with zero `unsafe` code
and run natively on macOS, Linux, and Windows:

```bash
CARGO_BUILD_JOBS=4 CARGO_TARGET_DIR=$PWD/target cargo test -p arxiph-win-plugin
```
