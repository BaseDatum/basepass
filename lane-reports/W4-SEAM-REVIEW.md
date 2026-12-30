# BasePass Wave 4 — Cross-Lane Seam Review

**Verdict: CONDITIONAL PASS — 7 integration blockers (B1–B7); 0 architectural blockers**

All seven no-compile writer lanes (`W4-HARDEN`, `W4-CLI`, `W4-SSH`, `W4-STORE-SEC`, `W4-APP-RESPONSIVE`, `W4-APP-VIEWS`, `W4-EXTENSION`) adhered to the frozen contract (`docs/contracts/wave-4.md`, commit `0b68601`), zero-server architecture, single-rev Private Base pinning (now moving from `7cb9c50d` to `f51b6f8f`, see **B7** / **§14**), Rune isolation, and `#![forbid(unsafe_code)]` boundaries. Every blocker below is a concrete manifest, compile, wiring, or MV3 asset fix with an exact mechanical patch. No lane requires architectural rework.

---

## 1. Lane Readiness Summary

| Lane | Scope | Seam Status | Blockers | Key Verification Notes |
| :--- | :--- | :--- | :--- | :--- |
| **W4-HARDEN** | S1 persistent IPC server store, S3 unified pairing credentials, S6 `ClipboardCopy`/`PasskeyCreate`/`PasskeyGet`/`SshSign`, Ruling #4 `fido2` | **Ready after B1, B2, B4** | B1, B2, B4 | S3 API matches all 4 consumers 100%; `passkey-crypto 0.1.2` + `passkey-types 0.6.1` verified against cached crate sources; `ipc_hardening.rs` has 2 struct-literal compile errors (B2); `ipc_server.rs:60` needs `serde.workspace = true` (omitted in lane report, included in B1). |
| **W4-CLI** | `bp`/`basepass` CLI, secret references, `inject`/`run`, `watchtower`/`health`, import/export, S3 pairing | **Ready after B1** | B1 | `crates/basepass-cli/Cargo.toml` already updated cleanly; depends only on root `basepass-import` workspace entry (B1). `IpcTransportError::Credentials` handled in `exit.rs:194-196`. |
| **W4-SSH** | `basepass-ssh` crate (OpenSSH agent, Git signing, RSA-SHA256/512, Ed25519, ECDSA) + `desktop/ssh_agent.rs` | **Ready after B1, B4 + Cargo Gate** | B1, B4 | `rsa 0.9.10` verified on disk; `sign_rsa_with_hash` never signs with SHA-1. `ssh-agent-lib 0.6.0` and `ssh-key 0.6.7` are **not on disk** in `~/.cargo/registry/{src,cache}` — see §6. Missing `ssh_agent.stop()` in `WorkerCommand::Shutdown` fixed in B4. |
| **W4-STORE-SEC** | Travel Mode (rank-filter + zero-tombstone purge) & PQ Emergency Access (`X-Wing` + `ML-DSA-65/Ed25519`) | **Ready after B3** | B3 | 100% verified against `privatebase@7cb9c50d` (`QuickstartOptions`, `RankTable`, `declare_secret_column`, `set_secret`, `get_secret`, `validate_table_for_sync`). `schema::SYNCED_TABLES` untouched (14 tables). 5 new `ActivityAction` variants break exhaustive match in `basepass-app/src/state.rs:1926` (B3). |
| **W4-APP-VIEWS** | Watchtower, Shared Vaults, Import/Export (Bitwarden first-class), Passkeys inventory, 4 headless scenes | **Ready after B1, B4, B5** | B1, B4, B5 | Rune rules & APIs verified against `rune@9f5126a`. Resolves duplicate `sidebar/nav/passkeys` key in B5. Off-UI-thread `FileHandle::reader()` verified. |
| **W4-APP-RESPONSIVE** | Compact `<640 pt` phone & Medium `640..1024 pt` tablet shells, `Drawer`/`Sheet`/`SwipeRow`, 4 headless scenes | **Ready after B4** | B4 | Desktop Expanded (`>= 1024 pt`) 3-pane `SplitView` preserved byte-for-byte. All Rune kit APIs verified against `rune@9f5126a`. Non-blocking compact inspector note in §3. |
| **W4-EXTENSION** | Chrome/Firefox/Edge/Safari MV3 extension, native-host + WASM direct tunnel, closed Shadow DOM autofill, passkey hook | **Ready after B6** | B6 | Wire protocol (`protocol.ts`) matches `basepass-ipc` + `basepass-native-host` + `basepass-wasm` 100%. Content scripts hold zero vault/keys. Chrome/Edge MV3 reject `.svg` manifest icons (B6). Add `extension/dist/` & `extension/wasm/` to `.gitignore`. |

---

## 2. Blockers (Must Fix Before Wave 4 Integration Gate)

### B1 — Missing Workspace & Crate `Cargo.toml` Dependency Wiring (All 4 Manifests + `ctap_prompt.rs`)

- **Locations:**
  - `Cargo.toml:28-39`
  - `crates/basepass-platform/Cargo.toml:17-40`
  - `crates/basepass-app/Cargo.toml:22-56`
  - `crates/basepass-app/src/desktop/ctap_prompt.rs:271,310,335`
  - `crates/basepass-cli/Cargo.toml:34` (references `basepass-import.workspace = true`, which fails until root `Cargo.toml` declares it)
- **Why:**
  1. Root `Cargo.toml` `[workspace.dependencies]` does not yet declare `basepass-import` or `basepass-ssh`, so `basepass-cli` and `basepass-app` cannot resolve `.workspace = true`.
  2. `crates/basepass-platform/Cargo.toml` is missing optional dependencies required by `src/ipc/credentials.rs` and `src/ipc/server_store.rs` (`base64`, `chacha20poly1305`, `encrypted-sqlite`, `serde`, `serde_json`), omits them from the `ipc` feature, and restricts `dirs = "7.0.0"` to `cfg(all(unix, not(target_os = "ios"), not(target_os = "android")))` — breaking Windows builds of `credentials.rs:45-53`. Note that `chacha20poly1305` was omitted from Contract §6.1.3 prose but is imported by `server_store.rs:25-26`.
  3. `crates/basepass-app/Cargo.toml` is missing `base64`, `basepass-import`, `basepass-ssh`, `passkey-crypto` (`0.1.2`, `features = ["rust-crypto"]`), `passkey-types` (`0.6.1`), `serde` (**omitted from `W4-HARDEN.md`**, required by `ipc_server.rs:60` `use serde::Serialize;`), `serde_json`, and `url` (`2.5.9`).
  4. **Wave 4 Ruling #4 (`fido2` default on macOS/Windows, opt-in on Linux):** Enabling `fido2` on `basepass-platform` by default would break `basepass-ffi` on macOS hosts (pulling `ctap-hid-fido2` into mobile FFI checks unless gated). Enabling it via target-scoped dependencies in `crates/basepass-app/Cargo.toml` keeps `basepass-platform`'s `fido2` opt-in for `basepass-ffi` while making `basepass-app` default-enabled on macOS/Windows. However, target-dep feature forwarding does **not** set `basepass-app`'s own `feature = "fido2"`, so `crates/basepass-app/src/desktop/ctap_prompt.rs:271,310,335` (`#[cfg(all(feature = "fido2", any(target_os = "linux", target_os = "macos")))]`) would stay dead-coded on default macOS builds unless updated.
- **Exact Fix:** Apply the exact manifest edits in **§4 (Manifest & Dependency Audit)** and update `crates/basepass-app/src/desktop/ctap_prompt.rs` at lines `271`, `310`, and `335`:
  - Replace:
    ```rust
    #[cfg(all(feature = "fido2", any(target_os = "linux", target_os = "macos")))]
    ```
  - With:
    ```rust
    #[cfg(any(target_os = "macos", all(feature = "fido2", target_os = "linux")))]
    ```
  *(On Windows, WebAuthn FIDO2 is handled natively by `winhello`/Windows WebAuthn API rather than `ctap-hid-fido2` HID, matching `privatebase-native/Cargo.toml`.)*

---

### B2 — Compile Errors in `crates/basepass-app/tests/ipc_hardening.rs` (`E0063`, `E0308`)

- **Location:** `crates/basepass-app/tests/ipc_hardening.rs:761-777`
- **Why:**
  1. `SshKeyItem` (`crates/basepass-core/src/item/types.rs:292-310`) has 6 fields including `pub comment: Option<String>`. The test helper at lines `761-767` omits `comment` (`E0063: missing field 'comment' in initializer of 'SshKeyItem'`).
  2. `ItemContent::SshKey(SshKeyItem)` (`crates/basepass-core/src/item/types.rs:384`) holds `SshKeyItem` by value (not `Box<SshKeyItem>`). Line `777` writes `ItemContent::SshKey(Box::new(ssh_item))` (`E0308: mismatched types`).
- **Exact Fix:**
  ```rust
  // crates/basepass-app/tests/ipc_hardening.rs:761-778
  let ssh_item = SshKeyItem {
      key_type: SshKeyType::Ed25519,
      public_key: public_key.clone(),
      private_key: basepass_crypto::secret::secret_string(private_pem),
      passphrase: None,
      fingerprint: expected_fp.clone(),
      comment: None,
  };
  let item = VaultItem {
      id: item_id,
      metadata: ItemMetadata {
          title: "Prod Deploy Key".to_owned(),
          folder_id: None,
          tags: vec!["ssh".to_owned()],
          favorite: false,
          archived: false,
          deleted_at: None,
          created_at: 1_700_000_000,
          updated_at: 1_700_000_000,
      },
      content: ItemContent::SshKey(ssh_item),
  };
  ```

---

### B3 — Non-Exhaustive `match` on `ActivityAction` in `crates/basepass-app/src/state.rs` (`E0004`)

- **Location:** `crates/basepass-app/src/state.rs:1926-1938` (`activity_action_label`)
- **Why:** `W4-STORE-SEC` added 5 variants to `ActivityAction` (`crates/basepass-store/src/activity.rs:32-36`): `TravelModeEnabled`, `TravelModeDisabled`, `EmergencyAccessRequested`, `EmergencyAccessResolved`, and `EmergencyAccessCompleted`. `activity_action_label` matches exhaustively on `ActivityAction` and will fail with `E0004`. (Grep confirmed this is the only exhaustive `match` on `ActivityAction` outside `basepass-store`.)
- **Exact Fix:** Add the 5 arms to `activity_action_label` in `crates/basepass-app/src/state.rs:1926-1938`:
  ```rust
  ActivityAction::TravelModeEnabled => "enabled travel mode",
  ActivityAction::TravelModeDisabled => "disabled travel mode",
  ActivityAction::EmergencyAccessRequested => "requested emergency access",
  ActivityAction::EmergencyAccessResolved => "resolved emergency access",
  ActivityAction::EmergencyAccessCompleted => "completed emergency access",
  ```

---

### B4 — Unwired Shared-File Glue in `basepass-app` Across 10 Files

- **Locations:**
  - `crates/basepass-app/src/lib.rs`
  - `crates/basepass-app/src/main.rs`
  - `crates/basepass-app/src/state.rs`
  - `crates/basepass-app/src/desktop_state.rs`
  - `crates/basepass-app/src/desktop/mod.rs`
  - `crates/basepass-app/src/worker.rs`
  - `crates/basepass-app/src/views/mod.rs`
  - `crates/basepass-app/src/views/sidebar.rs`
  - `crates/basepass-app/src/views/workspace.rs`
  - `crates/basepass-app/src/views/lock_screen.rs`
- **Why:** Per Wave 4 ownership rules, `W4-HARDEN`, `W4-SSH`, `W4-APP-VIEWS`, and `W4-APP-RESPONSIVE` intentionally avoided editing shared `basepass-app` spine files and wrote integration snippets in their lane reports. Until merged:
  - `ipc_server.rs` fails to compile (`DesktopEvent::IpcClipboardCopy` missing in `desktop_state.rs`).
  - `desktop/ssh_agent.rs`, `w4_views_state.rs`, `w4_views_worker.rs`, `responsive_state.rs`, and the 5 new view modules are unmounted (`mod` declarations missing).
  - `W4-SSH`'s glue snippet also **missed stopping `state.ssh_agent` in `WorkerCommand::Shutdown`** (`worker.rs:531-547`), which would leak the Unix SSH agent socket file on clean shutdown.
  - All 8 new headless scenes (`4` `W4_VIEWS_SCENES` + `4` `RESPONSIVE_SCENES`) are not yet registered in `state::SCENES`.
- **Exact Fix:** Apply the complete conflict-free merged patch plan in **§5 (Merged App Glue Patch Plan)**.

---

### B5 — Duplicate Sibling Key `"sidebar/nav/passkeys"` Under `App::strict_keys(true)`

- **Locations:**
  - `crates/basepass-app/src/state.rs:112` (`NavSection::ItemType(ItemType::Passkey).slug() => "passkeys"`)
  - `crates/basepass-app/src/views/sidebar.rs:75-84` (renders `NavSection::ItemType(ItemType::Passkey)` with key `format!("sidebar/nav/{}", nav.slug())`)
  - `docs/contracts/wave-4.md §6.5` (`NavSection::Passkeys` with slug `"passkeys"`)
- **Why:** `NavSection::ItemType(ItemType::Passkey).slug()` already returns `"passkeys"`. Adding `NavSection::Passkeys` with slug `"passkeys"` and rendering both in `sidebar.rs` produces two sibling elements keyed `"sidebar/nav/passkeys"`, violating Rune's `App::strict_keys(true)` invariant (and failing `assert_clean_frame` / `--strict-keys` verification).
- **Exact Fix (both parts required):**
  1. In `crates/basepass-app/src/state.rs:112`, change `Self::ItemType(ItemType::Passkey) => "passkeys"` to `Self::ItemType(ItemType::Passkey) => "item-passkeys"`, and add `Self::Passkeys => "passkeys"`.
  2. In `crates/basepass-app/src/views/sidebar.rs:75-84`, route the existing `"Passkeys"` entry in the `Categories` section to `NavSection::Passkeys` (icon `&icons::raw::FINGERPRINT_PATTERN`, count `unlocked.w4_views.passkeys.entries.len().max(unlocked.count_by_type(ItemType::Passkey))`) instead of adding a second duplicate `"Passkeys"` nav item. Do **not** render `NavSection::ItemType(ItemType::Passkey)` as a separate sidebar row. Keep `ItemType::Passkey` in `ItemFilter` matching so internal item-type filtering still works.

---

### B6 — Chrome & Edge MV3 Manifests Specify `.svg` Icons (Rejected by Chromium MV3)

- **Locations:**
  - `extension/manifests/chrome.manifest.json:22-27`
  - `extension/manifests/edge.manifest.json:22-27`
- **Why:** Both `chrome.manifest.json` and `edge.manifest.json` set `"icons": { "16": "icons/icon.svg", "32": "icons/icon.svg", "48": "icons/icon.svg", "128": "icons/icon.svg" }`. Chromium Manifest V3 rejects SVG files in `"icons"` at extension load / Chrome Web Store validation (only raster PNGs are accepted; Firefox and Safari accept SVG).
- **Exact Fix:**
  1. Render raster PNG icons `extension/icons/icon-16.png`, `icon-32.png`, `icon-48.png`, `icon-128.png` from `extension/icons/icon.svg` (or `assets/brand/icon.svg`, preserving Faience turquoise `#44c4c0` / Obsidian Ink `#1a1612`).
  2. Update `extension/manifests/chrome.manifest.json:22-27` and `extension/manifests/edge.manifest.json:22-27`:
     ```json
     "icons": {
       "16": "icons/icon-16.png",
       "32": "icons/icon-32.png",
       "48": "icons/icon-48.png",
       "128": "icons/icon-128.png"
     },
     ```
  3. Update `extension/scripts/build.mjs` to copy all `extension/icons/*.{svg,png}` files into `extension/dist/<browser>/icons/`.

---

### B7 — Upstream Private Base Pin Move to `f51b6f8f` & Opt-In `mcp` Feature Gating

- **Locations:**
  - `Cargo.toml:41-51` (all 11 Private Base workspace pins)
  - `crates/basepass-mcp/Cargo.toml:26,30,38`
  - `crates/basepass-agent/Cargo.toml:18,24,25` + `crates/basepass-agent/src/lib.rs:23-30` + `crates/basepass-agent/src/runtime.rs:12-18,122-158,169-189`
- **Why:** Upstream Private Base `main` moved from `7cb9c50d` to `f51b6f8f13e7f5fa72d1fa11e084b7a44e3af51c` (`feat(agent-seat): put the MCP server behind an opt-in mcp feature`). `agent-seat`, `privatebase`, and `ffi-bindings` now gate `agent_seat::mcp`, `SeatBackend`, `SeatServer`, `SeatMcpHandler`, `serve_stdio`, and `serve_http` behind an off-by-default `mcp` Cargo feature. Without updating `basepass-agent` and `basepass-mcp`, `basepass-agent` and `basepass-mcp` will fail to compile under `f51b6f8f`. Conversely, enabling `mcp` unconditionally on `basepass-agent` would leak `rmcp`/`axum` into `basepass-app`'s iOS/Android builds.
- **Exact Fix:** Apply every manifest and `#[cfg(feature = "mcp")]` edit specified in **§14 (Pin move to `f51b6f8f`)**.

---

## 3. Seam Mismatches & Non-Blocking Findings

These do not block compilation or Wave 4 security invariants, but should be tracked and fixed during integration or early Wave 5 polish:

1. **Passkey PRF extension fields & `getAuthenticatorData()` in `extension/src/content/passkey_hook.ts:139,222-235,254-259`:**
   - The protocol, background service, native-host bridge, and desktop `ipc_server.rs` all implement WebAuthn PRF (`prfEvalFirstB64` / `prfEvalSecondB64` / `prfResults`) end-to-end. However, `passkey_hook.ts` does not read `pk.extensions?.prf?.eval?.{first,second}` into the request payload, and `getAuthenticatorData()` at line `139` returns `new ArrayBuffer(0)` instead of decoding `authData` from `attestationObject`.
   - **Recommended fix:** Forward `extensions.prf.eval.first`/`second` (base64url-encoded) in `passkey_hook.ts`, and include `authenticatorDataB64` (already computed in `ipc_server.rs`) or parse CBOR `authData` from `attestationObject` in `getAuthenticatorData()`.

2. **`userGesture` hardcoded to `true` in `extension/src/content/index.ts:252,274`:**
   - When relaying `PASSKEY_CREATE_REQUEST` / `PASSKEY_GET_REQUEST` from the MAIN-world hook to the background worker, `content/index.ts` passes `userGesture: true` unconditionally instead of `Boolean(navigator.userActivation?.isActive)`.
   - **Mitigation:** Desktop `ipc_server.rs` always enforces an explicit owner approval modal for every passkey operation, so silent site abuse is blocked on desktop. Still, wire `navigator.userActivation?.isActive ?? false` in `content/index.ts` for defense in depth.

3. **Keyboard shortcut `basepass-fill-active` unhandled in `extension/src/background/index.ts:96-102`:**
   - All 4 manifests (`manifests/*.manifest.json:50-63`) declare both `basepass-fill-active` (`Ctrl/Cmd+Shift+L`) and `basepass-lock-vault` (`Alt+Shift+L`), but `chrome.commands.onCommand` only handles `basepass-lock-vault` and silently ignores `basepass-fill-active`.
   - **Recommended fix:** Dispatch `basepass-fill-active` to query the active tab and trigger a single-use fill for its top matching login (or open the popup when multiple matches exist).

4. **Popup generator Copy button bypasses concealed clipboard in `extension/src/popup/index.ts:404-411`:**
   - Clicking "Copy" on a generated password/passphrase calls `navigator.clipboard?.writeText(latestGeneratedValue)` directly in the popup instead of sending `CLIPBOARD_COPY` (`concealed: true`, `clearAfterSecs: 30`) through `BackgroundService` -> desktop IPC.
   - **Recommended fix:** Call `sendMessage({ kind: "CLIPBOARD_COPY", value: latestGeneratedValue, concealed: true, clearAfterSecs: 30 })` first and fall back to `navigator.clipboard.writeText` only if desktop IPC is unavailable.

5. **Safari manifest `"persistent": false` alongside `"service_worker"` (`extension/manifests/safari.manifest.json:17`):**
   - `"persistent": false` is a Safari MV3 event-page field meant for `"scripts"`, not `"service_worker"`. Safari 16+ warns or ignores it. Remove `"persistent": false` or switch to `"scripts": ["background.js"], "persistent": false` if targeting Safari 15.4–16.3.

6. **Compact Phone (`< 640 pt`) right-hand inspectors for Wave 4 feature views (`views/responsive.rs:206-214,255-264`):**
   - On `LayoutClass::Medium` (`640..1024 pt`) and `LayoutClass::Expanded` (`>= 1024 pt`), Watchtower, Shared Vaults, Import/Export, and Passkeys display both `main_pane` and `detail_el` (`inspector_view`). On `LayoutClass::Compact` (`< 640 pt`), `workspace_shell` pushes to `MobilePane::Detail` only when `state.responsive.open_detail()` is called; the four `W4-APP-VIEWS` main panes select findings/vaults/passkeys without calling `open_detail()`, making `import_export::inspector_view` (which houses the Export Vault form) and the Watchtower/Shared Vaults/Passkeys inspectors unreachable on `< 640 pt` phones.
   - **Recommended fix:** In `views/responsive.rs`, either add a Compact header action button `"Inspector"` / `"Export"` when `is_feature_nav(unlocked.nav)` that calls `state.responsive.open_detail()`, or call `state.responsive.open_detail()` when selecting a finding/vault/passkey row on Compact.

7. **Unverified `ssh-agent-lib 0.6.0` & `ssh-key 0.6.7` sources (not on local disk):**
   - Neither `ssh-agent-lib-0.6.0` nor `ssh-key-0.6.7` exists in `~/.cargo/registry/src/*` or `~/.cargo/registry/cache/*` on this machine. All `basepass-ssh` calls into `ssh-agent-lib 0.6.0` (`SignRequest.credential`, `PublicCredential::Key`, `Session`, `agent::listen`) and `ssh-key 0.6.7` (`PrivateKey::from_openssh`, `PublicKey::key_data`, `KeyData::Rsa`, etc.) must be verified by the Integrator's `cargo check/test -p basepass-ssh` gate (see §6).

---

## 4. Manifest & Dependency Audit (Merged Exact Edit List)

### Confirmed Versions & Features Against Local Cache / Private Base `7cb9c50d`

- **Private Base pin:** All 11 Private Base crates in root `Cargo.toml:41-51` must be re-pinned together to **one exact rev**: `f51b6f8f13e7f5fa72d1fa11e084b7a44e3af51c` (upgrading from `7cb9c50df873b018cdfe46c2f99a5d2838f62b18`; see **B7** / **§14**). Zero revision mixing.
- **`passkey-crypto 0.1.2`** (verified in `~/.cargo/registry/cache/.../passkey-crypto-0.1.2.crate`): feature `rust-crypto` exists and exports `passkey_crypto::rust_crypto::{RustCryptoSha2, RustCryptoPublicKey}`, `passkey_crypto::hash::Sha256Backend`, `passkey_crypto::PublicKeyT`, `passkey_crypto::coset::RegisteredLabelWithPrivate`, `passkey_crypto::iana::{self, EnumI64}`.
- **`passkey-types 0.6.1`** (verified in `~/.cargo/registry/cache/.../passkey-types-0.6.1.crate`): exports `Bytes`, `ctap2::{Ctap2Error, get_assertion, make_credential}`, `ctap2::make_credential::AuthenticatorPrfMakeOutputs`, `ctap2::get_assertion::AuthenticatorPrfGetOutputs`, and `webauthn`.
- **`url 2.5.9`** (verified in `~/.cargo/registry/src/.../url-2.5.9`): exists and matches `ipc_server.rs:62` (`Url::parse`).
- **`chacha20poly1305 0.11.0`** (verified in workspace & cache): exports `XChaCha20Poly1305`, `Key`, `KeyInit`, `XNonce`, `aead::{Aead, Payload}`.
- **`dirs 7.0.0`** (verified in cache): supports Linux, macOS, and Windows `dirs::config_dir()`.
- **`rsa 0.9.10`** (verified in cache): features `["std", "sha2"]` exist; `RsaPrivateKey::from_components`, `PublicKeyParts::size`, `pkcs1v15::SigningKey::<rsa::sha2::Sha256|Sha512>::new` all verified.
- **`ssh-agent-lib 0.6.0`, `ssh-key 0.6.7`:** **Not present on disk** (see §6).

### 4.1 Root `Cargo.toml`

Add `basepass-import` and `basepass-ssh` under `[workspace.dependencies]` (lines `29-39`). Both crates are already covered by `members = ["crates/*", "xtask"]`.

```toml
# Internal BasePass workspace crates
basepass-core = { path = "crates/basepass-core" }
basepass-crypto = { path = "crates/basepass-crypto" }
basepass-ipc = { path = "crates/basepass-ipc" }
basepass-theme = { path = "crates/basepass-theme" }
basepass-store = { path = "crates/basepass-store" }
basepass-platform = { path = "crates/basepass-platform" }
basepass-watchtower = { path = "crates/basepass-watchtower" }
basepass-agent = { path = "crates/basepass-agent" }
basepass-native-host = { path = "crates/basepass-native-host" }
basepass-import = { path = "crates/basepass-import" }
basepass-ssh = { path = "crates/basepass-ssh" }
```

### 4.2 `crates/basepass-platform/Cargo.toml`

Replace `[features]` (lines `17-22`), `[dependencies]` (lines `24-36`), and the `dirs` target table (lines `38-39`) with:

```toml
[features]
default = ["ipc"]
# Desktop local IPC transport (`interprocess`, `nix`, `basepass-ipc`, encrypted persistent store);
# disabled by mobile FFI (`default-features = false`).
ipc = [
    "dep:base64",
    "dep:basepass-ipc",
    "dep:chacha20poly1305",
    "dep:encrypted-sqlite",
    "dep:interprocess",
    "dep:nix",
    "dep:serde",
    "dep:serde_json",
]
# CTAP2 HID FIDO2 hmac-secret PRF security keys on Linux and macOS (requires libudev on Linux).
# Kept opt-in on basepass-platform so mobile `basepass-ffi` never pulls `ctap-hid-fido2`.
fido2 = ["privatebase-native/fido2"]

[dependencies]
base64 = { workspace = true, optional = true }
basepass-crypto.workspace = true
basepass-ipc = { workspace = true, optional = true }
chacha20poly1305 = { workspace = true, optional = true }
device-keys.workspace = true
encrypted-sqlite = { workspace = true, optional = true }
getrandom.workspace = true
interprocess = { version = "2.4.11", features = ["tokio"], optional = true }
privatebase.workspace = true
privatebase-native.workspace = true
serde = { workspace = true, optional = true }
serde_json = { workspace = true, optional = true }
subtle.workspace = true
thiserror.workspace = true
tokio.workspace = true
uuid.workspace = true
zeroize.workspace = true

[target.'cfg(any(windows, all(unix, not(target_os = "ios"), not(target_os = "android"))))'.dependencies]
dirs = "7.0.0"
```

### 4.3 `crates/basepass-app/Cargo.toml`

Add the Wave 4 dependencies under `[dependencies]` (lines `32-55`) and add the Ruling #4 macOS/Windows `fido2` target block immediately before `[dev-dependencies]`:

```toml
[dependencies]
base64.workspace = true
basepass-agent.workspace = true
basepass-core.workspace = true
basepass-crypto.workspace = true
basepass-import.workspace = true
basepass-ipc.workspace = true
basepass-platform.workspace = true
basepass-ssh.workspace = true
basepass-store.workspace = true
basepass-theme.workspace = true
basepass-watchtower.workspace = true
passkey-crypto = { version = "0.1.2", default-features = false, features = ["rust-crypto"] }
passkey-types = "0.6.1"
privatebase.workspace = true
privatebase-native = { workspace = true, optional = true }
rune.workspace = true
rune-kit-core = { workspace = true, features = [
    "extra-widgets",
    "markdown",
    "menu",
    "number-pad",
    "shell-layout",
    "swipe-row",
    "table",
] }
serde.workspace = true
serde_json.workspace = true
tokio.workspace = true
url = "2.5.9"
uuid.workspace = true
zeroize.workspace = true

# Wave 4 Ruling #4: FIDO2 CTAP2 is enabled by default on macOS and Windows desktop builds,
# while staying opt-in (`--features fido2`) on Linux so headless Linux CI needs no libudev.
[target.'cfg(any(target_os = "macos", target_os = "windows"))'.dependencies]
basepass-platform = { workspace = true, features = ["fido2"] }
privatebase-native = { workspace = true, features = ["fido2"] }
```

*(Note: verify `crates/basepass-app/src/desktop/ctap_prompt.rs:271,310,335` is updated per **B1** so default macOS builds compile the CTAP2 HID code path.)*

### 4.4 `crates/basepass-cli/Cargo.toml`

Already updated by `W4-CLI`. No additional edits required once root `Cargo.toml` declares `basepass-import` (4.1). Verified Rune-free.

### 4.5 Root `.gitignore`

Append under `# Node / browser extension / web portals`:

```gitignore
extension/dist/
extension/wasm/
```

---

## 5. Merged Conflict-Free App Glue Patch Plan (`basepass-app`)

Apply in this exact order so every step compiles cleanly without cross-lane conflicts:

### Step 5.1 — `crates/basepass-app/src/desktop_state.rs` (W4-HARDEN + W4-SSH)

1. Add to `DesktopCommand`:
   ```rust
   /// Start the local OpenSSH agent (`SSH_AUTH_SOCK` / Windows `openssh-ssh-agent` pipe).
   StartSshAgent,
   /// Stop the local OpenSSH agent and unlink its Unix socket file.
   StopSshAgent,
   ```
2. Add to `DesktopEvent`:
   ```rust
   /// Policy-approved IPC `ClipboardCopy` dispatched to the Rune UI thread (`Tx::copy_secret`).
   IpcClipboardCopy {
       value: SecretString,
       concealed: bool,
       clear_after_secs: u64,
   },
   /// Lifecycle status update from the local OpenSSH agent server.
   SshAgentStatus {
       listening: bool,
       socket_path: Option<String>,
       detail: Option<String>,
   },
   ```
   Update the manual `fmt::Debug` impl on `DesktopEvent` to redact `IpcClipboardCopy.value` with `basepass_crypto::secret::REDACTED` (never print secret text in `Debug`).
3. Add to `DesktopState` (and `Default`):
   ```rust
   pub ssh_agent_listening: bool,
   pub ssh_agent_socket_path: Option<String>,
   ```

### Step 5.2 — `crates/basepass-app/src/desktop/mod.rs` (W4-HARDEN + W4-SSH)

1. Add module declaration:
   ```rust
   pub mod ssh_agent;
   ```
2. In `apply_desktop_event`, add arms:
   ```rust
   DesktopEvent::IpcClipboardCopy {
       value,
       concealed,
       clear_after_secs,
   } => {
       if concealed {
           crate::security::copy_secret_with_countdown(
               state,
               value.expose_secret(),
               "IPC secret",
               clear_after_secs,
               now,
               tx,
           );
       } else {
           tx.copy_text(value.expose_secret());
           state.desktop.last_ipc_notice = Some("Copied value requested via IPC".to_owned());
       }
   }
   DesktopEvent::SshAgentStatus {
       listening,
       socket_path,
       detail,
   } => {
       state.desktop.ssh_agent_listening = listening;
       state.desktop.ssh_agent_socket_path = socket_path;
       if let Some(msg) = detail {
           state.desktop.last_ipc_notice = Some(msg);
       }
   }
   ```
   *(Verify `copy_secret_with_countdown` / `copy_secret_value` accepts custom `clear_after_secs`; if the existing helper uses a fixed default duration, pass `clear_after_secs` into the clipboard timer deadline `now + clear_after_secs * 1000` so `clear_after_secs` from `IpcRequest::ClipboardCopy` is honored.)*

### Step 5.3 — `crates/basepass-app/src/worker.rs` (W4-SSH + W4-APP-VIEWS + Shutdown Fix)

1. Add variants:
   - `WorkerCommand::W4Views(crate::w4_views_state::W4ViewsCommand)` (plus `Debug` arm)
   - `WorkerEvent::W4Views(crate::w4_views_state::W4ViewsEvent)` (plus `Debug` arm)
2. Add `ssh_agent: Option<crate::desktop::ssh_agent::SshAgentServerHandle>` to `WorkerState` (init `None`).
3. Handle `DesktopCommand::StartSshAgent` and `DesktopCommand::StopSshAgent`:
   - `StartSshAgent`: if `state.ssh_agent.is_none()`, spawn via `crate::desktop::ssh_agent::start_desktop_ssh_agent(state.vault_slot.clone(), state.ipc_approval_bridge.clone(), inbox.clone())` (exact helper name in `desktop/ssh_agent.rs`) and store handle on `state.ssh_agent`; emit `DesktopEvent::SshAgentStatus`.
   - `StopSshAgent`: if `let Some(mut ssh) = state.ssh_agent.take()`, call `ssh.stop(&inbox)` (or `.stop()` + emit `SshAgentStatus { listening: false, socket_path: None, detail: Some("SSH agent stopped".into()) }`).
4. **CRITICAL SHUTDOWN FIX (missed in `W4-SSH.md`):** Inside `WorkerCommand::Shutdown` (`worker.rs:531-547`), immediately next to `if let Some(mut ipc) = state.ipc_server.take() { ipc.stop(); }`, add:
   ```rust
   if let Some(mut ssh) = state.ssh_agent.take() {
       ssh.stop();
   }
   ```
   so the Unix `ssh-agent.sock` file is unlinked cleanly on app exit.
5. Handle `WorkerCommand::W4Views(cmd)`:
   ```rust
   WorkerCommand::W4Views(cmd) => {
       let needs_refresh = crate::w4_views_worker::handle_w4_views_command(
           state.vault.as_ref(),
           cmd,
           &inbox,
       )
       .await;
       if needs_refresh {
           refresh_vault_and_emit(state, &inbox).await;
       }
   }
   ```
   *(Ensure `WorkerCommand::Lock` also triggers `crate::w4_views_worker::clear_pending_import_bytes()` or sends `W4ViewsCommand::ResetImportWizard` if exposed, so `PENDING_IMPORT_BYTES` is scrubbed immediately on vault lock.)*

### Step 5.4 — `crates/basepass-app/src/state.rs` (W4-STORE-SEC + W4-APP-VIEWS + W4-APP-RESPONSIVE + B3 + B5)

1. **`NavSection`:**
   - Add variants `Watchtower`, `SharedVaults`, `ImportExport`, `Passkeys`.
   - In `NavSection::slug(&self)`:
     - **B5 fix:** change `Self::ItemType(ItemType::Passkey) => "passkeys"` -> `"item-passkeys"`.
     - Add:
       ```rust
       Self::Watchtower => "watchtower",
       Self::SharedVaults => "shared-vaults",
       Self::ImportExport => "import-export",
       Self::Passkeys => "passkeys",
       ```
   - In `NavSection::label(&self)` (if present): add `"Watchtower"`, `"Shared Vaults"`, `"Import / Export"`, `"Passkeys"`.
2. **`ZeroizingVaultState`:**
   - Add field `pub w4_views: crate::w4_views_state::W4ViewsState` (initialized `Default::default()` in every constructor including `demo_vault_state` and `large_vault_state`).
   - In `Drop for ZeroizingVaultState`, call `self.w4_views.clear_and_zeroize();`.
3. **`AppState`:**
   - Add field `pub responsive: crate::responsive_state::ResponsiveState` (initialized `Default::default()` in all constructors).
   - In `AppState::lock(&mut self, ...)`, call `self.responsive.reset_on_lock();`.
4. **Merged `AppState::select_nav(&mut self, nav: NavSection)` (keep 1-argument signature!):**
   `sidebar.rs`, `watchtower.rs`, `passkeys.rs`, and `responsive.rs` all call `state.select_nav(nav)`. Merge both hooks into one method:
   ```rust
   pub fn select_nav(&mut self, nav: NavSection) {
       self.responsive.on_nav_selected(nav);
       if let VaultSession::Unlocked(ref mut unlocked) = self.session {
           unlocked.nav = nav;
           unlocked.recompute_filtered();
       }
       if self.worker.is_some() {
           match nav {
               NavSection::Watchtower => {
                   crate::w4_views_state::dispatch_w4_views_command(
                       self,
                       crate::w4_views_state::W4ViewsCommand::RunOfflineWatchtower,
                   );
               }
               NavSection::SharedVaults => {
                   crate::w4_views_state::dispatch_w4_views_command(
                       self,
                       crate::w4_views_state::W4ViewsCommand::RefreshSharedVaults,
                   );
               }
               NavSection::Passkeys => {
                   crate::w4_views_state::dispatch_w4_views_command(
                       self,
                       crate::w4_views_state::W4ViewsCommand::RefreshPasskeys,
                   );
               }
               _ => {}
           }
       }
   }
   ```
5. **`apply_worker_event`:** Add:
   ```rust
   WorkerEvent::W4Views(ev) => {
       crate::w4_views_state::apply_w4_views_event(self, ev, now, tx);
   }
   ```
6. **`activity_action_label` (`state.rs:1926-1938`):** Add the 5 `ActivityAction` arms from **B3**.
7. **Scene registration (`state::SCENES`):** Append all 8 new scenes (`18` existing + `4` `W4_VIEWS_SCENES` + `4` `RESPONSIVE_SCENES` = **26 total scenes**):
   - From `crate::w4_views_state`: `views-watchtower`, `views-shared-vaults`, `views-import-export`, `views-passkeys`.
   - From `crate::responsive_state`: `responsive-phone-list`, `responsive-phone-detail`, `responsive-phone-drawer`, `responsive-tablet-split`.
   *(Verify `--list-scenes` prints all 26 names and `find_scene` resolves every one.)*

### Step 5.5 — `crates/basepass-app/src/views/mod.rs`

Add the 5 module declarations:
```rust
pub mod import_export;
pub mod passkeys;
pub mod responsive;
pub mod shared_vaults;
pub mod watchtower;
```

### Step 5.6 — `crates/basepass-app/src/views/sidebar.rs` (W4-APP-VIEWS + B5)

1. In `Categories` (`sidebar.rs:75-84`), replace the `NavSection::ItemType(ItemType::Passkey)` entry with `NavSection::Passkeys` (icon `&icons::raw::FINGERPRINT_PATTERN`, count `unlocked.w4_views.passkeys.entries.len().max(unlocked.count_by_type(ItemType::Passkey))`) — resolving **B5**.
2. In the `Security & Tools` (or `Workspace`) section, add rows for:
   - `NavSection::Watchtower` (key `"sidebar/nav/watchtower"`)
   - `NavSection::SharedVaults` (key `"sidebar/nav/shared-vaults"`)
   - `NavSection::ImportExport` (key `"sidebar/nav/import-export"`)
   Verify every sidebar row uses `nav.slug()` and produces unique sibling keys under `strict_keys(true)`.

### Step 5.7 — `crates/basepass-app/src/views/workspace.rs` (W4-APP-VIEWS + W4-APP-RESPONSIVE)

1. Route the 4 new `NavSection` variants in `main_pane`:
   - `NavSection::Watchtower => crate::views::watchtower::main_view(unlocked, k, ext)`
   - `NavSection::SharedVaults => crate::views::shared_vaults::main_view(unlocked, k, ext, layer)`
   - `NavSection::ImportExport => crate::views::import_export::main_view(unlocked, k, ext)`
   - `NavSection::Passkeys => crate::views::passkeys::main_view(unlocked, k, ext)`
2. Route the 4 new `NavSection` variants in `detail_el`:
   - `NavSection::Watchtower => crate::views::watchtower::inspector_view(unlocked, k, ext)`
   - `NavSection::SharedVaults => crate::views::shared_vaults::inspector_view(unlocked, k, ext)`
   - `NavSection::ImportExport => crate::views::import_export::inspector_view(unlocked, k, ext)`
   - `NavSection::Passkeys => crate::views::passkeys::inspector_view(unlocked, k, ext)`
3. **CRITICAL ORDERING:** Mount `toast_overlay` and `crate::desktop::mount_workspace_overlays(state, unlocked, k, ext, layer)` **before** calling `responsive::workspace_shell(...)` so IPC/SSH/CTAP approval modals and clipboard toasts remain mounted on Compact phone and Medium tablet viewports too:
   ```rust
   if let Some(el) = crate::views::responsive::workspace_shell(
       state, unlocked, cx, k, ext, sidebar_el, main_pane, detail_el, layer,
   ) {
       return el;
   }
   // Existing desktop 3-pane SplitView unchanged below for LayoutClass::Expanded (>= 1024 pt).
   ```

### Step 5.8 — `crates/basepass-app/src/views/lock_screen.rs` (W4-APP-RESPONSIVE)

1. Rename `_cx: &mut Cx` -> `cx: &mut Cx` at line `24`.
2. Replace `.w(420.0)` at line `179` with:
   ```rust
   .w(crate::responsive_state::adapt_lock_screen_width(
       cx.window_width(),
       cx.safe_area(),
   ))
   ```

### Step 5.9 — `crates/basepass-app/src/lib.rs` (W4-APP-VIEWS + W4-APP-RESPONSIVE)

1. Declare public modules:
   ```rust
   pub mod responsive_state;
   pub mod w4_views_state;
   pub mod w4_views_worker;
   ```
2. In `on_key_capture`:
   - On `Key::Escape`, check in priority order:
     1. `if state.responsive.dismiss_overlays() { return true; }`
     2. `if let VaultSession::Unlocked(ref mut unlocked) = state.session { if crate::w4_views_state::dismiss_open_overlay(unlocked) { return true; } }`
     3. Existing `views_state` / `seat_modal` / `detail_draft.editing` Escape handlers.
   - On `Cmd/Ctrl+F`, if `crate::responsive_state::effective_layout_class(state, cx.window_width()) == crate::responsive_state::LayoutClass::Compact` (or simply always when Compact), set `state.responsive.mobile_search_open = true` before `tx.focus("workspace/search", true)`.

### Step 5.10 — `crates/basepass-app/src/main.rs` (W4-SSH)

Immediately after sending `WorkerCommand::Desktop(DesktopCommand::StartIpcServer)` (line `90`), dispatch:
```rust
#[cfg(any(unix, windows))]
let _ = worker.send(WorkerCommand::Desktop(DesktopCommand::StartSshAgent));
```

---

## 6. S1 / S3 / S6 & W4-SSH Upstream API Verification

### 6.1 S3 Pairing Credentials (`basepass-platform::ipc` <-> Consumers) — VERIFIED CLEAN

| Symbol / Signature | Provider (`basepass-platform/src/ipc/`) | Consumers Verified |
| :--- | :--- | :--- |
| `CLI_PAIRING_FILENAME`, `NATIVE_HOST_PAIRING_FILENAME`, `MCP_PAIRING_FILENAME`, `SSH_AGENT_PAIRING_FILENAME`, `PAIRING_CREDENTIALS_DIR_NAME` | `credentials.rs:24-30`, re-exported `ipc/mod.rs:37-41` | `basepass-cli/src/session.rs:745-759`, `basepass-cli/tests/cli_wave4.rs:1234-1269`, `basepass-native-host/src/bridge.rs:251,700`, `basepass-mcp/src/approval.rs:482` — **100% match** |
| `PairedCredentialFile::{load, save, delete, to_client_credentials, from_client_credentials}` | `credentials.rs` | Exact match across CLI, native-host, MCP, and `tests/ipc_credentials.rs`. |
| `default_client_credentials_path(filename)` | `credentials.rs:42` | Exact match across all 3 consumers. |
| `IpcTransportError::Credentials(String)` | `ipc/mod.rs` | Matched in `basepass-cli/src/exit.rs:194-196`. Zero non-exhaustive `IpcTransportError` matches remain anywhere in the workspace. |
| `PersistentIpcServerStore` | `server_store.rs` | Matches `basepass-app/src/desktop/ipc_server.rs` and `tests/ipc_hardening.rs` 100%. Uses `Keystore::get_or_create_device_bound_secret` + `XChaCha20Poly1305` with AAD `DESKTOP_IPC_STORE_AAD`. |

### 6.2 S1 / S6 Desktop IPC Handlers (`ipc_server.rs`) — VERIFIED CLEAN

- **`ClipboardCopy { value, concealed, clear_after_secs: Option<u32> }`:** Matches `basepass-ipc/src/messages.rs` 100%. Clamps `clear_after_secs` to `1..=300` with default `30`, requires explicit approval modal, and dispatches `DesktopEvent::IpcClipboardCopy` to Rune UI thread (`Tx::copy_secret` when `concealed == true`).
- **`PasskeyCreate` & `PasskeyGet`:** Verified 100% against cached `passkey-crypto 0.1.2` (`RustCryptoSha2::sha256`, `RustCryptoPublicKey::der_from_cose_key`, `RegisteredLabelWithPrivate`, `iana::EnumI64`) and `passkey-types 0.6.1` (`make_credential::AuthenticatorPrfMakeOutputs`, `get_assertion::AuthenticatorPrfGetOutputs`, `Ctap2Error`). Validates `rp_id` + `origin` via `url::Url` and `validate_rp_id`, enforces owner approval modal, and never leaks private COSE key bytes or PRF seeds over IPC.
- **`SshSign { item_id, data_b64, flags }`:** Verified 100% against `basepass_ssh::{classify_ssh_sign_payload, compute_ssh_fingerprint, sign_ssh_payload, SshSignPurpose, SshAgentError}`. Caps decoded payload at `MAX_SSH_SIGN_DATA_BYTES` (`1 MiB`), shows key fingerprint + signing purpose (SSH auth vs Git commit/tag vs SSHSIG namespace) in approval modal, and fails closed on lock/denial/timeout.

### 6.3 W4-SSH Verification (`ssh-agent-lib 0.6.0`, `ssh-key 0.6.7`, `rsa 0.9.10`)

- **Local Disk Availability (Honest Disclosure):**
  - `ssh-agent-lib 0.6.0` is **NOT on disk** in `~/.cargo/registry/src/*` or `~/.cargo/registry/cache/*`.
  - `ssh-key 0.6.7` is **NOT on disk** in `~/.cargo/registry/src/*` or `~/.cargo/registry/cache/*` (only `ssh-key-0.7.0` is cached locally).
  - `rsa 0.9.10` **IS on disk** in `~/.cargo/registry/cache/index.crates.io-1949cf8c6b5b557f/rsa-0.9.10.crate` and was inspected directly.
- **Verification of `W4-SSH`'s `ssh-key 0.6.7` RSA Claim:**
  - Because `ssh-key 0.6.7` source is not on disk locally, we **cannot directly verify or refute** the SSH lane's claim that `ssh-key 0.6.7` `src/private/rsa.rs` ~L201 passes `[p, p]` to `RsaPrivateKey` and ignores RFC 8332 flags. (For reference, in `ssh-key 0.7.0` on disk, `src/private/rsa.rs:244` uses `vec![Uint::from(&key.private.p), Uint::from(&key.private.q)]`.)
  - Regardless of whether `ssh-key 0.6.7` has that bug, `basepass-ssh`'s direct signing path in `crates/basepass-ssh/src/keys.rs:309-360` (`sign_rsa_with_hash`) is **verified correct** against `rsa-0.9.10.crate`:
    - Uses `RsaPrivateKey::from_components(n, e, d, vec![p, q])` (distinct primes `p`, `q` converted cleanly from `Mpint` big-endian bytes).
    - Enforces minimum 2048-bit modulus (`rsa_key.size() * 8 < 2048` -> rejected; `PublicKeyParts::size()` returns modulus size in bytes in `rsa 0.9.10`).
    - **Strictly never signs with SHA-1 (`ssh-rsa`):**
      - `RSA_SHA2_512` (`0x04`) -> `SigningKey::<rsa::sha2::Sha512>::new(rsa_key)`, algorithm `"rsa-sha2-512"`.
      - `RSA_SHA2_256` (`0x02`) -> `SigningKey::<rsa::sha2::Sha256>::new(rsa_key)`, algorithm `"rsa-sha2-256"`.
      - `flags == 0` -> defaults to `SigningKey::<rsa::sha2::Sha512>::new(rsa_key)` (`"rsa-sha2-512"`), never SHA-1.
    - `crates/basepass-ssh/Cargo.toml` enables `rsa = { version = "0.9", features = ["std", "sha2"] }`, both of which exist in `rsa 0.9.10`.
- **Action Required at Integrator Gate:** Run `cargo check -p basepass-ssh --tests && cargo test -p basepass-ssh` as the first crate gate after updating `Cargo.toml` to confirm `ssh-agent-lib 0.6.0` (`SignRequest.credential`, `PublicCredential::Key`, `Session`, `agent::listen`) and `ssh-key 0.6.7` signatures once Cargo fetches them.

---

## 7. Extension, Wire Protocol & MV3 Audit

- **Wire Protocol Parity (`extension/src/shared/protocol.ts` vs `basepass-ipc` + `basepass-native-host` + `basepass-wasm`):**
  - All 18 `IpcErrorCode` values (`ProtocolError`, `Unauthorized`, `PairingRequired`, `PairingDenied`, `PairingExpired`, `VaultLocked`, `NotFound`, `PermissionDenied`, `UserDenied`, `ApprovalTimeout`, `InvalidRequest`, `RateLimited`, `UnsupportedOperation`, `InternalError`, `NotPaired`, `PeerRejected`, `CryptoError`, `Conflict`): **100% exact match**.
  - All `HostControlRequest`/`HostControlResponse` ops (`host_status`, `host_pair_start`, `host_pair_complete`, `host_unpair`) and `NativeRequestEnvelope`/`NativeResponseEnvelope`: **100% exact match** with `crates/basepass-native-host`.
  - All `IpcRequest`/`IpcResponse` ops and field names (`ClipboardCopy.clear_after_secs`, `PasskeyCreate`, `PasskeyGet`, `SshSign`, `ItemList`, `ItemGet`, `TotpCode`, etc.): **100% exact match**.
  - **S2 No-Double-Wrapping:** `WasmDirectTunnelClient` is cleanly isolated in `extension/src/background/direct_tunnel.ts` (never wraps native-host transport), and `RawBasePassWasmExports` in `extension/src/wasm/loader.ts` matches `crates/basepass-wasm/src/{lib,tools,uri}.rs` 100%.
- **Zero-Vault-in-Content-Scripts Security Boundary:**
  - Verified across `extension/src/content/{detector,fill,overlay,passkey_hook,index}.ts`: content scripts never hold vault data, keys, session tokens, or storage access.
  - Inline autofill overlay mounts inside `attachShadow({ mode: "closed" })` (`overlay.ts`), isolating DOM from page scripts.
  - Autofill secrets are requested single-use at click time, gated on `event.isTrusted === true` and `userGesture: true`, and applied directly to target inputs without caching in DOM attributes or module globals.
- **Manifests & MV3 Compliance:**
  - Zero `unsafe-eval`, zero remote scripts, zero `<all_urls>` host permissions (`activeTab`, `storage`, `nativeMessaging`, `alarms`).
  - **Blocker B6:** `chrome.manifest.json` and `edge.manifest.json` use `.svg` icons (must be `.png`).
  - **Non-blocking note:** `safari.manifest.json:17` includes `"persistent": false` next to `"service_worker"` (see §3.5).
  - `extension/tokens/basepass.css` is untouched (`git status` clean).
- **Build Script Fallback (`extension/scripts/build.mjs`):**
  - Cleanly prefers `esbuild` when installed and falls back transparently to `bun build` when `esbuild` is absent; copies manifests, popup HTML/CSS, tokens, and icons; enforces `< 1.5 MiB` gzipped bundle budget.
  - Add `extension/dist/` and `extension/wasm/` to root `.gitignore` (§4.5).

---

## 8. Rune UI Rules Audit

Audited every new Wave 4 view (`views/{watchtower,shared_vaults,import_export,passkeys,responsive}.rs`, `desktop/ipc_server.rs`) against `.agents/skills/rune/SKILL.md` and `rune@9f5126a`:

| Rune Rule | Status | Verification |
| :--- | :--- | :--- |
| **Overlays out of flow** | **PASS** | `shared_vaults.rs` invite dialog, `responsive.rs` `Drawer` + `Sheet` + `swipe_context_menu`, `ipc_server.rs` approval modal, and toasts all push into `layer: &mut Vec<El>`. |
| **`.content_key(...)` on modals** | **PASS** | All `Dialog` widgets set `.content_key(...)`, `.body_padded(true)`, `.body_scrollable(true)`, and `.fit()`. |
| **Scrollable ancestor `.min_h(0.0)` / no Fixed-height clipping** | **PASS** | Every `.scroll(ScrollSpec::vertical())` sits inside a flex ancestor chain with `.min_h(0.0)` / `.grow(1.0)`; no `Fixed` height clipping on dynamic cards or wrapped copy. |
| **Zero idle CPU** | **PASS** | No unconditional animations, background tick timers, or continuous repaints; headless suites assert `!rt.animating()` and `poll() == false` at rest. |
| **Secrets via `Tx::copy_secret`** | **PASS** | All secret copy paths (`responsive.rs` swipe/detail copy, `ipc_server.rs` concealed IPC copy) route through `Tx::copy_secret` (concealed clipboard + auto-clear countdown). |
| **Unique sibling keys (`strict_keys(true)`)** | **FAIL -> B5** | All new internal view keys are unique and scoped; **B5** fixes the cross-lane collision on `"sidebar/nav/passkeys"` between `NavSection::ItemType(ItemType::Passkey)` and `NavSection::Passkeys`. |
| **Token discipline & zero emojis** | **PASS** | Zero raw hex colors, zero `Color::rgb*`, zero emoji glyphs in UI text; all colors/icons come from `basepass-theme` (`Kit`, `BasePassExt`, `icons::raw::*`). |
| **No blocking UI-thread file I/O** | **PASS** | `import_export.rs` spawns a background OS thread to read `FileHandle::reader()` capped at `MAX_IMPORT_FILE_BYTES` (64 MiB), then sends bytes into the Tokio worker. |

---

## 9. Post-Quantum & Platform Boundary Audit

### What Is Post-Quantum (Verified)
- **Vault sync, identity & envelopes:** Private Base `7cb9c50d` (`X-Wing` hybrid `X25519 + ML-KEM-768`, `ML-DSA-65 + Ed25519` hybrid signatures).
- **Local IPC:** `X-Wing` pairing & per-connection forward-secret handshake + `XChaCha20-Poly1305` (256-bit) frames; `desktop-ipc-store.enc` wrapped via OS keystore + `XChaCha20-Poly1305`.
- **Emergency Access (`W4-STORE-SEC`):** `X-Wing` KEM vault-key grant envelopes + hybrid `ML-DSA-65 + Ed25519` request/approval/claim signatures.
- **Travel Mode & Compliance Packs:** Hybrid `ML-DSA-65 + Ed25519` audit manifests (`.pbevidence`).
- **Passkeys:** Prefers `ML-DSA-65` / `ML-DSA-44` whenever advertised by Relying Party; UI distinguishes PQ vs classical with icon + text badges.
- **Watchtower HIBP transport:** `rustls` with `X25519MLKEM768` PQ key exchange + `Add-Padding: true` + explicit opt-in toggle (default off).

### Unavoidable Classical Primitives (External Protocol / Standard Constraints)
- **OpenSSH Agent & Git signing (`basepass-ssh`):** `Ed25519`, `ECDSA` (P-256/P-384/P-521), and `RSA` (`>= 2048`-bit, strictly RFC 8332 `rsa-sha2-256` / `rsa-sha2-512`; SHA-1 `ssh-rsa` banned). Standard OpenSSH wire/key formats do not yet support ML-DSA user-auth keys.
- **Classical WebAuthn Passkeys:** `ES256` / `EdDSA` / `RS256` fallback when a Relying Party only accepts classical COSE algorithms.
- **TOTP (RFC 6238):** `HMAC-SHA1` / `HMAC-SHA256` / `HMAC-SHA512` (server-side authenticator standard).
- **HIBP Range API:** 5-hex-char SHA-1 prefix (wire API requirement; never sends full hash, always padded, over PQ TLS).
- **Legacy Import / Export Formats:** Bitwarden Encrypted JSON (`AES-256-CBC + HMAC-SHA256`, PBKDF2/Argon2id), KeePass `KDBX4` (`ChaCha20`/`AES-256` + Argon2), 1PUX, Dashlane, FIDO CXF.

### Platform Support (Linux, macOS, Windows, iOS, Android)
- `basepass-platform`: `dirs` widened to Linux + macOS + Windows, excluded on iOS/Android (`UnsupportedPlatform` fallback). `fido2` remains opt-in on `basepass-platform` so `basepass-ffi` (iOS/Android) stays clean.
- `basepass-ssh`: Unix domain socket (`0600` in `0700` dir, `SO_PEERCRED`/`LOCAL_PEERCRED`) on Linux/macOS; named pipe (`\\.\pipe\openssh-ssh-agent` with user-SID DACL + `GetNamedPipeClientProcessId`) on Windows.
- `basepass-app`: Responsive phone (`< 640 pt`) and tablet (`640..1024 pt`) shells with `Cx::safe_area()` inset compliance and `>= 44 pt` touch targets; zero Rune imports leaked into any non-UI crate.

---

## 10. Stub, Panic & Safety Hygiene Audit

- **`todo!()` / `unimplemented!()`:** **0** occurrences across all Wave 4 Rust and TypeScript files.
- **`#[ignore]` tests:** **0** occurrences across all Wave 4 tests.
- **`orchidb` references:** **0** occurrences.
- **`#![forbid(unsafe_code)]`:** Preserved on all pure-Rust crates (`basepass-core`, `basepass-crypto`, `basepass-store`, `basepass-ipc`, `basepass-theme`, `basepass-agent`, `basepass-mcp`, `basepass-app`, `basepass-cli`, `basepass-native-host`, `basepass-wasm`, `basepass-ssh`, `basepass-import`). Zero `unsafe` blocks in any new pure-Rust file.
- **Non-test `.unwrap()` / `.expect()`:** **0** occurrences in new Wave 4 `src/` code.
- **Zeroization & `Debug` redaction:** Verified on `PairedCredentialFile`, `PersistentIpcServerStore`, `W4ViewsState`, `EmergencyAccess` key envelopes, `SshKeyItem` passphrases/PEMs, and `DesktopEvent::IpcClipboardCopy` (redacted in Step 5.1).

---

## 11. Safe-to-Ignore Notes

1. **`MIN_WINDOW_SIZE = (720.0, 480.0)` in `crates/basepass-app/src/lib.rs:41`:** Only constrains live desktop window dragging. iOS/Android viewports and headless `--size 390x844` / `820x1180` bypass it cleanly.
2. **`bp --no-ipc` ephemeral `BP_SESSION` in `crates/basepass-cli/src/session.rs`:** Compliant with Wave 4 Ruling #3 — strictly process/env ephemeral, never persisted to disk, never bypasses IPC pairing when IPC is enabled.
3. **`extension/safari/Shared (Extension)/SafariWebExtensionHandler.swift:125-132`:** Intentionally fails closed (`UnsupportedOperation`) until XCFramework UniFFI linking in Wave 5 (no fake success or stubbed credential return).
4. **`PENDING_IMPORT_BYTES` static `Mutex<Option<SecretBytes>>` in `crates/basepass-app/src/w4_views_worker.rs:24`:** Keeps 64 MiB raw import buffers off the Rune UI thread and is zeroized on commit/reset/lock (ensure `WorkerCommand::Lock` calls the clear helper in Step 5.3). Acceptable for BasePass's single-window desktop model.
5. **`W4-STORE-SEC` `schema::SYNCED_TABLES`:** Unchanged (exact 14 synced tables); Travel Mode uses Private Base `QuickstartOptions` rank filtering and local-only `purge` without emitting CRDT delete tombstones.

---

## 12. Ordered Integrator Checklist

Execute in this exact sequence (respecting `CARGO_BUILD_JOBS=4` and `CARGO_TARGET_DIR=/Users/sky/Develop/skymoore/basepass/target`, one `cargo` build at a time):

1. **Manifests, Private Base `f51b6f8f` Pin Move & `.gitignore` (B1, B7):**
   - Apply §4.1 (`Cargo.toml`), §4.2 (`crates/basepass-platform/Cargo.toml`), §4.3 (`crates/basepass-app/Cargo.toml`), §4.5 (`.gitignore`: add `extension/dist/` and `extension/wasm/`), and **§14** (re-pin all 11 Private Base deps to `f51b6f8f13e7f5fa72d1fa11e084b7a44e3af51c`, add off-by-default `mcp` feature to `crates/basepass-agent`, and enable `features = ["mcp"]` in `crates/basepass-mcp/Cargo.toml`).
   - Update `crates/basepass-app/src/desktop/ctap_prompt.rs:271,310,335` `#[cfg(...)]` for macOS default `fido2` (B1).
2. **Compile & Exhaustive-Match Fixes (B2, B3):**
   - Fix `SshKeyItem` (`comment: None`, unboxed `ItemContent::SshKey(ssh_item)`) in `crates/basepass-app/tests/ipc_hardening.rs:761-777` (B2).
   - Add 5 `ActivityAction` arms in `crates/basepass-app/src/state.rs:1926-1938` (B3).
3. **App Glue & Duplicate-Key Resolution (B4, B5):**
   - Apply Steps **5.1 through 5.10** in exact order (`desktop_state.rs` -> `desktop/mod.rs` -> `worker.rs` including `ssh_agent.stop()` in `Shutdown` -> `state.rs` including `ItemType::Passkey => "item-passkeys"` and all 26 `SCENES` -> `views/mod.rs` -> `views/sidebar.rs` -> `views/workspace.rs` -> `views/lock_screen.rs` -> `lib.rs` -> `main.rs`).
4. **Extension MV3 Raster Icons (B6):**
   - Generate `extension/icons/icon-{16,32,48,128}.png`, update `extension/manifests/{chrome,edge}.manifest.json:22-27`, and ensure `extension/scripts/build.mjs` copies `*.png` + `*.svg`.
   - *(Optional polish from §3)*: Wire `basepass-fill-active` in `extension/src/background/index.ts`, PRF extraction in `passkey_hook.ts`, `navigator.userActivation` in `content/index.ts`, concealed clipboard in `popup/index.ts`, and remove `"persistent": false` from `safari.manifest.json`.
5. **Fast Targeted Verification Gates (Sequential — Never Parallel Cargo):**
   - Gate 1 (verify uncached `ssh-agent-lib 0.6.0` + `ssh-key 0.6.7` first):
     ```bash
     CARGO_BUILD_JOBS=4 CARGO_TARGET_DIR=/Users/sky/Develop/skymoore/basepass/target cargo test -p basepass-ssh
     ```
   - Gate 2 (S3 credentials, store security, CLI, native-host, MCP, agent `mcp` feature isolation, FFI & WASM isolation):
     ```bash
     CARGO_BUILD_JOBS=4 CARGO_TARGET_DIR=/Users/sky/Develop/skymoore/basepass/target cargo test -p basepass-platform -p basepass-store -p basepass-cli -p basepass-native-host -p basepass-mcp -p basepass-agent
     CARGO_BUILD_JOBS=4 CARGO_TARGET_DIR=/Users/sky/Develop/skymoore/basepass/target cargo test -p basepass-agent --features mcp
     CARGO_BUILD_JOBS=4 CARGO_TARGET_DIR=/Users/sky/Develop/skymoore/basepass/target cargo check -p basepass-ffi -p basepass-wasm
     ```
   - Gate 3 (desktop app IPC hardening + 8 new Wave 4 headless Rune scenes + strict keys):
     ```bash
     CARGO_BUILD_JOBS=4 CARGO_TARGET_DIR=/Users/sky/Develop/skymoore/basepass/target cargo test -p basepass-app --test ipc_hardening --test w4_views_headless --test responsive_headless
     ```
   - Gate 4 (full workspace check + formatting):
     ```bash
     CARGO_BUILD_JOBS=4 CARGO_TARGET_DIR=/Users/sky/Develop/skymoore/basepass/target cargo check --workspace --tests
     CARGO_BUILD_JOBS=4 CARGO_TARGET_DIR=/Users/sky/Develop/skymoore/basepass/target cargo fmt --all -- --check
     ```
   - Gate 5 (extension unit tests + multi-browser MV3 bundle + `< 1.5 MiB` budget):
     ```bash
     cd extension && bun test && node scripts/build.mjs
     ```

---

## 13. Upstream Private Base Asks (`BaseDatum/privatebase`)

Track separately from BasePass Wave 4 integration — none of these block Wave 4:

1. **`privatebase-native`: Desktop-default FIDO2 feature ergonomics:** Expose a target-aware desktop FIDO2 feature (or split macOS/Windows native WebAuthn/HID from Linux `libudev`-dependent `ctap-hid-fido2`) so cross-platform workspaces with mobile `uniffi` crates (`basepass-ffi`) do not require duplicating `[target.'cfg(...)'.dependencies]` feature forwarding in every consumer crate.
2. **`privatebase` Backup v2 with Sealed `.blobs`:** Add encrypted binary attachment export/restore to `.privatebase-backup` so BasePass can retire the mandatory v1 attachment-exclusion warning banner (`PRIVATEBASE_BACKUP_V1_ATTACHMENTS_WARNING`).
3. **`encrypted-sqlite` / `Keystore` Sealed Small-Blob Helper:** Provide an audited cross-platform helper for encrypting small local metadata blobs (`desktop-ipc-store.enc`, paired client registries) under a device-bound keystore key with versioned AAD framing, reducing boilerplate XChaCha20-Poly1305 wrapping in downstream apps.
4. **`privatebase` Shares Membership/Epoch Change Stream:** Expose a push/subscription callback when shared-vault membership, RBAC roles, or key-rotation epochs change so `SharedVaultsViewState` updates reactively without manual refresh.

---

## 14. Pin move to f51b6f8f

### 14.1 Upstream Verification (`7cb9c50d..f51b6f8f`)

Verified directly against local Private Base repository `/Users/sky/Develop/BaseDatum/privatebase` at commit **`f51b6f8f13e7f5fa72d1fa11e084b7a44e3af51c`**:

- **Exact commit delta:** Single commit on top of `7cb9c50df873b018cdfe46c2f99a5d2838f62b18` (`feat(agent-seat): put the MCP server behind an opt-in mcp feature`). Zero other API, schema, or behavior changes exist between `7cb9c50d` and `f51b6f8f`.
- **Exact upstream feature gates introduced at `f51b6f8f`:**
  - `agent-seat`: off-by-default `mcp = ["dep:async-trait", "dep:axum", "dep:base64", "dep:rmcp", "dep:serde_json", "dep:tokio", "dep:tokio-util"]`. Gates `backend`, `mcp`, `propose_ops`, and `table_reads` modules (`#[cfg(all(feature = "mcp", not(target_arch = "wasm32")))]`) plus top-level re-exports `HttpAuthPolicy`, `SeatBackend`, `SeatBearerToken`, `SeatHttpConfig`, `SeatMcpHandler`, `SeatServer`, `SeatServerError`, and `SeatTokenVerifier`. Non-MCP types (`AgentSeat`, `EffectiveSeatLimits`, `SeatError`, `SeatKeystoreMode`, `SeatOptions`, `SeatProposalRecord`, `SeatRefreshReport`, `SeatScopeSummary`, `SeatStatus`, `SeatClaim`, `AGENT_SEAT_PUBLIC_KEY_PREFIX`, `digest_table_or_path`, `receipts::*`, `files::*`) remain unconditionally available.
  - `privatebase`: off-by-default `mcp = ["agent-seat/mcp"]`. Gates `privatebase::agents::SeatServer` and `privatebase::agents::AgentSeat::{serve_stdio, serve_http}` (`#[cfg(all(feature = "mcp", not(target_arch = "wasm32")))]`).
  - `ffi-bindings`: off-by-default `mcp = ["agent-seat/mcp"]`. Without it, `serve_stdio` / `serve_http` return `E8517` (`AGENT_PLACEMENT_UNAVAILABLE`) at runtime with an unchanged UniFFI surface. *(BasePass does not depend on `ffi-bindings`; `basepass-ffi` depends directly on `privatebase` without `mcp`.)*
- **API check at `f51b6f8f`:** When `mcp` is enabled, every symbol and signature used by `basepass-agent` and `basepass-mcp` (`agent_seat::mcp::*`, `SeatBackend`, `SeatMcpHandler`, `SeatServer`, `SeatServerError`, `SeatAuthError`, `SeatToolRouter`, `HttpAuthPolicy`, `SeatHttpConfig`, `SeatTokenVerifier`, `AgentSeat::serve_stdio`, `AgentSeat::serve_http`) is **100% unchanged** from `7cb9c50d`.

### 14.2 Complete Workspace Audit of MCP-Gated API Uses

Every crate in `/Users/sky/Develop/skymoore/basepass` was audited for `serve_stdio`, `serve_http`, `SeatServer`, `SeatBackend`, `SeatMcpHandler`, `SeatServerError`, `HttpAuthPolicy`, `SeatBearerToken`, `SeatHttpConfig`, `SeatTokenVerifier`, `agent_seat::mcp`, `rmcp`, and `ffi-bindings`:

| Crate | Targets Mobile / WASM? | Uses MCP-Gated APIs? | Exact Uses Found | Enable `mcp`? |
| :--- | :--- | :--- | :--- | :--- |
| **`basepass-mcp`** | Desktop/CLI only (`bin`) | **YES** | `src/cli.rs:23,238,273,466`, `src/error.rs:28,32`, `src/handler.rs:16-18,88,102,114,247,253,265`, `src/server.rs:13-14,79,93,132,194,205`, `src/tools.rs:9`, `tests/*` (`agent_seat::mcp::*`, `SeatBackend`, `SeatServerError`, `serve_stdio`, `serve_http`, `rmcp`) | **YES** (`agent-seat/mcp`, `basepass-agent/mcp`, `privatebase/mcp`) |
| **`basepass-agent`** | Shared lib (used by `basepass-app` on desktop + iOS/Android, `basepass-cli`, and `basepass-mcp`) | **YES (only MCP runtime seam + tests)** | `src/lib.rs:24-27,30` (re-exports `HttpAuthPolicy`, `SeatBackend`, `SeatBearerToken`, `SeatHttpConfig`, `SeatMcpHandler`, `SeatServer`, `SeatServerError`, `SeatTokenVerifier`, `rmcp`), `src/runtime.rs:16-17,122,128,140,149,170,186` (`as_seat_backend`, `mcp_handler`, `serve_stdio`, `serve_http`, test), `tests/seat_lifecycle.rs:19-36,212-305` | **Opt-in `mcp` feature (OFF by default)** — enabled only by `basepass-mcp` and `cargo test -p basepass-agent --features mcp` |
| **`basepass-app`** | Desktop + **iOS / Android** | **NO** | Uses only seat-owner management (`BasePassAgentManager`, `AgentAuditEntry`, `GrantSeatRequest`, `GrantedSeatInvite`, `SeatGrantSummary`, `SeatProposalRecord`, `BasePassSeatScope`, `cloud_model_warning`, `disclosure::*`). Never serves MCP or imports `rmcp` / `SeatBackend` / `SeatServer`. | **NO** (keeps iOS/Android builds 100% `rmcp`- and `axum`-free) |
| **`basepass-cli`** | Desktop/CLI only | **NO** | Uses only seat-owner management (`BasePassAgentManager`, `AgentError`, `GrantSeatRequest`, etc., plus test `AgentSeat`/`SeatOptions`). Never serves MCP (MCP is served by the dedicated `basepass-mcp` binary). | **NO** |
| **`basepass-ffi`** | **iOS / Android** UniFFI | **NO** | Depends only on `privatebase.workspace = true` (no `agent-seat`, no `basepass-agent`, no `ffi-bindings`). | **NO** (100% `rmcp`-free) |
| **`basepass-wasm`** | **WASM** (`wasm32`) | **NO** | Depends only on optional `privatebase-wasm` (no `privatebase`, no `agent-seat`, no `basepass-agent`). | **NO** (100% `rmcp`-free) |
| All other crates (`basepass-core`, `basepass-crypto`, `basepass-ipc`, `basepass-theme`, `basepass-store`, `basepass-platform`, `basepass-watchtower`, `basepass-native-host`, `basepass-import`, `basepass-ssh`, `basepass-win-plugin`, `xtask`) | Mixed | **NO** | Zero references to `agent_seat::mcp`, `SeatBackend`, `SeatServer`, `serve_stdio`, `serve_http`, or `ffi-bindings`. | **NO** |

### 14.3 Exact Cargo & Source Edits

#### 1. Root `Cargo.toml:41-51` — Re-pin all 11 Private Base crates to `f51b6f8f13e7f5fa72d1fa11e084b7a44e3af51c`

Keep `mcp` **disabled** in `[workspace.dependencies]` so no mobile or WASM crate can inherit it transitively:

```toml
# Pinned Private Base crates (single exact rev from BaseDatum/privatebase main)
privatebase = { git = "https://github.com/BaseDatum/privatebase.git", rev = "f51b6f8f13e7f5fa72d1fa11e084b7a44e3af51c" }
agent-seat = { git = "https://github.com/BaseDatum/privatebase.git", rev = "f51b6f8f13e7f5fa72d1fa11e084b7a44e3af51c" }
sealed-envelope = { git = "https://github.com/BaseDatum/privatebase.git", rev = "f51b6f8f13e7f5fa72d1fa11e084b7a44e3af51c" }
device-keys = { git = "https://github.com/BaseDatum/privatebase.git", rev = "f51b6f8f13e7f5fa72d1fa11e084b7a44e3af51c" }
privatebase-native = { git = "https://github.com/BaseDatum/privatebase.git", rev = "f51b6f8f13e7f5fa72d1fa11e084b7a44e3af51c" }
privatebase-crdt-merge = { git = "https://github.com/BaseDatum/privatebase.git", rev = "f51b6f8f13e7f5fa72d1fa11e084b7a44e3af51c" }
sqlite-change-capture = { git = "https://github.com/BaseDatum/privatebase.git", rev = "f51b6f8f13e7f5fa72d1fa11e084b7a44e3af51c" }
link-core = { git = "https://github.com/BaseDatum/privatebase.git", rev = "f51b6f8f13e7f5fa72d1fa11e084b7a44e3af51c" }
encrypted-sqlite = { git = "https://github.com/BaseDatum/privatebase.git", rev = "f51b6f8f13e7f5fa72d1fa11e084b7a44e3af51c", default-features = false }
evidence-verify = { git = "https://github.com/BaseDatum/privatebase.git", rev = "f51b6f8f13e7f5fa72d1fa11e084b7a44e3af51c" }
privatebase-wasm = { git = "https://github.com/BaseDatum/privatebase.git", rev = "f51b6f8f13e7f5fa72d1fa11e084b7a44e3af51c" }
```

#### 2. `crates/basepass-agent/Cargo.toml` — Add off-by-default `mcp` feature (protects mobile `basepass-app`)

Replace lines `14-32` with:

```toml
[features]
default = []
# Desktop/CLI MCP server surface (`SeatBackend`, `SeatMcpHandler`, `serve_stdio`, `serve_http`,
# `rmcp`). Off by default so mobile `basepass-app` (iOS/Android) never links `rmcp` or `axum`.
mcp = ["agent-seat/mcp", "privatebase/mcp", "dep:rmcp"]

[[test]]
name = "seat_lifecycle"
path = "tests/seat_lifecycle.rs"
required-features = ["mcp"]

[lints]
workspace = true

[dependencies]
agent-seat.workspace = true
basepass-core.workspace = true
basepass-crypto.workspace = true
basepass-store.workspace = true
device-keys.workspace = true
hex = "0.4.3"
privatebase.workspace = true
rmcp = { workspace = true, optional = true }
serde.workspace = true
serde_json.workspace = true
thiserror.workspace = true

[dev-dependencies]
tempfile = "3.27.0"
tokio.workspace = true
```

#### 3. `crates/basepass-agent/src/lib.rs:23-30` & `src/runtime.rs:11-18,119-192` — Gate MCP re-exports & methods behind `#[cfg(feature = "mcp")]`

- In `crates/basepass-agent/src/lib.rs:23-30`:
  ```rust
  pub use agent_seat::{
      self, AgentSeat, EffectiveSeatLimits, SeatError, SeatKeystoreMode, SeatOptions,
      SeatProposalRecord, SeatRefreshReport, SeatScopeSummary, SeatStatus,
  };
  #[cfg(feature = "mcp")]
  pub use agent_seat::{
      HttpAuthPolicy, SeatBackend, SeatBearerToken, SeatHttpConfig, SeatMcpHandler, SeatServer,
      SeatServerError, SeatTokenVerifier,
  };
  pub use device_keys::agent_types::{AgentCapabilities, AgentModelDisclosure, AgentPlacement};
  #[cfg(feature = "mcp")]
  pub use rmcp;
  ```
- In `crates/basepass-agent/src/runtime.rs`:
  - Gate `use std::net::SocketAddr;` (line `12`), `use std::sync::Arc;` (line `13`), and `use agent_seat::{SeatBackend, SeatMcpHandler, SeatServer};` (lines `16-17`) with `#[cfg(feature = "mcp")]` (leaving `AgentSeat as RawAgentSeat, SeatOptions, SeatRefreshReport, SeatStatus` unconditional).
  - Add `#[cfg(feature = "mcp")]` to `as_seat_backend` (line `122`), `mcp_handler` (line `128`), `serve_stdio` (line `140`), and `serve_http` (line `149`).
  - In `mod tests` (lines `166-193`): gate `use rmcp::ServerHandler;` (line `170`) and the `handler`/`info` assertions (lines `184-189`) with `#[cfg(feature = "mcp")]` so the unit test passes both with and without `--features mcp`.

#### 4. `crates/basepass-mcp/Cargo.toml:25-39` — Enable `mcp` for the desktop/CLI MCP server binary

Update lines `26`, `30`, and `38`:

```toml
agent-seat = { workspace = true, features = ["mcp"] }
async-trait = "0.1.92"
axum = { version = "0.8.9", default-features = false, features = ["http1", "tokio"] }
base64.workspace = true
basepass-agent = { workspace = true, features = ["mcp"] }
basepass-core.workspace = true
basepass-crypto.workspace = true
basepass-ipc.workspace = true
basepass-platform.workspace = true
basepass-store.workspace = true
clap.workspace = true
hex = "0.4.3"
privatebase = { workspace = true, features = ["mcp"] }
rmcp.workspace = true
```

#### 5. Mobile & WASM Isolation Verification Commands (Integrator Gate)

After applying the edits above, verify that `rmcp` and `axum` do **not** appear in mobile/WASM/GUI/CLI dependency trees while `basepass-mcp` and `basepass-agent --features mcp` build cleanly:

```bash
CARGO_BUILD_JOBS=4 CARGO_TARGET_DIR=/Users/sky/Develop/skymoore/basepass/target cargo tree -p basepass-ffi -i rmcp
CARGO_BUILD_JOBS=4 CARGO_TARGET_DIR=/Users/sky/Develop/skymoore/basepass/target cargo tree -p basepass-wasm -i rmcp
CARGO_BUILD_JOBS=4 CARGO_TARGET_DIR=/Users/sky/Develop/skymoore/basepass/target cargo tree -p basepass-app -i rmcp
CARGO_BUILD_JOBS=4 CARGO_TARGET_DIR=/Users/sky/Develop/skymoore/basepass/target cargo tree -p basepass-cli -i rmcp
```
*(All four commands must report `package ID specification 'rmcp' did not match any packages`.)*
