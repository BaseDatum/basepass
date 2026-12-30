<!-- SPDX-FileCopyrightText: 2026 BaseDatum -->
<!-- SPDX-License-Identifier: Apache-2.0 OR MIT -->

# Lane Report: W5-SEC-AUDIT (T33 Threat Model & W4-SR §3.1–§3.4 Extension Hardening)

- **Lane:** `W5-SEC-AUDIT`
- **Base Commit:** `6132bc0` (Wave 4 integrated baseline `9dd9a22`)
- **Contract:** `docs/contracts/wave-5.md` (Seam `W5-S5`, §5, §6.5, §8, §10, §12)
- **Upstream Pin Verified:** `BaseDatum/privatebase` @ `f51b6f8f13e7f5fa72d1fa11e084b7a44e3af51c`
- **Mode:** No-compile writer lane (zero builds/tests/mutating git commands executed)

---

## 1. Summary & Owned Files Written

Completed T33 (full 5-platform + extension + web portal threat model & static security audit) and resolved all four Wave 4 Seam Review security items (§3.1–§3.4) plus an additional High-severity cross-origin iframe `APPLY_FILL_FROM_POPUP` broadcast bug (`SEC-EXT-01`) discovered during the audit, with full regression tests in `extension/tests/security_hardening.test.ts`.

### Files Created
- `docs/security/threat-model.md` — Comprehensive 7-section threat model and security audit covering system architecture, zero-server boundaries, PQ cryptography, IPC/SSH/MCP/extension isolation, Branded Link Viewer T1–T10 truthful claims, 5-platform OS surfaces, supply-chain/static hygiene, and the full Findings Register (`SEC-EXT-01`–`SEC-EXT-05` fixed + `SEC-01`–`SEC-11` integrator asks).
- `extension/tests/security_hardening.test.ts` — 5 regression tests covering W4-SR §3.1–§3.4 and cross-origin iframe `APPLY_FILL_FROM_POPUP` isolation.
- `lane-reports/W5-SEC-AUDIT.md` — This lane report.

### Files Modified (Owned Extension Paths Only)
- `extension/src/shared/messages.ts` — Added `POPUP_COPY_GENERATED` to `PopupToBackgroundMessage`, optional `prfEvalSecondB64` to `SerializedPasskeyCreateOptions`, optional `authenticatorDataB64` to `PasskeyCreateReply`, and optional `desktopUnavailable` to `PopupActionReply`.
- `extension/src/background/service.ts` — Added `FillActiveTabResult`, `BackgroundService.handleFillActiveTab(openPopup?)`, and `POPUP_COPY_GENERATED` handling via `handlePopupCopyGenerated(...)` (concealed desktop `clipboard_copy` with `clear_after_secs: 30` and accurate `desktopUnavailable` classification).
- `extension/src/background/index.ts` — Exported `COMMAND_FILL_ACTIVE`, `COMMAND_LOCK_VAULT`, and `dispatchBackgroundCommand(...)`; wired `ext.commands.onCommand` to dispatch both `basepass-lock-vault` and `basepass-fill-active` (with safe `tryOpenActionPopup()` fallback without editing non-owned `browser_api.ts`).
- `extension/src/content/index.ts` — Exported `NavigatorActivationLike`, `PasskeyRelayRuntime`, `PasskeyBridgeInboundMessage`, `hasActiveUserGesture(nav?)`, `relayPasskeyBridgeMessage(...)`, and `evaluatePopupFillFrameSecurity(...)`; replaced hardcoded `userGesture: true` on `PASSKEY_CREATE_REQUEST`/`PASSKEY_GET_REQUEST` with live `navigator.userActivation?.isActive ?? false` and blocked `APPLY_FILL_FROM_POPUP` in cross-origin iframes (`SEC-EXT-01`).
- `extension/src/content/passkey_hook.ts` — Exported `PrfEvalValuesInput`, `PrfExtensionInput`, `ExtensionsWithPrf`, `extractPrfEvalInputs(...)`, `serializePasskeyCreateOptions(...)`, `serializePasskeyGetOptions(...)`, `extractAuthDataFromAttestationObject(...)`, `buildPublicKeyCredentialFromCreate(...)`, and `buildPublicKeyCredentialFromGet(...)`; wired PRF `eval.{first,second}` forwarding and depth-bounded pure-TS CBOR `attestationObject["authData"]` extraction into `getAuthenticatorData()`.
- `extension/src/popup/index.ts` — Exported `ClipboardWriterLike`, `CopyGeneratedOutcome`, and `copyGeneratedSecret(...)`; guarded `byId`/`bootstrapPopup()` when `typeof document === "undefined"` for Node/Bun testability; routed generator Copy through `POPUP_COPY_GENERATED` first (never bypassing explicit `user_denied`, falling back to `navigator.clipboard?.writeText` only when desktop IPC is unavailable with an honest banner).

Zero non-owned files were touched.

---

## 2. Public API Exposed & Frozen Seam Compliance

All requirements in `docs/contracts/wave-5.md §6.5` (Seam `W5-S5`) are implemented verbatim with zero breaking changes to any existing extension export or the 20 existing tests in `extension/tests/*.test.ts`:

| Seam W5-S5 Requirement | Implemented Symbol / File | Status & Notes |
| :--- | :--- | :--- |
| §6.5.1 Threat model (7 mandatory sections) | `docs/security/threat-model.md` | **Compliant** (exact 7 sections, grounded in verified `file:line` references and `privatebase@f51b6f8f:docs/contracts/branded-link-viewer.md`). |
| §6.5.2 (1) Live passkey `userGesture` | `hasActiveUserGesture`, `relayPasskeyBridgeMessage` in `extension/src/content/index.ts` | **Compliant** — reads `navigator.userActivation?.isActive ?? false` (fails closed; explicit `nav` seam parameter for unit tests). |
| §6.5.2 (2) PRF eval inputs + CBOR `getAuthenticatorData()` | `extractPrfEvalInputs`, `serializePasskeyCreateOptions`, `serializePasskeyGetOptions`, `extractAuthDataFromAttestationObject`, `buildPublicKeyCredentialFromCreate` in `extension/src/content/passkey_hook.ts` | **Compliant** — extracts `eval.first` and `eval.second` (`BufferSource` -> base64url no-pad) and parses CBOR `"authData"` bstr (definite & indefinite maps, 1/2/4/8-byte length prefixes, `MAX_CBOR_DEPTH = 32`, non-throwing empty `ArrayBuffer` fallback). |
| §6.5.2 (3) `basepass-fill-active` command | `COMMAND_FILL_ACTIVE`, `COMMAND_LOCK_VAULT`, `dispatchBackgroundCommand` in `extension/src/background/index.ts`; `FillActiveTabResult`, `BackgroundService.handleFillActiveTab` in `extension/src/background/service.ts` | **Compliant** — validates `https://` or loopback via `classifyPageSecurity`, opens popup on locked/unpaired/0/>1 matches, fills only unique secure match with `allowInsecureHttp: false`. |
| §6.5.2 (4) Concealed desktop clipboard for generated secrets | `POPUP_COPY_GENERATED` in `extension/src/shared/messages.ts`; `BackgroundService.handleMessage` (`POPUP_COPY_GENERATED`) in `extension/src/background/service.ts`; `copyGeneratedSecret` in `extension/src/popup/index.ts` | **Compliant** — sends `clipboard_copy` (`concealed: true`, `clear_after_secs: msg.clearAfterSecs ?? 30`), refuses fallback on desktop `user_denied`, falls back to browser clipboard only when desktop IPC is unavailable with honest banner. |
| §6.5.2 (5) Regression tests | `extension/tests/security_hardening.test.ts` | **Compliant** — 5 `it(...)` tests covering all 4 fixes + `SEC-EXT-01` cross-origin iframe popup-fill defense. |

### Minor Additive Extensions (Zero Seam Divergences / Zero Breaking Changes)
- `SerializedPasskeyCreateOptions.prfEvalSecondB64?: string` (`extension/src/shared/messages.ts`) — additive optional field matching `SerializedPasskeyGetOptions.prfEvalSecondB64` so create-time `extensions.prf.eval.second` is preserved cleanly in the TS type without weakening `exactOptionalPropertyTypes`.
- `PasskeyCreateReply.authenticatorDataB64?: string` (`extension/src/shared/messages.ts`) — additive optional field enabling `buildPublicKeyCredentialFromCreate` to prefer explicit `authenticatorDataB64` if a future host supplies it, while defaulting to CBOR extraction from `attestationObjectB64`.
- `PopupActionReply.desktopUnavailable?: boolean` (`extension/src/shared/messages.ts`) — additive optional boolean distinguishing desktop IPC unavailability (`host_unavailable`, `not_paired`, `pairing_required`, `vault_locked`, `timeout`, or non-`NativeHostError` transport throw) from explicit desktop `user_denied` (`desktopUnavailable: false`), ensuring `popup/index.ts` never bypasses user denial.
- `evaluatePopupFillFrameSecurity(...)` (`extension/src/content/index.ts`) — additive security guard closing `SEC-EXT-01` (High: cross-origin iframe consumption of `APPLY_FILL_FROM_POPUP` broadcasts).
- `tryOpenActionPopup()` in `extension/src/background/index.ts` reads `globalThis.browser?.action?.openPopup ?? globalThis.chrome?.action?.openPopup` directly instead of editing non-owned `extension/src/shared/browser_api.ts`.

---

## 3. Dependency Asks (for Integrator)

**None.** `W5-SEC-AUDIT` requires **zero** new Rust crates, npm packages, Gradle artifacts, SPM packages, or `Cargo.toml` / `package.json` modifications.

*(Note for Integrator Gate Step 7: `cargo-audit 0.22.1` is already installed on Machine `333`; `cargo-deny` is not installed on Machine `333`, so license compliance against `deny.toml` is verified via `cargo metadata` per Contract §11 Step 10.)*

---

## 4. Glue / Non-Owned File Requests (for Integrator)

Per `docs/contracts/wave-5.md §5`, `W5-SEC-AUDIT` did **not** edit any file outside its assigned paths. Below are all open security findings discovered in non-owned files, ordered by severity for Integrator Gate Step 1 (`docs/contracts/wave-5.md §11.A.1`, which instructs the Integrator to review and apply any Critical/High fixes before running gates):

### High Severity (Recommend Applying in Integrator Gate Step 1)

1. **`SEC-01` (High) — `crates/basepass-app/src/desktop/ipc_server.rs:814-843` (`IpcRequest::ItemGet`) & `:858-903` (`IpcRequest::TotpCode`)**
   - **Risk:** Both arms decrypt the full `VaultItem` (and clone `totp_secret`) *before* awaiting the 60-second `request_owner_approval(...)` modal, hold decrypted secrets in RAM across the wait, omit `!item.metadata.is_deleted()`, and **never re-check `vault.is_locked()` after approval** — enabling post-lock secret disclosure if the vault locks mid-prompt.
   - **Exact Fix:** Mirror `ApproveAgentDisclosure` (`ipc_server.rs:928-1029`) and `handle_ssh_sign` (`ipc_server.rs:1850-1953`):
     - Before prompting: look up `item`, reject `if item.metadata.is_deleted()` (`IpcErrorCode::NotFound`), extract only `title = item.metadata.title.clone()` (and for `TotpCode`, check `has_totp = item.payload.totp.is_some()` without retaining the secret), then `drop(item);` (and release any lock guard) **before** awaiting `request_owner_approval(...)`.
     - After approval returns `true`: call `require_unlocked_vault(vault_slot)` again, re-fetch `fresh_item`, re-verify `!fresh_item.metadata.is_deleted()`, and only then construct `ItemDetail` or compute `totp.code_at(now_unix_secs())`.

### Medium Severity (Strongly Recommended Before Release)

2. **`SEC-02` (Medium) — `crates/basepass-app/src/desktop/ipc_server.rs:695-703` (`IpcRequest::Lock`)**
   - **Risk:** Locking via IPC calls `vault.lock()` and emits `WorkerEvent::VaultLocked`, but does not call `approvals.cancel_all()` immediately (compounding `SEC-01`).
   - **Exact Fix:** Add `approvals.cancel_all();` directly after `vault.lock();` inside the `IpcRequest::Lock` match arm (matching `crates/basepass-app/src/desktop/worker.rs:540,642`).

3. **`SEC-03` (Medium) — `crates/basepass-platform/src/ipc/credentials.rs:309-320, 348-358, 364-378, 410-416, 513-534`**
   - **Risk:**
     - Windows `tighten_windows_file_acl` (`:513-534`) constructs the `icacls.exe` principal from spoofable env vars `USERDOMAIN`/`USERNAME` instead of the current process token SID, invokes `"icacls.exe"` via `PATH` rather than `%SystemRoot%\System32\icacls.exe`, writes secret bytes to the temp file before tightening ACLs (`:410-414`), and skips directory ACL tightening in `ensure_secure_config_dir` (`:309-320`).
     - Unix `verify_existing_secure_file` (`:348-358`) checks `(mode & 0o077) != 0` without checking `meta.uid() == geteuid()`, and `load()` calls `symlink_metadata` + `File::open` separately without `O_NOFOLLOW` + `file.metadata()` on the open descriptor.
   - **Exact Fix:**
     - On Windows: grant `format!("*{sid}:(F)")` using `crate::ipc::security::current_process_user_sid_string()?` via `PathBuf::from(std::env::var_os("SystemRoot").unwrap_or_else(|| "C:\\Windows".into())).join("System32\\icacls.exe")`; tighten temp file ACLs before `write_all` and tighten the config dir ACL.
     - On Unix: open with `OpenOptionsExt::custom_flags(libc::O_NOFOLLOW)`, inspect `file.metadata()`, and assert `meta.uid() == nix::unistd::geteuid().as_raw()` alongside `(mode & 0o077) == 0`.

4. **`SEC-04` (Medium) — `crates/basepass-cli/src/main.rs:11`, `crates/basepass-cli/src/bin/basepass.rs`, `crates/basepass-mcp/src/main.rs:11`, `crates/basepass-native-host/src/main.rs:80`**
   - **Risk:** Only `basepass-app/src/main.rs:71` calls `basepass_platform::hardening::harden_current_process()`; the other three secret-handling binaries leave OS core dumps (`RLIMIT_CORE`), `PR_SET_DUMPABLE`, and `PT_DENY_ATTACH` at OS defaults.
   - **Exact Fix:** Add `let _ = basepass_platform::hardening::harden_current_process();` at the start of `main()` in each of those 4 binary entrypoints.

5. **`SEC-05` (Medium) — `crates/basepass-mcp/src/approval.rs:210, 283-293, 302, 452-466`**
   - **Risk:** Single shared `stashed_secret: Arc<Mutex<Option<StashedIpcSecret>>>` can be overwritten or cleared (`self.clear_stash()` at `:302`) when two `basepass_request_secret` calls execute concurrently (Streamable HTTP / pipelined stdio).
   - **Exact Fix:** Key stashed secrets per request (`HashMap<Uuid, StashedIpcSecret>` correlated through `DisclosureDecision::Approved`) or guard the `request_approval` + `resolve_field` pair with a `tokio::sync::Mutex` in `BasePassMcpHandler::handle_request_secret`.

### Low & Informational Findings (Post-Wave-5 Backlog / Verification)

6. **`SEC-06` (Low) — `crates/basepass-watchtower/src/hibp/mod.rs:247-250`:** Bound `response.text().await` to `MAX_HIBP_RANGE_RESPONSE_BYTES = 2 * 1024 * 1024` (stream chunks or reject oversized `content_length`) to prevent OOM DoS on misconfigured endpoints.
7. **`SEC-07` (Low) — `crates/basepass-ffi/src/vault.rs:348, 420`:** Reject `item.metadata.is_deleted()` in `FfiVaultHandle::reveal_credential` and `generate_totp` (matching `lookup_for_uri` at `:286`).
8. **`SEC-08` (Low) — `crates/basepass-store/src/travel/purge.rs:284, 738`:** Bound `load_state_file` (1 MiB max + Unix `0o077` mode & UID check) and use `fs::symlink_metadata(entry.path())` in `count_files_recursive` so symlinks are not followed.
9. **`SEC-09` (Info — Contract §12 Q3) — `extension/manifests/safari.manifest.json:17`:** Keep `"persistent": false` during Wave 5 so `extension/tests/manifests_and_safari.test.ts:73` remains unmodified; revisit when dropping Safari < 17.
10. **`SEC-10` (Info — Contract §12 Q4) — `crates/basepass-app/src/views/responsive.rs:206-214, 255-264`:** Track Compact `< 640 pt` inspector trigger for Wave 4 views (`Watchtower`, `Shared Vaults`, `Import/Export`, `Passkeys`) as a post-Wave-5 Rune polish PR verified with `--snap`.
11. **`SEC-11` (Info) — `crates/basepass-win-plugin/src/lib.rs`:** Integrator Gate Step 7 should confirm `W5-WIN-PLUGIN` added `#![deny(unsafe_code)]` and confined all `unsafe` strictly inside `#[cfg(windows)]` with `// SAFETY:` comments.
12. *(Optional cleanup)* `extension/src/shared/browser_api.ts` — If desired later, add optional `action?: { readonly openPopup?: () => Promise<void> | void }` to `BrowserApi` so `extension/src/background/index.ts` does not need `tryOpenActionPopup()`'s `globalThis` lookup. Not required for Wave 5 compilation or tests.

---

## 5. APIs & Tool Versions Verified vs Assumed

### Verified by Direct Source Read (Zero Guessing)
- **Workspace Rust crates (`crates/*` at `6132bc0`):** Directly read `Cargo.toml`, `deny.toml`, `basepass-crypto/src/{item,recipient,signature}.rs`, `basepass-store/src/{vault,travel/purge,emergency/crypto,requests/mod,sends/mod,shared/rotation,shared/evidence}.rs`, `basepass-platform/src/{hardening/mod,ipc/peer,ipc/security,ipc/server_store,ipc/credentials,unlock/controller}.rs`, `basepass-app/src/{main,desktop/security,desktop/ipc_server,views/lock_screen,views/detail,views/responsive,views/import_export,views/sends}.rs`, `basepass-mcp/src/{main,approval,server,handler}.rs`, `basepass-ssh/src/{keys,agent}.rs`, `basepass-watchtower/{Cargo.toml,src/hibp/mod.rs}`, `basepass-ffi/src/{vault,android_jni,keychain}.rs`, `basepass-native-host/src/{main,bridge}.rs`, `basepass-cli/src/{main,session,commands/inject,commands/run_cmd}.rs`, `basepass-core/{Cargo.toml,src/passkey/mod.rs}`, `basepass-win-plugin/src/lib.rs`.
- **Upstream Private Base (`f51b6f8f13e7f5fa72d1fa11e084b7a44e3af51c`):** Directly read `/Users/sky/Develop/BaseDatum/privatebase/docs/contracts/branded-link-viewer.md` (§3 T1–T10, Invariants I1–I4, error codes `E7826`/`E7827`/`E7828`).
- **Extension TypeScript codebase (`extension/`):** Directly read `extension/tsconfig.json` (`strict`, `noUncheckedIndexedAccess`, `exactOptionalPropertyTypes`, `verbatimModuleSyntax`, `allowImportingTsExtensions`, `types: []`), `extension/tests/node-builtins.d.ts`, `extension/tests/{background_service,content_security,manifests_and_safari}.test.ts`, `extension/manifests/{chrome,safari}.manifest.json`, `extension/src/shared/{browser_api,messages,protocol,uri_policy}.ts`, `extension/src/background/{index,native_host,service}.ts`, `extension/src/content/{index,overlay,passkey_hook}.ts`, `extension/src/popup/index.ts`.

### Deferred to Integrator Gate (Not Run by No-Compile Lane)
- `npx tsc --noEmit -p extension/tsconfig.json` — **NOT RUN (no-compile lane)**; manually audited line-by-line against `exactOptionalPropertyTypes`, `noUncheckedIndexedAccess`, `verbatimModuleSyntax`, and `extension/tests/node-builtins.d.ts` (zero `Buffer`/`process.`/`global.` usage).
- `node --experimental-strip-types --test extension/tests/*.test.ts` and `bun test extension/tests` — **NOT RUN (no-compile lane)**; Integrator runs in Gate Step 6.
- `node extension/scripts/build.mjs` — **NOT RUN (no-compile lane)**; Integrator runs in Gate Step 6.
- `cargo audit` (0.22.1 installed on Machine `333`) — **NOT RUN (no-compile lane)**; Integrator runs in Gate Step 7 (note: offline advisory DB fetch availability should be logged honestly).
- `cargo-deny` — **NOT INSTALLED on Machine `333`**; Integrator performs manual `cargo metadata` license check against `deny.toml` per Contract §11 Step 10.
- `basepass-win-plugin` final `unsafe` audit — `W5-WIN-PLUGIN` runs concurrently in Wave 5; Integrator verifies final `crates/basepass-win-plugin/` at Gate Step 7.

---

## 6. Tests Written

All 5 tests live in `extension/tests/security_hardening.test.ts` (`node:test` + `node:assert/strict`, zero external npm deps, compatible with both `node --experimental-strip-types --test extension/tests/security_hardening.test.ts` and `bun test extension/tests` on Machine `333`):

1. **`W4-SR §3.1: forwards WebAuthn PRF eval salts on create & get while preserving PQ COSE params`**
   - Asserts `serializePasskeyCreateOptions` and `serializePasskeyGetOptions` preserve PQ COSE order (`ML-DSA-65 (-49)`, `ML-DSA-44 (-48)`, `ES256 (-7)`) and encode both `extensions.prf.eval.first` (`Uint8Array`) and `extensions.prf.eval.second` (`ArrayBuffer`) as base64url no-pad strings, forwarding end-to-end through `BackgroundService` to `passkey_create`/`passkey_get` wire requests and replies.
2. **`W4-SR §3.1: decodes authData from CBOR attestationObject (incl. >256B PQ keys) and fails safely on malformed CBOR`**
   - Asserts `extractAuthDataFromAttestationObject` and `buildPublicKeyCredentialFromCreate().response.getAuthenticatorData()` decode 320-byte (2-byte CBOR length) definite-length maps and indefinite-length maps, return isolated `ArrayBuffer` copies immune to caller mutation, honor explicit `authenticatorDataB64` when provided, and fail safely (no throw, empty `ArrayBuffer`) on empty, non-map, truncated, wrong-type, and missing-key CBOR inputs.
3. **`W4-SR §3.2: derives passkey relay userGesture from navigator.userActivation.isActive (fail-closed) and blocks cross-origin popup fills`**
   - Asserts `hasActiveUserGesture` fails closed on `null`, missing `userActivation`, and `isActive: false`; asserts `relayPasskeyBridgeMessage` blocks background/native-host IPC (0 native requests) when `isActive: false` and succeeds when `isActive: true`; statically asserts `extension/src/content/index.ts` contains no hardcoded `userGesture: true` in passkey relays; asserts `evaluatePopupFillFrameSecurity` allows top-level HTTPS and rejects cross-origin iframes (`SEC-EXT-01`).
4. **`W4-SR §3.3: handles basepass-fill-active safely (fills unique HTTPS/loopback match, blocks HTTP, opens popup on locked/ambiguous)`**
   - Asserts `dispatchBackgroundCommand(COMMAND_FILL_ACTIVE, ...)` fills unique `https://` and `http://localhost` matches with `allowInsecureHttp: false`, blocks remote `http://` with 0 native-host requests, opens the popup on locked vaults and ambiguous multi-match tabs without pushing any fill instruction, and keeps `COMMAND_LOCK_VAULT` working.
5. **`W4-SR §3.4: routes popup generated secret copy via concealed desktop IPC and falls back only when IPC is unavailable`**
   - Asserts `copyGeneratedSecret` sends `clipboard_copy` (`concealed: true`, `clear_after_secs: 30`) via desktop IPC without touching `navigator.clipboard` or extension storage, **refuses** to fall back when desktop returns `user_denied`, and falls back to `navigator.clipboard.writeText` with an honest `"not concealed / no auto-clear"` warning banner when desktop IPC is offline or locked.

All 20 existing tests in `extension/tests/{background_service,content_security,manifests_and_safari}.test.ts` remain untouched and compatible (verified zero forbidden symbols in `extension/src/content/**`).

---

## 7. Post-Quantum

### Post-Quantum & Hybrid Primitives Audited & Verified
- **X-Wing (`X25519 + ML-KEM-768`, HPKE RFC 9180 Base mode, `XWingRejectNonContrib` + `HkdfSha256` + `ChaCha20Poly1305`):** Local desktop IPC pairing & per-connection sessions (`basepass-ipc`, `KEM_ALG_XWING_V1 = 0x01`), Shared Vault key-rotation envelopes (`basepass-store::shared::rotation`), Emergency Access guardian envelopes (`basepass-store::emergency::crypto`), and Request link submission sealing (`CollectManifestV1.request_key` via `link_core`).
- **RFC 10073 Composite Signatures (`ML-DSA-65 + Ed25519`, strict AND-gate):** Shared Vault key-rotation receipts, offline `.pbevidence` compliance packs, Emergency Access envelopes & lifecycle receipts, Travel Mode audit manifests, and Branded Link Viewer theme releases (`SignedViewerReleaseV1`).
- **FIPS 204 Website Passkeys (`ML-DSA-65` COSE `-49` / `ML-DSA-44` COSE `-48`):** Default feature `pq-passkeys` ON in `basepass-core`; preferred ahead of classical COSE algorithms in `basepass-app/src/desktop/ipc_server.rs`, `extension/src/content/passkey_hook.ts`, and `extension/src/background/service.ts` (verified in `security_hardening.test.ts`).
- **256-bit Symmetric & Hashing (Grover-safe 128-bit PQ bound):** `XChaCha20-Poly1305` (256-bit key, 192-bit CSPRNG nonce), `BLAKE3` domain-separated KDFs, `Argon2id` (`64 MiB` desktop / `19 MiB` mobile), and `rustls` `aws_lc_rs` + `prefer-post-quantum` (`X25519MLKEM768`) for opt-in HIBP Range queries.

### Still Classical (External-Standard & OS-Hardware Constraints)

| Primitive | Component(s) | External Standard / OS-Hardware Reason |
| :--- | :--- | :--- |
| `ES256 (-7)`, `EdDSA (-8)`, `Ed25519 (-19)`, `ES384 (-35)`, `ES512 (-36)`, `RS256 (-257)` | `basepass-core`, `basepass-app`, `basepass-ffi`, `basepass-win-plugin`, `extension/` | External Relying Parties & OS passkey brokers (`ASAuthorization`, Android `CredentialManager`, Windows `webauthn.dll`) rarely advertise ML-DSA yet; BasePass upgrades to `ML-DSA-65`/`ML-DSA-44` whenever RP offers them. |
| `ssh-ed25519`, `ecdsa-sha2-nistp256/384/521`, `rsa-sha2-256`, `rsa-sha2-512` (min 2048-bit) | `basepass-ssh` | OpenSSH `PROTOCOL.agent`, `PROTOCOL.sshsig`, RFC 8332, and Git `gpg.format = ssh`. Legacy SHA-1 `ssh-rsa` and DSA are unconditionally rejected. |
| `SHA-1` (5-hex-char prefix only) | `basepass-watchtower::hibp` | Have I Been Pwned Pwned Passwords v3 Range API specification. Opt-in only, padded (`Add-Padding: true`), over `X25519MLKEM768` PQ TLS; 35-char suffix never leaves device. |
| `HMAC-SHA1`, `HMAC-SHA256`, `HMAC-SHA512` | `basepass-core` (TOTP/HOTP) | RFC 6238 / RFC 4226 interoperability with existing authenticator RPs. |
| `PBKDF2-SHA256`, `AES-256-CBC` + `HMAC-SHA256`, `AES-256` / `ChaCha20` (KDBX4) | `basepass-import` | Bitwarden EncString v2 and KeePass KDBX 4.1 third-party import/export interchange formats; decrypted transiently into zeroizing RAM and immediately re-encrypted into BasePass's PQ vault. |
| Apple Secure Enclave / Keychain, Android `AndroidKeyStore` (`AES-256-GCM`), Windows Hello / CNG TPM KSP / DPAPI, Linux Secret Service (DH + AES-CBC) | `basepass-platform`, Apple/Android/Windows hosts | OS hardware-backed keystore and biometric wrapping APIs; used strictly as defense-in-depth around BasePass's 256-bit local keys. |
| `SHA-256` file digests (`ViewerReleaseFile.sha256`) | `link-core` / Branded Link Viewer (`W5-WEB-PORTALS`) | Frozen Private Base `link_core::viewer_release` schema (128-bit Grover preimage/collision bound), signed under `ML-DSA-65 + Ed25519` composite `SignedViewerReleaseV1` and anchored via `BLAKE3`. |

---

## 8. Open Questions / Risks

1. **Priority High Finding (`SEC-01`) + Lock Cancellation (`SEC-02`) in Non-Owned `ipc_server.rs`:** Should be patched by the Integrator during Gate Step 1 before committing Wave 5, since `ItemGet` and `TotpCode` currently retain decrypted secrets across the 60-second approval wait and can disclose them even if the vault locks mid-prompt.
2. **Offline `cargo-audit` Database on Machine `333`:** `cargo-audit 0.22.1` is installed, but if Machine `333` lacks outbound GitHub/RustSec network access during the Integrator Gate, Integrator must run `cargo audit --no-fetch` (if cached) or record the exact offline advisory DB limitation in `W5-INTEGRATION.md`.
3. **Concurrent `basepass-win-plugin` Audit (`SEC-11`):** At base `6132bc0`, `crates/basepass-win-plugin/src/lib.rs` was a placeholder without `#![deny(unsafe_code)]`. Integrator should confirm `W5-WIN-PLUGIN` enforces `#![deny(unsafe_code)]` with all `unsafe` strictly inside `#[cfg(windows)]` + `// SAFETY:` comments.
4. **Web-Delivered Viewer JS Targeted Substitution (`T5`):** As truthfully documented in `docs/security/threat-model.md §4`, no browser-only mechanism can prevent a compromised host from serving altered viewer JS to a single targeted recipient. Native universal/app link opening of `/s/b/*` (Upstream Ask #3) remains the recommended long-term mitigation for high-assurance recipients.
5. **Accepted Wave 5 Deferrals (Contract §12 Q3 & Q4):** `SEC-09` (`safari.manifest.json` `"persistent": false`) and `SEC-10` (Compact `< 640 pt` inspector reachability for Wave 4 views) are intentionally left untouched in Wave 5 per the accepted rulings in `docs/contracts/wave-5.md §12`.
