<!-- SPDX-FileCopyrightText: 2026 BaseDatum -->
<!-- SPDX-License-Identifier: Apache-2.0 OR MIT -->

# BasePass Wave 5 — Seam Review

**Verdict: HOLD — 5 BLOCKERS (fix in integration before Gate PASS).**

Reviewed against the frozen Wave 5 contract ([`docs/contracts/wave-5.md`](../docs/contracts/wave-5.md), commit `6132bc0`), all eight no-compile writer lane reports (`W5-APPLE`, `W5-ANDROID`, `W5-WIN-PLUGIN`, `W5-WEB-PORTALS`, `W5-SEC-AUDIT`, `W5-E2E-DESKTOP`, `W5-E2E-MOBILE`, `W5-E2E-WEB`), the full uncommitted working tree, Rune at rev `9f5126a8ce8e92dda7b061b36487900e30b3219a`, Private Base at rev `f51b6f8f13e7f5fa72d1fa11e084b7a44e3af51c`, UniFFI `0.31.0` bindgen templates, `windows` / `windows-core` `0.62.2` crate sources, and the local Xcode 26.0 iOS SDK headers. Review-only pass: zero source files edited, zero builds/tests executed, zero mutating git commands run.

---

## 1. Numbered BLOCKERS

### BLOCKER-1 — Passkey `clientDataHash` Double-Hashing Across Windows Plugin, Apple AutoFill, and Android Credential Manager

**Why (confirmed directly in source):**
1. **Passkey core (`crates/basepass-core/src/passkey/authenticator.rs:326-387`):** There is no separate `crates/basepass-passkey` crate; the passkey core lives in `crates/basepass-core/src/passkey/`. `PasskeyAuthenticator::make_credential` and `PasskeyAuthenticator::get_assertion` **already** take `passkey_types::ctap2::{make_credential,get_assertion}::Request` with `client_data_hash: Bytes`, and sign directly over `auth_data || client_data_hash`. However, they do not currently enforce `client_data_hash.len() == 32`.
2. **IPC & Windows 11 Plugin (`crates/basepass-ipc/src/messages.rs:192-227`, `crates/basepass-app/src/desktop/ipc_server.rs:1046-1107, 1143-1166, 1361-1369, 1457-1461, 1615-1623, 1727-1731`, `crates/basepass-win-plugin/src/ctap.rs:183, 310, 430, 462`):**
   - `IpcRequest::PasskeyCreate` and `IpcRequest::PasskeyGet` only accept `challenge_b64: String`.
   - `basepass-win-plugin/src/ctap.rs:183, 310, 430, 462` stuffs the CTAP2 32-byte `clientDataHash` from Windows `webauthn.dll` into `challenge_b64`.
   - `ipc_server.rs` unconditionally decodes `challenge_b64`, synthesizes a fresh `WebAuthnClientData { type, challenge, origin, crossOrigin: false }`, and SHA-256 hashes it **a second time**. Every Windows 11 passkey registration and assertion signs the wrong digest and fails verification at relying parties.
3. **FFI & Apple AutoFill (`crates/basepass-ffi/src/types.rs:90-138`, `crates/basepass-ffi/src/passkey.rs:76-244`, `crates/basepass-ffi/src/vault.rs:444-476`, `platforms/apple/BasePassShared/CredentialIdentitySync.swift:270-276, 301-312`, `platforms/apple/BasePassCredentialProvider/CredentialProviderViewController.swift:389-402, 450-474, 513-526`):**
   - `FfiPasskeyCreateRequest` and `FfiPasskeyAssertionRequest` only accept raw `challenge: Vec<u8>`.
   - `platforms/apple/BasePassCredentialProvider/CredentialProviderViewController.swift` passes `ASPasskeyCredentialRequest.clientDataHash` / `ASPasskeyCredentialRequestParameters.clientDataHash` (an already-hashed 32-byte SHA-256 digest from Safari/OS) into `challenge:`.
   - `crates/basepass-ffi/src/passkey.rs:124-126, 200-202` wraps that digest into a synthesized `clientDataJSON` and hashes it a second time. Every iOS/macOS AutoFill passkey assertion fails verification at relying parties.
4. **Android Credential Manager ALSO needs this path (`platforms/android/app/src/main/kotlin/app/basepass/android/credman/CredentialProviderActivity.kt:314-337, 354-378`):**
   - `androidx.credentials.CreatePublicKeyCredentialRequest.clientDataHash: ByteArray?` and `androidx.credentials.GetPublicKeyCredentialOption.clientDataHash: ByteArray?` are currently **ignored** completely.
   - Under the Android Credential Manager specification, privileged browsers (Chrome, Brave, Edge) compute `clientDataJSON` themselves and pass a non-null 32-byte `clientDataHash` to the provider, expecting the provider to sign directly over `clientDataHash` (and return `"clientDataJSON": "<placeholder>"` or omit it per CredMan browser contract). Furthermore, for native Android apps (`clientDataHash == null`), WebAuthn requires `origin = "android:apk-key-hash:<base64url(sha256(signingCert))>"` inside `clientDataJSON` rather than a synthetic `https://<rpId>` origin.

**Exact Cross-Platform Fix (additive, backwards-compatible, zero `todo!()`):**

#### Step 1A — Passkey Core (`crates/basepass-core/src/passkey/`)
1. **`crates/basepass-core/src/passkey/mod.rs`** — Add a length-validation error variant to `PasskeyError` and export a shared helper:
   ```rust
   /// Expected byte length of a SHA-256 WebAuthn `clientDataHash`.
   pub const CLIENT_DATA_HASH_LEN: usize = 32;

   // Add variant to `pub enum PasskeyError`:
   /// Supplied pre-hashed `clientDataHash` was not exactly 32 bytes (SHA-256).
   #[error("invalid clientDataHash length: expected {CLIENT_DATA_HASH_LEN} bytes, got {0}")]
   InvalidClientDataHash(usize),

   /// Validate that a caller-supplied pre-hashed `clientDataHash` is exactly 32 bytes.
   pub fn validate_client_data_hash(hash: &[u8]) -> Result<[u8; CLIENT_DATA_HASH_LEN], PasskeyError> {
       hash.try_into()
           .map_err(|_| PasskeyError::InvalidClientDataHash(hash.len()))
   }
   ```
2. **`crates/basepass-core/src/passkey/authenticator.rs:326-387`** — Guard `request.client_data_hash` at the entry of `make_credential` and `get_assertion` (all existing tests in `crates/basepass-core/src/passkey/tests.rs` already pass 32-byte hashes):
   ```rust
   // At top of `PasskeyAuthenticator::make_credential` and `PasskeyAuthenticator::get_assertion`:
   let _ = crate::passkey::validate_client_data_hash(request.client_data_hash.as_ref())?;
   ```

#### Step 1B — Mobile FFI (`crates/basepass-ffi/src/`)
Add two additive UniFFI request records + methods so all existing callers (`ffi_facade.rs`, `e2e_mobile_ffi.rs`) remain 100% source-compatible:
1. **`crates/basepass-ffi/src/types.rs`** — Add after `FfiPasskeyAssertionRequest` (around line 138):
   ```rust
   /// Input for WebAuthn passkey registration when the OS/browser already hashed `clientDataJSON`
   /// into a 32-byte SHA-256 `client_data_hash` (Apple AutoFill, Android CredMan privileged browsers).
   #[derive(Clone, uniffi::Record)]
   pub struct FfiPasskeyCreateWithHashRequest {
       pub origin: String,
       pub rp_id: String,
       pub rp_name: Option<String>,
       pub user_id: Vec<u8>,
       pub user_name: String,
       pub user_display_name: String,
       /// Exact 32-byte SHA-256 digest of the caller's `clientDataJSON`.
       pub client_data_hash: Vec<u8>,
       pub pub_key_cred_params: Vec<i64>,
       pub user_verification_required: bool,
   }

   /// Input for WebAuthn passkey assertion when the OS/browser already hashed `clientDataJSON`
   /// into a 32-byte SHA-256 `client_data_hash`.
   #[derive(Clone, uniffi::Record)]
   pub struct FfiPasskeyAssertionWithHashRequest {
       pub origin: String,
       pub rp_id: String,
       /// Exact 32-byte SHA-256 digest of the caller's `clientDataJSON`.
       pub client_data_hash: Vec<u8>,
       pub allow_credential_ids: Vec<Vec<u8>>,
       pub user_verification_required: bool,
   }
   ```
   (Add `fmt::Debug` impls matching `FfiPasskeyCreateRequest` / `FfiPasskeyAssertionRequest`.)
2. **`crates/basepass-ffi/src/passkey.rs`** — Refactor `make_credential` and `get_assertion` over an internal enum so both paths share validation, RP ID checking, and authenticator dispatch with zero duplicated logic:
   ```rust
   enum ClientDataInput {
       RawChallenge(Vec<u8>),
       PreHashed(Vec<u8>),
   }

   fn resolve_client_data(
       kind: &str,
       origin: &str,
       input: ClientDataInput,
   ) -> Result<(Vec<u8>, [u8; 32]), FfiError> {
       match input {
           ClientDataInput::RawChallenge(challenge) => {
               if challenge.is_empty() {
                   return Err(FfiError::Passkey {
                       detail: "WebAuthn challenge must not be empty".to_owned(),
                   });
               }
               let client_data_json = build_client_data(kind, &challenge, origin)?;
               let hash = RustCryptoSha2::sha256(&client_data_json);
               Ok((client_data_json, hash))
           }
           ClientDataInput::PreHashed(hash_bytes) => {
               let hash = basepass_core::passkey::validate_client_data_hash(&hash_bytes)
                   .map_err(|err| FfiError::Passkey { detail: err.to_string() })?;
               Ok((Vec::new(), hash))
           }
       }
   }
   ```
   Expose `pub(crate) async fn make_credential_with_client_data_hash(vault: &BasePassVault, req: FfiPasskeyCreateWithHashRequest, now_ms: i64) -> Result<FfiPasskeyCreateResult, FfiError>` and `pub(crate) async fn get_assertion_with_client_data_hash(vault: &BasePassVault, req: FfiPasskeyAssertionWithHashRequest) -> Result<FfiPasskeyAssertionResult, FfiError>`. Note: on the pre-hashed path, `validate_rp_id_against_origin(&req.rp_id, &req.origin)` still runs when `origin` starts with `https://` or `http://localhost`; for Android `android:apk-key-hash:...` origins, validate `is_valid_rp_id_syntax(&req.rp_id)` (non-empty, not a public suffix) instead of rejecting non-HTTP schemes. On the pre-hashed path, `result.client_data_json` is empty `Vec::new()` because the OS/browser already holds `clientDataJSON`.
3. **`crates/basepass-ffi/src/vault.rs:444-476`** and **`crates/basepass-ffi/src/lib.rs`** — Add the two `#[uniffi::export]` methods on `FfiVaultHandle` and re-export `FfiPasskeyCreateWithHashRequest` and `FfiPasskeyAssertionWithHashRequest`:
   ```rust
   pub async fn passkey_make_credential_with_client_data_hash(
       &self,
       request: FfiPasskeyCreateWithHashRequest,
       now_ms: i64,
   ) -> Result<FfiPasskeyCreateResult, FfiError> {
       let vault = self.require_unlocked_vault()?;
       crate::passkey::make_credential_with_client_data_hash(&vault, request, now_ms).await
   }

   pub async fn passkey_get_assertion_with_client_data_hash(
       &self,
       request: FfiPasskeyAssertionWithHashRequest,
   ) -> Result<FfiPasskeyAssertionResult, FfiError> {
       let vault = self.require_unlocked_vault()?;
       crate::passkey::get_assertion_with_client_data_hash(&vault, request).await
   }
   ```

#### Step 1C — Desktop IPC Protocol & Server (`crates/basepass-ipc`, `crates/basepass-app`)
1. **`crates/basepass-ipc/src/messages.rs:192-227`** — Add `#[serde(default)]` to `challenge_b64` and add `client_data_hash_b64: Option<String>` to both variants:
   ```rust
   PasskeyCreate {
       origin: String,
       rp_id: String,
       #[serde(default, skip_serializing_if = "Option::is_none")]
       rp_name: Option<String>,
       user_id_b64: String,
       user_name: String,
       #[serde(default, skip_serializing_if = "Option::is_none")]
       user_display_name: Option<String>,
       #[serde(default)]
       challenge_b64: String,
       #[serde(default, skip_serializing_if = "Option::is_none")]
       client_data_hash_b64: Option<String>,
       pub_key_cred_params: Vec<i64>,
       #[serde(default)]
       exclude_credential_ids_b64: Vec<String>,
       #[serde(default)]
       user_verification: Option<String>,
       #[serde(default)]
       discoverable: Option<bool>,
       #[serde(default, skip_serializing_if = "Option::is_none")]
       prf_eval_first_b64: Option<String>,
   },
   PasskeyGet {
       origin: String,
       rp_id: String,
       #[serde(default)]
       challenge_b64: String,
       #[serde(default, skip_serializing_if = "Option::is_none")]
       client_data_hash_b64: Option<String>,
       #[serde(default)]
       allow_credential_ids_b64: Vec<String>,
       #[serde(default)]
       user_verification: Option<String>,
       #[serde(default, skip_serializing_if = "Option::is_none")]
       prf_eval_first_b64: Option<String>,
       #[serde(default, skip_serializing_if = "Option::is_none")]
       prf_eval_second_b64: Option<String>,
   },
   ```
   Update existing struct literals in `crates/basepass-app/tests/ipc_hardening.rs:444, 481, 515, 547, 595, 684` (add `client_data_hash_b64: None,`).
2. **`crates/basepass-app/src/desktop/ipc_server.rs`** — Add `client_data_hash_b64: Option<String>` to `PasskeyCreateInput` (`L1046`) and `PasskeyGetInput` (`L1143`), wire it in the `match req` arms (`L914-955`), and add a shared resolver called **before** `request_owner_approval`:
   ```rust
   fn resolve_ipc_client_data(
       kind: &str,
       origin: &str,
       challenge_b64: &str,
       client_data_hash_b64: Option<&str>,
   ) -> Result<(Vec<u8>, [u8; 32]), IpcResponse> {
       match (challenge_b64.trim().is_empty(), client_data_hash_b64) {
           (false, Some(_)) => Err(IpcResponse::error(
               IpcErrorCode::InvalidRequest,
               "specify either challenge_b64 or client_data_hash_b64, not both",
           )),
           (true, None) => Err(IpcResponse::error(
               IpcErrorCode::InvalidRequest,
               "either challenge_b64 or client_data_hash_b64 is required",
           )),
           (false, None) => {
               let challenge = decode_b64_flexible(challenge_b64).map_err(|msg| {
                   IpcResponse::error(IpcErrorCode::InvalidRequest, msg)
               })?;
               let client_data_json = build_client_data_json(kind, &challenge, origin)?;
               let hash = RustCryptoSha2::sha256(&client_data_json);
               Ok((client_data_json, hash))
           }
           (true, Some(hash_b64)) => {
               let raw = decode_b64_flexible(hash_b64).map_err(|msg| {
                   IpcResponse::error(IpcErrorCode::InvalidRequest, msg)
               })?;
               let hash = basepass_core::passkey::validate_client_data_hash(&raw).map_err(|e| {
                   IpcResponse::error(IpcErrorCode::InvalidRequest, e.to_string())
               })?;
               Ok((Vec::new(), hash))
           }
       }
   }
   ```
   Replace lines `1361-1369` + `1457-1461` (`handle_passkey_create`) and `1615-1623` + `1727-1731` (`handle_passkey_get`) with `resolve_ipc_client_data(...)` so the pre-hashed 32-byte digest flows untouched into `passkey_types::ctap2::*::Request { client_data_hash: Bytes::from(hash.to_vec()), ... }` and returns `client_data_json_b64: String::new()` when pre-hashed.

#### Step 1D — Windows Plugin Caller (`crates/basepass-win-plugin/`)
- **`crates/basepass-win-plugin/src/ctap.rs:183, 310, 430, 462`**:
  - In `decode_ctap_make_credential_to_ipc` (`L430`): set `challenge_b64: String::new()` and `client_data_hash_b64: Some(URL_SAFE_NO_PAD.encode(&client_data_hash))`.
  - In `decode_ctap_get_assertion_to_ipc` (`L462`): set `challenge_b64: String::new()` and `client_data_hash_b64: Some(URL_SAFE_NO_PAD.encode(&client_data_hash))`.
  - Update doc comments at `L183` and `L310`, and update `crates/basepass-win-plugin/tests/win_plugin_protocol.rs:294, 370, 734` to assert `client_data_hash_b64 == Some(...)` and `challenge_b64.is_empty()`.

#### Step 1E — Apple Caller (`platforms/apple/`)
1. **`platforms/apple/BasePassShared/BasePassModels.swift`**: Add `PasskeyCreateWithHashInput` and `PasskeyAssertionWithHashInput` structs (mirroring `PasskeyCreateInput` / `PasskeyAssertionInput` with `public let clientDataHash: Data` instead of `challenge: Data`).
2. **`platforms/apple/BasePassShared/VaultCoordinator.swift`**: Add `passkeyMakeCredentialWithClientDataHash(_:nowMs:)` and `passkeyGetAssertionWithClientDataHash(_:)` to `BasePassVaultClient` protocol, `LiveFfiVaultClient` (calling `FfiVaultHandle.passkeyMakeCredentialWithClientDataHash` / `passkeyGetAssertionWithClientDataHash`), and `VaultCoordinator`.
3. **`platforms/apple/BasePassShared/CredentialIdentitySync.swift:267-318`**: Update `CredentialProviderEngine.fulfillPasskeyAssertion` and `fulfillPasskeyRegistration` to call `client.passkeyGetAssertionWithClientDataHash(...)` and `client.passkeyMakeCredentialWithClientDataHash(...)` passing `clientDataHash:` verbatim.
4. **`platforms/apple/BasePassCredentialProvider/CredentialProviderViewController.swift:389-402, 450-474, 513-526`**: No signature change needed if `CredentialProviderEngine` already takes `clientDataHash: Data` (which it does at `CredentialIdentitySync.swift:263, 297`!).
5. **`platforms/apple/Tests/BasePassUnitTests/BasePassSharedTests.swift`**: Implement the two new `BasePassVaultClient` methods on `MockBasePassVaultClient` and assert `clientDataHash.count == 32`.

#### Step 1F — Android Credential Manager Caller (`platforms/android/`)
1. **`platforms/android/app/src/main/kotlin/app/basepass/android/vault/BasePassVaultGateway.kt`**: Add `PasskeyCreateWithHashRequest` / `PasskeyAssertionWithHashRequest` (with `val clientDataHash: ByteArray`) and `suspend fun passkeyMakeCredentialWithClientDataHash(...)` / `suspend fun passkeyGetAssertionWithClientDataHash(...)`.
2. **`platforms/android/app/src/main/kotlin/app/basepass/android/vault/FfiVaultGateway.kt`**: Implement both methods forwarding directly to `FfiVaultHandle.passkeyMakeCredentialWithClientDataHash` / `passkeyGetAssertionWithClientDataHash`.
3. **`platforms/android/app/src/main/kotlin/app/basepass/android/credman/CredentialProviderActivity.kt:314-378`**:
   - In `fulfillGetPasskey` (`L314-337`): check `val preHashed = publicKeyOption.clientDataHash`. If `preHashed != null`, call `gateway.passkeyGetAssertionWithClientDataHash(PasskeyAssertionWithHashRequest(origin = origin, rpId = parsed.rpId, clientDataHash = preHashed, allowCredentialIds = parsed.allowCredentialIds, userVerificationRequired = parsed.userVerificationRequired))` and encode `WebAuthnJsonCodec.encodeAssertionResponseJson(..., clientDataJson = "<placeholder>".toByteArray(Charsets.UTF_8))` (or omit when empty per Android CredMan browser spec). If `preHashed == null`, keep the `passkeyGetAssertion` path (computing native `android:apk-key-hash:<base64url(sha256(cert))>` origin from `callingAppInfo.signingInfo` when `verifiedOrigin == null`).
   - In `fulfillCreatePasskey` (`L354-378`): check `val preHashed = createRequest.clientDataHash`. If `preHashed != null`, call `gateway.passkeyMakeCredentialWithClientDataHash(...)`; otherwise keep `passkeyMakeCredential(...)`.
4. **`platforms/android/app/src/test/kotlin/app/basepass/android/AutofillAndPolicyUnitTest.kt`**: Implement the two new `BasePassVaultGateway` methods on `FakeVaultGateway` and add a unit test asserting non-null `clientDataHash` routes to the pre-hashed path.

---

### BLOCKER-2 — `SEC-01` (High): `ipc_server.rs` Decrypts Secrets Before Owner Approval, Ignores `is_deleted()`, and Omits Post-Approval Lock Re-Check

**Where:**
- `crates/basepass-app/src/desktop/ipc_server.rs:814-843` (`IpcRequest::ItemGet`)
- `crates/basepass-app/src/desktop/ipc_server.rs:858-903` (`IpcRequest::TotpCode`)

**Why (confirmed directly in source):**
1. In `ItemGet` (`L814-843`), `vault.get_item(item_id).await` executes at `L823` — decrypting the secret payload into heap memory — **before** `request_owner_approval(...)` runs at `L829-838` (which can block up to 60 seconds). If the user locks the vault during that 60-second window or denies the prompt, decrypted secret plaintext sat in RAM during the prompt and is returned even if the vault was locked right before/after approval.
2. In `TotpCode` (`L858-903`), `vault.get_item(item_id).await` executes at `L866` — decrypting the TOTP seed before approval at `L873-882` — and never re-checks `vault.is_locked()` after approval.
3. Neither `ItemGet` nor `TotpCode` checks `item.metadata.is_deleted()`, allowing a paired IPC client (e.g., browser extension or CLI) to exfiltrate passwords and TOTP codes for soft-deleted/trashed items.

**Exact Mechanical Fix:**
- In **`crates/basepass-app/src/desktop/ipc_server.rs:814-843` (`ItemGet`)**:
  1. Look up metadata first via `vault.list_items(&ItemFilter { include_deleted: false, ..ItemFilter::default() })` (or check `!meta.is_deleted()`; return `IpcResponse::error(IpcErrorCode::NotFound, "item not found")` if absent/trashed) **without** decrypting secret columns.
  2. When `include_secrets` is `true`, await `request_owner_approval(&inbox, &approvals, ...).await` using the metadata title **before** calling `vault.get_item(item_id)`.
  3. After approval returns `Ok(())`, re-acquire an unlocked vault handle via `let vault = match require_unlocked_vault(&vault_slot) { Ok(v) => v, Err(err) => return err };` (which checks `!v.is_locked()`), then call `vault.get_item(item_id).await`, re-check `if item.metadata.is_deleted() { return IpcResponse::error(IpcErrorCode::NotFound, "item not found"); }`, and build `item_to_ipc_detail(&item, true)`.
- In **`crates/basepass-app/src/desktop/ipc_server.rs:858-903` (`TotpCode`)**:
  1. Resolve non-deleted metadata first (`!meta.is_deleted()`, else `NotFound`).
  2. Await `request_owner_approval(...)` **before** calling `vault.get_item(item_id)`.
  3. After approval returns `Ok(())`, re-acquire `let vault = require_unlocked_vault(&vault_slot)?;`, fetch `vault.get_item(item_id).await`, re-check `!item.metadata.is_deleted()`, and generate the TOTP code.
- Pair with **`SEC-02`** at `crates/basepass-app/src/desktop/ipc_server.rs:695-703`: call `approvals.cancel_all();` immediately after `vault.lock()` succeeds so any in-flight `ItemGet` / `TotpCode` / `Passkey*` / `SshSign` prompt immediately aborts with `UserDenied` upon lock.

---

### BLOCKER-3 — `SEC-05` (Medium, Elevated to Blocker): `basepass-mcp` `stashed_secret` Concurrency Race Across Parallel `request_secret` Calls

**Where:**
- `crates/basepass-mcp/src/approval.rs:210, 283-293, 302, 452-466`
- `crates/basepass-mcp/src/handler.rs:87-95, 630-706`

**Why (confirmed directly in source):**
`IpcApprovalGate` stores a single process-wide `stashed_secret: Mutex<Option<StashedIpcSecret>>` (`approval.rs:210`). At `approval.rs:302`, every incoming `request_approval` unconditionally calls `self.clear_stash()` before waiting for IPC approval, and `take_stashed_secret` (`L452-466`) pops that single slot. When two concurrent MCP `request_secret` tool calls execute in parallel, call B wipes call A's stashed secret or overwrites the slot before call A calls `resolve_field` (`handler.rs:658`), causing either spurious disclosure failure or cross-request interference.

**Exact Mechanical Fix (both layers):**
1. **`crates/basepass-mcp/src/approval.rs:210, 283-293, 302, 452-466`:**
   - Replace `stashed_secret: Mutex<Option<StashedIpcSecret>>` with:
     ```rust
     stashed_secrets: Mutex<HashMap<(ItemId, String), VecDeque<DisclosedSecret>>>,
     ```
   - Remove `self.clear_stash();` at `L302`.
   - On approved `ItemDetail` / `TotpCode` response (`L339-388`), push into `stashed_secrets.entry((item_id, normalized_field)).or_default().push_back(secret)`.
   - In `take_stashed_secret(&self, item_id: ItemId, field: &str)` (`L452-466`), pop from `map.get_mut(&(item_id, normalized))` and prune empty `VecDeque` entries.
2. **`crates/basepass-mcp/src/handler.rs:87-95, 630-706`:**
   - Add `secret_disclosure_lock: tokio::sync::Mutex<()>` to `BasePassMcpState` (initialized in `BasePassMcpState::new`).
   - In `handle_request_secret` (`L630-706`), acquire `let _guard = self.state.secret_disclosure_lock.lock().await;` around the `request_approval(...)` + `resolve_field(...)` critical section so concurrent MCP secret-disclosure calls are strictly serialized end-to-end.

---

### BLOCKER-4 — Hard Owner Rule Violation: BasePass-Operated Send/Request Host Assumptions in `web/` and `basepass-store` (`E7824` Conflict with Private Base Branded Viewer)

**Hard Rule:** BasePass ships **no server**. BasePass's Send and Request web pages are served **by Private Base** (via Private Base's Branded Link Viewer at `https://privatebase.io/s/b/<app_id>/<key_id>/` or a Private Base-managed custom domain via `LinkConfig::hosted_viewer_host`). Nothing in `web/`, its build script, its docs, or `basepass-store` may assume a BasePass-operated Send/Request host.

**Where (confirmed directly in source & `privatebase@f51b6f8f`):**
1. **`web/README.md:10, 20, 27-37`:** Explicitly markets `web/dist/{send,request}/` for `"self-hosted static deployments"` (`L20`) and provides `## Required Static Host Security Headers` (`L27-37`: `"When serving web/dist/send/ or web/dist/request/ from a static CDN or custom domain, configure the following HTTP response headers..."`).
2. **`web/scripts/build.mjs:281`:** Emits `BUILD-MANIFEST.json` `"for verification and static CDN headers"`.
3. **`web/send/portal.ts:298`:** Reads a custom BasePass-invented HTTP response header `manifestRes.headers.get("x-basepass-rows-chunk")` when fetching raw objects. Private Base's `link-core` / `/s/r/*` store protocol (`privatebase@f51b6f8f:crates/link-core/src/client_paths.rs`) does **not** emit any `x-basepass-rows-chunk` header — this only works against a custom server!
4. **`crates/basepass-store/src/sends/mod.rs:63, 223-226, 319`** and **`crates/basepass-store/src/requests/mod.rs:49, 259, 273` + `codec.rs:258-261`:**
   - Hardcode `DEFAULT_SEND_LINK_BASE = "https://send.basepass.app"` and `DEFAULT_REQUEST_LINK_BASE = "https://request.basepass.app"` and pass `link_base: Some(link_base)` unconditionally into Private Base `LinkOptions` / `RequestLinkOptions` whenever `req.link_base` is `None`.
   - Verified in `privatebase@f51b6f8f:crates/sync-engine/src/links/hosted_viewer.rs:193-204`: whenever `LinkConfig::branded_viewer` (configured by `crates/basepass-store/src/viewer_branding.rs`!) or `LinkConfig::hosted_viewer_host` is active, passing a non-default `link_base` (`https://send.basepass.app` or `https://request.basepass.app`) **fails with `E7824` (`Cannot set both linkBase and brandedViewer`) / `E8917`**! Even without `branded_viewer`, emitting `send.basepass.app` / `request.basepass.app` links points users at non-existent BasePass-operated servers.

**Exact Mechanical Fix:**
1. **`web/README.md` (`L10, L20, L27-37`):**
   - State unequivocally that **Private Base serves all production Send and Request web pages** via Private Base's Branded Link Viewer (`web/branded-viewer/` published with `pb viewer publish` to `https://privatebase.io/s/b/16b298ce987a15b1100107555f7a8ca2/<key_id>/` or a Private Base-hosted custom domain).
   - Remove `"self-hosted static deployments"` (`L20`) and replace `## Required Static Host Security Headers` (`L27-37`) with `## Local Offline Verification & Private Base Header Contract`, clarifying that `web/send/` and `web/request/` are strictly **local offline WASM verification harnesses** (and `BUILD-MANIFEST.json` records Private Base's `/s/*` header contract for `e2e/web` loopback verification — BasePass operates no CDN or static host).
2. **`web/scripts/build.mjs:281` & `web/package.json:7`:**
   - Update comment at `build.mjs:281` from `"for verification and static CDN headers"` to `"for offline verification against Private Base's /s/* viewer header contract"`.
   - Update `web/package.json:7` description to clarify `"BasePass Private Base Branded Link Viewer theme release (served by Private Base), local offline WASM verification harnesses, and .well-known templates (zero BasePass server)."`.
3. **`web/send/portal.ts:294-308`:**
   - Remove the custom `x-basepass-rows-chunk` header dependency (`L298`). In `HttpSendBundleFetcher`, accept either an explicit chunk ID or remove the assumption of a custom header-injecting server, documenting that production browser fetching is executed by Private Base's hosted `crates/link-viewer/web/viewer.js` over Private Base `LinkClient` hints, while `HttpSendBundleFetcher` is for local offline test fixtures.
4. **`crates/basepass-store/src/sends/mod.rs:223-226, 319`** and **`crates/basepass-store/src/requests/codec.rs:258-261` + `mod.rs:273`:**
   - Pass `link_base: req.link_base.as_deref().map(validate_link_base_url).transpose()?` (i.e., `None` when the caller did not explicitly override `link_base`) into Private Base `LinkOptions { link_base, .. }` and `RequestLinkOptions { link_base, .. }`.
   - When `link_base` is `None`, Private Base automatically resolves `effective_link_base(&link_config)`: `https://privatebase.io/s/b/<app_id>/<key_id>/` when `BrandedViewerConfig` is applied, `https://<hosted_viewer_host>/s/b/<app_id>/<key_id>/` with a Private Base custom domain, or `https://privatebase.io/s/` by default — **zero BasePass server required and zero `E7824` conflict**.
   - Keep `DEFAULT_SEND_LINK_BASE` / `DEFAULT_REQUEST_LINK_BASE` pointed at `link_core::DEFAULT_LINK_BASE` (`"https://privatebase.io/s"`) or mark them `#[deprecated]` if existing Wave 3 unit tests reference the constants; update any Send/Request test asserting `"https://send.basepass.app"` / `"https://request.basepass.app"` to assert Private Base's viewer URL (`https://privatebase.io/s/...` or `https://privatebase.io/s/b/...`).

---

### BLOCKER-5 — Unwired Integrator Glue Prevents Workspace Compilation Until Applied

**Where:**
- `crates/basepass-store/src/lib.rs` (missing `pub mod viewer_branding;` and re-exports)
- Root `Cargo.toml` (missing `"crates/basepass-win-plugin"` in `[workspace].members`)

**Why (confirmed directly in source):**
1. `W5-WEB-PORTALS` created `crates/basepass-store/src/viewer_branding.rs` and `crates/basepass-store/tests/branded_viewer.rs`, which imports `basepass_store::viewer_branding::{...}` and `basepass_store::{BrandedViewerConfig, ENV_PRIVATEBASE_VIEWER_HOST, ENV_PRIVATEBASE_VIEWER_KEY_ID}`, while leaving frozen `crates/basepass-store/src/lib.rs` untouched. `cargo test -p basepass-store --test branded_viewer` will fail to compile until `lib.rs` exports `viewer_branding`.
2. `W5-WIN-PLUGIN` created `crates/basepass-win-plugin/` while leaving frozen root `Cargo.toml` untouched. Until `"crates/basepass-win-plugin"` is added to `[workspace].members`, `cargo check --workspace` and `cargo test -p basepass-win-plugin` will not discover the crate.

**Exact Mechanical Fix:** See Ordered Integrator Checklist Steps 1 & 2 in §5 below.

---

## 2. Seam Mismatches & Cross-Lane Findings

### 2.1 Duplicated `DEFAULT_PRIVATEBASE_APP_ID_BYTES` Constant (`basepass-wasm` vs `basepass-store`)
- **Where:** `crates/basepass-wasm/tests/branded_viewer_theme.rs:23-25` duplicates `[0x16, 0xb2, ...]` from `crates/basepass-store/src/vault.rs:58-60` because `basepass-wasm` must not depend on `basepass-store` (SQLite/native deps).
- **Drift-Proof Acyclic Fix (Recommended):**
  1. Create `crates/basepass-core/src/project.rs` holding the pure-Rust, I/O-free public Private Base project constants:
     - `DEFAULT_PRIVATEBASE_APP_ID`
     - `DEFAULT_PRIVATEBASE_APP_ID_BYTES`
     - `DEFAULT_PRIVATEBASE_PUBLISHABLE_KEY`
     - `DEFAULT_PRIVATEBASE_REGION`
     - `DEFAULT_PRIVATEBASE_ENVIRONMENT`
     - `DEFAULT_PRIVATEBASE_AUTH_ISSUER`
     - `DEFAULT_PRIVATEBASE_JWKS_URL`
     - `ENV_PRIVATEBASE_*`
  2. Export `pub mod project;` and `pub use project::*;` from `crates/basepass-core/src/lib.rs`.
  3. Re-export those exact symbols from `crates/basepass-store/src/vault.rs` (and `crates/basepass-store/src/lib.rs`, `crates/basepass-ffi`, `crates/basepass-app/src/config.rs`) — 100% backwards-compatible.
  4. Replace the hardcoded byte array in `crates/basepass-wasm/tests/branded_viewer_theme.rs:23-25` with `use basepass_core::DEFAULT_PRIVATEBASE_APP_ID_BYTES;`.
  - **Crate DAG impact:** Zero new edges (`basepass-core` is already a direct dependency of `basepass-store`, `basepass-wasm`, `basepass-ffi`, `basepass-app`, and `basepass-cli`). Completely acyclic, `wasm32`-clean, and `#![forbid(unsafe_code)]`.

### 2.2 Contract §6.1.1 Erratum — Apple `ASPasskeyAssertionCredential` Initializer Order
- **Verified against Xcode 26.0 SDK header:** `/Applications/Xcode.app/Contents/Developer/Platforms/iPhoneOS.platform/Developer/SDKs/iPhoneOS26.0.sdk/System/Library/Frameworks/AuthenticationServices.framework/Headers/ASPasskeyAssertionCredential.h:26`:
  ```objc
  - (instancetype)initWithUserHandle:(NSData *)userHandle
                        relyingParty:(NSString *)relyingParty
                           signature:(NSData *)signature
                      clientDataHash:(NSData *)clientDataHash
                   authenticatorData:(NSData *)authenticatorData
                        credentialID:(NSData *)credentialID;
  ```
  In Swift: `ASPasskeyAssertionCredential(userHandle:relyingParty:signature:clientDataHash:authenticatorData:credentialID:)`.
- **Contract erratum:** `docs/contracts/wave-5.md` §6.1.1 line 251 transposed the first two parameters as `(relyingParty:userHandle:...)`.
- **Implementation status:** `W5-APPLE` (`platforms/apple/BasePassCredentialProvider/CredentialProviderViewController.swift:395-402, 519-526`) matches the real Xcode SDK header verbatim. Record this erratum in `lane-reports/W5-INTEGRATION.md`.

### 2.3 Mobile Seams Verification (`W5-E2E-MOBILE` vs `W5-APPLE` & `W5-ANDROID` & `basepass-ffi`)
- **Apple symbols, labels, types, and resources:** Every symbol used by `platforms/apple/Tests/BasePassUnitTests/{BasePassSharedTests,BasePassCredentialProviderTests}.swift` and `BasePassUITests/BasePassMobileUITests.swift` (`BasePassVaultClient`, `BasePassAppGroupConfig`, `CredentialServiceMapper`, `BasePassTokens`, `CredentialCandidate`, `RevealedCredential`, `GeneratedTotp`, `PasskeyCreateInput`, `PasskeyCreateOutput`, `PasskeyAssertionInput`, `PasskeyAssertionOutput`, `CredentialProviderEngine`, all `basepass.*` accessibility IDs) matches `W5-APPLE` 100%.
  - **Caveat for BLOCKER-1:** Once `passkeyMakeCredentialWithClientDataHash` / `passkeyGetAssertionWithClientDataHash` are added to `BasePassVaultClient`, update `MockBasePassVaultClient` in `platforms/apple/Tests/BasePassUnitTests/BasePassSharedTests.swift` in the same commit.
- **UniFFI `0.31.0` Swift codegen verification:** Verified directly against `/Users/sky/.cargo/registry/src/index.crates.io-1949cf8c6b5b557f/uniffi_bindgen-0.31.0/src/bindings/swift/templates/{ErrorTemplate,EnumTemplate}.swift`:
  - `#[derive(uniffi::Error)]` (`FfiError`) renders variants via `|class_name` (UpperCamelCase: `.Locked`, `.InvalidCredentials(let detail)`, `.NotFound(let detail)`, `.Platform(let detail)`, `.Passkey(let detail)`, `.Internal(let detail)`) — `platforms/apple/BasePassShared/BasePassError.swift` matches verbatim.
  - `#[derive(uniffi::Enum)]` (`FfiKeychainSharingRole`) renders variants via `|enum_variant_swift_quoted` (lowerCamelCase: `.owner`, `.reader`) — `BasePassBootstrap.swift` matches verbatim.
  - `FfiVaultHandle::open_mobile` renders as `FfiVaultHandle.openMobile(dbPath:vaultName:) async throws` — `VaultCoordinator.swift` matches verbatim.
- **XcodeGen `platforms/apple/project.yml` embed/link & multiplatform test caveat:**
  - `BasePassFFI` links `Generated/BasePassFFI.xcframework` (`embed: false, link: true`); `BasePassApp` embeds `BasePassFFI` + `BasePassShared` (`embed: true, link: true`) and embeds `BasePassCredentialProvider` (`embed: true, link: false`); `BasePassCredentialProvider` links `BasePassShared` + `BasePassFFI` (`embed: false, link: true`) with valid iOS (`@executable_path/../../Frameworks`) and macOS (`@executable_path/../../../../Frameworks`) rpaths and **zero Rune dependencies**.
  - **Multiplatform `TEST_HOST` note:** `BasePassUnitTests` sets `TEST_HOST: "$(BUILT_PRODUCTS_DIR)/BasePass.app/BasePass"` (iOS bundle layout) while `platform: [iOS, macOS]`. On macOS app bundles, the executable lives at `BasePass.app/Contents/MacOS/BasePass`. Run `xcodebuild test` against an **iOS Simulator** destination (or split `TEST_HOST[sdk=macosx*]` in `project.yml`) during Gate Step 5.
- **Android `BasePassTokens` & test symbol verification:**
  - **Confirmed exists:** `platforms/android/tokens/BasePassTokens.kt` (`package app.basepass.tokens`, `object BasePassTokens`), wired into Android main sources via `sourceSets.getByName("main").kotlin.srcDir(rootProject.file("tokens"))` in `platforms/android/app/build.gradle.kts:244-248`.
  - Every symbol in `AutofillAndPolicyUnitTest.kt` and `BasePassInstrumentedE2ETest.kt` (`AutofillDomainResolver`, `BackupExclusionPolicy`, `BasePassVaultGateway`, `FfiVaultGateway`, `AndroidKeystoreInit`, `AndroidManifest.xml`, `data_extraction_rules.xml`, `full_backup_content.xml`) matches `W5-ANDROID` 100%.
  - **Post-Wave-5 mobile seam note:** `BasePassCredentialProviderService.kt:204` ships `PRIVILEGED_BROWSER_ALLOWLIST_JSON = """{"apps":[]}"""`. That is honest and safe (fails closed), but Chrome/Brave/Edge passkey requests on real Android 14+ devices will return `null` from `callingAppInfo.getOrigin(...)` until browser signing-certificate digests are configured in a follow-up PR.
- **`crates/basepass-ffi/tests/e2e_mobile_ffi.rs`:** All imported types, methods, and assertions match frozen `crates/basepass-ffi/src/` 100%.

### 2.4 Web & Extension Seams Verification (`W5-E2E-WEB` vs `extension/src` & `W5-SEC-AUDIT` & `W5-WEB-PORTALS`)
- **Extension exports verified:** `BackgroundService`, `NativeHostClient`, `detectCredentialGroups`, `applySingleUseFill`, `InlineAutofillOverlay`, `classifyPageSecurity`, `redactEnvelopeForLog`, and `createPureTsWasmTestDouble` all exist with exact signatures matching `e2e/web/tests/extension_bundle_e2e.test.ts` and `extension/tests/security_hardening.test.ts`.
- **`W5-SEC-AUDIT` additive optional fields in `extension/src/shared/messages.ts`:** Strictly optional (`prfEvalFirstB64?: string`, `prfEvalSecondB64?: string`, `authenticatorDataB64?: string`, `allowInsecureHttp?: boolean`, `desktopUnavailable?: boolean`), 100% backwards-compatible with `e2e/web`.
- **Minor CLI script seam in `web/branded-viewer/scripts/publish-viewer.sh:71`:** `preview)` invokes `"${PB_BIN}" viewer preview --theme "${THEME_JSON}" "$@"` without passing `--logo "${LOGO_LIGHT}" --logo-dark "${LOGO_DARK}" --favicon "${FAVICON}"`. All three flags exist on `ViewerPreviewArgs` at `privatebase@f51b6f8f:crates/privatebase-cli/src/cli/viewer_cmd.rs:146-154`. Add them so local preview displays BasePass's logos and favicon too.

### 2.5 Desktop E2E Seams & Contract §6 vs §7 Resolution (`W5-E2E-DESKTOP`)
- **All three suites verified against real source & Rune `9f5126a`:**
  - `crates/basepass-app/tests/e2e_desktop_rune.rs`: Verified every `basepass_app` function/const (`SCENES`, `scene_views_*`, `dispatch_w4_views_command`, `submit_import_preview`, `submit_import_commit`, `submit_shared_invite`, `CaptureProtectionSupport`, `to_rune_accelerator`, `parse_accelerator`, `validate_shortcut_change`, `build_native_menu_items`, `desktop_chrome`, `copy_secret_with_countdown`, `poll_auto_lock_and_clipboard_with_idle`, `handle_power_event`) and every Rune `9f5126a` `Runtime` API (`set_viewport`, `set_safe_area`, `set_system_dark`, `set_system_increased_contrast`, `settle_all`, `animating`, `animating_reasons`, `key_warnings`, `Mods::CMD.primary()`, `PowerEvent::{WillSleep, ScreenLocked}`). **100% match.**
  - `crates/basepass-cli/tests/e2e_desktop_cli.rs`: Verified every `execute_*` command function, `encode_bp_session_token`, `decode_bp_session_token`, `CliExitCode`, `format_windows_acl_principal`, and `basepass_platform::ipc::*`. **100% match.**
  - `crates/basepass-store/tests/e2e_desktop_vault.rs`: Verified `evidence_verify::VerifyOptions::default()` (`evidence-verify.workspace = true` is already a direct dependency in `crates/basepass-store/Cargo.toml:26`), `PARK_ENTRY_FILE_EXT_V2`, `open_link_with_fetch`, `run_live_claim_responder`, and all `SharedVaultManager` / `SendService` / `RequestService` / `TravelModeManager` / `EmergencyAccessManager` APIs. **100% match.**
  - **Note on BLOCKER-4:** After updating `DEFAULT_SEND_LINK_BASE` / `DEFAULT_REQUEST_LINK_BASE` in `basepass-store` for BLOCKER-4, `e2e_desktop_vault.rs:54, 58, 1127, 1420` continues to compile and pass because it imports the constants rather than hardcoding URL strings.
- **Decision on Contract §6 vs §7 (`basepass-ssh` as `basepass-cli` dev-dependency):**
  - **Decision: DO NOT add `basepass-ssh` to `crates/basepass-cli/Cargo.toml`.** Keep `crates/basepass-cli/Cargo.toml` frozen.
  - **Why:** Real `basepass-ssh` Ed25519 + RSA-3072 RFC 8332 (`rsa-sha2-512` / `rsa-sha2-256`, rejecting legacy SHA-1 `ssh-rsa`) + Git `SSHSIG` signing and verification through a live `IpcServerHandle` is **already** tested end-to-end in `crates/basepass-app/tests/e2e_desktop_rune.rs:868-1217` (`basepass-app` already depends on `basepass-ssh`). Meanwhile, `crates/basepass-cli/tests/e2e_desktop_cli.rs:895-1205` verifies the full CLI X-Wing pairing, `PairedCredentialFile` (`0o600`), and `IpcRequest::SshSign` wire policy (locked-vault `VaultLocked`, SHA-1 rejection `InvalidRequest`, approved `SshSigned`). Adding `basepass-ssh` to `basepass-cli` would add unnecessary manifest churn and pull `ssh-agent-lib` into `basepass-cli` tests without adding coverage.

### 2.6 Security Audit Findings (`SEC-01`..`SEC-11`) & `basepass-win-plugin` `unsafe` Review
- **`SEC-01` (High — BLOCKER-2):** Confirmed at `crates/basepass-app/src/desktop/ipc_server.rs:814-843, 858-903`.
- **`SEC-02` (Medium):** Confirmed at `crates/basepass-app/src/desktop/ipc_server.rs:695-703` (`approvals.cancel_all()` missing on `IpcRequest::Lock`). Included in Checklist Step 4.
- **`SEC-03` (Medium):** Confirmed at `crates/basepass-platform/src/ipc/credentials.rs:309-320, 348-358, 364-378, 410-416, 513-534`. Verified `crate::ipc::security::current_process_user_sid_string` already exists (`security.rs:90`) and `libc = "0.2.192"` is already a Unix dependency in `crates/basepass-platform/Cargo.toml:58` (zero new dependencies required). Included in Checklist Step 5.
- **`SEC-04` (Low):** Confirmed missing `basepass_platform::harden_process()` in `crates/basepass-cli/src/main.rs:9`, `crates/basepass-cli/src/bin/basepass.rs:6`, `crates/basepass-mcp/src/main.rs:50`, `crates/basepass-native-host/src/main.rs:42` — **and ALSO missing in `crates/basepass-win-plugin/src/main.rs:21`**. Included in Checklist Step 6.
- **`SEC-05` (Medium — BLOCKER-3):** Confirmed at `crates/basepass-mcp/src/approval.rs:210, 283-293, 302, 452-466` and `crates/basepass-mcp/src/handler.rs:87-95, 630-706`.
- **`SEC-06` (Low):** Confirmed unbounded `.text().await` in `crates/basepass-watchtower/src/hibp/mod.rs:247-250`. Cap to 2 MiB (`2 * 1024 * 1024`) via `chunk().await` loop. Included in Checklist Step 7.
- **`SEC-07` (Low):** Confirmed missing `item.metadata.is_deleted()` check in `crates/basepass-ffi/src/vault.rs:348` (`reveal_credential`) and `:420` (`generate_totp`). Included in Checklist Step 8.
- **`SEC-08` (Low):** Confirmed unbounded `fs::read_to_string` in `crates/basepass-store/src/travel/purge.rs:284` and symlink-following `path.is_dir()` in `purge.rs:738` (`count_files_recursive`). Cap read to 1 MiB (+ Unix uid/mode check) and switch to `fs::symlink_metadata`. Included in Checklist Step 9.
- **`SEC-09` & `SEC-10` (Info):** Accepted Wave 5 deferrals per Contract §12 Q3 & Q4 (see §3 Safe-to-Ignore Notes).
- **`SEC-11` (`basepass-win-plugin` `unsafe` audit) — PASS:**
  - `crates/basepass-win-plugin/src/lib.rs:22` enforces `#![deny(unsafe_code)]`; `main.rs:10` and `tests/win_plugin_protocol.rs` enforce `#![forbid(unsafe_code)]`.
  - `webauthn_dll` and `com_server` are strictly gated behind `#[cfg(windows)]`.
  - Every `unsafe` block and `unsafe extern "system" fn` in `webauthn_dll.rs` and `com_server.rs` carries a narrow `#[allow(unsafe_code)]` attribute AND an explicit `// SAFETY:` justification comment, plus `catch_unwind` at every COM FFI entry point and bounded buffer length checks (`MAX_CTAP_CBOR_BYTES`, `MAX_OP_SIGNING_PUBKEY_BYTES`, `MAX_UV_RESPONSE_BYTES`).
  - Verified all `windows = "0.62.2"` and `windows-core = "0.62.2"` types/traits (`CoInitializeEx`, `CoRegisterClassObject` with `Param<IUnknown>` for `Option<&IUnknown>`, `IClassFactory_Vtbl`, `REGCLS_MULTIPLEUSE`, `HRESULT::from_win32(ERROR_CANCELLED.0)`) against `~/.cargo/registry/src/`.
  - **Follow-up Windows seam note:** `RequireNonEmptySignatureVerifier` (`crates/basepass-win-plugin/src/handler.rs:103`) is a structural fail-closed seam (rejects empty request/signature) rather than full CNG ECDSA P-256 verification against `pbOpSigningPubKey`. Wire CNG verification when running on Windows 11 24H2 hardware.

---

## 3. Safe-to-Ignore Notes

1. **`web/branded-viewer/theme.json:53-54` (`links.home: "https://basepass.app"`, `links.help: "https://basepass.app/help"`):** These are informational marketing/help links explicitly defined in Private Base's `ViewerThemeLinks` schema (`privatebase@f51b6f8f:crates/link-core/src/viewer_theme.rs:85-92`) rendered with `target="_blank" rel="noopener noreferrer"`. They do **not** assume a BasePass-operated Send/Request server — leave them intact.
2. **`e2e/web/fixtures/portal_server.ts`:** Ephemeral loopback `127.0.0.1` HTTP server and `node:crypto` AES-256-GCM/scrypt helpers are strictly test-only harness code (explicitly documented as never shipped). Production Send/Request cryptography lives 100% in Rust `link-core` + `basepass-wasm` (X-Wing + ML-DSA-65 + Ed25519 + AEAD) and is already tested in `cargo test -p basepass-wasm`.
3. **`SEC-09` (Info):** `crates/basepass-store/src/shared/mod.rs` and `travel/mod.rs` expose no plaintext secrets; evidence pack offline verification already rejects tampering.
4. **`SEC-10` (Info) & Rune UI audit:** No Wave 5 lane modified `crates/basepass-app/src/`. Re-verified `crates/basepass-app/src/views/` against `.agents/skills/rune/SKILL.md`:
   - Every `Dialog` and `Popover` (`attachments/preview-modal`, `generator/popover-content`, `lock/recovery-dialog`, `requests/create-modal`, `seats/grant-modal`, `sends/create-modal`, `sends/qr-modal`, `shared-vaults/invite-modal`, `totp/qr-modal`) sets `.content_key(...)`.
   - All overlays/toasts/sheets mount out-of-flow on the root `Layer`.
   - All secret copies route through `copy_secret_value` -> `Tx::copy_secret`.
   - Zero `Len::Fixed` clipping regressions; `e2e_desktop_rune.rs` enforces `App::strict_keys(true)`, `key_warnings().is_empty()`, `!rt.animating()`, and `poll() == false` at rest across all 26 named scenes × 4 contrast modes and dynamic viewport transitions.
5. **Intentional Wave 5 signing placeholders & deferred mobile write seams:**
   - Explicit signing/identity placeholders in `platforms/apple/Config/Signing.xcconfig`, `platforms/apple/BasePassApp/BasePassApp.entitlements`, `platforms/android/app/build.gradle.kts`, and `web/well-known/*.template*` are required by Contract §1 (no store signing in Wave 5).
   - `BasePassAutofillService.onSaveRequest` (`BasePassAutofillService.kt:133-135`) and `CredentialProviderActivity` `ACTION_CREATE_PASSWORD` fail closed with clear messages per Contract §12 Q2 (frozen `FfiVaultHandle` has no `put_item` write seam in Wave 5).
6. **Zero `todo!()` / `unimplemented!()` across all Wave 5 lanes:** Verified via workspace-wide regex scan across `crates/basepass-win-plugin/`, `platforms/`, `web/`, `e2e/web/`, and all four new Rust E2E test suites (`e2e_desktop_rune.rs`, `e2e_desktop_cli.rs`, `e2e_desktop_vault.rs`, `e2e_mobile_ffi.rs`). Zero forbidden stubs found.

---

## 4. Post-Quantum Compliance Audit

### Classical Primitives That Could Be PQ
- **None in shipped production code.** Every newly introduced BasePass transport, vault wrap, envelope, and viewer release signing path in Wave 5 uses post-quantum or PQ-hybrid cryptography (`X-Wing` = `X25519 + ML-KEM-768`, `ML-DSA-65 + Ed25519` composite signatures, `XChaCha20-Poly1305`, `BLAKE3`, `Argon2id`, passkey `ML-DSA-65 (-49)` / `ML-DSA-44 (-48)` preferred first).
- *Test-only note:* `e2e/web/fixtures/portal_server.ts:625-818` uses `node:crypto` `aes-256-gcm` / `scryptSync` / `hkdfSync` solely as an opaque loopback wire-fixture envelope for Playwright/Node HTTP tests (never shipped).

### Confirmed Unavoidable Classical Primitives (External Protocol / OS Boundaries)
1. **WebAuthn / FIDO2 Legacy RP Fallback:** `ES256 (-7)` and `EdDSA (-8)` only when a Relying Party's `pubKeyCredParams` omits PQ COSE algorithms (`-49`, `-48`).
2. **Windows 11 `webauthn.dll` Operation Signatures:** Microsoft's `WebAuthNPluginAddAuthenticator` returns a CNG ECDSA P-256 `pbOpSigningPubKey` (`win-plugin`).
3. **OS Platform Keystores & Code Signing:** Apple Secure Enclave / Keychain / AASA, Android Keystore / StrongBox / APK SHA-256 signing fingerprints (`android:apk-key-hash:`), and OS TLS 1.3 stacks.
4. **External Protocol Interop:**
   - HIBP k-anonymity API: SHA-1 5-hex prefix (opt-in only, padded via `Add-Padding: true`).
   - RFC 6238 TOTP: HMAC-SHA1 / HMAC-SHA256 / HMAC-SHA512.
   - SSH / Git `SSHSIG`: Ed25519 and RSA-SHA2-512 / RSA-SHA2-256 (RFC 8332; legacy SHA-1 `ssh-rsa` strictly rejected).
   - Vault Portability Interop: Bitwarden PBKDF2-SHA256 + AES-256-CBC + HMAC-SHA256; KeePass KDBX4 ChaCha20 / AES-256-CBC / Argon2d/id.
   - Standard content digests / Web SRI / CTAP2 `clientDataHash`: SHA-256 and SHA-384.

---

## 5. Ordered Integrator Checklist (Conflict-Free, Mechanical)

Apply in this exact order. All dependency versions and features listed below have been verified directly against `Cargo.lock` and `/Users/sky/.cargo/registry/src/`. Every Private Base git dependency remains pinned uniformly to `f51b6f8f13e7f5fa72d1fa11e084b7a44e3af51c` (with `mcp` OFF by default).

### Step 1 — Root `Cargo.toml` & `.gitignore` (Glue + Dependencies)
1. **`Cargo.toml` (root):** Add `"crates/basepass-win-plugin"` to `[workspace].members`. Keep `crates/basepass-cli/Cargo.toml` untouched (do **not** add `basepass-ssh`).
   - Verified `crates/basepass-win-plugin/Cargo.toml` deps all exist on disk: `async-trait = "0.1.92"`, `ciborium = "0.2.2"`, `tempfile = "3.27.0"`, `windows-core = "0.62.2"`, `windows = "0.62.2"` with all 8 features (`Win32_Foundation`, `Win32_Security_Credentials`, `Win32_System_Com`, `Win32_System_LibraryLoader`, `Win32_System_Ole`, `Win32_System_Threading`, `Win32_UI_WindowsAndMessaging`, `Security_Credentials_UI`), and `basepass-platform = { workspace = true, features = ["ipc"] }`.
2. **`.gitignore` (root):** Append ONE merged block covering all Wave 5 generated/local artifacts:
   ```gitignore
   # Apple (XcodeGen, UniFFI XCFramework, local signing)
   platforms/apple/BasePass.xcodeproj/
   platforms/apple/Generated/
   platforms/apple/Config/Signing.local.xcconfig

   # Android (Gradle, UniFFI JNI libs, local SDK paths)
   platforms/android/.gradle/
   platforms/android/build/
   platforms/android/app/build/
   platforms/android/local.properties

   # Web portals & Playwright E2E reports
   web/dist/
   e2e/web/playwright-report/
   e2e/web/test-results/
   ```
3. **Node `package.json` devDependencies (already committed in lane files, verify lock/install when running web builds/Playwright):**
   - `web/package.json`: `esbuild: "^0.25.2"`, `typescript: "^5.8.3"` (matches `extension/package.json`).
   - `e2e/web/package.json`: `@playwright/test: "^1.52.0"`, `typescript: "^5.8.3"`.

### Step 2 — Wire `basepass-store::viewer_branding` & Deduplicate `DEFAULT_PRIVATEBASE_APP_ID_BYTES`
1. **`crates/basepass-core/src/project.rs`** (new) + **`crates/basepass-core/src/lib.rs`**: Move `DEFAULT_PRIVATEBASE_APP_ID`, `DEFAULT_PRIVATEBASE_APP_ID_BYTES`, `DEFAULT_PRIVATEBASE_PUBLISHABLE_KEY`, `DEFAULT_PRIVATEBASE_REGION`, `DEFAULT_PRIVATEBASE_ENVIRONMENT`, `DEFAULT_PRIVATEBASE_AUTH_ISSUER`, `DEFAULT_PRIVATEBASE_JWKS_URL`, and `ENV_PRIVATEBASE_*` into `basepass-core::project` and re-export them from `basepass-core`.
2. **`crates/basepass-store/src/vault.rs:54-96`**: Replace the duplicate definitions with `pub use basepass_core::project::{ ... };`.
3. **`crates/basepass-wasm/tests/branded_viewer_theme.rs:23-25`**: Delete the hardcoded `DEFAULT_PRIVATEBASE_APP_ID_BYTES` array and import `use basepass_core::DEFAULT_PRIVATEBASE_APP_ID_BYTES;`.
4. **`crates/basepass-store/src/lib.rs`**: Add `pub mod viewer_branding;` (alphabetical, after `pub mod vault;`) and add:
   ```rust
   pub use viewer_branding::{
       BrandedViewerConfig, ENV_PRIVATEBASE_VIEWER_HOST, ENV_PRIVATEBASE_VIEWER_KEY_ID,
   };
   ```

### Step 3 — Apply BLOCKER-1 (Cross-Platform Passkey `clientDataHash` Fix)
Execute Steps 1A through 1F from §1 BLOCKER-1 above:
1. `crates/basepass-core/src/passkey/{mod.rs, authenticator.rs}` (`CLIENT_DATA_HASH_LEN`, `PasskeyError::InvalidClientDataHash`, `validate_client_data_hash`).
2. `crates/basepass-ffi/src/{types.rs, passkey.rs, vault.rs, lib.rs}` (`FfiPasskeyCreateWithHashRequest`, `FfiPasskeyAssertionWithHashRequest`, `passkey_make_credential_with_client_data_hash`, `passkey_get_assertion_with_client_data_hash`).
3. `crates/basepass-ipc/src/messages.rs` (`client_data_hash_b64: Option<String>` + `#[serde(default)] challenge_b64`) and `crates/basepass-app/tests/ipc_hardening.rs:444, 481, 515, 547, 595, 684`.
4. `crates/basepass-app/src/desktop/ipc_server.rs` (`resolve_ipc_client_data` in `handle_passkey_create` and `handle_passkey_get`).
5. `crates/basepass-win-plugin/src/ctap.rs:183, 310, 430, 462` and `crates/basepass-win-plugin/tests/win_plugin_protocol.rs:294, 370, 734`.
6. `platforms/apple/BasePassShared/{BasePassModels,VaultCoordinator,CredentialIdentitySync}.swift` and `platforms/apple/Tests/BasePassUnitTests/BasePassSharedTests.swift`.
7. `platforms/android/app/src/main/kotlin/app/basepass/android/{vault/{BasePassVaultGateway,FfiVaultGateway},credman/CredentialProviderActivity}.kt` and `platforms/android/app/src/test/kotlin/app/basepass/android/AutofillAndPolicyUnitTest.kt`.

### Step 4 — Apply BLOCKER-2 (`SEC-01`) & `SEC-02` (`ipc_server.rs`)
1. `crates/basepass-app/src/desktop/ipc_server.rs:814-843` (`ItemGet`) and `:858-903` (`TotpCode`): metadata-only non-deleted check -> `request_owner_approval` -> re-check `require_unlocked_vault` -> re-fetch + re-check `!item.metadata.is_deleted()` -> decrypt & return.
2. `crates/basepass-app/src/desktop/ipc_server.rs:695-703` (`Lock`): call `approvals.cancel_all();` right after `vault.lock()` succeeds.
3. Add regression tests in `crates/basepass-app/tests/ipc_hardening.rs` for: (a) trashed item rejection on `ItemGet`/`TotpCode`, (b) lock-during-approval cancellation & fail-closed `VaultLocked`/`UserDenied`.

### Step 5 — Apply BLOCKER-3 (`SEC-05` — `basepass-mcp`)
1. `crates/basepass-mcp/src/approval.rs:210, 283-293, 302, 452-466`: replace `Option<StashedIpcSecret>` with `HashMap<(ItemId, String), VecDeque<DisclosedSecret>>`; remove `self.clear_stash()` at `L302`.
2. `crates/basepass-mcp/src/handler.rs:87-95, 630-706`: add `secret_disclosure_lock: tokio::sync::Mutex<()>` on `BasePassMcpState` and hold it across `request_approval` + `resolve_field` in `handle_request_secret`.

### Step 6 — Apply BLOCKER-4 (Remove BasePass Host Assumptions & Fix `E7824` Send/Request Defaults)
1. `web/README.md:10, 20, 27-37`, `web/package.json:7`, `web/scripts/build.mjs:281`: remove self-hosted/static-CDN deployment instructions; state Private Base Branded Link Viewer serves all production Send/Request pages; classify `web/{send,request}/` as local offline WASM verification harnesses.
2. `web/send/portal.ts:294-308`: remove custom `x-basepass-rows-chunk` header dependency.
3. `web/branded-viewer/scripts/publish-viewer.sh:71`: add `--logo "${LOGO_LIGHT}" --logo-dark "${LOGO_DARK}" --favicon "${FAVICON}"` to `pb viewer preview`.
4. `crates/basepass-store/src/sends/mod.rs:63, 223-226, 319` and `crates/basepass-store/src/requests/{mod.rs:49, 273, codec.rs:258-261}`: pass `link_base: req.link_base.as_deref().map(validate_link_base_url).transpose()?` (`None` by default so Private Base's `effective_link_base` uses `BrandedViewerConfig` / `hosted_viewer_host` / `https://privatebase.io/s/` without `E7824`), and update `DEFAULT_SEND_LINK_BASE` / `DEFAULT_REQUEST_LINK_BASE` + existing unit tests asserting `send.basepass.app` / `request.basepass.app`.

### Step 7 — Apply Remaining Security Audit Hardening (`SEC-03`, `SEC-04`, `SEC-06`, `SEC-07`, `SEC-08`)
1. **`SEC-03` (`crates/basepass-platform/src/ipc/credentials.rs:309-320, 348-358, 364-378, 410-416, 513-534`):**
   - Reject symlinks (`fs::symlink_metadata`), verify Unix owner uid == `libc::geteuid()` and mode `& 0o077 == 0` before reading pairing/identity files.
   - Replace `USERNAME`/`USERDOMAIN` ACL lookup with `crate::ipc::security::current_process_user_sid_string()` (already in `security.rs:90`).
   - Use `0o600` creation mode via `OpenOptionsExt::mode(0o600)` + `create_new(true)` for atomic temp files on Unix.
2. **`SEC-04` (`harden_process()` on all CLI/bridge binaries):** Call `let _ = basepass_platform::harden_process();` at startup in:
   - `crates/basepass-cli/src/main.rs:9`
   - `crates/basepass-cli/src/bin/basepass.rs:6`
   - `crates/basepass-mcp/src/main.rs:50`
   - `crates/basepass-native-host/src/main.rs:42`
   - `crates/basepass-win-plugin/src/main.rs:21`
3. **`SEC-06` (`crates/basepass-watchtower/src/hibp/mod.rs:247-250`):** Replace unbounded `response.text().await` with a 2 MiB (`2 * 1024 * 1024`) bounded `response.chunk().await` reader.
4. **`SEC-07` (`crates/basepass-ffi/src/vault.rs:348, 420`):** Reject `item.metadata.is_deleted()` with `FfiError::NotFound` in both `reveal_credential` (`L348`) and `generate_totp` (`L420`).
5. **`SEC-08` (`crates/basepass-store/src/travel/purge.rs:284, 738`):** Cap `load_state_file` (`L284`) to 1 MiB (plus Unix `symlink_metadata` + uid/mode check) and use `fs::symlink_metadata` in `count_files_recursive` (`L738`) so symlinks are never traversed.

### Step 8 — Verification Gate (Run Serially, `CARGO_BUILD_JOBS=4`, `CARGO_TARGET_DIR=/Users/sky/Develop/skymoore/basepass/target`)
1. `cargo fmt --all -- --check`
2. `cargo check --workspace --all-targets` and `cargo check -p basepass-win-plugin --target x86_64-pc-windows-msvc`
3. `cargo clippy --workspace --all-targets -- -D warnings`
4. `cargo test -p basepass-core -p basepass-ffi -p basepass-ipc -p basepass-mcp -p basepass-platform -p basepass-store -p basepass-watchtower -p basepass-win-plugin -p basepass-wasm -p basepass-cli`
5. `cargo test -p basepass-app --test e2e_desktop_rune --test ipc_hardening`
6. `cargo check -p basepass-wasm --target wasm32-unknown-unknown`
7. `cargo audit`
8. `node extension/scripts/build.mjs && node web/scripts/build.mjs` (once `esbuild` is installed) and `node --experimental-strip-types --test extension/tests/*.test.ts web/tests/*.test.ts e2e/web/tests/*.test.ts` + `bun test`
9. Apple: `platforms/apple/Scripts/build-xcframework.sh` (or `xcodegen generate` in `platforms/apple` + `xcodebuild test` on iOS Simulator destination)
10. Android (optional if `ANDROID_HOME` / `ANDROID_NDK_HOME` exported): `cargo-ndk` check for `aarch64-linux-android` + JVM unit tests via system `gradle`

---

## 6. Unverifiable on Host Mac `333` (Factual Capability Inventory)

Verified directly on disk (without executing compilers/builders):

| Check | Status on Mac `333` | Exact Reason |
| :--- | :--- | :--- |
| Rust workspace check/clippy/test (macOS, `wasm32`, `basepass-win-plugin` cross-`check` via `x86_64-pc-windows-msvc` std) | **VERIFIABLE** | `rustc`, `cargo`, `wasm32-unknown-unknown`, `x86_64-pc-windows-msvc`, `aarch64-apple-*`, `*-linux-android` rustup targets all installed |
| `cargo audit` | **VERIFIABLE** | `/Users/sky/.local/share/mise/shims/cargo-audit` installed |
| `cargo deny` | **UNVERIFIABLE** | `cargo-deny` is **not installed** on PATH (defer to CI) |
| Apple `xcodegen` + `xcodebuild` (iOS Simulator + macOS build/unit tests) | **VERIFIABLE** | `/opt/homebrew/bin/xcodegen`, `/usr/bin/xcodebuild`, Xcode 26.0 SDKs installed (note `BasePassUnitTests` `TEST_HOST` targets iOS Simulator unless split for macOS) |
| Physical iOS Face ID / Safari `ASPasskeyCredentialRequest` AutoFill | **UNVERIFIABLE** | Requires signed physical iOS device + Apple Developer Team ID (`Signing.local.xcconfig`) |
| Android `cargo-ndk` Rust compile + JVM unit tests | **PARTIALLY VERIFIABLE** | Contrary to initial assumption, `/Users/sky/Library/Android/sdk/ndk/26.1.10909125` & `27.0.12077973`, `/Users/sky/.cargo/bin/cargo-ndk`, `/opt/homebrew/bin/gradle`, `/usr/bin/java`, and SDK platforms `android-31`..`android-37.0` **are** present on disk; however `platforms/android/gradlew` is absent and `ANDROID_HOME`/`ANDROID_NDK_HOME` must be exported manually |
| Android instrumented E2E (`BasePassInstrumentedE2ETest`, CredMan API 34+, StrongBox) | **UNVERIFIABLE** | No Android emulator or attached physical device |
| Windows `basepass-win-plugin` binary link, `webauthn.dll` dynamic calls, COM `IPluginAuthenticator`, MSIX identity | **UNVERIFIABLE** | No Windows 11 24H2 runner, no MSVC `link.exe`, no `webauthn.dll` (only `cargo check --target x86_64-pc-windows-msvc` typechecks on Mac `333`) |
| Linux runtime IPC (`SO_PEERCRED`), `libsecret`, Wayland clipboard | **UNVERIFIABLE** | macOS host (defer to Linux CI runner) |
| Node / Bun Layer 1 tests (`extension/`, `web/`, `e2e/web/tests/`) | **VERIFIABLE** (with `node_modules` install for `build.mjs` / `tsc`) | `node` and `bun` are installed; `web/node_modules`, `extension/node_modules`, and `e2e/web/node_modules` are currently absent |
| Playwright Layer 2 specs (`e2e/web/playwright/*.spec.ts`) | **UNVERIFIABLE until `npm ci` + browser install** | Global `playwright` binary exists, but `e2e/web/node_modules` is absent (`@playwright/test` import requires install + Chromium/WebKit browser binaries) |
| Live `pb viewer publish` / `pb viewer verify` | **UNVERIFIABLE** | Requires operator `PRIVATEBASE_API_KEY`, registered ML-DSA-65 + Ed25519 viewer signing key, and live Private Base control plane |

---

## 7. Upstream Private Base Asks (`BaseDatum/privatebase` beyond `f51b6f8f`)

None of the following block Wave 5 integration (all Wave 5 contracts work against `privatebase@f51b6f8f`), but they should be tracked with the Private Base team for Wave 6 / GA:

1. **`FfiVaultHandle` mobile write seam (`put_item` / `create_login`):** Required so Android `BasePassAutofillService.onSaveRequest`, Android CredMan `ACTION_CREATE_PASSWORD`, and iOS `CredentialProviderViewController` can save newly created passwords directly from AutoFill extensions (Contract §12 Q2).
2. **`ViewerReleaseKind::Bundle` (Private Base v1.1):** Currently refused with `E7825` at `f51b6f8f`; BasePass ships data-only `ViewerReleaseKind::Theme` today. If BasePass ever wants custom BasePass-specific item rendering (e.g., structured credential cards with per-field conceal/copy) inside Private Base's hosted `/s/b/*` viewer, that requires either `ViewerReleaseKind::Bundle` or built-in structured credential rendering in Private Base's stock `link-viewer`.
3. **Custom-domain `hosted_viewer_host` provisioning + `.well-known` pass-through:** Confirm that when BasePass attaches a Private Base Custom Domain (e.g. `share.basepass.app`) for `hosted_viewer_host`, Private Base's custom-domain edge can serve `/.well-known/apple-app-site-association` and `/.well-known/assetlinks.json` (from `web/well-known/` templates) so iOS Universal Links and Android App Links open `/s/b/*` natively in the BasePass app without BasePass running any server.
4. **Windows `basepass-win-plugin` CNG signature helper (optional):** `webauthn.dll` returns `pbOpSigningPubKey` in CNG `BCRYPT_ECCKEY_BLOB` format; a small audited helper or `p256` verification wrapper can live cleanly in `basepass-win-plugin` on Windows once tested on Windows 11 24H2 CI.
