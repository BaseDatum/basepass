<!-- SPDX-FileCopyrightText: 2026 BaseDatum -->
<!-- SPDX-License-Identifier: Apache-2.0 OR MIT -->

# Wave 3 Lane Report: `W3-MCP` (BP-49 Built-in BasePass MCP Server)

- **Lane:** `W3-MCP`
- **Board Task:** BP-49 (`basepass-mcp` built-in MCP server on `rmcp =3.17.0` and `agent-seat`)
- **Frozen Seam:** `W3-S6` (`docs/contracts/wave-3.md` Section 6)
- **Base Commit:** `fa258d7` on `main`
- **Upstream Private Base Reference:** `e8e67b90f396f382fd5f47a9fd28c0dd81dca2e0` (read-only)
- **Compile / Test Execution:** None (no-compile writer lane; integrator compiles and runs all tests)

---

## 1. Summary & Owned Files Written

Implemented the built-in local-only BasePass MCP server (`basepass-mcp`) on `rmcp =3.17.0` and Private Base `agent-seat`, strictly `#![forbid(unsafe_code)]`, 100% Rune-free, with zero server component and strictly fail-closed secret disclosure (no `--auto-approve` flag, per Owner Ruling #5).

### Files Created / Modified (all strictly within `W3-MCP` ownership)
- **Modified:** [crates/basepass-mcp/Cargo.toml](file:///Users/sky/Develop/skymoore/basepass/crates/basepass-mcp/Cargo.toml) — added `[lib] name = "basepass_mcp"` alongside `[[bin]] name = "basepass-mcp"` and Section 7/8 dependencies.
- **Created:** [crates/basepass-mcp/src/lib.rs](file:///Users/sky/Develop/skymoore/basepass/crates/basepass-mcp/src/lib.rs) — crate root (`#![forbid(unsafe_code)]`), module declarations, and frozen seam re-exports.
- **Created:** [crates/basepass-mcp/src/error.rs](file:///Users/sky/Develop/skymoore/basepass/crates/basepass-mcp/src/error.rs) — secret-free `McpError`.
- **Created:** [crates/basepass-mcp/src/approval.rs](file:///Users/sky/Develop/skymoore/basepass/crates/basepass-mcp/src/approval.rs) — frozen `RequestedSecretField`, `SecretDisclosureRequest`, `DisclosureDecision`, `SecretDisclosureApprover`, `McpAuditEvent`, plus `DenyAllApprover` (default fail-closed), `CallbackApprover`, `IpcOwnerApprover` (over X-Wing `basepass-ipc` + `basepass-platform::ipc`), and `load_ipc_credentials`.
- **Created:** [crates/basepass-mcp/src/secrets.rs](file:///Users/sky/Develop/skymoore/basepass/crates/basepass-mcp/src/secrets.rs) — `DisclosedSecret` (redacted `Debug`, zeroizing `SecretString`), `SecretFieldResolver`, `DenyAllSecretResolver`, `VaultSecretResolver`, `extract_field_from_vault_item`, and `extract_field_from_ipc_payload`.
- **Created:** [crates/basepass-mcp/src/audit.rs](file:///Users/sky/Develop/skymoore/basepass/crates/basepass-mcp/src/audit.rs) — bounded secret-free `McpAuditLog`, `McpAuditSnapshot`, and local vault `ActivityAction::AgentSeatRead` / `ActivityAction::AgentSeatProposal` recorder.
- **Created:** [crates/basepass-mcp/src/tools.rs](file:///Users/sky/Develop/skymoore/basepass/crates/basepass-mcp/src/tools.rs) — frozen constants (`BASEPASS_MCP_SERVER_NAME`, 5 `TOOL_BASEPASS_*` names), `rmcp::schemars::JsonSchema` input/output schemas, `RequestSecretResponse` (redacted `Debug` + `SecretString`), `ALLOWED_PROPOSAL_COLUMNS` allowlist, and capability-filtered tool descriptors.
- **Created:** [crates/basepass-mcp/src/handler.rs](file:///Users/sky/Develop/skymoore/basepass/crates/basepass-mcp/src/handler.rs) — `BasePassMcpHandler` (`rmcp::ServerHandler` + `BasePassMcpHandlerBuilder`) layering the 5 BasePass tools alongside `agent_seat::mcp::SeatToolRouter`, enforcing fail-closed grant/scope/approval checks, cloud-model transparency, signed read receipts, and audit logging.
- **Created:** [crates/basepass-mcp/src/server.rs](file:///Users/sky/Develop/skymoore/basepass/crates/basepass-mcp/src/server.rs) — `BasePassMcpServer`, `build_http_router`, `serve_http` (unconditionally loopback-only with `Host`/`Origin` + `pbseat_...` BLAKE3 bearer auth middleware), `serve_io`, and `serve_stdio`.
- **Created:** [crates/basepass-mcp/src/cli.rs](file:///Users/sky/Develop/skymoore/basepass/crates/basepass-mcp/src/cli.rs) — `McpCli`, `TransportArg`, `resolve_http_bearer_token_with`, and lifecycle/transport runner supporting all 5 contract CLI modes (`--print-public-key`, `--claim`, `--accept-welcome`, `--transport stdio`, `--transport http --bind ... --token-env ...`).
- **Modified:** [crates/basepass-mcp/src/main.rs](file:///Users/sky/Develop/skymoore/basepass/crates/basepass-mcp/src/main.rs) — thin `#![forbid(unsafe_code)]` binary entrypoint delegating to `basepass_mcp::cli::run_from_args`.
- **Created:** [crates/basepass-mcp/tests/mcp_server.rs](file:///Users/sky/Develop/skymoore/basepass/crates/basepass-mcp/tests/mcp_server.rs) — end-to-end integration tests over real `BasePassVault`, `BasePassAgentManager`, `BasePassAgentRuntime`, `rmcp` stdio duplex, loopback Streamable HTTP, and X-Wing `IpcListener`/`IpcOwnerApprover`.

---

## 2. Public API Exposed & Frozen Seam Compliance

All Seam `W3-S6` constants, types, trait signatures, and security invariants match `docs/contracts/wave-3.md` verbatim:

- **Frozen constants (`src/tools.rs`, re-exported at `basepass_mcp` root):**
  - `BASEPASS_MCP_SERVER_NAME = "basepass-mcp"`
  - `TOOL_BASEPASS_SEAT_STATUS = "basepass_seat_status"`
  - `TOOL_BASEPASS_LIST_SCOPED_ITEMS = "basepass_list_scoped_items"`
  - `TOOL_BASEPASS_REQUEST_SECRET = "basepass_request_secret"`
  - `TOOL_BASEPASS_PROPOSE_ITEM_UPDATE = "basepass_propose_item_update"`
  - `TOOL_BASEPASS_AUDIT_SUMMARY = "basepass_audit_summary"`
- **Frozen owner-approval & audit seam (`src/approval.rs`, re-exported at `basepass_mcp` root):**
  - `pub enum RequestedSecretField { Username, Password, Totp, ApiSecret, SshPublicKey, CustomField { label: String } }` (`#[serde(tag = "kind", rename_all = "snake_case")]`)
  - `pub struct SecretDisclosureRequest { grant_id, seat_label, item_id: ItemId, item_title, field, reason, is_cloud_model, cloud_warning }`
  - `pub enum DisclosureDecision { Approved { ttl_secs: u64 }, Denied { reason: String } }`
  - `#[async_trait::async_trait] pub trait SecretDisclosureApprover: Send + Sync { async fn request_approval(&self, req: &SecretDisclosureRequest) -> Result<DisclosureDecision, McpError>; }`
  - `pub struct McpAuditEvent { occurred_at_ms, grant_id, seat_label, tool_name, item_id: Option<ItemId>, field_kind: Option<String>, outcome, reason }`
  - Concrete approvers: `DenyAllApprover` (default fail-closed), `CallbackApprover`, `IpcOwnerApprover`.
- **`rmcp =3.17.0` `ServerHandler` (`BasePassMcpHandler`):**
  - `get_info(&self) -> ServerConfig` (tools capability only, `serverInfo.name == "basepass-mcp"`, no resources/prompts/instructions)
  - `list_tools(...) -> Result<ListToolsResult, ErrorData>` (enforces `SeatToolRouter::check_grant_active`, filters BasePass + `agent_seat::mcp` tools by `snapshot.capabilities`)
  - `get_tool(&self, name: &str) -> Option<Tool>`
  - `call_tool(...) -> Result<CallToolResponse, ErrorData>`
- **Security invariants enforced:**
  - Fail-closed by default when unclaimed, expired (`E8505`), revoked (`E8504`), out-of-scope (`E8507`), targeting secret columns (`E8508`), missing capability (`E8506`), or missing/denied owner approval (`E8516`).
  - `basepass_request_secret` verifies `item_id` against the seat's read-only SQLite scope copy (`vault_items`) **before** ever prompting the owner approver or touching a secret resolver.
  - `basepass_propose_item_update` enforces an explicit non-secret metadata column allowlist (`title`, `subtitle`, `icon_hint`, `favorite`, `reprompt`, `folder_id`) and attaches `_base` CRDT cell clocks.
  - Cloud-model transparency (`is_cloud_model` + `CLOUD MODEL WARNING:` from `basepass_agent::disclosure`) is carried on every `SecretDisclosureRequest` and every BasePass tool response.
  - Loopback-only HTTP (`serve_http` unconditionally rejects non-loopback addresses and rejects `allow_non_loopback: true`).
  - Owner Ruling #5 honored: zero `--auto-approve*` CLI flags exist; unreachable desktop IPC always fails closed.

---

## 3. Dependency Asks (for Integrator)

`crates/basepass-mcp/Cargo.toml` references existing root `[workspace.dependencies]` via `.workspace = true` and pins the remaining Section 8 verified crates directly with exact versions:

| Crate | Version & Features in `crates/basepass-mcp/Cargo.toml` | Ask for Integrator (Root `Cargo.toml`) |
|---|---|---|
| `axum` | `0.8.9`, `default-features = false, features = ["http1", "tokio"]` | Optional: hoist into root `[workspace.dependencies]` (exact match with `privatebase@e8e67b90`) |
| `tokio-util` | `0.7.20`, `default-features = false` | Optional: hoist into root `[workspace.dependencies]` (exact match with `privatebase@e8e67b90`) |
| `async-trait` | `0.1.92` | Optional: hoist into root `[workspace.dependencies]` (exact match with `privatebase@e8e67b90`) |
| `hex` | `0.4.3` | Optional: hoist into root `[workspace.dependencies]` (already used in `basepass-agent` and `basepass-store`) |
| `tempfile` | `3.27.0` (`[dev-dependencies]`) | Already used across workspace dev-deps |

All workspace dependencies used (`agent-seat`, `base64`, `basepass-agent`, `basepass-core`, `basepass-crypto`, `basepass-ipc`, `basepass-platform`, `basepass-store`, `clap`, `privatebase`, `rmcp`, `serde`, `serde_json`, `thiserror`, `tokio`, `uuid`, `zeroize`) already exist in root `Cargo.toml`. No `rune` dependency is pulled anywhere.

---

## 4. Glue / Cross-File Requests (for Integrator)

- None required for `basepass-mcp` compilation or tests.
- Ensure root `Cargo.toml` re-pins all `BaseDatum/privatebase` entries to `e8e67b90f396f382fd5f47a9fd28c0dd81dca2e0` (or newer Counter-merge fix rev per Owner Ruling #1) before running `cargo check` / `cargo test -p basepass-mcp`.

---

## 5. Crate APIs Verified vs Assumed

### Verified directly from source
- **`privatebase@e8e67b90` `agent-seat`:**
  - `crates/agent-seat/src/lib.rs`, `seat.rs`, `seat/handle.rs`, `backend.rs`, `claim.rs`, `table_reads.rs`, `keystore.rs`
  - `crates/agent-seat/src/mcp/{mod.rs,server.rs,tools.rs,auth.rs,schema.rs,schema/tools.rs}`
  - `crates/agent-seat/tests/{mcp.rs,mcp_stdio_roundtrip.rs,mcp_support/mod.rs}`
  - Confirmed `SeatMcpHandler`, `SeatBackend`, `SeatToolRouter::{check_grant_active, visible_tools, get_visible_tool, dispatch}`, `SeatGrantSnapshot`, `SeatToolError`, `ToolReceiptRecord`, `SeatHttpConfig`, `SeatBearerToken`, `SeatTokenVerifier`, `HttpAuthPolicy`, `ensure_loopback_bind`, `validate_token_syntax`, `mcp_http_auth_middleware`, `AgentSeat::{create, check_active, mark_revoked, status, close}`, and `ActiveSeatGrant::{placement, model_disclosure}`.
- **`privatebase@e8e67b90` `device-keys`:**
  - `crates/device-keys/src/agent_types.rs` (`AgentPlacement`, `AgentModelDisclosure` derive `Copy, Clone`).
- **`rmcp = "=3.17.0"` (cargo registry cache):**
  - `src/lib.rs`, `src/handler/server.rs`, `src/model.rs`, `src/model/tool.rs`, `Cargo.toml`
  - Confirmed `ServerHandler` uses native `async fn` (no `#[async_trait]`), `get_info(&self) -> ServerConfig`, `call_tool(...) -> Result<CallToolResponse, ErrorData>`, `CallToolResult::structured`, `CallToolResult::structured_error`, `CallToolResponse::from`, `Tool::new(...).with_input_schema::<I>().with_output_schema::<O>().annotate(...)`, `rmcp::schemars::JsonSchema` with `#[schemars(crate = "rmcp::schemars")]`, `ServiceExt::serve_with_ct`, `rmcp::transport::stdio()`, and `StreamableHttpService` / `StreamableHttpServerConfig` / `LocalSessionManager`.
- **Internal BasePass crates (read directly from repo):**
  - `basepass-agent` (`src/{lib,runtime,manager,scope,disclosure,audit}.rs`, `tests/seat_lifecycle.rs`)
  - `basepass-core` (`src/{ids.rs,item/mod.rs,item/types.rs,item/common.rs,totp/mod.rs}`)
  - `basepass-crypto` (`src/{lib.rs,secret.rs,item.rs}`)
  - `basepass-ipc` (`src/{lib.rs,messages.rs,session.rs,crypto.rs,error.rs}`)
  - `basepass-platform` (`src/{lib.rs,ipc/mod.rs}`)
  - `basepass-store` (`src/{lib.rs,schema.rs,traits.rs,activity.rs,vault.rs,items.rs}`)
  - `basepass-native-host` (`src/bridge.rs` for `StoredPairingFile` JSON compatibility).

### Assumed / Minor Watch Items for Integrator
- `cargo fmt --all -- --check`: all files were formatted manually to standard `rustfmt` conventions; integrator may run `cargo fmt -p basepass-mcp` if any line wrap differs by a few columns.
- `tests/mcp_server.rs` uses `raw_http_post` + `tokio::io::duplex` modeled directly after `privatebase@e8e67b90/crates/agent-seat/tests/{mcp.rs,mcp_stdio_roundtrip.rs}` without adding any HTTP client dependency.

---

## 6. Tests Written

### Unit tests (inline `#[cfg(test)]`)
- `approval::tests::deny_all_approver_always_fails_closed` — default approver denies with zero secrets.
- `approval::tests::unpaired_ipc_approver_always_fails_closed` — unpaired IPC approver fails closed.
- `approval::tests::requested_secret_field_serde_uses_tagged_snake_case` — verifies frozen `#[serde(tag = "kind", rename_all = "snake_case")]` wire format.
- `audit::tests::audit_log_tracks_counts_newest_first_and_evicts_oldest` — ring-buffer ordering and counters.
- `secrets::tests::disclosed_secret_debug_redacts_value` — `DisclosedSecret` `Debug` never leaks plaintext.
- `secrets::tests::extracts_login_password_username_totp_and_custom_fields` — field extraction + RFC 6238 TOTP vector verification.
- `secrets::tests::extracts_api_secret_and_ssh_public_key_never_private_key` — API secret and SSH public-key-only extraction.
- `tools::tests::allowed_proposal_columns_never_overlap_secret_columns` — cross-checks `ALLOWED_PROPOSAL_COLUMNS` against `basepass_store::schema::SECRET_COLUMNS`.
- `tools::tests::visible_basepass_tools_respect_capabilities` — verifies `0`, `CAP_READ`, and `CAP_READ | CAP_PROPOSE` tool filtering.
- `tools::tests::request_secret_response_debug_redacts_secret_value` — redacted `Debug` invariant.
- `cli::tests::clap_parses_all_five_contract_cli_modes` — validates all 5 required CLI invocations.
- `cli::tests::clap_rejects_any_auto_approve_flag` — verifies `--auto-approve`, `--auto-approve-scoped-readonly`, `--allow-non-loopback`, and `--token` do not exist.
- `cli::tests::bearer_token_env_resolver_enforces_presence_and_syntax` — enforces env-only `pbseat_...` token syntax.
- `cli::tests::run_cli_refuses_non_loopback_http_bind` — rejects `0.0.0.0:7460` with `NonLoopbackBindRefused`.

### Integration tests (`crates/basepass-mcp/tests/mcp_server.rs`)
- `stdio_duplex_full_lifecycle_list_fail_closed_approve_propose_audit_and_revoke` — full `rmcp` JSON-RPC round-trip over `tokio::io::duplex` with real `BasePassVault` + `BasePassAgentManager` + `BasePassAgentRuntime`: `initialize`, `tools/list`, `basepass_seat_status`, `basepass_list_scoped_items`, default fail-closed `DenyAllApprover`, `CallbackApprover` out-of-scope refusal (`E8507` without prompting owner), owner denial (`E8516`), approved disclosure (`Password`, `Totp`, `CustomField`, `ApiSecret`), secret-column proposal rejection (`E8508`), valid metadata proposal + owner merge, secret-free `activity_events` & `McpAuditEvent` verification, and post-revocation fail-closed (`E8504`).
- `read_only_seat_hides_and_rejects_proposal_tools` — verifies read-only seats hide and reject `basepass_propose_item_update` with `E8506`.
- `cloud_model_seat_attaches_warning_to_approval_and_all_responses` — verifies `is_cloud_model: true` and `CLOUD MODEL WARNING:` across `SecretDisclosureRequest` and all BasePass tool outputs.
- `expired_and_unclaimed_seats_fail_closed_with_zero_secrets` — verifies unclaimed (`E8504`) and expired (`E8505`) grants fail closed.
- `http_server_enforces_loopback_host_origin_and_bearer_token` — verifies non-loopback bind refusal (even with `allow_non_loopback: true`), `Host` 403, `Origin` 403, Cookie/unauthenticated 401 with `WWW-Authenticate: Bearer`, and valid loopback `pbseat_...` Bearer 200 advertising `"basepass-mcp"`.
- `ipc_owner_approver_enforces_fail_closed_and_xwing_desktop_approval` — verifies fail-closed on unreachable socket, real X-Wing pairing + XChaCha20-Poly1305 authenticated IPC session, desktop `UserDenied` handling, and single-use zeroizing secret stash on desktop approval.

---

## 7. Post-Quantum

### Post-Quantum & Quantum-Safe Primitives Used
- **Agent seat identity & scope handshakes (`agent-seat` / `basepass-agent`):**
  - Key wrapping / welcome exchange: **X-Wing (`X25519 + ML-KEM-768`)** (`WrappingPublicKey` / `WrappingSecretKey` via Private Base `agent-seat` / `sealed-envelope`).
  - Seat claim, proposal, and read-receipt chain signatures: **ML-DSA-65 + Ed25519** RFC 10073 strict AND-gate composite signatures (`HybridSigningKey` / `HybridVerifyingKey`).
- **Desktop owner-approval IPC (`IpcOwnerApprover` via `basepass-ipc` + `basepass-platform::ipc`):**
  - Pairing and per-connection forward-secret key agreement: **X-Wing (`X25519 + ML-KEM-768`, `KEM_ALG_XWING_V1 = 0x01`)**.
  - Authenticated encrypted RPC transport: **XChaCha20-Poly1305** (256-bit directional keys, strict monotonic 64-bit counter nonces, `AEAD_ALG_XCHACHA20_POLY1305_V1 = 0x01`).
- **HTTP bearer token authentication & audit/receipt hashing (`agent-seat::mcp`):**
  - `pbseat_...` bearer tokens carry 256 bits of OS CSPRNG entropy hashed at rest with **256-bit BLAKE3** (domain-separated per `grant_id`) and verified in constant time (`subtle::ConstantTimeEq`).
  - Read-receipt table/path and query digests use **256-bit BLAKE3**.
- **Vault item decryption (`VaultSecretResolver` via `basepass-store` / `basepass-crypto`):**
  - Per-item AEAD: **256-bit XChaCha20-Poly1305** with 192-bit random nonces and domain-bound AAD.

### Still Classical

| Primitive / Format Touched | Location | External Standard / Hardware Reason |
|---|---|---|
| RFC 6238 / RFC 4226 / Steam Guard TOTP (`HMAC-SHA1` default, optional `HMAC-SHA256`/`HMAC-SHA512`) | `secrets.rs` (`extract_field_from_vault_item` -> `basepass_core::totp::TotpSecret::code_at`) when agent requests `RequestedSecretField::Totp` | External websites and authenticator standards mandate RFC 6238 / Steam Guard OTP algorithms. |
| OpenSSH public key line strings (`ssh-ed25519`, `ssh-rsa`, `ecdsa-sha2-*`, etc.) | `secrets.rs` (`RequestedSecretField::SshPublicKey` returns non-secret public key string only; private keys are never disclosed) | External SSH servers and Git hosts use standard OpenSSH public key encodings. |
| Hybrid classical half inside X-Wing (`X25519`) and RFC 10073 composite signatures (`Ed25519`) | `agent-seat` and `basepass-ipc` | Combined with `ML-KEM-768` / `ML-DSA-65` as defense-in-depth hybrid constructions; never used standalone. |

---

## 8. Open Questions / Risks (including Contract Gaps)

1. **Contract gap — Upstream `agent-seat@e8e67b90` lacks cross-process seat persistence (`AgentSeat::open`):**
   - Verified directly in `privatebase@e8e67b90/crates/agent-seat/src/seat/handle.rs`: `AgentSeat::create(options)` always generates a fresh in-memory PQ `SeatIdentity` (`signing` + `wrapping`) and initializes `pending_claim: None`, `grant: None`, `scopes: BTreeMap::new()`. While `SeatKeystoreMode::File` persists encrypted SQLite key slots under `--seat-dir`, upstream `agent-seat` does not yet expose `AgentSeat::open(options)` to reload a persisted seat identity, pending claim, or active grant across separate OS process invocations.
   - **Impact & Mitigation:** `basepass-mcp`'s CLI implements all five required modes (`--print-public-key`, `--claim`, `--accept-welcome`, `--transport stdio`, `--transport http`) and allows chaining them cleanly in a single session (and works seamlessly in-process with `BasePassAgentRuntime`), while remaining strictly fail-closed if `--transport` is invoked in a fresh process with no active grant loaded. Once upstream `privatebase` adds `AgentSeat::open(options)` for persisted seat state, `cli::run_cli` only needs a one-line switch from `BasePassAgentRuntime::create` to `open_or_create`.
2. **Contract gap — Dedicated `IpcRequest::ApproveAgentDisclosure` wire op in `basepass-ipc`:**
   - `basepass-ipc` currently defines `IpcRequest::ItemGet { vault_id, item_id, include_secrets: true }` ("may trigger a desktop approval prompt") and `IpcRequest::TotpCode { vault_id, item_id }`, rather than a dedicated `IpcRequest::ApproveAgentDisclosure(SecretDisclosureRequest)` variant carrying `grant_id`, `seat_label`, `reason`, `is_cloud_model`, and `cloud_warning`.
   - Because `W3-MCP` does not own `basepass-ipc`, `IpcOwnerApprover` codes strictly to the existing `basepass-ipc` v1 wire protocol (`Status` + `ItemGet(include_secrets: true)` / `TotpCode`), stashing the approved single field in a one-shot zeroizing slot so the desktop user is prompted at most once and all unrequested fields are immediately zeroized. In Wave 4, adding a dedicated `IpcRequest::ApproveAgentDisclosure` op to `basepass-ipc` + `basepass-app`'s `ipc_server.rs` will allow `basepass-app`'s approval modal to render the agent seat's `seat_label`, `reason`, and `CLOUD MODEL WARNING:` directly alongside the item title.
