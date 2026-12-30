<!-- SPDX-FileCopyrightText: 2026 BaseDatum -->
<!-- SPDX-License-Identifier: Apache-2.0 OR MIT -->

# Lane Report: W2-SEATS

**Board task(s):** BP-48 (designed so Wave 3 BP-49 `basepass-mcp` sits directly on top)
**Contract:** `docs/contracts/wave-2.md` (Seam W2-S9)

## 1. Files Written
- `crates/basepass-agent/Cargo.toml` — Crate manifest depending on `basepass-core`, `basepass-crypto`, `basepass-store`, `agent-seat`, `privatebase`, `device-keys`, `rmcp`, `serde`, `serde_json`, `thiserror`, `hex` (plus `tempfile`, `tokio` dev-dependencies).
- `crates/basepass-agent/src/lib.rs` — `#![forbid(unsafe_code)]` crate root exposing frozen modules (`audit`, `disclosure`, `manager`, `runtime`, `scope`), `AgentError`, `CLOUD_MODEL_DISCLOSURE_PREFIX`, `cloud_model_warning`, and all frozen re-exports from `agent-seat`, `device-keys::agent_types`, and `rmcp`.
- `crates/basepass-agent/src/disclosure.rs` — Plain-language `CLOUD MODEL WARNING:` disclosure builder (`cloud_model_warning`), `is_cloud_model`, and deterministic BLAKE3 provider/operator label hash helpers (`provider_label_hash`, `remote_model_disclosure`, `hosted_placement`).
- `crates/basepass-agent/src/scope.rs` — `BasePassSeatScope` item-level scope builder and strict validator forbidding `ShareTarget::AllTables`, `vault_meta`, `send_payloads`, `sends`, `data_requests`, `data_request_submissions`, `item_passkeys`, `activity_events`, and internal tables (`privatebase_*`, `_privatebase_*`, `_basepass_*`, `sqlite_*`).
- `crates/basepass-agent/src/audit.rs` — Unified metadata-only `AgentAuditEntry` model, Private Base audit journal mapping (`from_privatebase_entry`), BasePass `activity_events` mapping (`from_activity_row`), and newest-first deterministic merging (`merge_and_sort_audit_entries`).
- `crates/basepass-agent/src/manager.rs` — Vault-owner administration handle `BasePassAgentManager<'a>` (`grant_seat`, `grant_seat_for_key`, `confirm_seat`, `list_seats`, `extend_seat`, `revoke_seat`, `list_proposals`, `list_proposal_summaries`, `inspect_proposal`, `merge_proposal`, `merge_proposal_with`, `reject_proposal`, `audit_trail`) plus `GrantSeatRequest`, `SeatGrantSummary`, and redacted-`Debug` `GrantedSeatInvite`.
- `crates/basepass-agent/src/runtime.rs` — Agent-side `BasePassAgentRuntime` wrapping `privatebase::agents::AgentSeat` (`create`, `public_key`, `claim`, `claim_with_safety_code`, `accept_welcome`, `deliver_to`, `refresh_from`, `sync_status_from`, `status`, `seat_runtime`, `as_seat_backend`, `mcp_handler`, `flush_receipts`, `serve_stdio`, `serve_http`, `close`) structured as the direct mounting seam for Wave 3 BP-49 (`basepass-mcp`).
- `crates/basepass-agent/tests/seat_lifecycle.rs` — End-to-end integration tests over `BasePassVault` + `BasePassAgentRuntime` + `agent_seat::mcp` covering grant/list/confirm/revoke, in-scope reads with secret-column withholding, out-of-scope table refusal (`E8507`), read-only proposal refusal (`E8506`), proposal merge/reject + status mirroring, cloud-model disclosure enforcement, unified metadata-only audit trail, locked-vault `E7200` refusal, and the BP-49 MCP handler seam.
- `crates/basepass-cli/src/agent.rs` — Clap CLI `AgentArgs` / `AgentCommand::{Grant, List, Revoke, Audit}` and `run_agent_command` enforcing `CLOUD MODEL WARNING:` display and `--acknowledge-cloud` confirmation, with CLI parsing, formatting, and end-to-end vault tests.

## 2. Public API Exposed
- `basepass_agent`:
  - Modules: `pub mod audit`, `pub mod disclosure`, `pub mod manager`, `pub mod runtime`, `pub mod scope`
  - Re-exports: `agent_seat::{self, AgentSeat, EffectiveSeatLimits, HttpAuthPolicy, SeatBackend, SeatBearerToken, SeatError, SeatHttpConfig, SeatKeystoreMode, SeatMcpHandler, SeatOptions, SeatProposalRecord, SeatRefreshReport, SeatScopeSummary, SeatServer, SeatServerError, SeatStatus, SeatTokenVerifier}`, `device_keys::agent_types::{AgentCapabilities, AgentModelDisclosure, AgentPlacement}`, `rmcp`
  - Top-level re-exports: `CLOUD_MODEL_DISCLOSURE_PREFIX`, `cloud_model_warning`, `BasePassSeatScope`, `GrantSeatRequest`, `SeatGrantSummary`, `GrantedSeatInvite`, `AgentAuditEntry`, `BasePassAgentManager`, `BasePassAgentRuntime`
  - Production project defaults (public values only, overridable via config or env): `DEFAULT_PRIVATEBASE_APP_ID_HEX` (`"16b298ce987a15b1100107555f7a8ca2"`), `DEFAULT_PRIVATEBASE_APP_ID` (`[u8; 16]`), `DEFAULT_PRIVATEBASE_PUBLISHABLE_KEY` (`"pb_pub_live_9d8f2bccd9bfd2dbf0d1155d3b82892e"`), `DEFAULT_PRIVATEBASE_REGION` (`"eu-central"`), `DEFAULT_PRIVATEBASE_AUTH_ISSUER` (`"https://api.privatebase.io/v1/auth/apps/16b298ce987a15b1100107555f7a8ca2"`), `ENV_PRIVATEBASE_APP_ID`, `ENV_PRIVATEBASE_PUBLISHABLE_KEY`, `ENV_PRIVATEBASE_AUTH_ISSUER`, and `BasePassProjectConfig { app_id_hex, publishable_key, region, auth_issuer }` (`Default`, `from_env`, `app_id_bytes`)
  - `pub enum AgentError { Seat(#[from] agent_seat::SeatError), Store(#[from] basepass_store::StoreError), InvalidScope(String), CloudDisclosureNotAcknowledged, PrivateBase { code: u32, message: String } }` with `AgentError::from_privatebase(privatebase::Error) -> Self` and `AgentError::error_code(&self) -> Option<u32>`
- `basepass_agent::disclosure`:
  - `pub const CLOUD_MODEL_DISCLOSURE_PREFIX: &str = "CLOUD MODEL WARNING:"`
  - `pub fn cloud_model_warning(placement: &AgentPlacement, disclosure: &AgentModelDisclosure, provider_display_name: Option<&str>) -> Option<String>`
  - `pub const fn is_cloud_model(placement: &AgentPlacement, disclosure: &AgentModelDisclosure) -> bool`
  - `pub fn provider_label_hash(display_name: &str) -> [u8; 32]`
  - `pub fn remote_model_disclosure(provider_name: &str) -> AgentModelDisclosure`
  - `pub fn hosted_placement(operator_name: &str) -> AgentPlacement`
- `basepass_agent::scope`:
  - `pub const VAULT_ITEMS_TABLE`, `ITEM_URIS_TABLE`, `ITEM_CUSTOM_FIELDS_TABLE`, `ITEM_ATTACHMENTS_TABLE`, `MAX_SCOPED_ITEMS (= 64)`, `FORBIDDEN_TABLES`
  - `pub struct BasePassSeatScope { pub item_ids: Vec<ItemId>, pub allow_proposals: bool, pub include_attachments: bool }` with `validate`, `deduped_item_id_strings`, `capabilities`, `describe`, `to_fk_included_agent_scope`, `to_root_only_agent_scope`, `to_child_table_agent_scope`, `to_per_table_agent_scopes`, `requested_child_tables`
  - `pub fn is_forbidden_table_name(table: &str) -> bool`
  - `pub fn validate_agent_scope(scope: &privatebase::agents::AgentScope) -> Result<(), AgentError>`
- `basepass_agent::audit`:
  - `pub struct AgentAuditEntry { pub occurred_at_ms: u64, pub grant_id: String, pub label: String, pub action: String, pub target_summary: String }`
  - `pub fn map_pb_audit_action(kind: &str) -> &'static str`
  - `pub fn from_privatebase_entry(entry: &privatebase::agents::AgentAuditEntry, label_lookup: &HashMap<[u8; 16], String>) -> AgentAuditEntry`
  - `pub fn from_activity_row(row: &privatebase::QueryRow, label_lookup: &HashMap<[u8; 16], String>) -> Option<AgentAuditEntry>`
  - `pub fn merge_and_sort_audit_entries(entries: Vec<AgentAuditEntry>, limit: usize) -> Vec<AgentAuditEntry>`
- `basepass_agent::manager`:
  - `pub struct GrantSeatRequest`, `pub struct SeatGrantSummary`, `pub struct GrantedSeatInvite` (redacted `Debug`)
  - `pub struct BasePassAgentManager<'a>`:
    - `pub fn new(vault: &'a BasePassVault) -> Self`
    - `pub fn with_project_config(self, config: BasePassProjectConfig) -> Self`
    - `pub async fn grant_seat(&self, req: GrantSeatRequest) -> Result<GrantedSeatInvite, AgentError>`
    - `pub async fn grant_seat_for_key(&self, req: GrantSeatRequest, seat_public_key: &str) -> Result<GrantedSeatInvite, AgentError>`
    - `pub async fn confirm_seat(&self, grant_id: &str) -> Result<(), AgentError>`
    - `pub fn list_seats(&self) -> Result<Vec<SeatGrantSummary>, AgentError>`
    - `pub async fn extend_seat(&self, grant_id: &str, new_expires_at_unix_secs: u64) -> Result<SeatGrantSummary, AgentError>`
    - `pub async fn revoke_seat(&self, grant_id: &str, wipe_advisory: bool) -> Result<(), AgentError>`
    - `pub fn list_proposals(&self) -> Result<Vec<SeatProposalRecord>, AgentError>`
    - `pub fn list_proposal_summaries(&self, filter: ProposalFilter) -> Result<Vec<ProposalSummary>, AgentError>`
    - `pub fn inspect_proposal(&self, proposal_id: &str) -> Result<ProposalDetail, AgentError>`
    - `pub async fn merge_proposal(&self, proposal_id: &str) -> Result<(), AgentError>`
    - `pub async fn merge_proposal_with(&self, proposal_id: &str, selection: OpSelection, on_stale: OnStale) -> Result<MergeReport, AgentError>`
    - `pub async fn reject_proposal(&self, proposal_id: &str, reason: Option<&str>) -> Result<(), AgentError>`
    - `pub fn audit_trail(&self, limit: usize) -> Result<Vec<AgentAuditEntry>, AgentError>`
- `basepass_agent::runtime`:
  - `pub struct BasePassAgentRuntime`:
    - `pub async fn create(options: SeatOptions) -> Result<Self, AgentError>`
    - `pub fn public_key(&self) -> Result<String, AgentError>`
    - `pub async fn claim(&self, invite_url: &str) -> Result<(), AgentError>`
    - `pub async fn claim_with_safety_code(&self, invite_url: &str) -> Result<SeatClaim, AgentError>`
    - `pub async fn accept_welcome(&self) -> Result<bool, AgentError>`
    - `pub fn deliver_to(&self, vault: &BasePassVault) -> Result<usize, AgentError>`
    - `pub fn refresh_from(&self, vault: &BasePassVault) -> Result<SeatRefreshReport, AgentError>`
    - `pub fn sync_status_from(&self, vault: &BasePassVault) -> Result<u32, AgentError>`
    - `pub fn status(&self) -> SeatStatus`
    - `pub fn seat_runtime(&self) -> &agent_seat::AgentSeat`
    - `pub fn as_seat_backend(&self) -> Arc<dyn SeatBackend>`
    - `pub fn mcp_handler(&self) -> SeatMcpHandler`
    - `pub fn flush_receipts(&self) -> Result<(), AgentError>`
    - `pub async fn serve_stdio(&self) -> Result<SeatServer, AgentError>`
    - `pub async fn serve_http(&self, bind: SocketAddr, token: &str) -> Result<SeatServer, AgentError>`
    - `pub async fn close(self)`
- `basepass_cli::agent` (`crates/basepass-cli/src/agent.rs`):
  - `pub struct AgentArgs { pub command: AgentCommand }`
  - `pub enum AgentCommand { Grant { vault, label, item_ids, ttl_secs, allow_propose, cloud_provider, acknowledge_cloud }, List { vault }, Revoke { vault, grant_id }, Audit { vault, limit } }`
  - `pub async fn run_agent_command(args: AgentArgs) -> Result<(), String>`

## 3. Dependencies (with Exact Versions)
In `crates/basepass-agent/Cargo.toml`:
- `agent-seat.workspace = true` (Private Base rev `3e12d06799c0dc15796041d88f084756082569e8`; seat runtime, MCP handler, P1 refresh/delivery)
- `privatebase.workspace = true` (Private Base rev `3e12d06799c0dc15796041d88f084756082569e8`; `PrivateBase::agents()`, `AgentsHandle`, `AgentSeat`, `error_code`, `QueryRowExt`)
- `device-keys.workspace = true` (Private Base rev `3e12d06799c0dc15796041d88f084756082569e8`; `agent_types::{AgentCapabilities, AgentLimits, AgentModelDisclosure, AgentPlacement, ...}`)
- `rmcp.workspace = true` (`=3.17.0`; MCP `ServerHandler` re-export and BP-49 seam verification)
- `basepass-core.workspace = true` (Wave 1 `ItemId`, test `VaultItem` construction)
- `basepass-crypto.workspace = true` (Wave 1 `keyed_domain_digest`, `REDACTED`, `secret_string`)
- `basepass-store.workspace = true` (Wave 2 Seam W2-S1 `BasePassVault`, `StoreError`, `VaultStore`)
- `serde.workspace = true` (`1.0.230`, `derive`; DTO serialization)
- `serde_json.workspace = true` (`1.0.157`; metadata-only `activity_events.detail_json` parsing and MCP tool test payloads)
- `thiserror.workspace = true` (`2.0.21`; `AgentError`)
- `hex = "0.4.3"` (32-char lowercase hex encoding/decoding for 16-byte grant/proposal IDs)
- Dev-dependencies: `tempfile = "3.27.0"`, `tokio.workspace = true` (`1.54.2`)

## 4. Crate APIs Read vs Assumed
- **Verified from source:**
  - Private Base (`git -C /Users/sky/Develop/BaseDatum/privatebase show 3e12d067:<path>`):
    - `crates/privatebase/src/lib.rs` (`PrivateBase::query`, `database_name`, `Error`, `ShareTarget`, `QuickstartKeystore`, `sync_engine` re-export)
    - `crates/privatebase/src/agents.rs` & `crates/privatebase/src/agents/seat.rs` (`AgentsHandle`, `AgentSeat`, `AgentScopeExt`, `tables`, `rows`, `path`)
    - `crates/privatebase/src/diagnostics.rs` (`error_code`)
    - `crates/privatebase/src/params.rs` (`IntoParams`, `IntoSqlValue`, `QueryRowExt`, `SqlValueExt`)
    - `crates/agent-seat/src/lib.rs`, `error.rs`, `seat.rs`, `seat/handle.rs`, `claim.rs`, `propose.rs`, `reads.rs`, `table_reads.rs`, `local_issuer.rs`, `backend.rs`, `mcp/mod.rs`, `mcp/schema.rs`, `mcp/server.rs`, `mcp/tools.rs`, `tests/seat.rs`, `tests/mcp.rs`
    - `crates/device-keys/src/lib.rs`, `agent_types.rs`, `agent_types/impls.rs`
    - `crates/sync-engine/src/types.rs` (`QueryRow`, `QueryResult`), `quickstart.rs` (`QuickstartOptions`, `QuickstartKeystore`), `app_lock/gate.rs` (`LockConfig`), `share/types.rs` (`ShareTarget`, `SHARE_MAX_PREDICATE_PARAMS`), `share/setup.rs` (`ShareSetupConfig`, `share_setup_config`, `configure_share_setup`), `share/subset_plan.rs` (`compile_subset_predicate`, `plan_rows_target`, `resolve_include_chain`), `agent/mod.rs`, `agent/grant.rs`, `agent/grant/scope_plan.rs`, `agent/claim.rs`, `agent/claim/confirm.rs`, `agent/audit.rs`, `agent/audit/bodies.rs`, `agent/audit/collect.rs`, `agent/review.rs`, `agent/merge.rs`, `agent/decision.rs`, `agent/facade.rs`, `agent/portable.rs`, `agent/store.rs`
    - `crates/audit-export/src/event.rs` (`AuditActor`, `AuditSubject`, `AuditAttrValue`)
    - `crates/privatebase/tests/agents_api.rs`, `agent_kit_seat_local.rs`, `agent_kit_seat_rows_scope.rs`
  - Wave 1 BasePass crates read directly:
    - `crates/basepass-core/src/ids.rs`, `item/mod.rs`, `item/common.rs`, `item/types.rs`
    - `crates/basepass-crypto/src/lib.rs`, `secret.rs`
    - `crates/basepass-cli/src/main.rs`, `Cargo.toml`
  - Wave 2 frozen contract read directly:
    - `docs/contracts/wave-2.md` (Seam W2-S1 `BasePassVault`/`VaultOpenOptions`/`VaultProfile`/`VaultStore`/`StoreError`, Seam W2-S9 `basepass-agent` + `basepass-cli/src/agent.rs`).
- **Assumed / unverified:**
  - None for Private Base, `agent-seat`, `device-keys`, `rmcp`, or Wave 1 BasePass crates.
  - `basepass-store` (`BasePassVault`, `VaultOpenOptions`, `VaultProfile`, `VaultStore`, `StoreError`) is being implemented concurrently by lane `W2-STORE`; all calls strictly follow frozen Seam W2-S1 in `docs/contracts/wave-2.md` (including explicit struct construction of `VaultOpenOptions` without assuming `Default`, and automatic fallback from FK-included row scope to independent per-table row scopes if `W2-STORE`'s DDL omits SQLite `REFERENCES` on child tables).

## 5. Tests Written
- `crates/basepass-agent/src/lib.rs` (`mod tests`): verifies `AgentError::error_code` extraction for Private Base (`7200`), `SeatError` (`8507`), and non-coded errors, and verifies `BasePassProjectConfig::default()` matches BasePass's real production Private Base `app_id`, publishable key, region, and auth issuer.
- `crates/basepass-agent/src/disclosure.rs` (`mod tests`): verifies `Local` emits `None`, `Remote`/`Unknown`/`Hosted` always emit `"CLOUD MODEL WARNING:"` stating data is sent to a cloud-hosted model provider, and `provider_label_hash` normalizes case/whitespace.
- `crates/basepass-agent/src/scope.rs` (`mod tests`): verifies empty and `>64` item scopes are rejected, duplicate `ItemId`s deduplicate cleanly, `id = ?1` / `id IN (?1, ?2)` predicates build deterministically, `include_attachments: false` forbids `item_attachments`, and `AllTables` + every forbidden table (`vault_meta`, `send_payloads`, `sends`, `data_requests`, `data_request_submissions`, `item_passkeys`, `activity_events`, `privatebase_*`, `_privatebase_*`, `_basepass_*`, `sqlite_*`) are strictly rejected.
- `crates/basepass-agent/src/audit.rs` (`mod tests`): verifies Private Base audit kind mapping (`read`/`propose`/`merge`/`reject`/`grant`/`revoke`), newest-first sorting + limit truncation, and `activity_events` row conversion (`agent_seat_read`, ignoring unrelated events).
- `crates/basepass-agent/src/manager.rs` (`mod tests`): verifies `GrantedSeatInvite` redacts `invite_url` in `Debug`, validates request labels/TTL/downward rate limits, and validates 32-char hex ID parsing.
- `crates/basepass-agent/src/runtime.rs` (`mod tests`): verifies `BasePassAgentRuntime::create` generates a `pbseatpk1_...` key without leaking account secrets in `Debug` and mounts `SeatMcpHandler` advertising `privatebase-seat` (`tools`-only capability).
- `crates/basepass-agent/tests/seat_lifecycle.rs`:
  - `grant_read_scoped_items_reject_out_of_scope_propose_audit_and_revoke` — proves BP-48 Done-When #1, #2, and #3 end-to-end: grants/lists/confirms/revokes a seat, verifies in-scope reads return ONLY the granted item with secret columns withheld, verifies out-of-scope tables (`vault_meta`, `send_payloads`, `folders`, `activity_events`) fail with `E8507`, verifies proposal submit/deliver/merge/reject + `sync_status_from`, verifies the BP-49 MCP seam (`SeatMcpHandler` / 9 tools), and verifies `audit_trail` contains `grant`, `read`, `merge`, `reject`, `revoke` with zero leaked secrets.
  - `read_only_seat_rejects_proposals_with_e8506` — proves read-only seats hide proposal tools and return `E8506` on `propose`.
  - `cloud_disclosure_required_before_granting_remote_or_hosted_seats` — proves unacknowledged `Remote` and `Hosted` grants fail with `CloudDisclosureNotAcknowledged` and acknowledged `Remote` succeeds carrying `CLOUD MODEL WARNING:`.
  - `locked_vault_refuses_seat_management_with_e7200` — proves locked vault refuses `list_seats`, `list_proposals`, `audit_trail`, and `revoke_seat` with `E7200`.
- `crates/basepass-cli/src/agent.rs` (`mod tests`):
  - `clap_parses_all_agent_subcommands` — verifies CLI parsing for `grant`, `list`, `revoke`, and `audit`.
  - `resolve_model_disclosure_distinguishes_local_unknown_and_remote` & `formatters_render_cloud_warning_and_empty_states` — verifies model disclosure mapping and output formatting.
  - `cli_grant_cloud_disclosure_list_audit_and_revoke_flow` — end-to-end CLI execution test on a real `BasePassVault` proving unacknowledged cloud refusal with `CLOUD MODEL WARNING:`, acknowledged cloud grant, list, audit, and revoke (BP-48 Done-When #1 and #3).

## 6. Post-Quantum
- **PQ / quantum-safe primitives used:**
  - All agent seat identity keypairs, share-key wrapping, grant/claim/welcome envelopes, proposals, proposal decisions, and hash-chained read receipts are delegated exclusively to Private Base's `agent-seat`, `privatebase::agents`, and `device-keys`: **X-Wing (`X25519 + ML-KEM-768`)** for public-key wrapping, **ML-DSA-65 + Ed25519** strict AND-gate composite signatures (RFC 10073), and **256-bit AEAD + BLAKE3** chaining.
  - `basepass_agent::disclosure::provider_label_hash` uses **256-bit BLAKE3** (`basepass_crypto::keyed_domain_digest`) with domain separation (`"BasePass 2026 agent provider label v1"`).
  - Zero custom cryptography implemented in this lane.
- **Still classical (with reasons):**
  - None — no classical-only asymmetric or legacy cryptography is used in this lane.

## 7. Requests for Unowned Files
1. **Root `Cargo.toml` (`[workspace.dependencies]`):**
   - Update Private Base pins to rev `3e12d06799c0dc15796041d88f084756082569e8` (per Section 5.1).
   - Add `basepass-store = { path = "crates/basepass-store" }` so `basepass-agent` and `basepass-cli` can resolve `basepass-store.workspace = true`.
2. **`crates/basepass-cli/Cargo.toml`:**
   - Add dependencies required by `crates/basepass-cli/src/agent.rs`:
     ```toml
     basepass-agent.workspace = true
     basepass-core.workspace = true
     basepass-crypto.workspace = true
     basepass-store.workspace = true
     privatebase.workspace = true
     tokio.workspace = true
     ```
3. **`crates/basepass-cli/src/main.rs`:**
   - Declare `mod agent;`.
   - Add `Agent(agent::AgentArgs)` variant to `Command`.
   - Dispatch `Some(Command::Agent(args))` on a Tokio runtime (e.g. `#[tokio::main]` or `tokio::runtime::Runtime::new()`) calling `agent::run_agent_command(args).await`, printing any returned `Err(msg)` to stderr and exiting with non-zero status.
4. **Note on `GrantSeatRequest` / `BasePassAgentManager::grant_seat`:**
   - Frozen `GrantSeatRequest` omits a `seat_public_key` field while Private Base `db.agents().grant(...)` requires a valid `pbseatpk1_...` key. `grant_seat` satisfies the frozen GUI/CLI contract by generating an ephemeral `agent_seat::AgentSeat` keypair (closed immediately after extracting its public key), while `grant_seat_for_key(req, seat_public_key)` binds grants to a live `BasePassAgentRuntime::public_key()` for full claim/welcome/MCP handshakes.
5. **Production Private Base Project Constants (`app_id` / publishable key / issuer):**
   - Embedded BasePass's real production Private Base project defaults (`app_id = 16b298ce987a15b1100107555f7a8ca2`, `publishable_key = pb_pub_live_9d8f2bccd9bfd2dbf0d1155d3b82892e`, `region = eu-central`, `auth_issuer = https://api.privatebase.io/v1/auth/apps/16b298ce987a15b1100107555f7a8ca2`) as a single constant block + `BasePassProjectConfig` in `basepass-agent` (overridable via `BasePassAgentManager::with_project_config` or `BASEPASS_PRIVATEBASE_{APP_ID,PUBLISHABLE_KEY,AUTH_ISSUER}`; zero secret keys; zero control-plane API calls). `BasePassAgentManager::grant_seat_for_key` automatically configures `ShareSetupConfig.app_id` on the vault's `SyncedDatabase` when still all-zero (`[0u8; 16]`), preserving any non-zero `app_id` configured by `basepass-store` or the caller. If the integrator centralizes these public constants in a shared crate later, `basepass-agent` can re-export them from there.
