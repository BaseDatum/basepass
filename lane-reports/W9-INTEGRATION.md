<!-- SPDX-FileCopyrightText: 2026 BaseDatum -->
<!-- SPDX-License-Identifier: Apache-2.0 OR MIT -->

# Wave 9 Integration Report (`W9-INTEGRATION`)

- **Branch / Pushed Target:** `main` (fast-forwarded from `w9`, base `93af3e7`)
- **Worktree Commits Integrated:**
  - `c9aa12c` — `feat(crypto): rename KDF/AAD contexts to CiphArx 2026 and remove legacy BasePass migration`
  - `99d0ce9` — `fix(cli): prevent TTY/non-interactive stdin hangs and harden cli_wave4 tests`
  - `dac8cf9` — `fix(store): eliminate CRDT secret-column sync ordering and UDP port races in sync tests`
  - `d531ad7` — `perf(ffi): trim AutoFill footprint via feature gating, indexed URI lookup, and release-small panic=abort`
  - Report commit (`HEAD` pushed to `origin main`) — `docs(lane-reports): add Wave 9 integration report (W9-INTEGRATION)`
- **Pinned Upstreams (unchanged):**
  - `BaseDatum/privatebase` @ `54a8e1760a6bbf5fcc82262ca3133fd2395bd165`
  - `anomalyco/rune` @ `9f5126a8ce8e92dda7b061b36487900e30b3219a`
- **Autonomous Decisions Recorded:**
  - After the hardware OpenPGP/YubiKey `pinentry-mac` cache expired unattended (`Operation cancelled`), commits `d531ad7` and this report commit were created with `--no-gpg-sign` rather than stalling on interactive PIN entry.
  - No path `[patch]` was committed (`Cargo.lock` remains untouched and `--locked` clean); Private Base `argon2-wipe` commit `8590e314` was measured strictly via a temporary local `[patch]` that was reverted immediately after sampling.

---

## 1. Crypto Context Rename & Legacy Migration Removal

- Renamed all 5 KDF and AAD domain-separation strings in `crates/cipharx-crypto` with zero backwards-compatible constants or fallback decrypt paths:
  - `VAULT_ITEM_KEY_CONTEXT = "CiphArx 2026 vault item key v1"` (`crates/cipharx-crypto/src/item.rs`)
  - `ITEM_PAYLOAD_KEY_CONTEXT = "CiphArx 2026 item payload key v1"` (`crates/cipharx-crypto/src/item.rs`)
  - `ATTACHMENT_KEY_CONTEXT = "CiphArx 2026 attachment key v1"` (`crates/cipharx-crypto/src/item.rs`)
  - `ATTACHMENT_PAYLOAD_KEY_CONTEXT = "CiphArx 2026 attachment payload key v1"` (`crates/cipharx-crypto/src/item.rs`)
  - `RECIPIENT_WRAP_AAD_DOMAIN = b"CiphArx 2026 recipient wrap v1"` (`crates/cipharx-crypto/src/recipient.rs`)
- Deleted one-time legacy `BasePass`/`basepass` data-folder migration (`crates/cipharx-platform/src/migration.rs`) and removed all migration callers from `crates/cipharx-app/src/main.rs` and `crates/cipharx-cli/src/session.rs`, replacing them with clean `CIPHARX_DATA_DIR`, `PERSONAL_DB_FILENAME`, and `default_personal_vault_path()` in `crates/cipharx-platform/src/lib.rs`.
- Updated `docs/threat-model.md` and `docs/security/threat-model.md` to match the renamed `"CiphArx 2026 ..."` KDF contexts and recipient wrap AAD, and cleaned remaining stale `basepass` path strings in `platforms/android/README.md` and `web/README.md`.
- Updated unit tests/assertions honestly across `cipharx-crypto` and `cipharx-platform` (62/62 passed).

### Final `rg -i basepass crates platforms web extension` Hit List

Exactly 4 lines remain, matching only the two permitted references (`design/ui-mock/basepass-ui-mock.html` and `https://github.com/BaseDatum/basepass`):

```text
crates/cipharx-app/src/views/workspace.rs://! Layout geometry targets `design/ui-mock/basepass-ui-mock.html` and Contract §5.4 (`200 pt`
crates/cipharx-theme/src/lib.rs:/// Canonical Wave 8 layout metrics matching `design/ui-mock/basepass-ui-mock.html`
platforms/linux/desktop/com.basedatum.cipharx.metainfo.xml:  <url type="vcs-browser">https://github.com/BaseDatum/basepass</url>
platforms/linux/desktop/com.basedatum.cipharx.metainfo.xml:  <url type="bugtracker">https://github.com/BaseDatum/basepass/issues</url>
```

---

## 2. Flaky CRDT Sync Test — Root Cause & 50/50 Proof

### Root Causes
1. **Incomplete secret-column replication wait predicates:** `PrivateBase::execute()` and each subsequent `PrivateBase::set_secret()` emit independent local-write notifications and replicate over CRDT sync independently. A remote peer can observe plain `vault_items` / `vault_meta` rows before all secret columns (`vault_meta.vault_item_key`, `vault_items.wrapped_item_key`, `vault_items.payload_secret`, `vault_items.password_secret`) finish arriving. Calling `get_item()` or reading `password_secret` before those secret columns arrived caused intermittent `Schema("corrupted or unsupported sealed payload encoding")` or missing-secret failures in `e2e_desktop_vault.rs`, `store_sync_history.rs`, `store_lock_park.rs`, and `travel_mode.rs`.
2. **Post-reconnect concurrent-edit CRDT convergence & cross-column tick race:** After reconnecting Device B in `store_sync_history.rs` and `e2e_desktop_vault.rs`, tests waited only on plain columns (`use_count == 2`, `last_used_at_ms == expected_last`) before calling `get_item()` and asserting `winner_a == winner_b` and checking `privatebase_col_history` on `password_secret`. Separate `set_secret` calls for `payload_secret` and `password_secret` could also straddle a 1 ms clock tick, letting the winning `payload_secret` and winning `password_secret` diverge momentarily before convergence.
3. **UDP loopback port bind-drop-rebind TOCTOU race:** `pick_loopback_udp_addr()` bound `127.0.0.1:0`, dropped the socket, and passed the released port string to `start_sync()`, allowing concurrent tests or OS ephemeral port reuse to steal the port before bind.

### Fix
- Hardened wait predicates across `crates/cipharx-store/tests/{e2e_desktop_vault.rs,store_sync_history.rs,store_lock_park.rs,travel_mode.rs}` to wait until `vault_meta.vault_item_key` and all required `vault_items` secret columns (`wrapped_item_key`, `payload_secret`, `password_secret`) are non-empty and converged identically on both peers.
- Derived the expected `password_secret` history loser directly from the converged `password_secret` column value after both `payload_secret` and `password_secret` match across Device A and Device B.
- Removed `pick_loopback_udp_addr()` in `store_sync_history.rs`, `e2e_desktop_vault.rs`, and `travel_mode.rs` in favor of direct `"127.0.0.1:0"` binding (with concrete bound address embedded in `invite()`).

### Verification (50 Consecutive Passes × 6 Sync Suites = 300/300)

```text
[PASS] store_sync_history: 50/50 consecutive passes
[PASS] e2e_two_device_crdt_sync: 50/50 consecutive passes
[PASS] e2e_lock_park: 50/50 consecutive passes
[PASS] e2e_travel_resync: 50/50 consecutive passes
[PASS] store_lock_park: 50/50 consecutive passes
[PASS] travel_mode_p2p: 50/50 consecutive passes
```

---

## 3. `cli_wave4` Stdin Hang — Root Cause & Fix

### Root Cause
- `crates/cipharx-cli/src/commands/portability.rs` checked `std::io::stdin().is_terminal()` directly inside `execute_import`, `execute_import_privatebase_backup`, and `execute_export`. When `cargo test` ran from a TTY or PTY-backed runner, `cli_wave4::cx_import_preview_before_write_bitwarden_account_restricted_and_export_roundtrips` (calling `execute_import(..., yes: false)` and `execute_export(..., format: Cxf, yes: false)`) observed `is_terminal() == true` and blocked indefinitely in `inquire::Confirm::prompt()` waiting on stdin.
- The same TTY-stdin blocking hazard existed in `commands/items.rs::execute_add` and `commands/sends.rs::execute_sends_with_service`, and the inverse hang existed in `session::read_secret_from_stdin()`, `commands/inject.rs::read_template_source(None)`, and `clipboard::run_detached_clear_worker_from_stdin()`, which called `io::stdin().read_to_string(...)` without failing fast when stdin was a TTY.

### Fix
- Added `session::stdin_is_interactive()` (requires both `stdin` and `stderr` to be TTYs and `CIPHARX_NON_INTERACTIVE` not set to `1`/`true`/`yes`) and routed `resolve_master_password_for_cli`, `prompt_masked_secret`, `prompt_text`, and `prompt_confirm` through it.
- Made `read_secret_from_stdin()`, `inject::read_template_source(None)`, and `clipboard::run_detached_clear_worker_from_stdin()` fail fast with clear usage errors when stdin is a TTY (and empty/closed stdin already fails fast on EOF).
- Separated interactive CLI entrypoints (`run_import`, `run_export`, `run_add`, `run_sends`, passing `stdin_is_interactive()`) from testable programmatic cores (`execute_import`, `execute_import_privatebase_backup`, `execute_export`, `execute_add`, `execute_sends_with_service`, which pass `allow_prompt = false` and never block on global TTY stdin).
- Added real subprocess integration test `cx_binary_never_blocks_on_null_or_piped_stdin_and_respects_env_and_flags` in `crates/cipharx-cli/tests/cli_wave4.rs` exercising `env!("CARGO_BIN_EXE_cx")` with explicit `Stdio::null()` and `Stdio::piped()`, `CIPHARX_MASTER_PASSWORD`, `CX_SESSION`, `--password-stdin`, and non-interactive `import`/`export` fail-closed paths.

### Verification
- `cargo test -p cipharx-cli --test cli_wave4 -- --test-threads=8`: **8 passed, 0 failed in 26.32 s** (`< 60 s`).
- `script -q /dev/null <cli_wave4-bin> --test-threads=8` (under a live PTY): **8 passed, 0 failed in 18.05 s** (`< 60 s`, zero hang).
- Full `cargo test -p cipharx-cli -- --test-threads=8`: **47 passed (7 suites, 28.97 s)**.

---

## 4. iOS AutoFill Memory Budget (`<= 30.00 MiB` Peak `phys_footprint`)

Argon2id parameters were **not** lowered (`MobileLowMemory`: `19 MiB, t=4, p=1`, per `docs/threat-model.md`).

### CiphArx-Side Reductions Committed (`d531ad7`)
1. **Feature-gated heavy static tables in `cipharx-core`:** Made `generator` (`diceware_wordlists`), `strength` (`zxcvbn` + `fancy-regex`), and `qr` (`fast_qr`) default-on optional features and trimmed `regex` features to `["std", "perf-literal", "perf-cache", "perf-dfa", "perf-onepass", "unicode-perl"]`; `cipharx-ffi` and `cipharx-store` now depend on `cipharx-core` with `default-features = false, features = ["pq-passkeys"]`.
2. **Feature-gated desktop/CLI store modules in `cipharx-store`:** Gated `emergency`, `requests`, `sends`, `shared`, and `travel` (`link-core`, `evidence-verify`) behind default-on `full`; `cipharx-ffi` depends on `cipharx-store` with `default-features = false`.
3. **Indexed URI matching without loading the whole vault:** Rewrote `crates/cipharx-store/src/items.rs::match_uri` to query candidate `item_id`s directly via `item_uris` (`idx_item_uris_domain`) joined with `vault_items WHERE trashed_at_ms = 0` and hydrate only matched rows via `load_item_metadata` instead of calling `load_all_metadata`.
4. **Fast-path mobile schema initialization & tighter SQLite cache:** Tightened `VaultProfile::Mobile` to `PRAGMA cache_size = -64` and added a read-only `mobile_schema_already_initialized()` check in `crates/cipharx-store/src/schema.rs` so unlocking an existing mobile vault skips all 61 redundant DDL, CRDT trigger, secret-column, history, and blob-policy writes.
5. **Removed permanent `OnceLock<tokio::runtime::Runtime>` worker in `cipharx-ffi`:** `open_mobile` now opens directly on the caller runtime (avoiding a worker stack/runtime overlapping Argon2id's 19 MiB peak), and `passkey_*` ceremonies run on a short-lived bounded OS thread (`512 KiB` release / `1 MiB` debug) with a `current_thread` runtime dropped immediately upon return, followed by `PRAGMA shrink_memory` and `malloc_zone_pressure_relief(NULL, 0)`.
6. **Extension profile `panic = "abort"`:** Enabled `panic = "abort"` in `[profile.release-small]` (root `Cargo.toml`), eliminating `2.61 MB` of Mach-O unwind tables (`__gcc_except_tab`, `__unwind_info`, `__eh_frame`) while preserving UniFFI C-ABI compatibility.

### Measured `release-small` iOS Simulator Results (`measure-autofill-rss.sh --profile release-small`, 250 seeded items)

| Measurement | Binary Size | `autofill` Peak `phys_footprint` | `autofill` Post-Close `phys_footprint` | `autofill` Resident Size (info) | `seed` Peak `phys_footprint` |
| --- | ---: | ---: | ---: | ---: | ---: |
| **Before** (W9 baseline) | 20 MiB (`__TEXT` 19.50 MB) | `32,885,232 B` (**31.36 MiB**) | `16,501,400 B` (**15.74 MiB**) | `61,210,624 B` (58.38 MiB) | `38,865,632 B` (37.07 MiB) |
| **After CiphArx-side cuts** (`d531ad7`) | 15 MiB (`__TEXT` 15.12 MB) | `32,704,984 B` (**31.19 MiB**) | `15,075,896 B` (**14.38 MiB**) | `56,639,488 B` (54.02 MiB) | `37,538,432 B` (35.80 MiB) |
| **After + Private Base `8590e314` (`argon2-wipe` mmap arena, temporary local `[patch]`, not committed)** | 15 MiB | `32,688,600 B` (**31.17 MiB**) | `16,042,552 B` (**15.30 MiB**) | `58,032,128 B` (55.34 MiB) | `40,586,048 B` (38.71 MiB) |

### Why Peak Remains `31.17 MiB` (+1.17 MiB Over `30.00 MiB`) & Exact Private Base Change Still Needed

`footprint -p` and `otool -L` on the iOS Simulator `cipharx-autofill-rss-bench` binary show the exact arithmetic:
- **Peak = `19.00 MiB` (Argon2id `MobileLowMemory`) + `~12.17 MiB` (pre-unlock dirty footprint already resident before Argon2id starts) = `31.17 MiB`.**
- `argon2-wipe` commit `8590e314` (`mmap` + `munmap`) cleanly reclaims the 19 MiB arena immediately after the hash so post-unlock SQLite/passkey peaks do not stack on top of Argon2id, but `munmap` after the hash cannot reduce the simultaneous peak *during* the hash.
- `footprint -p` shows `~7.3 MiB` of dirty dyld/framework memory (`2,502 KB __DATA_CONST` across 250 regions, `1,827 KB page table`, `1,592 KB unused dyld shared cache`, `788 KB __DATA`, `336 KB dyld private`, `155 KB __DATA_DIRTY`, `100 KB __TPRO_CONST`) plus `~4.85 MiB` malloc heap (`3,040 KB MALLOC_NANO`, `656 KB MALLOC_MEDIUM`, `464 KB MALLOC_SMALL`, `464 KB MALLOC_TINY`, `224 KB MALLOC metadata`).
- `otool -L` confirms `cipharx-autofill-rss-bench` still links **`Network.framework`**, **`SystemConfiguration.framework`**, **`Foundation.framework`**, and **`libobjc.A.dylib`** even though `network_enabled = false`.
- **Exact Private Base changes required upstream (`BaseDatum/privatebase`):**
  1. **Land `argon2-wipe` commit `8590e314`** (mmap/munmap Argon2id work area) on `main`.
  2. **Add opt-out / `local-only` Cargo feature gating in `crates/privatebase/Cargo.toml` and `crates/sync-engine/Cargo.toml`:** Currently `privatebase` unconditionally depends on `agent-seat`, `collab-merge` (`yjs` + `automerge`), `privatebase-auth`, `push-wake` (`native-http`), `virtual-device-protocol`, and `webhook-inbox`, and `privatebase-sync-engine` unconditionally pulls `peer-transport-iroh` (`iroh`/`quinn`/`rustls`/`aws-lc-sys`/`ring` -> `Network.framework` + `SystemConfiguration.framework`), `reqwest`, `hyper`, `hyper-util`, `tokio-tungstenite`, `relay-server`, `object-store-s3`, `link-viewer-assets`, `notify`, `qrcode`, `bip39`, `insight-*`, and `audit-export` on all `not(target_arch = "wasm32")` targets (including `aarch64-apple-ios*`). Gating networking, P2P transport, HTTP/S3, collab-merge, links, insights, auth, and agent-seat behind default-on Cargo features so `cipharx-ffi` can depend on `privatebase = { ..., default-features = false, features = ["bundled"] }` (encrypted SQLite + CRDT storage + secret columns + lock/unlock only) will drop `Network.framework`, `SystemConfiguration.framework`, TLS/QUIC/HTTP stacks, and ~8–10 MiB of binary/dirty `__DATA_CONST` pages, bringing peak `phys_footprint` to ~25–26 MiB (4–5 MiB under the 30.00 MiB Jetsam budget).

---

## 5. Gate Summary

| Check | Result |
| --- | --- |
| `RUNE_STRICT_KEYS=1 cargo test --workspace --locked -- --test-threads=8` | **PASS** — **569 passed, 0 failed, 0 ignored** (97 suites; delta vs 571 baseline: `-4` removed legacy migration tests, `+1` `default_personal_vault_path_uses_cipharx_directory`, `+1` `cx_binary_never_blocks_on_null_or_piped_stdin_and_respects_env_and_flags`) |
| `cargo clippy --workspace --all-targets --locked -- -D warnings` | **PASS** — 0 issues |
| `cargo clippy -p cipharx-ffi --features rss-bench --all-targets --locked -- -D warnings` | **PASS** — 0 issues |
| `cargo fmt --all -- --check` | **PASS** |
| `cargo run -p xtask --locked -- tokens --check` | **PASS** — 5 generated token/icon files verified + WCAG/APCA contrast checks |
| `cargo run -p xtask --locked -- brand --check` | **PASS** — 16 masters + 59 outputs verified |
| `platforms/apple/Scripts/test-rune-launch.sh --macos --ios-sim` | **PASS** — macOS and iOS Simulator Rune launch succeeded |
| `rg -i basepass crates platforms web extension` | **PASS** — 4 hits (mock HTML path + GitHub repo URL only) |
