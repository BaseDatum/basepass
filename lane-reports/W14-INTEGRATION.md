# CiphArx Wave 14 Integration Report

- **Branch:** `w14` → `origin/main` (base `ea305cc`)
- **Spec:** [`lane-reports/W14-SPEC.md`](./W14-SPEC.md)
- **Private Base Pin:** `ca2c17ea88770b0407b1c2e7233dbadd23a595bb` (`BaseDatum/privatebase`, bumped from `ffdfe13e91c6997ec4aaae5cc4c0161bc7dffbbe`)
- **Rune Pin:** `9f5126a8ce8e92dda7b061b36487900e30b3219a`
- **Keychain & Isolation Discipline:** Every test, CLI run, snap render, and app run uses `CIPHARX_KEYSTORE=memory`, `PRIVATEBASE_NOTIFY=off`, and isolated temporary `CIPHARX_DATA_DIR` paths. Zero touches to the owner's real login or iCloud Keychain, zero certs added to any system trust store, and zero edits under any Private Base checkout.

---

## Phase 1 — Private Base Re-Pin (`ca2c17ea`) & iOS AutoFill Memory Re-Measurement

### 1.1 Changes Applied
- **Single-revision Private Base pin (`Cargo.toml`, `Cargo.lock`, `fuzz/Cargo.toml`, `fuzz/Cargo.lock`):** Moved every `BaseDatum/privatebase` git dependency (`privatebase`, `agent-seat`, `sealed-envelope`, `device-keys`, `privatebase-native`, `privatebase-crdt-merge`, `sqlite-change-capture`, `link-core`, `encrypted-sqlite`, `evidence-verify`, `link-web`, `privatebase-wasm`) from `ffdfe13e91c6997ec4aaae5cc4c0161bc7dffbbe` to `ca2c17ea88770b0407b1c2e7233dbadd23a595bb`. Verified zero `ffdfe13e` entries remain in `Cargo.lock` or `fuzz/Cargo.lock`.
- **Workspace `default-features = false` fix for slim local-vault builds:**
  - Root `Cargo.toml` previously omitted `default-features = false` on `[workspace.dependencies] privatebase`, which under Cargo's workspace-dependency inheritance rules prevented `cipharx-ffi`, `cipharx-store`, and `cipharx-platform` from turning off `privatebase`'s default `full` feature.
  - Set `default-features = false` on workspace `privatebase`, and enabled only the exact capabilities each crate needs:
    - `cipharx-ffi` (default/AutoFill), `cipharx-store` (default-features = false), `cipharx-platform`, `cipharx-import`, `cipharx-ssh`: `features = ["bundled"]` (local encrypted vault only).
    - `cipharx-ffi --features sync` / `cipharx-store --features sync`: adds `privatebase/sync`, `privatebase/push`.
    - `cipharx-agent`: `features = ["bundled", "agents"]` (plus `mcp` feature adds `privatebase/mcp`).
    - `cipharx-mcp`: `features = ["bundled", "mcp"]`.
    - `cipharx-app`, `cipharx-cli`, `cipharx-store` (`full`): `features = ["bundled", "full"]`.
  - Gated `Options::wake = Wake::Off` in `crates/cipharx-ffi/src/vault.rs` and `crates/cipharx-ffi/src/bin/cipharx-autofill-rss-bench.rs` behind `#[cfg(feature = "sync")]` because `push_wake` and `QuickstartOptions::wake` are compiled out in slim local-vault builds.

### 1.2 Dependency Graph Audit (`cargo tree`)
Verified on both host (`aarch64-apple-darwin`) and iOS Simulator (`aarch64-apple-ios-sim`):
- `cargo tree -p cipharx-ffi -e normal,features -i privatebase-sync-engine` confirms **only** `privatebase feature "bundled"` and `privatebase-sync-engine feature "bundled"` are active (no `full`, `sync`, `network`, `collab`, `insights`, `push`, `webhooks`, `agents`, or `mcp`).
- **Confirmed absent from `cipharx-ffi` (host & `aarch64-apple-ios-sim`):** `peer-transport-iroh`, `push-wake`, `privatebase-auth`, `insight-dp`, `insight-query`, `insight-report`, `webhook-inbox`, `blind-token`, `link-core`, `link-viewer-assets`, `audit-export`, `collab-merge`, `object-store-s3`, `relay-server`, `virtual-device-protocol`, `agent-seat`, `reqwest`, `hyper`, `tokio-tungstenite`.
- **Upstream note (`peer-transport` trait crate):** `cargo tree -p cipharx-ffi -e normal -i peer-transport` still shows the small pure-trait `peer-transport` crate (NOT `peer-transport-iroh`) on both host and `aarch64-apple-ios-sim` because `privatebase-sync-engine/Cargo.toml:626` in `ca2c17ea` still lists `peer-transport.workspace = true` unconditionally. Reported here for the Private Base desk (no Private Base files modified).

### 1.3 iOS AutoFill Extension Memory Re-Measurement
- **Method:** Same Wave 7 / Wave 12 harness (`platforms/apple/Scripts/measure-autofill-rss.sh`, `cipharx-autofill-rss-bench --features rss-bench`, target `aarch64-apple-ios-sim`, profile `release-small`, 250 seeded login + PQ/classical passkey items, iOS 26 Simulator `com.apple.CoreSimulator.SimRuntime.iOS-26-0`, Mach `proc_pid_rusage(RUSAGE_INFO_V4)` via `phys_footprint.py`). Argon2id `MobileLowMemory` (19 MiB) parameters untouched.
- **Compiled binary size:** `5.4 MiB` (`__TEXT = 5,193,728 B`, `__DATA = 229,376 B`).
- **Measured numbers (`target/apple/autofill-rss-report.json`):**

| Metric | Wave 7 Baseline | Wave 12 (`ffdfe13e`) | Wave 14 Phase 1 (`ca2c17ea` slim) | Jetsam Ceiling |
|---|---:|---:|---:|---:|
| AutoFill peak `phys_footprint` (`lifetime_max_phys_footprint_bytes`) | `31.56 MiB` | `30.75 MiB` (`32,246,232 B`) | **`31.50 MiB`** (`33,032,688 B`) | `30.00 MiB` (`31,457,280 B`) |
| AutoFill post-close `phys_footprint` | — | `16.58 MiB` (`17,386,136 B`) | **`15.49 MiB`** (`16,239,184 B`) | `30.00 MiB` |
| AutoFill resident size (informational, includes shared dyld cache) | — | `52.52 MiB` (`55,066,624 B`) | **`50.80 MiB`** (`53,264,384 B`) | info only |
| Seed peak `phys_footprint` | — | `37.50 MiB` (`39,324,384 B`) | **`36.02 MiB`** (`37,767,784 B`) | setup only |

- **Observation:** Slimming `cipharx-ffi` reduced post-close `phys_footprint` by **1.09 MiB** (`16.58 → 15.49 MiB`), resident size by **1.72 MiB** (`52.52 → 50.80 MiB`), and seed peak by **1.48 MiB** (`37.50 → 36.02 MiB`). Peak `autofill` `phys_footprint` remains **`31.50 MiB`** (`1.50 MiB` over the `30.00 MiB` Jetsam limit on iOS 26 Simulator) during the Argon2id `MobileLowMemory` (`19 MiB`) KDF peak + Simulator runtime overhead. Argon2id parameters were NOT weakened; remains an open item for physical iPhone device profiling or further upstream `privatebase-sync-engine` / SQLite scratch-buffer reductions.

### 1.4 Phase 1 Verification Gate
| Gate | Command | Result |
|---|---|---|
| Workspace Compile | `CARGO_BUILD_JOBS=4 cargo check --workspace --all-targets` | **PASS** (0 errors) |
| Slim / Sync FFI Compile | `cargo check -p cipharx-ffi --no-default-features` & `--features sync` | **PASS** (0 warnings) |
| Clippy | `cargo clippy -p cipharx-app -p cipharx-core -p cipharx-store -p cipharx-ffi -p cipharx-mcp --all-targets -- -D warnings` | **PASS** (0 warnings) |
| Formatting | `cargo fmt --all -- --check` | **PASS** |
| Rust Workspace Tests | `CIPHARX_KEYSTORE=memory PRIVATEBASE_NOTIFY=off cargo test --workspace < /dev/null` | **649 passed, 0 failed, 1 ignored** |
| Extension | `cd extension && npm run typecheck && npm test && npm run build` | **25 passed, 0 failed** |
| Web | `cd web && npm run typecheck && npm test && npm run build` | **11 passed, 0 failed** |
| **Phase 1 Combined** | Rust + Extension + Web | **685 passed, 0 failed, 1 pre-existing ignored** |
