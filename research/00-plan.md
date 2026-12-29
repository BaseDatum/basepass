# BasePass Implementation Plan

> **Product:** BasePass — Showcase local-first, post-quantum-hybrid password manager on Private Base  
> **Stack:** Rust (edition 2024, MSRV 1.94) + `anomalyco/rune` GPU GUI + `bp` CLI + UniFFI native OS extensions + WASM/TS MV3 browser extension  
> **Target Platforms:** Linux, macOS, Windows, iOS, Android (plus Web Send/Request portals & major browsers)  
> **Machine-Readable Companion:** [`00-plan.json`](00-plan.json)

---

## 1. Binding Owner Decisions & Library Resolutions

### Binding Decisions (Override Research Reports)
- **Brand Palette & Theme:** Primary accent is **Faience turquoise** `#0b5d63` (light) / `#44c4c0` (dark) on BaseDatum grounds **Dark Ink** `#12100e`, **Obsidian Ink** `#1a1612`, and **Bone** `#e8dcc8`, paired with Report 04's verified status tokens (Success `#246334`/`#5bc277`, Warning `#825106`/`#e5ab3c`, Danger `#a32428`/`#eb5e63`, Info `#435366`/`#8fa8c2`) and secret syntax tints (`#783366`/`#d684be` symbols). Report 03's Carnelian theme tokens are **rejected** (Carnelian belongs to `theuth`).
- **Logo Gate:** Logo selection is in round 2; all brand-asset and icon-pack generation waits on `LOGO-CHOSEN`.
- **Private Base Engine Fixes Are External:** Engine/platform gaps are handed to the Private Base launch team and tracked as external dependencies **`PB-1`..`PB-7`**, never as BasePass tasks.
- **Platform Adapter Split:** Swift (`AppleBiometricProvider.swift`, `PasskeyAuthenticatorApple.swift`) and Kotlin (`AndroidBiometricProvider.kt`, `PasskeyAuthenticatorAndroid.kt`) SDK adapters already exist in `privatebase/sdks/` and are reused in iOS/Android hosts; **Rust-native** desktop adapters do not yet exist (`PB-5`).
- **Linux v1 Unlock:** Master password + FIDO2 `hmac-secret` hardware security key + Recovery Kit. Polkit/`fprintd` session unlock and Secret Service provider are **Later** (`phase: "later"`).
- **Release Scope:** **v1** includes all 5 OS apps, `bp` CLI, Sends, Requests, TOTP, Passkeys, Generator, Watchtower/HIBP, full importers/exporters, Shared Vaults/RBAC, OS autofill/passkey extensions, Browser Extension, SSH agent, and `bp run`. **Later** covers Travel Mode, Emergency Access/guardian recovery, Linux Secret Service provider, and Linux fingerprint unlock.
- **Signing & Stores:** Apple, Windows MSIX, and Google Play signing accounts are provisioned later (`SIGNING-ACCOUNTS`). Development/simulator/emulator builds come first; signed release builds, on-device App Groups testing, and store submissions live in dedicated blocked item **I8**.

### Library Conflict Resolutions (One Choice per Domain)
| Domain | Conflict Across Reports | Binding Choice & One-Line Rationale |
| :--- | :--- | :--- |
| **URI / eTLD+1 Matching** | `psl 2.1.280` (01, 02) vs `publicsuffix 2.3.0` (03) | **`psl 2.1.280`** (+ `url 2.5.9`): already pinned in `privatebase-platform` with zero-alloc static tables ideal for iOS AutoFill RAM caps. |
| **Passkey Authenticator** | `passkey-authenticator 0.6.0` (01, 03) vs `0.6.1` (02) | **`passkey-authenticator 0.6.1`** (+ `passkey-types 0.6.1`): latest `1Password/passkey-rs` patch release. |
| **Windows Native APIs** | `windows 0.62` (02) vs `0.101.0` (01, 03) | **`windows 0.101.0`**: agreed by Reports 01 & 03; covers WinRT `KeyCredentialManager`, `UserConsentVerifier`, DPAPI, and Win11 Passkey Plugin COM. |
| **Desktop FIDO2 / PRF** | `webauthn-authenticator-rs 0.6.3` (01, 02) vs `ctap-hid-fido2` (01, 03) | **`webauthn-authenticator-rs 0.6.3`** (`MPL-2.0`): only crate covering both Linux/macOS USB `hmac-secret` and Windows `webauthn.dll` (matches `webauthn-rs 0.6.3` in PB). |
| **Apple Keychain Bindings** | `objc2-security 0.3.2` (02) vs `security-framework 3.7.0` (03) | **`objc2-security 0.3.2`** + `objc2-local-authentication 0.3.2` + `objc2-authentication-services 0.3.2`: unified `objc2` memory model across macOS and iOS. |
| **CLI Prompts** | `inquire 0.9.5` (02) vs `rpassword 8.0.0` (03) | **`inquire 0.9.5`**: provides both zero-echo masked passwords and fuzzy-searchable pickers in one MIT crate. |
| **CLI Clipboard** | `arboard 3.7.0` (02) vs `3.5.0` (03) | **`arboard 3.7.0`** (`wayland-data-control`): latest 1Password-maintained release with OS concealed/history-exclusion hints. |
| **Linux Keyring Fallback** | `oo7 0.4.x` (02) vs `0.6.0` (03) | **`oo7 0.6.0`** (MIT): latest pure-Rust Secret Service + Flatpak portal keyring fallback. |
| **OS Directories** | `directories 6.0.0` vs `dirs 7.0.0` (03) | **`dirs 7.0.0`**: already pinned in Private Base, avoiding duplicate crates in `Cargo.lock`. |
| **SSH Keys & Agent** | `ssh-key 0.7.1`+`ssh-agent-lib 0.3.0` (02) vs `0.6.7`+`0.5.x` (03) | **`ssh-agent-lib 0.5.x` + matching `ssh-key 0.6.7`**: newer agent protocol crate with single aligned `ssh-key` major version. |
| **QR Rendering** | `qrcode 0.14` (01, 02) vs `fast_qr 0.15.0` (04) | **`fast_qr 0.15.0`** for BasePass UI/CLI/web (zero-alloc Rune quads + center-mark cutout); leave PB's internal `qrcode` untouched. |
| **Monospace Font** | `IBM Plex Mono` vs `JetBrains Mono` (03, 04) | **`JetBrains Mono` Variable WOFF2** (+ `Inter` & `Space Grotesk` Variable): matches Private Base family typography with slashed zero & `tnum`. |
| **Vault Item Crypto** | Column-level `SecretColumn` (01) vs per-item `ItemKey` (02) | **Hybrid:** random 256-bit `ItemKey` (`XChaCha20-Poly1305` + row/rev AAD) stored inside a Private Base `SecretColumn` with `ColumnHistory` (`depth=50`) — blocks row-swap AND keeps SQL redaction + merge-loser history. |

---

## 2. External Dependencies

All seven Private Base work packages (`PB-1`..`PB-7`) are **approved** by the owner; their contracts live under `privatebase/docs/contracts/`. Each dependent BasePass task blocks on its corresponding branch reaching `privatebase` `main`.

| ID | Status / Branch | Owner | Deliverable / Merge Gate | BasePass Tasks Blocked |
| :--- | :--- | :--- | :--- | :--- |
| **`PB-1`** | **approved** (`vault-facade`) | Private Base Team | **`vault-facade` merged to `privatebase` `main`**: `VaultedDatabase` behind `PrivateBase` facade (true key-evicting lock + `ReceiveAndPark`); contract at `docs/contracts/rust-facade-vault-lock.md` *(may defer `known-gaps #7` — mitigated via atomic `LockGroup`)* | T8, T9 *(transitively T10–T41)* |
| **`PB-2`** | **approved** (`request-links`) | Private Base Team | **`request-links` merged to `privatebase` `main`**: `LinkMode::Collect` sealed-submission request links (ephemeral X-Wing `(pk_req, sk_req)`, signed `CollectManifestV1`, WASM intake, VD RPCs; contract in `docs/contracts/`) | T11, T32 |
| **`PB-3`** | **approved** (`link-open-counter`) | Private Base Team | **`link-open-counter` merged to `privatebase` `main`**: Virtual Device blind atomic `max_opens` counter lifting `E7805` on VD store (contract in `docs/contracts/`) | T10, T32 |
| **`PB-4`** | **approved** (`keychain-access-group`) | Private Base Team | **`keychain-access-group` merged to `privatebase` `main`**: `kSecAttrAccessGroup` on `OsKeystore` for iOS/macOS AutoFill extension key sharing (contract in `docs/contracts/`) | T25, T37 |
| **`PB-5`** | **approved** (`native-os-adapters`) | Private Base Team | **`native-os-adapters` merged to `privatebase` `main`**: Rust-native `BiometricProvider`, `PasskeyAuthenticator`, and `PlatformKeyStore` adapters (`privatebase-platform-native`; contract in `docs/contracts/`) | T9 |
| **`PB-6`** | **approved** (`facade-blobs-kdf`) | Private Base Team | **`facade-blobs-kdf` merged to `privatebase` `main`** *(lands after `vault-facade`)*: `PrivateBase` front-door ergonomics (blob API forwarding, `sync_for_at_most`, 19 MiB mobile KDF selector, `PasskeyPrfKeyGate`; contract in `docs/contracts/`) | T8, T9 |
| **`PB-7`** | **approved** (`mobile-cross-ci`) | Private Base Team | **`mobile-cross-ci` merged to `privatebase` `main`** *(lands after `vault-facade` and `keychain-access-group`)*: mobile cross-compile CI (iOS + Android) and iOS AutoFill extension RAM verification (contract in `docs/contracts/`) | T24, T25, T26, T35 |
| **`LOGO-CHOSEN`** | **in progress** (round 2) | Owner | Round-2 final BasePass logo mark selected | T4 *(transitively T37, T38)* |
| **`SIGNING-ACCOUNTS`** | **deferred** (later) | Owner | Apple Developer Team ID, Windows MSIX / Azure Trusted Signing, and Google Play signing accounts provisioned | T37, T38 |

---

## 3. Dependency Overview

```mermaid
flowchart LR
    EXT_PB["External: PB-1..PB-7"]
    EXT_LOGO["External: LOGO-CHOSEN"]
    EXT_SIGN["External: SIGNING-ACCOUNTS"]

    I1["I1: Workspace, Tokens & CI (T1-T4)"]
    I2["I2: Crypto, Core & PB Store (T5-T14)"]
    I3["I3: IPC, bp CLI & SSH Agent (T15-T18)"]
    I4["I4: Rune Desktop & Mobile GUI (T19-T23)"]
    I5["I5: Mobile Hosts & OS Extensions (T24-T28)"]
    I6["I6: Browser Ext & Web Portals (T29-T32)"]
    I7["I7: Security Audit & E2E Tests (T33-T36)"]
    I8["I8: Signed Releases & Stores (T37-T38)"]
    I9["I9: Post-v1 Expansion (T39-T41)"]

    I1 --> I2
    I1 --> I3
    I1 --> I4
    EXT_PB --> I2
    EXT_PB --> I5
    EXT_PB --> I6
    EXT_LOGO --> I1
    I2 --> I3
    I2 --> I4
    I2 --> I5
    I2 --> I6
    I3 --> I4
    I3 --> I5
    I3 --> I6
    I4 --> I5
    I5 --> I6
    I3 --> I7
    I4 --> I7
    I5 --> I7
    I6 --> I7
    I7 --> I8
    EXT_SIGN --> I8
    I2 --> I9
    I4 --> I9
    I5 --> I9
```

**Critical Path:** `T1 (Workspace/CI)` → `T5–T6 (Crypto/Core)` → `T8 (Store; awaits PB-1, PB-6)` → `T9 (Unlock; awaits PB-5)` → `T19–T23 (Rune Desktop/Mobile GUI)` → `T24–T26 (UniFFI + iOS/Android dev hosts; awaits PB-4, PB-7)` → `T31 (MV3 + Safari Ext)` → `T33–T36 (Security Audit & 5-Platform E2E)` → `T37–T38 (Signed Store Releases; awaits LOGO-CHOSEN, SIGNING-ACCOUNTS)`.  
**Immediate Unblocked Work (Day 1):** `T1`, `T2`, `T3`, `T5`, `T6`, `T7`, `T15` can all be built and tested in parallel while the Private Base team completes `PB-1`..`PB-7` and logo round 2 finishes.

---

## 4. Implementation Items & Tasks (9 Items, 41 Tasks)

### I1: Workspace, Design Tokens & Cross-Platform CI
**Outcome:** A Rust edition-2024 workspace compiles and validates cleanly across all 5 OS targets plus WASM with canonical Faience design tokens and a tested Rune theme crate.

- **`T1` — Scaffold Cargo workspace & 5-target CI** `[mvp | M | blockers: none]`  
  Initialize `/Users/sky/Develop/skymoore/basepass` (`edition = "2024"`, `resolver = "3"`, `rust-version = "1.94"`) with all 12 `crates/*` (`basepass-core`, `basepass-crypto`, `basepass-store`, `basepass-platform`, `basepass-ipc`, `basepass-theme`, `basepass-app`, `basepass-cli`, `basepass-ffi`, `basepass-native-host`, `basepass-wasm`, `basepass-win-plugin`), pinned single `anomalyco/rune` and `BaseDatum/privatebase` revs, Rune/PB dev & `release-small` profiles, `#![forbid(unsafe_code)]` on pure crates, and CI compiling Linux/macOS/Windows/iOS/Android/wasm32 with `cargo tree -d`.  
  *Done when:* `cargo check --workspace` passes on desktop; CI builds `basepass-core`/`basepass-ffi` on all 5 OS targets + `wasm32`; `cargo tree -d` verifies single `rune`/`uniffi`/`rusqlite` graphs and zero `rune` deps outside `basepass-app`/`basepass-theme`.
- **`T2` — Author canonical Faience tokens & multi-target codegen** `[mvp | S | blockers: T1]`  
  Author `tokens/basepass.tokens.json` (Dark Ink `#12100e`, Obsidian Ink `#1a1612`, Bone `#e8dcc8`, Faience `#0b5d63`/`#44c4c0`, Report 04 status tokens, secret syntax tints; zero Carnelian brand tokens) and `cargo xtask tokens` emitting CSS (`extension/`, `web/`), `BasePassTokens.swift` (`platforms/apple/`), and `BasePassTokens.kt` (`platforms/android/`) with WCAG AA/AAA & APCA contrast tests.  
  *Done when:* `rune::Theme::from_json` parses both modes; CSS/Swift/Kotlin codegen is deterministic; CI contrast assertions pass AA/AAA and 3:1 control borders.
- **`T3` — Implement `basepass-theme` Rune crate** `[mvp | M | blockers: T1, T2]`  
  Implement `#![forbid(unsafe_code)]` `crates/basepass-theme` exposing `kit_theme()` (`Kit::increased_contrast().legible_text()`, `BasePassExt`), bundled WOFF2 variable fonts (`Inter`, `Space Grotesk`, `JetBrains Mono` with `rune` `woff2` feature), critically damped springs, and code-generated Lucide `rune::Icon` vectors (zero Unicode UI emojis).  
  *Done when:* `kit.text_short_of_floor().is_empty()` passes for light, dark, and increased-contrast `KitEnv`s; `rune-headless` renders all bundled fonts and icons; zero raw hex literals outside `tokens/basepass.tokens.json`.
- **`T4` — Build brand asset pipeline & 5-OS icon packs** `[v1 | M | blockers: T2, LOGO-CHOSEN]`  
  Promote the chosen round-2 logo into `assets/brand/` and `cargo xtask brand` (`resvg 0.51.0`) emitting plain-path L/XS/Mono SVGs, outlined Space Grotesk `basepass` wordmarks, `.icns`/`.icon`, `.ico` (Dark Ink tile), Linux hicolor, iOS `AppIcon.appiconset`, Android Adaptive Icon XML, and web favicons.  
  *Done when:* `cargo xtask brand` is reproducible with zero `<mask>`/`<clipPath>`/`<stroke>`/`<text>` in SVGs; all 5 OS packs pass manifest checks and 16 px/1024 px legibility checks.

---

### I2: Vault Cryptography, Domain Core & Private Base Store
**Outcome:** A Rune-free, WASM-clean domain core and Private Base-backed vault store deliver per-item AEAD, true key-evicting lock, multi-method unlock, Sends, Requests, Watchtower, portability, and Shared Vaults.

- **`T5` — Implement `basepass-crypto` per-item AEAD & secret types** `[mvp | L | blockers: T1]`  
  Build `#![forbid(unsafe_code)]` `crates/basepass-crypto` over `chacha20poly1305 0.11.0`, `blake3 1.8.9`, `sealed-envelope`, `zeroize 1.9.2`, and `secrecy 0.10.3`: `VaultItemKey`, random 256-bit `ItemKey` wrapping (AAD `vault_id||item_id||key_ver`), payload AEAD (AAD `vault_id||item_id||item_type||rev`), optional attachment keys, and redacted `SecretBox`/`SecretString` wrappers.  
  *Done when:* Native + `wasm32` round-trip/proptests pass; cross-item/vault/type/rev transplant fails AEAD verification; `Debug`/`Display` leak zero secret bytes.
- **`T6` — Implement `basepass-core` models, URI matching, generator & TOTP** `[mvp | L | blockers: T1, T5]`  
  Build `#![forbid(unsafe_code)]` `crates/basepass-core` (`wasm32`-clean, zero I/O): all typed item models, 6-mode URI matching (`url 2.5.9` + `psl 2.1.280` + bounded `regex`), unbiased `getrandom` password/PIN/`eff-wordlist 1.0.3` generator, `zxcvbn 3.1.2` strength scoring, `totp-rs 6.0.0` (`zeroize`, Steam, `otpauth://`), and `fast_qr 0.15.0`.  
  *Done when:* All 6 URI modes, RFC 6238/4226/Steam TOTP vectors, and generator distribution tests pass; `cargo check --target wasm32-unknown-unknown -p basepass-core` succeeds.
- **`T7` — Integrate stored passkey authenticator engine** `[mvp | M | blockers: T5, T6]`  
  Implement `CredentialStore` in `crates/basepass-core` over `passkey-authenticator 0.6.1` + `passkey-types 0.6.1` supporting discoverable ES256/Ed25519/RS256 passkeys, `make_credential`, `get_assertion`, monotone `sign_count`, backup flags (`BE=1, BS=1`), and CTAP2 `hmac-secret`/PRF.  
  *Done when:* Registration/assertion vectors pass on native and `wasm32`; private keys stay in `SecretBox`; RP ID rules validate via `psl`.
- **`T8` — Build `basepass-store` CRDT schema, `VaultedDatabase` & blobs** `[mvp | L | blockers: T5, T6, PB-1, PB-6]`  
  Implement `crates/basepass-store` over `PrivateBase` (blocked on `vault-facade` and `facade-blobs-kdf` merged to `privatebase` `main` per `docs/contracts/`): all 9-rule-compliant synced tables (UUIDv7 PKs, `Counter`/`Max`/`Ranked` rules), Secret Columns, Column History depths, `BlobStorageMode::Sealed` (`Eager` desktop / `OnDemand` mobile), `watch()` streams, in-memory unlocked search index, and 30-day trash purge.  
  *Done when:* All tables pass `validate_table_for_sync`; lock evicts keys, invalidates `SecretHandle`s (`E7201`), and preserves `ReceiveAndPark`; concurrent offline edits retain losing password history.
- **`T9` — Wire multi-method unlock, Recovery Kit & desktop OS adapters** `[mvp | M | blockers: T8, PB-1, PB-5, PB-6]`  
  Build `crates/basepass-platform` (blocked on `vault-facade`, `native-os-adapters`, and `facade-blobs-kdf` merged to `privatebase` `main`): Master Password (`64 MiB` desktop / `19 MiB` mobile Argon2id), Recovery Kit (24-word BIP-39, 3-word confirm, PDF/QR, offline `reset_lock_with_kit`, 72 h device removal), desktop `PB-5` adapters (`objc2-* 0.3.2` Touch ID, `windows 0.101.0` Hello `KeyCredentialManager`, Linux password + `webauthn-authenticator-rs 0.6.3` FIDO2 `hmac-secret` + `oo7 0.6.0`/headless fallback), M22 `PasskeyPrfKeyGate` double-ceremony + 90-day self-test, and process dump hardening.  
  *Done when:* Unlock/lock succeeds via password, recovery kit, and platform gates on Linux/macOS/Windows; M22 enforces `E2006`/`E2007`; headless Linux degrades cleanly.
- **`T10` — Implement BasePass Sends over `share_link`** `[mvp | M | blockers: T8, PB-3]`  
  Add Send lifecycle in `crates/basepass-store` (blocked on `link-open-counter` merged to `privatebase` `main`): copy chosen text/credential fields + optional `BlobRef` into ephemeral `send_payloads` (non-withheld, hard-deleted on expiry/revoke), create `LinkMode::View` links with `#1` fragment keys, Argon2id/BIP-39 passwords, and offline VD atomic `max_opens` (`PB-3`, with `LinkReach::Devices` guard for S3).  
  *Done when:* Text/credential/file Sends decrypt via `link-core`; VD `max_opens=1` burns offline (`E7806`); revoke deletes local `send_payloads` and remote store copy.
- **`T11` — Implement BasePass Requests over `LinkMode::Collect`** `[mvp | M | blockers: T8, PB-2]`  
  Add sensitive-data Request lifecycle in `crates/basepass-store` (blocked on `request-links` merged to `privatebase` `main`): create `data_requests` schemas, keep X-Wing `sk_req` strictly in requester's encrypted vault, poll/unwrap VD/relay sealed submissions into `data_request_submissions.payload_secret`, import as typed `vault_items`/attachments, and auto-revoke on fulfillment.  
  *Done when:* Responder seals payload + file to `pk_req` from `CollectManifestV1`; URL holder without `sk_req` cannot decrypt; requester unwraps and saves into vault.
- **`T12` — Implement Watchtower & padded HIBP breach engine** `[v1 | M | blockers: T6, T8]`  
  Build offline Watchtower (`zxcvbn 3.1.2` weak, salted local BLAKE3 reuse, aged passwords, `http://` URIs, expiring cards, static 2FA directory) and opt-in HIBP Range API (`reqwest 0.13.5` `rustls` + isolated `sha1 0.11.0`, 5-char prefix, `Add-Padding: true`, `:0` filtering).  
  *Done when:* Offline audit detects all 6 classes with zero network; mocked HIBP verifies 5-char prefix, `Add-Padding: true`, and `:0` filtering; `sha1` stays confined to `hibp`.
- **`T13` — Implement full importers & exporters (KDBX, 1PUX, BW, CXF)** `[v1 | M | blockers: T6, T7, T8]`  
  Build importers/exporters: `.kdb`/`.kdbx` v3/v4 read+write (`keepass 0.18.9`), 1Password `.1pux` & Proton Pass ZIP (`zip 9.10.1` + `serde_json`), Bitwarden JSON/encrypted JSON, Dashlane JSON/CSV, browser CSV (`csv 1.4.0`), `.privatebase-backup`, and FIDO CXF JSON (with passkeys).  
  *Done when:* All 7 competitor fixtures import with TOTP/URIs/fields/attachments intact; KDBX and CXF exports round-trip cleanly; corrupt files error gracefully.
- **`T14` — Implement Shared Vaults, RBAC & Enterprise Tenant hooks** `[v1 | L | blockers: T8, T9]`  
  Map each Shared Vault/Collection (`<=50` members) to a share-bound encrypted DB (`shares-v1` + `roles-v1`: `owner`/`admin`/`editor`/custom/`viewer`) under one `LockGroup` with `personal.db`, rotate `VaultItemKey` on eviction, support optional `tenant-v1` anchoring (never escrowing `personal.db`), and expose `.pbevidence` export.  
  *Done when:* Two-account test enforces role ACLs and eviction key rotation; `LockGroup` locks/unlocks all vaults atomically; `.pbevidence` verifies offline.

---

### I3: Local IPC, `bp` CLI, Secret Injection & SSH Agent
**Outcome:** Terminal, CI, and developer workflows work seamlessly via authenticated local IPC, the Rune-free `bp` CLI, `bp run` secret injection, and a desktop OpenSSH agent.

- **`T15` — Build `basepass-ipc` protocol & authenticated local transport** `[mvp | M | blockers: T1, T5]`  
  Implement `#![forbid(unsafe_code)]` `crates/basepass-ipc` JSON framing and `interprocess 2.4.11` transport in `crates/basepass-platform` (`0600` Unix socket / Windows Named Pipe user-SID DACL), `SO_PEERCRED`/`LOCAL_PEERCRED`/PID peer checks, and X25519 + XChaCha20-Poly1305 paired session handshake.  
  *Done when:* Cross-process IPC passes on Linux/macOS/Windows; unpaired or foreign-UID peers fail closed; session keys zeroize on disconnect.
- **`T16` — Build `bp` CLI core & concealed clipboard** `[mvp | L | blockers: T8, T9, T10, T11, T15]`  
  Implement `crates/basepass-cli` (`bp` + `basepass` alias, zero Rune deps) with `clap 4.6.10`, `clap_complete 4.6.12`, `inquire 0.9.5`, `owo-colors 4.4.2`, `dirs 7.0.0`, and `arboard 3.7.0` (OS concealed hints + detached BLAKE3-checked auto-clear): auth/session, `vault`, `item`, `totp`, `passkey`, `generate`, `attachment`, `send`, `request`, `sync`, `device`, basic export, completions, IPC biometric delegation, headless `BP_SESSION`, and exit codes `0`–`6`.  
  *Done when:* Integration tests pass in IPC and `--no-ipc` headless modes; secrets stay hidden unless `--reveal`/`--field`; auto-clear preserves unrelated user copies.
- **`T17` — Add `bp read`, `inject`, `run`, `health` & full CLI import/export** `[v1 | M | blockers: T12, T13, T16]`  
  Add `bp://vault/item/field` (`bp read`), `bp inject`, `bp run --env-file ... -- <cmd>` (env injection + stdout/stderr secret masking, zero temp files), `BP_SERVICE_TOKEN` CI mode, `bp health [--compromised]`, and full `bp import`/`export` for all `T13` formats.  
  *Done when:* `bp run` injects and masks secrets with zero disk writes; `bp health` outputs table/JSON diagnostics; CLI import/export passes all formats.
- **`T18` — Implement desktop OpenSSH agent & Git commit signing** `[v1 | M | blockers: T15, T16]`  
  Build `bp ssh-agent` using `ssh-agent-lib 0.5.x` + `ssh-key 0.6.7` over Unix socket / Windows Named Pipe (`\\.\pipe\openssh-ssh-agent`) serving vault Ed25519/RSA/ECDSA keys for SSH auth and `git commit -S` with desktop approval via `basepass-ipc`.  
  *Done when:* `ssh-add -L`, SSH auth, and `git commit -S` verify using a vault Ed25519 key while private keys stay sealed; locking immediately blocks signing.

---

### I4: Rune Desktop & Responsive Mobile GUI
**Outcome:** One 120 Hz Rune GPU codebase delivers the Resend-meets-theuth Faience experience across wide desktop, tablet, and mobile viewports with hardened secret controls and desktop shell integration.

- **`T19` — Build Rune app shell, lock screen & 3-pane vault workspace** `[mvp | L | blockers: T3, T8, T9]`  
  Implement `crates/basepass-app` (lean `rune` + `woff2`, `rune-kit-core` `default-features = false`): `VaultSession::{Locked, Unlocked(ZeroizingVaultState)}`, Faience eclipse lock screen (`TextInput::secure`, biometric/passkey triggers, `rejected-shake`, Recovery Kit flow), 3-pane `SplitView` (`Sidebar`, `El::virtual_rows` 10k+ list, Resend-style Secret Wells, character-class password syntax, `TextArea` with `return_inserts_newline(true)`), and `watch()` bindings.  
  *Done when:* `rune-headless --snap` tests pass with `App::strict_keys(true)`; lock drops/zeroizes state immediately; 10k-item list runs at 0% idle CPU.
- **`T20` — Build TOTP, generator, attachments, Sends & Requests views** `[mvp | M | blockers: T6, T10, T11, T19]`  
  Add live TOTP `ProgressCircle` (`Live<f32>` zero-rebuild ticks, `<5s` urgency), generator popover (`zxcvbn` meter, colored preview), `BlobRef` attachment upload/preview, Send cards with `fast_qr` QR view, and Request creation/inbox/save-to-vault flows.  
  *Done when:* Tests cover all 5 feature views; every status pairs icon + text unconditionally (WCAG 1.4.1); all crypto/blob work runs off the UI thread.
- **`T21` — Wire desktop security, tray, shortcuts, Quick Access & IPC server** `[mvp | M | blockers: T15, T19]`  
  Wire `Tx::copy_secret` + countdown `ToastStack`, `App::exclude_from_capture` (macOS/Windows, N/A Linux), `App::on_power` + `system_idle_time()` auto-lock, `Tray` (Linux `host_shown` guard), `GlobalShortcuts` + `ShortcutRecorder`, floating Quick Access `Overlay`, native menu bar, platform chrome/Linux SSD-vs-CSD titlebar, and `basepass-ipc` approval server.  
  *Done when:* Sleep/screen-lock/idle events lock vault; Quick Access searches/copies/dismisses cleanly; desktop app serves authenticated CLI/SSH IPC requests.
- **`T22` — Build Watchtower, Shared Vaults, Import/Export & Passkeys UI** `[v1 | M | blockers: T12, T13, T14, T19]`  
  Build sortable `Table` Watchtower dashboard, vault switcher + Shared Vault RBAC manager + `.pbevidence` export, stored Passkey inventory, Import/Export wizard, item history restore drawer, and Settings (theme/a11y/lock/sync/devices).  
  *Done when:* `--snap` tests cover all v1 screens; viewer-role vaults disable edits; history drawer restores prior passwords.
- **`T23` — Implement responsive mobile & tablet layouts in `basepass-app`** `[mvp | M | blockers: T19, T20]`  
  Add `<640 pt` phone `NavigationStack` + bottom 4-tab bar, `640–959 pt` `MasterDetail` + `Drawer`, `SwipeRow`, bottom `Sheet`, `NumberPad` PIN, `Cx::safe_area()` + `keyboard_inset()`, `44 pt` touch targets (`with_touch_controls(true)`), `2.0x` text-scale reflow, and Android Back (`Key::Escape`) handling.  
  *Done when:* `--snap` passes at `390x844`, `768x1024`, and `1440x900` across `2.0x` text scale and reduced motion with zero hover-only actions.

---

### I5: Mobile Native Hosts & OS Autofill / Passkey Extensions
**Outcome:** Development builds run natively on iOS, macOS, Android, Windows, and Linux with thin OS-native credential/passkey extensions backed by one lean UniFFI Rust core.

- **`T24` — Build Rune-free `basepass-ffi` UniFFI (`0.31.0`) facade** `[v1 | M | blockers: T7, T8, T9, PB-7]`  
  Create `crates/basepass-ffi` (blocked on `mobile-cross-ci` merged to `privatebase` `main`; `uniffi =0.31.0`, zero `rune`, `release-small` + `panic = "unwind"`) exposing `19 MiB` mobile unlock, URI/domain lookup, TOTP, `passkey-authenticator` ceremonies, and `BiometricProvider`/`PasskeyAuthenticator`/`PlatformKeyStore` callback traits with Swift + Kotlin bindings.  
  *Done when:* Swift & Kotlin bindings generate cleanly; iOS/Android targets cross-compile; extension-path RSS stays `<25 MiB`.
- **`T25` — Build Apple Xcode host & AutoFill / Passkey extension (dev builds)** `[v1 | L | blockers: T23, T24, PB-4, PB-7]`  
  Create multiplatform `platforms/apple/` Xcode project (blocked on `keychain-access-group` and `mobile-cross-ci` merged to `privatebase` `main`) embedding `RuneHostView` + `willResignActive` privacy shield, `BGAppRefreshTask` (`sync_for_at_most`) + APNs wake, reusing Private Base's `AppleBiometricProvider.swift`/`PasskeyAuthenticatorApple.swift` (`sdks/swift/`) with `kSecAttrAccessGroup` (`PB-4`), and SwiftUI `BasePassCredentialProvider.appex` (`ASCredentialProviderViewController` + `ASCredentialIdentityStore` + CXP) linking `BasePassFFI.xcframework` + `BasePassTokens.swift`.  
  *Done when:* Local macOS and iOS Simulator dev builds launch Rune app and complete password, TOTP, and passkey fill in extension under 30 MiB RSS.
- **`T26` — Build Android Gradle host, `AutofillService` & `CredentialProvider`** `[v1 | L | blockers: T23, T24, PB-7]`  
  Create `platforms/android/` Gradle/Kotlin project (blocked on `mobile-cross-ci` merged to `privatebase` `main`) compiling one combined `libbasepass_android.so` (`cargo-ndk` for `RuneView` + UniFFI), calling `init_android_keystore_raw` in `Application.onCreate()`, reusing `AndroidBiometricProvider.kt`/`PasskeyAuthenticatorAndroid.kt` (`sdks/kotlin/`), adding `BasePassAutofillService` (API 26+), `BasePassCredentialProviderService` (API 34+ passkeys + CXP), `WorkManager` + FCM wake, `FLAG_SECURE`, `data_extraction_rules.xml`, and `BasePassTokens.kt`.  
  *Done when:* Debug APK installs on API 26/34 emulators; `BiometricPrompt` `CryptoObject`, `AutofillService`, and `CredentialProviderService` succeed; backup exclusions verified.
- **`T27` — Build Windows 11 Passkey Plugin & dev MSIX** `[v1 | M | blockers: T7, T9, T15, T21]`  
  Implement `crates/basepass-win-plugin` (`windows 0.101.0` COM server for `WebAuthNPluginAddAuthenticator` delegating over `basepass-ipc` with Windows Hello) + `platforms/windows/AppxManifest.xml` and local self-signed dev MSIX script.  
  *Done when:* Dev MSIX sideloads on Win11 24H2+, registers under Passkeys settings, and completes `MakeCredential`/`GetAssertion` via CredUI.
- **`T28` — Build Linux native packages & desktop manifests** `[v1 | S | blockers: T16, T21]`  
  Create `platforms/linux/` `.deb`, `.rpm`, and `AppImage` packaging shipping `basepass-app`, `bp`, `.desktop`, browser `NativeMessagingHosts` templates, and FIDO2 `hidraw`/Flatpak portal docs.  
  *Done when:* All 3 package formats build in CI and verify cleanly in clean Linux containers.

---

### I6: Browser Extension, Native Messaging & Web Portals
**Outcome:** All major desktop browsers and Safari get fast WASM-backed autofill and passkey support, and Send/Request recipients get zero-knowledge branded web portals.

- **`T29` — Build `basepass-wasm` browser crypto & vault core** `[v1 | M | blockers: T6, T7, T8]`  
  Implement `crates/basepass-wasm` (`wasm-bindgen =0.2.130`, `panic = "abort"`, zero `rune`) wrapping `basepass-core`, `basepass-crypto`, `passkey-authenticator`, and `privatebase-wasm` for URI matching, TOTP, generator, passkey signing, and Standalone Mode IndexedDB/OPFS sync + PRF unlock.  
  *Done when:* `wasm32` build stays `<1.5 MiB` gzipped; `wasm-bindgen-test` verifies URI match, TOTP, passkey assertion, and Standalone unlock.
- **`T30` — Build `basepass-native-host` WebExtension bridge** `[v1 | S | blockers: T15]`  
  Implement lightweight pure-Rust `crates/basepass-native-host` (u32-LE JSON over `stdin`/`stdout`) bridging browser extensions to `basepass-app` over `basepass-ipc` with X25519 pairing verification and `bp browser install`.  
  *Done when:* Framing tests handle 1 MiB + clean EOF; pairing rejects unpaired callers; binary integrates into desktop installers.
- **`T31` — Build MV3 cross-browser extension & Safari Web Extension** `[v1 | L | blockers: T2, T25, T29, T30]`  
  Build `extension/` (TypeScript + Vite/WXT + `basepass-wasm` + Faience CSS tokens) for Chrome, Edge, Brave, Firefox, and Safari (`platforms/apple/BasePassSafariExtension.appex`): form detection, Shadow DOM dropdown, `navigator.credentials` passkey interception, `<50 ms` popup, Paired Mode, and Standalone Mode.  
  *Done when:* Builds cleanly for all 5 browsers; popup opens in `<50 ms`; login/TOTP/passkey autofill passes and cross-origin iframe negative tests fail closed.
- **`T32` — Build branded static WASM Send & Request web portals** `[v1 | M | blockers: T2, T10, T11, PB-2, PB-3]`  
  Build static `web/send/` and `web/request/` (blocked on `request-links` and `link-open-counter` merged to `privatebase` `main`) linking `link-core`/`link-web` WASM + Faience CSS tokens, strict CSP, `no-referrer`, `no-store`, SRI pins, Send decrypt/download/countdown (`PB-3` burn-after-read), Request form sealing to `pk_req` (`PB-2`), and `.well-known` Apple/Android templates.  
  *Done when:* Headless Playwright tests decrypt password/1-view Sends and submit sealed Requests with zero plaintext on the wire; security headers verified.

---

### I7: Security Review & Multi-Platform E2E Verification
**Outcome:** BasePass's cryptography, IPC, extension boundaries, and every target platform family pass formal threat modeling and automated end-to-end tests.

- **`T33` — Conduct security review & threat-model audit** `[v1 | M | blockers: T5, T8, T9, T10, T11, T15, T24, T31, T32]`  
  Author `docs/threat-model.md` and audit `ItemKey` AAD, `VaultedDatabase` key eviction/zeroization, M22 passkey PRF, `LinkMode::Collect` `pk_req` pinning & web-portal trust model, `basepass-ipc` peer auth, browser iframe isolation, Rune secure-input/a11y/IME redaction, `cargo audit`/`cargo deny`, and 5-OS disclosures.  
  *Done when:* Threat model covers all boundaries and residual risks; zero High/Critical findings remain; `cargo audit` and `cargo deny check` pass in CI.
- **`T34` — End-to-end test suite: Desktop (Linux, macOS, Windows)** `[v1 | M | blockers: T16, T17, T18, T21, T22, T27, T28]`  
  Automated desktop E2E suite on Linux, macOS, and Windows covering vault lock/unlock key eviction, multi-device CRDT sync + history merge, Rune `--snap` + Quick Access + clipboard clear, `bp` CLI + `bp run` + `bp ssh-agent` + IPC approval, Watchtower/HIBP mock, Shared Vault RBAC, and import/export.  
  *Done when:* Passes on all 3 desktop CI runners with zero secret leakage in logs/dumps and all core journeys verified.
- **`T35` — End-to-end test suite: Mobile (iOS & Android)** `[v1 | M | blockers: T25, T26, PB-7]`  
  Automated `XCUITest` (iOS Simulator) and Gradle instrumented tests (Android API 26 & 34; blocked on `mobile-cross-ci` merged to `privatebase` `main`) covering onboarding + Recovery Kit, phone/tablet layouts + `2.0x` scale, `19 MiB` unlock, `ReceiveAndPark` + `sync_for_at_most`, OS autofill/passkey fill flows, and iOS extension memory profiling.  
  *Done when:* Passes on iOS Simulator and Android emulators; iOS extension peak RSS `<30 MiB`; Android backup exclusion and `FLAG_SECURE` verified.
- **`T36` — End-to-end test suite: Browser Extension & Web Portals** `[v1 | M | blockers: T31, T32, T34]`  
  Playwright/WebDriver E2E tests for Chromium & Firefox MV3 extension (Paired + Standalone modes), login/TOTP/passkey fill, cross-origin iframe refusal, and Send/Request portal flows against local Private Base relay/VD.  
  *Done when:* Passes on Chromium and Firefox in CI; phishing negative tests fail closed; Send burn-after-read and Request requester-only decryption succeed.

---

### I8: Signed Release Builds, On-Device Entitlements & Store Distribution
**Outcome:** Production-signed binaries, verified on-device entitlements (Apple App Groups, Windows MSIX TPM Hello, Android Play Block Store), and store submissions ship once signing accounts exist.

- **`T37` — Apple signing, on-device App Groups & App Store / notarized release** `[v1 | M | blockers: T4, T25, T33, T35, PB-4, SIGNING-ACCOUNTS]`  
  Configure Apple Team ID, `group.io.basepass.vault`, Keychain Access Group (`keychain-access-group` merged to `privatebase` `main`), `webcredentials:basepass.app`, macOS notarization, and TestFlight/App Store submissions; verify physical iPhone/Mac Face ID/Touch ID Keychain sharing into AutoFill/Safari extensions, iCloud `PlatformKeyStore`, and iOS 18+/macOS 15+ passkey PRF.  
  *Done when:* macOS build passes `spctl --assess`; physical iPhone & Mac verify extension Keychain sharing and PRF; store uploads pass cleanly.
- **`T38` — Windows MSIX, Play Store & browser extension store submission** `[v1 | M | blockers: T4, T26, T27, T31, T33, T34, T35, T36, SIGNING-ACCOUNTS]`  
  Configure Windows Azure Trusted Signing / EV MSIX (physical Win11 24H2+ TPM Hello + Passkey Plugin verification), Play App Signing + production `assetlinks.json` (physical Android Block Store E2EE & Credential Manager), and Chrome/Firefox/Edge store packages.  
  *Done when:* Signed MSIX passes SmartScreen + Win11 Passkey Plugin; signed AAB passes Play internal track + physical device checks; browser store linters pass.

---

### I9: Post-v1 Expansion (Travel Mode, Emergency Access & Linux Phase-2)
**Outcome:** Post-v1 security workflows and opt-in Linux desktop integrations ship cleanly without blocking or destabilizing the v1 launch.

- **`T39` — Implement Travel Mode selective vault purge & re-sync** `[later | M | blockers: T14, T22]`  
  Mark travel-safe vaults, securely wipe non-travel local DBs/sidecars/keystore slots on activation, and cleanly re-sync from peers/VD on return.  
  *Done when:* Zero non-travel files/slots remain on disk while active; disabling restores all vaults with zero data loss.
- **`T40` — Implement Emergency Access & guardian recovery** `[later | M | blockers: T9, T14]`  
  Build trusted-contact Emergency Access (configurable N-day wait + owner veto) on Private Base's delayed-removal / guardian factor seam (`contract-recovery.md` §10).  
  *Done when:* Tests verify request initiation, owner veto, and timeout cryptographic key release with zero server plaintext.
- **`T41` — Implement Linux Secret Service provider & Polkit/`fprintd` unlock** `[later | M | blockers: T15, T21, T28]`  
  Add opt-in Linux `org.freedesktop.secrets` D-Bus provider (`zbus`/`oo7`) and opt-in Polkit/`fprintd` session-only quick-unlock (with cold-unlock unchanged and explicit threat-model disclosure).  
  *Done when:* `secret-tool` works while unlocked; Polkit/`fprintd` unlocks active sessions without persisting unwrapped keys across reboot.

---

## 5. Risks & Mitigations

| Risk | Severity | Affected Tasks | Mitigation |
| :--- | :---: | :--- | :--- |
| **Private Base branches (`PB-1`..`PB-7`) merge order & schedule pressure** | **High** | T8–T11, T24–T26, T32, T35, T37 | Parallelize unblocked `T1`–`T7`, `T15` immediately while approved branches (`vault-facade`, `request-links`, `link-open-counter`, `keychain-access-group`, `native-os-adapters`, `facade-blobs-kdf`, `mobile-cross-ci`) land on `privatebase` `main`; develop against `privatebase/docs/contracts/` specs early. |
| **Private Base branch slip (or `known-gaps #7` deferred) — degraded v1 fallback scope** | **High** | T8–T11, T14, T24–T26, T32, T35, T37 | **Per-task fallback if a branch slips:** **`PB-1` (`vault-facade` defers `known-gaps #7` → `T14`):** lock/unlock all vaults of an account atomically via `LockGroup` (no mixed locked/unlocked multi-vault sessions). **`PB-2` (`request-links` → `T11`, `T32`):** defer BasePass Requests to post-v1 while shipping core vault + Sends. **`PB-3` (`link-open-counter` → `T10`, `T32`):** ship Sends without offline VD `max_opens` (use `LinkReach::Devices` live-device mode for burn-after-read; expiry + password + revoke for offline VD Sends). **`PB-4` (`keychain-access-group` → `T25`, `T37`):** ship main iOS/macOS apps normally while AutoFill extension requires manual Master Password unlock (or defers shared biometric Keychain unlock). **`PB-5` (`native-os-adapters` → `T9`):** implement desktop Touch ID / Windows Hello / Passkey PRF adapters directly in `crates/basepass-platform` (or launch desktop with Master Password + FIDO2 `hmac-secret` + Recovery Kit first; iOS/Android reuse existing `privatebase/sdks/` adapters). **`PB-6` (`facade-blobs-kdf` → `T8`, `T9`):** call `db.database()` escape hatch for blobs/`sync_for_at_most`, pass mobile 19 MiB KDF via `sync-engine`, and build `PasskeyPrfKeyGate` in `basepass-platform`. **`PB-7` (`mobile-cross-ci` → `T24`–`T26`, `T35`):** run iOS/Android cross-compile CI and `<30 MiB` RSS profiling directly inside BasePass CI (`T1`/`T35`). |
| **Rune `dev` branch API churn & build RAM spikes (18–23 GB)** | **High** | T1, T3, T19–T23 | Pin single git `rev`; isolate all `rune` imports inside `basepass-app`/`basepass-theme`; enforce line-tables/split-debuginfo profiles and `cargo tree -d` from T1. |
| **iOS AutoFill extension OOM Jetsam (~30–60 MiB cap)** | **High** | T24, T25, T35 | Zero `rune` inside `.appex`; enforce `19 MiB` mobile Argon2id (`PB-6`), `release-small`, and `<30 MiB` RSS profiling gate in `T24`/`T35`. |
| **Signing accounts delayed (`SIGNING-ACCOUNTS`)** | **Medium** | T37, T38 | Decoupled into isolated item **I8**; full simulator/emulator/dev-signed MSIX/Linux E2E (`T34`–`T36`) completes unblocked first. |
| **Platform asymmetries (Linux no hardware biometrics/OS autofill; iOS <18 / macOS <15 no PRF; Android <14 no passkey provider)** | **Medium** | T9, T25–T28, T33 | Honest capability disclosures in Settings; Linux v1 uses Master Password + FIDO2 `hmac-secret` + Browser Extension + Quick Access; M22 enforces non-passkey backup factor everywhere. |
| **Rune a11y visual flags return `false` on Android/iOS (`differentiate_without_color`, `system_screen_reader`)** | **Medium** | T3, T19, T20, T23 | Ship status icons + text labels unconditionally on all 5 OSes (never gate on `differentiate_without_color()`); provide explicit in-app a11y toggles. |
| **Android Auto Backup uploading `.privatebase-lock` / account sidecars** | **High** | T26, T35 | Ship mandatory `data_extraction_rules.xml` & `fullBackupContent` exclusions in `platforms/android/` and assert them in `T35`. |
| **Browser extension / Send & Request web-portal compromise** | **High** | T31, T32, T33, T36 | Strict CSP, `no-referrer`, `no-store`, SRI pins, reproducible static builds, cross-origin iframe negative tests, and native-app link handling option. |

---

## 6. Open Questions for the Owner

1. **Production domains & `.well-known` hosting:** Confirm `basepass.app`, `send.basepass.app`, and `request.basepass.app`, and whether `/.well-known/apple-app-site-association` and `/.well-known/assetlinks.json` are hosted on `basepass.app` directly or via Private Base custom-domain routing.
2. **Offline-only / self-hosted bootstrap:** Should BasePass allow 100% offline / LAN P2P / personal-VD use without ever signing into Private Base Hosted Auth, with Hosted Auth + VD as the default BasePass Cloud tier?
3. **Headless Linux CLI keystore behavior:** When `bp` runs over SSH or in CI with no D-Bus Secret Service daemon, should it allow password-only `.privatebase-lock` (Argon2id-only) by default or require an explicit `--no-keyring` opt-in / `oo7` encrypted file backend?
4. **Per-item `ItemKey` crypto layer:** Confirm adopting random 256-bit per-item `ItemKey`s (`XChaCha20-Poly1305` + row/rev-binding AAD) inside Private Base Secret Columns from day 1 to block ciphertext swapping and avoid a future schema migration.
5. **`MPL-2.0` license approval for `webauthn-authenticator-rs`:** Confirm `MPL-2.0` (file-level copyleft, matching `uniffi` and `webauthn-rs` already accepted in Private Base) is acceptable for desktop FIDO2 `hmac-secret` + Windows `webauthn.dll`, or if MIT-only (`ctap-hid-fido2` + direct Win32 calls) is required.
6. **Apple UI typography & system materials:** Use bundled `Inter Variable` uniformly on all 5 OSes (Resend consistency + deterministic `--snap` tests) or native San Francisco on macOS/iOS; and keep opaque warm mineral surfaces everywhere or opt into macOS Liquid Glass / Windows Mica?
7. **Default first-launch theme polarity:** Follow OS `System` appearance (with Dark Ink `#12100e` fallback on minimal Linux WMs) or default first launch to Dark Mode?
8. **Browser extension Standalone Mode in v1:** Ship both Paired Mode (desktop IPC + biometrics) and Standalone Mode (`privatebase-wasm` direct sync) enabled in v1, or keep Standalone Mode behind a beta flag initially?
9. **Minimum Apple OS baselines & Private Base brand drift:** Confirm iOS 17+/macOS 14+ for stored passkey autofill and iOS 18+/macOS 15+ for native passkey PRF unlock; and confirm with the Private Base team whether Private Base's currently deployed Carnelian tokens will migrate back to Malachite (`#2f5d4a`/`#4a8a6e`).
