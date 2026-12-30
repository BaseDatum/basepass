<!-- SPDX-FileCopyrightText: 2026 BaseDatum -->
<!-- SPDX-License-Identifier: Apache-2.0 OR MIT -->

# Wave 6 Lane Report — `W6-DEPS` (Seam `W6-S3`)

- **Lane:** `W6-DEPS`
- **Seam:** `W6-S3` — Dependency Advisory Remediation & Documented Ignores
- **Contract:** `docs/contracts/wave-6.md` (base commit `adba072` / `e26e4d1`)
- **Date:** 2026-12-30

---

## 1. Summary & Owned Files Written

Remediated both BasePass-owned `cargo audit` advisories (`RUSTSEC-2026-0387` on `crypto-bigint 0.5.5` and `RUSTSEC-2023-0071` on `rsa 0.9.10`) by upgrading `crates/basepass-ssh` to `ssh-key 0.7.1`, `ssh-agent-lib 0.7.0-rc.0`, `rsa 0.10.0`, and `sha2 0.11.3` (which also removes `elliptic-curve 0.13.8`, `p256 0.13.2`, `p384 0.13.1`, `p521 0.13.3`, `rsa 0.9.10`, and `crypto-bigint 0.5.5` completely from the workspace dependency graph), migrated `rand_core 0.10.1` test RNG calls from removed `OsRng` to `UnwrapErr(SysRng)` / `SysRng`, and documented the remaining 3 unfixable upstream Linux D-Bus advisories (`RUSTSEC-2026-0740`, `RUSTSEC-2026-0724`, `RUSTSEC-2026-0741`) in `deny.toml` and `.cargo/audit.toml`.

### Exact Owned Files Created / Modified

| File | Action | Summary |
|---|---|---|
| `crates/basepass-ssh/Cargo.toml` | Modified | Upgraded `rsa` (`0.10.0`, `default-features = false`, `features = ["std", "pkcs1v15"]`), `sha2` (`0.11.3`), `ssh-agent-lib` (`0.7.0-rc.0`), `ssh-key` (`0.7.1`, preserving exact features without `sha1`); replaced dev-dep `ssh-key = { version = "0.6.7", features = ["getrandom"] }` with `getrandom = { version = "0.4.4", features = ["sys_rng"] }`. |
| `crates/basepass-ssh/src/keys.rs` | Modified | Migrated `pk.comment().trim()` to `pk.comment().as_str_lossy().trim()` for `ssh-key 0.7`'s `Comment` type; replaced `rsa::RsaPrivateKey::from_components` + `rsa::BigUint` with `rsa::PrivateKey::try_from(key)` (`rsa 0.10.0`) + `SigningKey::<sha2::Sha256|Sha512>` while preserving the `MIN_RSA_KEY_BITS = 2048` floor and strict SHA-1 `ssh-rsa` rejection. |
| `crates/basepass-ssh/src/git.rs` | Modified | Updated RSA Git `SSHSIG` comment to document the 2048-bit RSA floor + explicit RFC 8332 `rsa-sha2-512` path (`sign_rsa_with_hash`) under `ssh-key 0.7.1` / `rsa 0.10.0`. |
| `crates/basepass-ssh/src/agent.rs` | Verified (no edit needed) | Audited every `ssh-agent-lib 0.7.0-rc.0` (`Session`, `Identity`, `SignRequest`, `PublicCredential`, `AgentError`, `#[ssh_agent_lib::async_trait]`), `ssh-key 0.7.1`, and `sha2 0.11.3` (`hex::encode(Sha256::digest(...))`) symbol; 100% source-compatible as-is. |
| `crates/basepass-ssh/tests/ssh_agent_integration.rs` | Modified | Migrated `OsRng` -> `UnwrapErr(SysRng)` for `PrivateKey::random` and `SysRng` for `PrivateKey::encrypt` (`getrandom 0.4.4` + `rand_core 0.10.1`); added explicit regression assertions verifying `ssh-key 0.7.1` strictly rejects legacy SHA-1 `ssh-rsa` on both signing and verification. |
| `crates/basepass-app/tests/e2e_desktop_rune.rs` | Modified | Strictly updated the two `OsRng` lines (`use basepass_ssh::ssh_key::rand_core::UnwrapErr;` + `use getrandom::SysRng;` and `PrivateKey::random(&mut UnwrapErr(SysRng), Algorithm::Ed25519)`). |
| `deny.toml` | Modified | Added SPDX header; added structured `cargo-deny` v2 `[advisories].ignore` entries for upstream `RUSTSEC-2026-0740`, `RUSTSEC-2026-0724`, `RUSTSEC-2026-0741` plus offline build-tool `RUSTSEC-2026-0206` (`xtask` -> `rustybuzz 0.20.1`); zero ignores for `RUSTSEC-2026-0387` or `RUSTSEC-2023-0071`; added permissive SPDX licenses `"0BSD"`, `"MIT-0"`, and `"Unlicense"` already present in `Cargo.lock` so `cargo deny check licenses` passes in CI. |
| `.cargo/audit.toml` | Created | Created with SPDX header and reasoned `[advisories].ignore` for the 3 unfixable upstream `zbus 4.4.0` / `zvariant 4.2.0` advisories (`RUSTSEC-2026-0740`, `RUSTSEC-2026-0724`, `RUSTSEC-2026-0741`) with exact dependency chains, risk mitigations, and removal triggers. |
| `lane-reports/W6-DEPS.md` | Created | This lane report. |

---

## 2. Public API Exposed & Frozen Seam Compliance

All frozen public re-exports and function signatures in `crates/basepass-ssh/src/lib.rs` remain 100% preserved:

- Types & traits: `SshAgentError`, `BasePassSshAgent`, `SshApprovalGate`, `SshSignApprovalRequest`, `SshPublicKeyEntry`, `SshSignPurpose`, `SshSignedBlob`, `SshAgentEndpoint`, `SshAgentServerHandle`.
- Functions: `classify_ssh_sign_payload`, `compute_ssh_fingerprint`, `parse_vault_ssh_public_key`, `sign_ssh_payload`, `sign_git_sshsig`, `verify_git_sshsig`, `render_allowed_signers`, `render_git_ssh_signing_config`, `default_ssh_agent_endpoint`.
- Constants & crate re-exports: `DEFAULT_SSH_AGENT_SOCKET_FILENAME`, `SSHSIG_MAGIC_PREAMBLE`, `GIT_SSHSIG_NAMESPACE`, `async_trait`, `ssh_agent_lib` (`0.7.0-rc.0`), `ssh_key` (`0.7.1`).
- Security & architecture invariants:
  - `#![forbid(unsafe_code)]` preserved across `crates/basepass-ssh` and `crates/basepass-app/tests/e2e_desktop_rune.rs`.
  - 100% Rune-free and server-free (`basepass-ssh` remains strictly local Unix socket / Windows named pipe).
  - Zero `.unwrap()`/`.expect()` outside tests; zero `todo!()`/`unimplemented!()`.
  - Legacy SHA-1 `ssh-rsa` remains strictly rejected (`ssh-key`'s `sha1` feature is NOT enabled; `flags == 0` upgrades to `rsa-sha2-512`).
  - `MIN_RSA_KEY_BITS = 2048` floor remains enforced via `rsa::PrivateKey::size().saturating_mul(8) < MIN_RSA_KEY_BITS` for both SSH agent signing and Git `SSHSIG` signing.

### Advisory Disposition Matrix

| Advisory ID | Crate (Before) | Disposition | After Wave 6 |
|---|---|---|---|
| `RUSTSEC-2026-0387` | `crypto-bigint 0.5.5` (via `ssh-key 0.6.7` -> `p256/p384/p521 0.13` -> `elliptic-curve 0.13.8`) | **ELIMINATED locally** | Only `crypto-bigint 0.7.12` (`>= 0.7.6`) remains in `Cargo.lock` |
| `RUSTSEC-2023-0071` | `rsa 0.9.10` (via `basepass-ssh` & `ssh-key 0.6.7`) | **ELIMINATED locally** | Only `rsa 0.10.0` (`>= 0.10.0`) remains in `Cargo.lock` |
| `RUSTSEC-2026-0740` | `zbus 4.4.0` (via `privatebase@f51b6f8f` -> `encrypted-sqlite` -> `keyring 3.6.3` -> `secret-service 4.0.0`) | **Documented ignore** (`deny.toml` + `.cargo/audit.toml`) | Tracked in Upstream Ask #1; remove when `privatebase` bumps `keyring`/`secret-service` to `zbus >= 5.19.2` (or `oo7`) |
| `RUSTSEC-2026-0724` | `zbus 4.4.0` (same chain) | **Documented ignore** (`deny.toml` + `.cargo/audit.toml`) | Tracked in Upstream Ask #1; remove when `privatebase` bumps to `zbus >= 5.19.1` (or `oo7`) |
| `RUSTSEC-2026-0741` | `zvariant 4.2.0` (same chain -> `zbus 4.4.0`) | **Documented ignore** (`deny.toml` + `.cargo/audit.toml`) | Tracked in Upstream Ask #1; remove when `privatebase` bumps to `zvariant >= 5.15.2` (or `oo7`) |
| `RUSTSEC-2026-0206` | `rustybuzz 0.20.1` (informational `unmaintained`, direct dep of offline `xtask` only) | **Documented ignore in `deny.toml` only** | Never linked into any shipping binary; remove when `xtask` migrates to `harfrust` |

---

## 3. Dependency Asks (for Integrator)

1. **`crates/basepass-app/Cargo.toml` (`[dev-dependencies]`):** Add `getrandom = { version = "0.4.4", features = ["sys_rng"] }` (verified in `~/.cargo/registry/src/index.crates.io-1949cf8c6b5b557f/getrandom-0.4.4` and Contract §6.3.1 / §8.1), required by `crates/basepass-app/tests/e2e_desktop_rune.rs` for `getrandom::SysRng` with `ssh-key 0.7.1`'s `rand_core 0.10.1`.
2. **Root `Cargo.lock`:** Regenerate via normal Integrator workspace check/test so `ssh-key 0.7.1`, `ssh-agent-lib 0.7.0-rc.0`, `rsa 0.10.0`, and `sha2 0.11.3` resolve and `crypto-bigint 0.5.5` + `rsa 0.9.10` are removed from `Cargo.lock`.
3. **No root `Cargo.toml` changes required** for `W6-DEPS` (`basepass-ssh` owns its leaf manifest, and `privatebase@f51b6f8f` pin remains untouched).

---

## 4. Glue / Non-Owned File Requests (for Integrator)

Exact minimal diff requested in `crates/basepass-app/Cargo.toml` (`[dev-dependencies]`):

```diff
 [dev-dependencies]
+getrandom = { version = "0.4.4", features = ["sys_rng"] }
 rune = { workspace = true, features = ["cpu-boot", "headless"] }
 rune-headless.workspace = true
 tempfile = "3.27.0"
```

Integrator verification commands (Contract §11A.2):
```bash
CARGO_BUILD_JOBS=4 CARGO_TARGET_DIR=/Users/sky/Develop/skymoore/basepass/target cargo tree -i crypto-bigint
CARGO_BUILD_JOBS=4 CARGO_TARGET_DIR=/Users/sky/Develop/skymoore/basepass/target cargo tree -i rsa
cargo audit
CARGO_BUILD_JOBS=4 CARGO_TARGET_DIR=/Users/sky/Develop/skymoore/basepass/target cargo test -p basepass-ssh
CARGO_BUILD_JOBS=4 CARGO_TARGET_DIR=/Users/sky/Develop/skymoore/basepass/target cargo test -p basepass-app --test e2e_desktop_rune
```

---

## 5. APIs & Tool Versions Verified vs Assumed

### Verified Directly Against Local Registry / `docs.rs` / Local Advisory DB / `Cargo.lock`

- **`ssh-key 0.7.1`:** Verified against local `~/.cargo/registry/src/index.crates.io-1949cf8c6b5b557f/ssh-key-0.7.0` + exact source diff fetched from `docs.rs/crate/ssh-key/0.7.1/source/`:
  - `PublicKey::comment(&self) -> &Comment` (`Comment::as_str_lossy(&self) -> &str`, NOT `&str` — caught and fixed in `keys.rs:226`).
  - `TryFrom<&RsaKeypair> for rsa::PrivateKey` passes `[Uint::from(&key.private.p), Uint::from(&key.private.q)]` (`[p, p]` bug fixed).
  - `impl Signer<Signature> for (&RsaKeypair, Option<HashAlg>)` and `Verifier<Signature> for RsaPublicKey` reject `None` (SHA-1 `ssh-rsa`) when feature `sha1` is not enabled.
  - `PrivateKey::random<R: CryptoRng + ?Sized>`, `PrivateKey::encrypt<R: TryCryptoRng + ?Sized>`, `PrivateKey::decrypt`, `SshSig::{sign, signed_data, new, from_pem, to_pem}`, `PublicKey::verify`, `Signature::new`, `Signature::try_from(&[u8])`, `Signature::encode`.
- **`rsa 0.10.0`:** Verified directly in `~/.cargo/registry/src/index.crates.io-1949cf8c6b5b557f/rsa-0.10.0`:
  - `rsa::PrivateKey` (`ZeroizeOnDrop`, implements `PublicKeyParts::size(&self) -> usize` using trimmed `bit_width()`).
  - `rsa::pkcs1v15::SigningKey::<D>::new(private_key)` implements `signature::Signer<rsa::pkcs1v15::Signature>` (`signature 3.0.0`); `Signature::to_bytes()` returns `Box<[u8]>`; works cleanly with `default-features = false, features = ["std", "pkcs1v15"]`.
  - Depends on `crypto-bigint ^0.7.11` (`0.7.12` already in `Cargo.lock`) and `sha2 ^0.11` (with `oid`, `zeroize`).
- **`ssh-agent-lib 0.7.0-rc.0`:** Verified directly from `docs.rs/crate/ssh-agent-lib/0.7.0-rc.0/source/`:
  - Depends on `ssh-key ^0.7`, `ssh-encoding ^0.4`, `signature ^3`, `tokio-util ^0.7`, `async-trait ^0.1`.
  - `Session` trait, `Identity { credential, comment }`, `SignRequest { credential, data, flags }`, `PublicCredential::{Key, Cert}` + `key_data()`, `PrivateCredential::Key { privkey, comment }`, `AddIdentity`, `RemoveIdentity`, `AgentError::{Failure, ExtensionFailure}`, `Codec<Request, Response>`, `proto::signature::{RSA_SHA2_256, RSA_SHA2_512}`, and `Client::new` are 100% source-compatible with `basepass-ssh/src/{agent,transport}.rs` and `tests/ssh_agent_integration.rs`.
- **`sha2 0.11.3`, `signature 3.0.0`, `getrandom 0.4.4`, `rand_core 0.10.1`, `hybrid-array 0.4.16`, `ssh-encoding 0.4.2`:** Verified directly in `~/.cargo/registry/src/index.crates.io-1949cf8c6b5b557f/`:
  - `getrandom::SysRng` implements `rand_core::TryCryptoRng` (`rand_core 0.10.0+`).
  - `rand_core::UnwrapErr<SysRng>` implements `CryptoRng`.
  - `Sha256::digest(...)` returns `hybrid_array::Array<u8, U32>`, which implements `AsRef<[u8]>` for `hex::encode(...)`.
- **Reverse dependency graph & licenses in `Cargo.lock` + `~/.cargo/advisory-db`:** Verified via Python `tomllib` inspection:
  - `crypto-bigint 0.5.5` is pulled ONLY by `elliptic-curve 0.13.8` <- `p256/p384/p521 0.13` <- `ssh-key 0.6.7`.
  - `rsa 0.9.10` is pulled ONLY by `basepass-ssh` and `ssh-key 0.6.7`.
  - `zbus 4.4.0` and `zvariant 4.2.0` are pulled ONLY by `secret-service 4.0.0` <- `keyring 3.6.3` <- `encrypted-sqlite` (`BaseDatum/privatebase@f51b6f8f`).
  - All 5 RustSec advisories (`RUSTSEC-2026-0387`, `RUSTSEC-2023-0071`, `RUSTSEC-2026-0740`, `RUSTSEC-2026-0724`, `RUSTSEC-2026-0741`) plus `RUSTSEC-2026-0206` (`xtask` -> `rustybuzz 0.20.1`) verified directly against `~/.cargo/advisory-db`.
  - All TOML files (`crates/basepass-ssh/Cargo.toml`, `deny.toml`, `.cargo/audit.toml`) syntax-verified via Python `tomllib`.

### Assumed / Deferred to Integrator & CI (Per Writer No-Build Rule)

- Actual compilation (`cargo check`, `cargo test`, `cargo clippy`, `cargo fmt --check`) and `Cargo.lock` resolution of `ssh-key 0.7.1` / `ssh-agent-lib 0.7.0-rc.0` — runs on Machine `333` in Integrator Gate §11A.
- Live `cargo audit` execution against updated `Cargo.lock` + `.cargo/audit.toml` — runs on Machine `333` in Integrator Gate §11A.2 and in GitHub Actions CI.
- Live `cargo deny check all` execution via `EmbarkStudios/cargo-deny-action` — runs in GitHub Actions `security-and-web` CI workflow (`cargo-deny` is not installed locally on Machine `333`).

---

## 6. Tests & Harnesses Written

No new test binaries were added (all existing tests preserved with zero weakened assertions or `#[ignore]`):

- **`crates/basepass-ssh/tests/ssh_agent_integration.rs`** (runs on Machine `333` & Linux/Windows CI):
  - `ed25519_ecdsa_and_rsa_keys_parse_fingerprint_and_sign_with_rfc8332_flags` — updated RNG calls to `UnwrapErr(SysRng)` / `SysRng`; added explicit assertions verifying `(rsa_kp, Option::<HashAlg>::None).try_sign(payload).is_err()` and `rsa_pk.key_data().verify(payload, &legacy_sha1_sig).is_err()` (proving legacy SHA-1 `ssh-rsa` signing and verification are both rejected under `ssh-key 0.7.1`).
  - `classify_sign_payload_distinguishes_git_sshsig_other_sshsig_userauth_and_unknown` — migrated to `UnwrapErr(SysRng)`.
  - `git_sshsig_sign_verify_and_config_helpers` — migrated to `UnwrapErr(SysRng)`; verifies Ed25519 and RSA-3072 Git `SSHSIG` sign/verify round-trips under `rsa 0.10.0` + `ssh-key 0.7.1`.
  - `default_ssh_agent_endpoint_resolves_for_desktop_os` — preserved verbatim.
  - `ssh_agent_server_end_to_end_approval_denial_lock_and_socket_permissions` — migrated to `UnwrapErr(SysRng)` / `SysRng`; verifies end-to-end `ssh-agent-lib 0.7.0-rc.0` server/client framing, socket permissions, owner approval/denial, lock fail-closed behavior, and encrypted ECDSA key decryption.
- **`crates/basepass-app/tests/e2e_desktop_rune.rs`** (runs on Machine `333` & Linux/Windows CI):
  - `desktop_ipc_ssh_e2e::desktop_e2e_xwing_ipc_ssh_sign_git_sshsig_and_rsa_sha1_rejection` — migrated `PrivateKey::random` to `&mut UnwrapErr(SysRng)`.

---

## 7. Post-Quantum

### Post-Quantum & Hybrid Primitives Preserved
- `W6-DEPS` does not downgrade, alter, or remove any BasePass post-quantum primitive:
  - Vault storage & sync (`XChaCha20-Poly1305`, `AES-256-GCM-SIV`, `BLAKE3`, `Argon2id`, `X-Wing` = `ML-KEM-768 + X25519`, `ML-DSA-65 + Ed25519` via `BaseDatum/privatebase@f51b6f8f`) remain completely unchanged.
  - Desktop X-Wing IPC (`KEM_ALG_XWING_V1`) tested alongside `basepass-ssh` in `e2e_desktop_rune.rs` remains unchanged.
  - Note: `ssh-key 0.7.1` adds experimental `mldsa44-ed25519` / `mldsa87-p384` / `mldsa-standalone` feature support upstream, which is intentionally NOT enabled in Wave 6 because standard OpenSSH `ssh-agent` clients / Git `SSHSIG` do not yet interoperate with those draft key types; it can be opted in cleanly in a future wave once OpenSSH stabilizes PQ host/user keys.

### Still Classical

| Primitive / Crate | Where Used | Reason Classical (External Standard / OS API) | Hardening Applied in Wave 6 |
|---|---|---|---|
| `ssh-ed25519` (`ed25519-dalek 3`) | `crates/basepass-ssh` (`keys.rs`, `git.rs`, `agent.rs`) | OpenSSH agent protocol (RFC 9987) & Git `SSHSIG` (`gpg.format = ssh`) external wire interoperability | Upgraded to `ssh-key 0.7.1` + `ed25519-dalek 3` + `signature 3` |
| `ecdsa-sha2-nistp256/384/521` (`p256`/`p384`/`p521 0.14`) | `crates/basepass-ssh` (`keys.rs`, `git.rs`, `agent.rs`) | OpenSSH RFC 5656 ECDSA user/Git keys | Upgraded from `elliptic-curve 0.13.8` / `crypto-bigint 0.5.5` to `0.14.3` / `0.7.12` (eliminates `RUSTSEC-2026-0387` constant-time bug) |
| RSA PKCS#1 v1.5 `rsa-sha2-256` / `rsa-sha2-512` (`rsa 0.10.0`, `sha2 0.11.3`) | `crates/basepass-ssh` (`keys.rs`, `git.rs`) | OpenSSH RFC 8332 RSA keys & Git `SSHSIG` | Upgraded `rsa 0.9.10` -> `0.10.0` (eliminates Marvin Attack `RUSTSEC-2023-0071`); `>= 2048`-bit floor enforced; SHA-1 `ssh-rsa` strictly rejected |
| OpenSSH encrypted private key KDF/cipher (`bcrypt-pbkdf`, `aes256-ctr` / `chacha20-poly1305`) | `crates/basepass-ssh` (`keys.rs`) | OpenSSH `PROTOCOL.key` encrypted PEM interoperability | Transient decrypt + immediate `ZeroizeOnDrop` via `ssh-key 0.7.1` |
| Linux `org.freedesktop.secrets` D-Bus (`zbus 4.4.0` / `zvariant 4.2.0`) | Transitive via `BaseDatum/privatebase@f51b6f8f` -> `encrypted-sqlite` -> `keyring 3.6.3` -> `secret-service 4.0.0` | Linux desktop OS keyring D-Bus protocol (local same-UID session bus only) | Scoped documented ignores in `deny.toml` and `.cargo/audit.toml`; tracked for upstream Private Base upgrade |

---

## 8. Open Questions / Risks

### Contract Deviations (Flagged Explicitly)

1. **`deny.toml` — Added `RUSTSEC-2026-0206` ignore for offline `xtask` (`rustybuzz 0.20.1`):**
   - `cargo-deny` v2 defaults to `unmaintained = "workspace"`, which **errors** on direct dependencies of any workspace member. `xtask` is a workspace member (`publish = false`, read-only in Wave 6) with direct dependency `rustybuzz = "0.20"`, which carries `RUSTSEC-2026-0206` (`informational = "unmaintained"`).
   - Adding `{ id = "RUSTSEC-2026-0206", reason = "..." }` to `deny.toml` prevents `EmbarkStudios/cargo-deny-action` (`check all`) from failing in CI on an offline developer tool never linked into any shipping BasePass binary. It was intentionally **not** added to `.cargo/audit.toml` (where `cargo audit` does not fail on informational unmaintained warnings and `.cargo/audit.toml` matches Contract §6.3.2 verbatim).
2. **`deny.toml` — Added `"0BSD"`, `"MIT-0"`, and `"Unlicense"` to `[licenses].allow`:**
   - Auditing all 989 crates in `Cargo.lock` revealed 5 transitive crates using pure `0BSD` (`doctest-file 1.1.1`, `recvmsg 1.0.0`) or `Unlicense` (`async_io_stream 0.3.3`, `pharos 0.5.3`, `ws_stream_wasm 0.7.5`), plus `MIT-0` inside `aws-lc-sys`/`constant_time_eq`/`dunce`. All three are permissive public-domain-equivalent SPDX licenses; adding them ensures `cargo deny check licenses` passes in CI without weakening the strict copyleft ban.
3. **`crates/basepass-ssh/src/keys.rs` — Kept explicit `rsa::PrivateKey::try_from(key)` + `SigningKey::<sha2::Sha256|Sha512>` in `sign_rsa_with_hash`:**
   - Contract §6.3.1 noted both `rsa::PrivateKey` + `SigningKey::<sha2::Sha256|Sha512>` and `ssh-key 0.7.1`'s `(&RsaKeypair, Option<HashAlg>)` `Signer`. Using `rsa::PrivateKey::try_from(key)` directly in `sign_rsa_with_hash` validates the key once, checks the true trimmed modulus bit width (`private_key.size().saturating_mul(8) >= 2048` instead of `Mpint`'s padded byte count), avoids constructing `rsa::PrivateKey` twice, and keeps `rsa` directly used with zero unused-dependency warnings.
4. **Extra API fix caught in `crates/basepass-ssh/src/keys.rs:226`:**
   - `ssh-key 0.7.1` changed `PublicKey::comment(&self)` from `&str` to `&Comment` (which does not `Deref<Target = str>`). Updated `pk.comment().trim()` to `pk.comment().as_str_lossy().trim()`.

### Operational Risks & Follow-Ups

1. **`ssh-agent-lib = "0.7.0-rc.0"` prerelease pin:** Once `wiktor-k/ssh-agent-lib` publishes `0.7.0` final on crates.io, bump `crates/basepass-ssh/Cargo.toml` from `"0.7.0-rc.0"` to `"0.7.0"` (single-line change).
2. **`cargo-deny` v2 `version = 2` field:** Newer `cargo-deny` releases note `version = 2` is no longer required (though still accepted unless removed v1 fields are present). Kept `version = 2` per Contract §6.3.2; if a future `cargo-deny-action` release begins warning on `version = 2`, removing those two lines is trivial.
3. **Upstream Private Base `zbus`/`zvariant` advisories:** All 3 ignored advisories (`RUSTSEC-2026-0740`, `RUSTSEC-2026-0724`, `RUSTSEC-2026-0741`) will remain until `BaseDatum/privatebase` updates `encrypted-sqlite` (`keyring`/`secret-service`) to `zbus >= 5.19.2` / `zvariant >= 5.15.2` (or `oo7`). Both `cargo-audit` and `cargo-deny` warn on unused ignores, so CI will automatically prompt removal as soon as the upstream fix lands.
