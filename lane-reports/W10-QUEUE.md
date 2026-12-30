# Wave 10 queued items (owner-approved)

## W10-LABELS — one label scheme, no year
- Every KDF context / AAD / MAC / hash domain string in crates/ becomes `"CiphArx v1 <purpose>"` (exact case CiphArx, no year).
- Covers cipharx-crypto (item, attachment, recipient wrap), cipharx-ipc (crypto, pairing, session), cipharx-agent, cipharx-cli, cipharx-import, cipharx-platform, and any others found by grep for `BasePass 20`, `Cipharx 20`, `CiphArx 20`.
- No backward compatibility (no shipped vaults). Update docs/comments and the tests that assert labels.
- Add one conformance test that collects every label constant and fails on any not matching `^CiphArx v[0-9]+ [a-z0-9 _:/-]+$`, plus a uniqueness check.
- Applies on top of wave 9 (which renames BasePass 2026 -> CiphArx 2026).

## W10-PBPIN — re-pin Private Base to f7cdcd1a (latest main, wire 11). OWNER RULE: no existing vaults exist and nothing else uses this yet. Do NOT write any migration, legacy-format, old-vault or backward-compatibility code or tests anywhere in CiphArx.
- Private Base main moved 54a8e176 -> 84899480 -> f7cdcd1a (seven security-audit engine lanes: crypto, relay mux/DoS, share path, identity, virtual-device inbox...). WIRE_PROTOCOL_VERSION_CURRENT = 11 (crates/sync-engine/src/types.rs). f7cdcd1a removed the legacy 36-byte WAL AAD path (WalFrameAadVersion, decrypt_wal_frame_with_version are gone); never reference them. Any local dev/test database written before 1f9d74ce will not open: delete and recreate it, do not add upgrade code.
- Re-pin every privatebase git dependency in Cargo.toml / Cargo.lock (and fuzz/Cargo.toml) to f7cdcd1a, fix any API breaks, run the tests. If the re-pin breaks something, report it so it can go to the Private Base launch desk (session:01a28986-ff27-7335-9709-e9507163c007).
- Production relay is not rebuilt from it yet; do not depend on a live relay at v11.

## Owner ruling applied to G01 (from 2026-12-30 09:32)
- CiphArx users do NOT sign in on Private Base. G01 lane must NOT add hosted auth (sign-up/sign-in/OAuth/passkey/token refresh).
- G01 is SMALL. The SDK already syncs once the vault opens, and cipharx-store already registers its 14 tables (schema.rs sync_table_with_rules). Do NOT write a sync engine. Only: (1) a 'Link a device' flow in the desktop app, CLI and FFI on the SDK's PrivateBase::invite() / PrivateBase::join_with(); (2) pass relay_endpoint / virtual_device through vault Options instead of Options::default(); (3) the sidebar shows the SDK's real sync status, not a hard-coded green 'Synced'.
- Remove the unused hosted-auth issuer/JWKS constants if nothing reads them.

## Wave 10 start condition
- Start lanes from wave 9's pushed commit (cx-w9-integrator, worktree ../cipharx-w9, branch w9); wave 9 touches crypto contexts, CRDT sync test and cli stdin, which overlap lanes A and D.
- W10-LABELS and W10-PBPIN go to W10-INT (they touch Cargo.lock and crates no lane owns: crypto, ipc, agent, platform labels).