# W12 carry-overs

## Re-pin Private Base to 723a1818 and drop the cache_size workaround (from Private Base, 2026-12-30 18:18)
- Private Base main at 723a1818 (fast-forward from 6ffcae3f) fixes SQLITE_IOERR_BADKEY 8970 at COMMIT when the page cache spills during a large first transaction. The cause was provisional WAL frames being authenticated as if final. The fix is in crates/encrypted-sqlite (wal_frame.rs), with spill+commit and spill+rollback tests.
- Re-pin all privatebase git dependencies to 723a1818.
- Remove the deferred-cache_size workaround in crates/cipharx-store/src/schema.rs (from 1536b38). Set cache_size in the normal way, then re-run e2e_mobile_ffi and cli_session with a small cache_size to prove the spill path holds.
- Private Base checked the diff and a wasm32 compile. The worker reports 140 crate tests passing; Private Base did not re-run them.
- Still owed: the main commit ID for the local-vault feature set (not on main yet).

## Update 20:36 — local-vault feature set landed (Private Base message)
- privatebase origin/main is now ffdfe13e (contains 723a1818). Pin ALL privatebase git deps to ffdfe13e instead of 723a1818.
- ffdfe13e adds cargo features on the `privatebase` facade: `default = ["bundled","full"]`; `default-features = false, features = ["bundled"]` gives a local encrypted vault only (no networking/HTTP/TLS/S3/relay/merge engine). Also the Argon2 mmap work area and a CI guard keeping agent-seat out of the local-vault build.
- Use it: the iOS AutoFill extension / memory-bound FFI build must depend on privatebase with `default-features = false, features = ["bundled"]`, replacing any CiphArx-side workaround from d531ad7 that only existed because this was missing. Re-measure the AutoFill peak footprint against the 30 MiB Jetsam limit and record it. Desktop/CLI/app keep full features (sync via the SDK).
- Device-history notifier off-switch (99ed9e12, 8c0733c5) is not on main yet — do not pin it.
