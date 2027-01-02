// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Unit tests for keystore-authenticated, fail-closed [`PinAttemptTracker`].

use super::*;

fn new_test_tracker(
    dir: &tempfile::TempDir,
    name: &str,
    ks: Arc<InMemoryKeystore>,
) -> PinAttemptTracker {
    PinAttemptTracker::with_keystore(&dir.path().join(name), ks)
}

#[test]
fn missing_and_deleted_counter_files_fail_closed_as_exhausted() {
    let dir = tempfile::tempdir().expect("tempdir");
    let ks = Arc::new(InMemoryKeystore::new());
    let tracker = new_test_tracker(&dir, "v.db", ks);

    // Missing counter file before enrollment/reset MUST fail closed as exhausted.
    assert!(tracker.is_exhausted());
    assert_eq!(tracker.failed_attempts(), MAX_PIN_ATTEMPTS);

    // After enrollment (`reset`), attempts start at 0.
    tracker.reset().expect("reset initializes counter");
    assert!(!tracker.is_exhausted());
    assert_eq!(tracker.failed_attempts(), 0);

    // Record 2 failures, then simulate an attacker deleting the sibling file.
    assert_eq!(
        tracker.record_failure().expect("fail 1"),
        MAX_PIN_ATTEMPTS - 1
    );
    assert_eq!(
        tracker.record_failure().expect("fail 2"),
        MAX_PIN_ATTEMPTS - 2
    );
    fs::remove_file(&tracker.path).expect("attacker deletes counter file");

    // Deleting the file MUST lock PIN unlock instead of resetting attempts to 0.
    assert!(tracker.is_exhausted());
    assert_eq!(tracker.failed_attempts(), MAX_PIN_ATTEMPTS);
}

#[test]
fn tampering_rollback_and_cross_vault_copy_all_fail_closed() {
    let dir = tempfile::tempdir().expect("tempdir");
    let ks = Arc::new(InMemoryKeystore::new());
    let tracker_a = new_test_tracker(&dir, "vault_a.db", Arc::clone(&ks));
    let tracker_b = new_test_tracker(&dir, "vault_b.db", ks);

    tracker_a.reset().expect("init vault A");
    let snapshot_at_zero = fs::read(&tracker_a.path).expect("snapshot at 0");

    // 1. Cross-vault transplant: copying vault A's valid 0-attempt file to vault B fails closed.
    fs::write(&tracker_b.path, &snapshot_at_zero).expect("copy to vault B");
    assert!(tracker_b.is_exhausted());
    assert_eq!(tracker_b.failed_attempts(), MAX_PIN_ATTEMPTS);

    // 2. Snapshot rollback: after 1 wrong PIN, restoring the copied 0-attempt file fails closed
    //    because the old keystore slot was deleted on `record_failure`.
    assert_eq!(
        tracker_a.record_failure().expect("fail 1"),
        MAX_PIN_ATTEMPTS - 1
    );
    fs::write(&tracker_a.path, &snapshot_at_zero).expect("restore old snapshot");
    assert!(tracker_a.is_exhausted());
    assert_eq!(tracker_a.failed_attempts(), MAX_PIN_ATTEMPTS);

    // 3. Plaintext overwrite (`"0"`): fails closed.
    tracker_a.reset().expect("re-reset");
    fs::write(&tracker_a.path, b"0").expect("overwrite with plaintext 0");
    assert!(tracker_a.is_exhausted());
    assert_eq!(tracker_a.failed_attempts(), MAX_PIN_ATTEMPTS);
}

#[test]
fn attempt_tracker_exhausts_after_max_failures_resets_and_clears() {
    let dir = tempfile::tempdir().expect("tempdir");
    let ks = Arc::new(InMemoryKeystore::new());
    let tracker = new_test_tracker(&dir, "v.db", ks);
    tracker.reset().expect("enroll reset");

    for i in 1..=MAX_PIN_ATTEMPTS {
        assert!(!tracker.is_exhausted());
        assert_eq!(
            tracker.record_failure().expect("record"),
            MAX_PIN_ATTEMPTS - i
        );
    }
    assert!(tracker.is_exhausted());
    assert_eq!(tracker.failed_attempts(), MAX_PIN_ATTEMPTS);

    tracker.reset().expect("reset");
    assert_eq!(tracker.failed_attempts(), 0);
    assert!(!tracker.is_exhausted());

    tracker.clear().expect("clear");
    assert!(tracker.is_exhausted());
}
