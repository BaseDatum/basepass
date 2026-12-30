// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Determinism and drift tests verifying `cargo xtask tokens` outputs match disk byte-for-byte.

use xtask_tokens::{build_all, check, repo_root};

#[test]
fn generated_token_and_icon_files_are_up_to_date() {
    let root = repo_root().expect("repo root");
    check(&root).expect("generated files must match `cargo xtask tokens` output");
}

#[test]
fn codegen_is_deterministic_across_repeated_runs() {
    let root = repo_root().expect("repo root");
    let (_, run1) = build_all(&root).expect("first build_all");
    let (_, run2) = build_all(&root).expect("second build_all");
    assert_eq!(
        run1, run2,
        "token codegen must be byte-for-byte deterministic"
    );
    assert_eq!(
        run1.len(),
        5,
        "expected extension CSS, web CSS, Swift, Kotlin, and Rust icons"
    );
}
