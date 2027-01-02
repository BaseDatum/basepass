// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

#![forbid(unsafe_code)]

fn main() {
    println!("cargo:rerun-if-env-changed=CARGO_CFG_TARGET_ENV");
    // Windows MSVC defaults the main-thread stack to 1 MiB (vs 8 MiB on macOS/Linux), which
    // overflows in debug builds of the CLI's async + post-quantum command trees.
    if std::env::var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("msvc") {
        println!("cargo:rustc-link-arg-bins=/STACK:8388608");
    }
}
