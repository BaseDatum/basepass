// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! UniFFI 0.31 bindgen binary for generating Swift and Kotlin bindings from `cipharx-ffi`.
//!
//! Run with `--features bindgen-cli`:
//! `cargo run -p cipharx-ffi --features bindgen-cli --bin cipharx-bindgen -- generate ...`

fn main() {
    uniffi::uniffi_bindgen_main();
}
