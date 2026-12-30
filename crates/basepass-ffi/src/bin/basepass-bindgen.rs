// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! UniFFI 0.31 bindgen binary for generating Swift and Kotlin bindings from `basepass-ffi`.
//!
//! Run with `--features bindgen-cli`:
//! `cargo run -p basepass-ffi --features bindgen-cli --bin basepass-bindgen -- generate ...`

fn main() {
    uniffi::uniffi_bindgen_main();
}
