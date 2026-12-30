// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Repository automation for BasePass. Run via `cargo xtask <command>`.

#![forbid(unsafe_code)]

mod brand;

use std::process::ExitCode;

const USAGE: &str = "\
usage: cargo xtask <command>

commands:
  brand                 regenerate assets/brand/out from assets/brand/src
  brand --check         lint the masters and verify every output exists with the right pixel sizes
  brand masters --font-bold <SpaceGrotesk-700.ttf> --font-medium <SpaceGrotesk-500.ttf>
                        rebuild the vector masters in assets/brand/src (mark geometry + outlined text)
  tokens                regenerate CSS, Swift, Kotlin token files and Lucide Rune icons from canonical sources
  tokens --check        audit WCAG/APCA contrast and verify every generated token and icon file is up to date";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let result = match args.first().map(String::as_str) {
        Some("brand") => brand::run(&args[1..]),
        Some("tokens") => xtask_tokens::run(&args[1..]),
        _ => {
            eprintln!("{USAGE}");
            return ExitCode::from(2);
        }
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}
