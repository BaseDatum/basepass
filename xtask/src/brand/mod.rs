// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! `cargo xtask brand`: BasePass brand masters, platform icon generation and checks.

mod geom;
mod masters;
mod out;
mod sheet;
mod svg;

use std::path::{Path, PathBuf};

pub type Result<T, E = Box<dyn std::error::Error>> = std::result::Result<T, E>;

/// Brand palette (see design/ui-mock/basepass-ui-mock.html).
pub mod pal {
    /// Dark Ink: dark-theme background and every icon tile.
    pub const INK: &str = "#12100e";
    /// Faience turquoise: dark-theme accent.
    pub const FAIENCE: &str = "#44c4c0";
    /// Bone: dark-theme foreground, light-theme background.
    pub const BONE: &str = "#e8dcc8";
    /// Deep faience: light-theme accent.
    pub const FAIENCE_DEEP: &str = "#0b5d63";
    /// Obsidian Ink: light-theme foreground.
    pub const OBSIDIAN: &str = "#1a1612";
    /// Secondary text on Dark Ink.
    pub const BONE_SEC: &str = "#c4b59e";
}

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("xtask lives one level below the repository root")
        .join("assets/brand")
}

pub fn run(args: &[String]) -> Result<()> {
    let root = root();
    let src = root.join("src");
    let out = root.join("out");
    match args {
        [] => {
            svg::lint_all(&src)?;
            out::generate(&src, &out)
        }
        [flag] if flag == "--check" => {
            svg::lint_all(&src)?;
            out::check(&out)
        }
        [cmd, rest @ ..] if cmd == "masters" => {
            let mut bold = None;
            let mut medium = None;
            let mut it = rest.iter();
            while let Some(flag) = it.next() {
                let value = it.next().ok_or_else(|| format!("{flag} needs a value"))?;
                match flag.as_str() {
                    "--font-bold" => bold = Some(PathBuf::from(value)),
                    "--font-medium" => medium = Some(PathBuf::from(value)),
                    _ => return Err(format!("unknown flag {flag}").into()),
                }
            }
            let bold = bold.ok_or("--font-bold <SpaceGrotesk 700 .ttf> is required")?;
            let medium = medium.ok_or("--font-medium <SpaceGrotesk 500 .ttf> is required")?;
            masters::write_all(&src, &std::fs::read(bold)?, &std::fs::read(medium)?)?;
            svg::lint_all(&src)
        }
        _ => Err(format!("unknown brand arguments: {}", args.join(" ")).into()),
    }
}
