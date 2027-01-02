// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! `cargo xtask tokens`: canonical Faience design-token validation, WCAG 2.2 / APCA-W3 0.1.9
//! contrast auditing, and deterministic multi-target codegen (CSS, Swift, Kotlin, and Lucide
//! `rune::Icon` bindings).

#![forbid(unsafe_code)]

pub mod contrast;
pub mod emit;
pub mod icons;
pub mod schema;

use std::path::{Path, PathBuf};

pub type Result<T, E = Box<dyn std::error::Error>> = std::result::Result<T, E>;

/// Relative paths of generated outputs owned by `cargo xtask tokens`.
pub const EXTENSION_CSS_REL: &str = "extension/tokens/arxiph.css";
pub const WEB_CSS_REL: &str = "web/tokens/arxiph.css";
pub const SWIFT_TOKENS_REL: &str = "platforms/apple/ArxiphTokens/ArxiphTokens.swift";
pub const KOTLIN_TOKENS_REL: &str = "platforms/android/tokens/ArxiphTokens.kt";
pub const RUST_ICONS_REL: &str = "crates/arxiph-theme/src/icons.rs";
pub const TOKENS_JSON_REL: &str = "tokens/arxiph.tokens.json";
pub const LUCIDE_DIR_REL: &str = "crates/arxiph-theme/icons/lucide";

/// Returns the repository root (parent directory of `xtask/`).
pub fn repo_root() -> Result<PathBuf> {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .map(Path::to_path_buf)
        .ok_or_else(|| "xtask must live one level below the repository root".into())
}

/// Generated file path (relative to repo root) paired with its deterministic UTF-8 contents.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GeneratedFile {
    pub rel_path: &'static str,
    pub contents: String,
}

/// Loads `tokens/arxiph.tokens.json` and `crates/arxiph-theme/icons/lucide`, audits contrast,
/// and computes every generated output in memory without touching disk.
pub fn build_all(root: &Path) -> Result<(schema::ResolvedTokens, Vec<GeneratedFile>)> {
    let tokens_path = root.join(TOKENS_JSON_REL);
    let raw_json = std::fs::read_to_string(&tokens_path)
        .map_err(|e| format!("failed to read {}: {e}", tokens_path.display()))?;
    let doc = schema::TokenDocument::parse(&raw_json)?;
    let resolved = doc.resolve()?;

    let violations = contrast::audit_tokens(&resolved);
    if !violations.is_empty() {
        let mut msg = String::from("design token contrast audit failed:\n");
        for v in &violations {
            msg.push_str(&format!("  - {v}\n"));
        }
        return Err(msg.into());
    }

    let lucide_dir = root.join(LUCIDE_DIR_REL);
    let lucide_icons = icons::load_lucide_dir(&lucide_dir)?;

    let outputs = vec![
        GeneratedFile {
            rel_path: EXTENSION_CSS_REL,
            contents: emit::emit_css(&resolved, "Browser Extension"),
        },
        GeneratedFile {
            rel_path: WEB_CSS_REL,
            contents: emit::emit_css(&resolved, "Web Send & Request Portal"),
        },
        GeneratedFile {
            rel_path: SWIFT_TOKENS_REL,
            contents: emit::emit_swift(&resolved),
        },
        GeneratedFile {
            rel_path: KOTLIN_TOKENS_REL,
            contents: emit::emit_kotlin(&resolved),
        },
        GeneratedFile {
            rel_path: RUST_ICONS_REL,
            contents: icons::emit_rust_icons(&lucide_icons),
        },
    ];

    Ok((resolved, outputs))
}

/// Entrypoint invoked by `cargo xtask tokens [--check]`.
pub fn run(args: &[String]) -> Result<()> {
    let root = repo_root()?;
    match args {
        [] => generate(&root),
        [flag] if flag == "--check" => check(&root),
        _ => Err(format!("unknown tokens arguments: {}", args.join(" ")).into()),
    }
}

/// Writes every generated token and icon file to disk.
pub fn generate(root: &Path) -> Result<()> {
    let (_resolved, outputs) = build_all(root)?;
    for out in &outputs {
        let path = root.join(out.rel_path);
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(&path, &out.contents)?;
        println!("wrote {} ({} bytes)", out.rel_path, out.contents.len());
    }
    Ok(())
}

/// Verifies contrast invariants and checks that every generated file on disk matches byte-for-byte.
pub fn check(root: &Path) -> Result<()> {
    let (_resolved, outputs) = build_all(root)?;
    let mut drifted = Vec::new();
    for out in &outputs {
        let path = root.join(out.rel_path);
        match std::fs::read_to_string(&path) {
            Ok(existing) if existing.replace("\r\n", "\n") == out.contents => {}
            Ok(_) => drifted.push(format!(
                "{} (out of date; run `cargo xtask tokens`)",
                out.rel_path
            )),
            Err(e) => drifted.push(format!("{} (missing or unreadable: {e})", out.rel_path)),
        }
    }
    if drifted.is_empty() {
        println!(
            "ok: {} generated token/icon files match canonical sources and pass WCAG/APCA contrast checks",
            outputs.len()
        );
        Ok(())
    } else {
        Err(format!("token codegen check failed:\n  {}", drifted.join("\n  ")).into())
    }
}
