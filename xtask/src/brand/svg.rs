// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Loading and linting the vector masters in assets/brand/src.

use std::collections::BTreeMap;
use std::path::Path;

use super::Result;

pub const TONES: [&str; 3] = ["dark", "light", "mono"];
const FAMILIES: [&str; 5] = [
    "mark-L",
    "mark-XS",
    "wordmark",
    "lockup-horizontal",
    "lockup-stacked",
];

/// Every master `brand` reads, without the `.svg` extension.
pub fn expected_masters() -> Vec<String> {
    let mut names: Vec<String> = FAMILIES
        .iter()
        .flat_map(|f| TONES.iter().map(move |t| format!("{f}-{t}")))
        .collect();
    names.push("tagline-dark".into());
    names
}

/// A parsed master: its viewBox, its inner markup and its paths.
pub struct Asset {
    pub vb: [f64; 4],
    pub body: String,
    pub paths: Vec<PathEl>,
}

pub struct PathEl {
    pub d: String,
    pub fill: String,
    pub evenodd: bool,
}

impl Asset {
    pub fn parse(text: &str) -> Result<Self> {
        let doc = roxmltree::Document::parse(text)?;
        let root = doc.root_element();
        let vb = root
            .attribute("viewBox")
            .ok_or("root <svg> has no viewBox")?;
        let vb: Vec<f64> = vb
            .split([' ', ','])
            .filter(|s| !s.is_empty())
            .map(str::parse)
            .collect::<Result<_, _>>()?;
        let vb: [f64; 4] = vb.try_into().map_err(|_| "viewBox needs four numbers")?;
        let start = root.range().start;
        let open_end = start + text[start..].find('>').ok_or("unterminated <svg>")? + 1;
        let close = text.rfind("</svg>").ok_or("missing </svg>")?;
        let paths = root
            .descendants()
            .filter(|n| n.has_tag_name("path"))
            .map(|n| PathEl {
                d: n.attribute("d").unwrap_or_default().to_owned(),
                fill: n.attribute("fill").unwrap_or("#000000").to_owned(),
                evenodd: n.attribute("fill-rule") == Some("evenodd"),
            })
            .collect();
        Ok(Self {
            vb,
            body: text[open_end..close].trim().to_owned(),
            paths,
        })
    }
}

pub fn load_all(src: &Path) -> Result<BTreeMap<String, Asset>> {
    expected_masters()
        .into_iter()
        .map(|name| {
            let path = src.join(format!("{name}.svg"));
            let asset = Asset::parse(&std::fs::read_to_string(&path)?)
                .map_err(|e| format!("{}: {e}", path.display()))?;
            Ok((name, asset))
        })
        .collect()
}

const ALLOWED: [&str; 5] = ["svg", "g", "path", "title", "desc"];

fn lint(name: &str, text: &str) -> Vec<String> {
    let doc = match roxmltree::Document::parse(text) {
        Ok(doc) => doc,
        Err(e) => return vec![format!("{name}: not well-formed XML: {e}")],
    };
    let mut errs = Vec::new();
    let root = doc.root_element();
    if !root.has_tag_name("svg") || root.attribute("viewBox").is_none() {
        errs.push(format!("{name}: root must be <svg> with a viewBox"));
    }
    let mono = name.contains("-mono");
    for node in root.descendants().filter(|n| n.is_element()) {
        let tag = node.tag_name().name();
        if !ALLOWED.contains(&tag) {
            errs.push(format!(
                "{name}: forbidden element <{tag}> (masters are plain filled paths)"
            ));
        }
        for attr in node.attributes() {
            let a = attr.name();
            if a.starts_with("stroke")
                || matches!(
                    a,
                    "mask" | "clip-path" | "filter" | "style" | "href" | "class"
                )
            {
                errs.push(format!("{name}: forbidden attribute {a}= on <{tag}>"));
            }
        }
        if tag == "path" {
            match node.attribute("fill") {
                None => errs.push(format!("{name}: <path> without an explicit fill")),
                Some(fill) if mono != (fill == "currentColor") => {
                    errs.push(format!("{name}: fill {fill:?} (mono masters use currentColor, others literal colours)"));
                }
                Some(_) => {}
            }
        }
    }
    errs
}

/// Lints every SVG in `src` and requires every expected master to exist.
pub fn lint_all(src: &Path) -> Result<()> {
    let mut errs = Vec::new();
    for name in expected_masters() {
        if !src.join(format!("{name}.svg")).is_file() {
            errs.push(format!("missing master {name}.svg"));
        }
    }
    let mut entries: Vec<_> = std::fs::read_dir(src)?.collect::<Result<_, _>>()?;
    entries.sort_by_key(|e| e.file_name());
    let mut linted = 0;
    for entry in entries {
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.ends_with(".svg") {
            errs.extend(lint(&name, &std::fs::read_to_string(entry.path())?));
            linted += 1;
        }
    }
    if errs.is_empty() {
        println!("lint: {linted} masters in assets/brand/src are plain filled paths");
        Ok(())
    } else {
        Err(format!("master lint failed:\n  {}", errs.join("\n  ")).into())
    }
}
