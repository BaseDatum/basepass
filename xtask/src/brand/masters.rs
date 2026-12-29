// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! `brand masters`: writes the canonical vector masters in assets/brand/src.
//!
//! The masters are the source of truth for `brand`; this command only exists so
//! the geometry and the outlined Space Grotesk text can be rebuilt exactly.

use std::path::Path;

use super::geom::{Font, MARK_L, MARK_XS, MarkGeom, Run, Xf, num};
use super::{Result, pal};

pub const WORDMARK: &str = "basepass";
/// "base" | "pass": the second half takes the accent, as in the product UI.
const SPLIT: u32 = 4;
pub const TAGLINE: &str = "Passwords, sealed end to end.";
/// CSS letter-spacing used by the UI wordmark (`.wm`), in em.
const WORDMARK_TRACKING: f64 = -0.02;
const TAGLINE_TRACKING: f64 = -0.01;

#[derive(Clone, Copy)]
struct Tone {
    name: &'static str,
    accent: &'static str,
    fg: &'static str,
}

const TONES: [Tone; 3] = [
    Tone {
        name: "dark",
        accent: pal::FAIENCE,
        fg: pal::BONE,
    },
    Tone {
        name: "light",
        accent: pal::FAIENCE_DEEP,
        fg: pal::OBSIDIAN,
    },
    Tone {
        name: "mono",
        accent: "currentColor",
        fg: "currentColor",
    },
];

impl Tone {
    fn mono(self) -> bool {
        self.name == "mono"
    }
}

fn doc(vb: [f64; 4], title: &str, body: &str) -> String {
    let [x0, y0, x1, y1] = vb;
    let (w, h) = (num(x1 - x0), num(y1 - y0));
    format!(
        "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"{} {} {w} {h}\" width=\"{w}\" height=\"{h}\">\n<title>{title}</title>\n{body}</svg>\n",
        num(x0),
        num(y0),
    )
}

fn mark_paths(geom: &MarkGeom, tone: Tone, xf: Xf) -> String {
    let (ring, disc, bead) = (geom.ring(xf), geom.disc(xf), geom.bead(xf));
    if tone.mono() {
        // One even-odd path: the diamond and the ring/disc gap are cut-outs.
        format!("<path fill=\"currentColor\" fill-rule=\"evenodd\" d=\"{ring}{disc}{bead}\"/>\n")
    } else {
        format!(
            "<path fill=\"{a}\" d=\"{ring}\"/>\n<path fill=\"{f}\" d=\"{disc}\"/>\n<path fill=\"{a}\" d=\"{bead}\"/>\n",
            a = tone.accent,
            f = tone.fg,
        )
    }
}

fn text_paths(run: &Run, tone: Tone) -> String {
    let join = |keep: &dyn Fn(u32) -> bool| -> String {
        run.glyphs
            .iter()
            .filter(|(c, _)| keep(*c))
            .map(|(_, d)| d.as_str())
            .collect()
    };
    if tone.mono() {
        format!("<path fill=\"currentColor\" d=\"{}\"/>\n", join(&|_| true))
    } else {
        format!(
            "<path fill=\"{}\" d=\"{}\"/>\n<path fill=\"{}\" d=\"{}\"/>\n",
            tone.fg,
            join(&|c| c < SPLIT),
            tone.accent,
            join(&|c| c >= SPLIT),
        )
    }
}

fn union(a: [f64; 4], b: [f64; 4]) -> [f64; 4] {
    [
        a[0].min(b[0]),
        a[1].min(b[1]),
        a[2].max(b[2]),
        a[3].max(b[3]),
    ]
}

fn xf_box(b: [f64; 4], xf: Xf) -> [f64; 4] {
    [
        b[0] * xf.s + xf.tx,
        b[1] * xf.s + xf.ty,
        b[2] * xf.s + xf.tx,
        b[3] * xf.s + xf.ty,
    ]
}

pub fn write_all(src: &Path, bold: &[u8], medium: &[u8]) -> Result<()> {
    std::fs::create_dir_all(src)?;
    let put = |name: String, text: String| -> Result<()> {
        std::fs::write(src.join(&name), text)?;
        println!("wrote assets/brand/src/{name}");
        Ok(())
    };
    let bold = Font::new(bold)?;
    let medium = Font::new(medium)?;

    // Wordmark: font size such that the x-height is 46 % of the mark's ink height.
    let mark_box = MARK_L.bbox();
    let mark_h = mark_box[3] - mark_box[1];
    let xh = 0.46 * mark_h;
    let size = xh / (bold.x_height()? / bold.upem());
    let gap = 0.62 * xh;

    for tone in TONES {
        let t = tone.name;
        for (label, geom) in [("L", &MARK_L), ("XS", &MARK_XS)] {
            let body = mark_paths(geom, tone, Xf::ID);
            put(
                format!("mark-{label}-{t}.svg"),
                doc(
                    [0.0, 0.0, 64.0, 64.0],
                    &format!("BasePass mark {label} ({t})"),
                    &body,
                ),
            )?;
        }

        // Stand-alone wordmark at 100 units/em, origin on the baseline.
        let run = bold.set(WORDMARK, 100.0, WORDMARK_TRACKING, 0.0, 0.0)?;
        put(
            format!("wordmark-{t}.svg"),
            doc(
                run.bbox,
                &format!("basepass wordmark ({t})"),
                &text_paths(&run, tone),
            ),
        )?;

        // Horizontal lockup: x-height centred on the mark centre.
        let probe = bold.set(WORDMARK, size, WORDMARK_TRACKING, 0.0, 0.0)?;
        let x = mark_box[2] + gap - probe.bbox[0];
        let run = bold.set(WORDMARK, size, WORDMARK_TRACKING, x, 32.0 + xh / 2.0)?;
        let body = mark_paths(&MARK_L, tone, Xf::ID) + &text_paths(&run, tone);
        put(
            format!("lockup-horizontal-{t}.svg"),
            doc(
                union(mark_box, run.bbox),
                &format!("BasePass horizontal lockup ({t})"),
                &body,
            ),
        )?;

        // Stacked lockup: mark centred above the wordmark, 42 % of its width.
        let run = bold.set(WORDMARK, size, WORDMARK_TRACKING, 0.0, 0.0)?;
        let [x0, top, x1, _] = run.bbox;
        let s = 0.42 * (x1 - x0) / mark_h;
        let xf = Xf {
            s,
            tx: (x0 + x1) / 2.0 - 32.0 * s,
            ty: top - 1.1 * xh - mark_box[3] * s,
        };
        let body = mark_paths(&MARK_L, tone, xf) + &text_paths(&run, tone);
        put(
            format!("lockup-stacked-{t}.svg"),
            doc(
                union(xf_box(mark_box, xf), run.bbox),
                &format!("BasePass stacked lockup ({t})"),
                &body,
            ),
        )?;
    }

    let run = medium.set(TAGLINE, 100.0, TAGLINE_TRACKING, 0.0, 0.0)?;
    let d: String = run.glyphs.iter().map(|(_, d)| d.as_str()).collect();
    put(
        "tagline-dark.svg".into(),
        doc(
            run.bbox,
            "BasePass tagline (dark)",
            &format!("<path fill=\"{}\" d=\"{d}\"/>\n", pal::BONE_SEC),
        ),
    )?;
    Ok(())
}
