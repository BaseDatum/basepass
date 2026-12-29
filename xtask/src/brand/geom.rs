// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Parametric geometry for the P2 "diamond ring" mark and outlined text.
//!
//! Everything is emitted as absolute path data with transforms already baked in,
//! so the masters stay plain filled paths.

use std::fmt::Write as _;

use rustybuzz::ttf_parser::{GlyphId, OutlineBuilder};

use super::Result;

/// Formats a coordinate with at most three decimals and no trailing zeros.
pub fn num(v: f64) -> String {
    let mut s = format!("{v:.3}");
    if s.contains('.') {
        let trimmed = s.trim_end_matches('0').trim_end_matches('.').len();
        s.truncate(trimmed);
    }
    if s == "-0" {
        s.replace_range(.., "0");
    }
    s
}

/// Uniform scale followed by a translation: `p' = p * s + t`.
#[derive(Clone, Copy)]
pub struct Xf {
    pub s: f64,
    pub tx: f64,
    pub ty: f64,
}

impl Xf {
    pub const ID: Xf = Xf {
        s: 1.0,
        tx: 0.0,
        ty: 0.0,
    };

    fn pt(self, x: f64, y: f64) -> String {
        format!(
            "{} {}",
            num(x * self.s + self.tx),
            num(y * self.s + self.ty)
        )
    }

    fn len(self, r: f64) -> String {
        num(r * self.s)
    }
}

/// The mark on its 64-unit grid, centred at (32, 32).
///
/// * `ro`/`ri`: outer/inner radius of the faience ring (the corona)
/// * `rd`: radius of the bone disc (the moon)
/// * `(dx, dy)`, `g`: centre and radius of the ink "diamond" cut through ring and disc
/// * `b`: radius of the faience bead held in the diamond
pub struct MarkGeom {
    pub ro: f64,
    pub ri: f64,
    pub rd: f64,
    pub dx: f64,
    pub dy: f64,
    pub g: f64,
    pub b: f64,
}

/// Large mark (>= 64 px): the owner-approved P2 geometry, unchanged.
pub const MARK_L: MarkGeom = MarkGeom {
    ro: 21.5,
    ri: 19.5,
    rd: 16.0,
    dx: 46.5,
    dy: 17.5,
    g: 7.0,
    b: 4.6,
};

/// Small mark (16-48 px): every centre and radius on the 4-unit grid, so at
/// 16 px the ring, the ring/disc gap and the bead halo are each exactly 1 px.
pub const MARK_XS: MarkGeom = MarkGeom {
    ro: 24.0,
    ri: 20.0,
    rd: 16.0,
    dx: 48.0,
    dy: 16.0,
    g: 10.0,
    b: 4.0,
};

const C: f64 = 32.0;

impl MarkGeom {
    fn dist(&self) -> f64 {
        (self.dx - C).hypot(self.dy - C)
    }

    fn theta(&self) -> f64 {
        (self.dy - C).atan2(self.dx - C)
    }

    /// Half-angle (seen from the centre) of the chord where a centred circle of
    /// radius `r` meets the diamond circle.
    fn phi(&self, r: f64) -> f64 {
        let d = self.dist();
        ((d * d + r * r - self.g * self.g) / (2.0 * d * r)).acos()
    }

    fn on(&self, xf: Xf, r: f64, a: f64) -> String {
        xf.pt(C + r * a.cos(), C + r * a.sin())
    }

    /// The faience ring minus the diamond: one C-shaped contour.
    pub fn ring(&self, xf: Xf) -> String {
        let (t, po, pi) = (self.theta(), self.phi(self.ro), self.phi(self.ri));
        let (ro, ri, g) = (xf.len(self.ro), xf.len(self.ri), xf.len(self.g));
        format!(
            "M{a1}A{ro} {ro} 0 1 1 {a2}A{g} {g} 0 0 0 {b2}A{ri} {ri} 0 1 0 {b1}A{g} {g} 0 0 0 {a1}Z",
            a1 = self.on(xf, self.ro, t + po),
            a2 = self.on(xf, self.ro, t - po),
            b1 = self.on(xf, self.ri, t + pi),
            b2 = self.on(xf, self.ri, t - pi),
        )
    }

    /// The bone disc minus the diamond bite.
    pub fn disc(&self, xf: Xf) -> String {
        let (t, p) = (self.theta(), self.phi(self.rd));
        let (rd, g) = (xf.len(self.rd), xf.len(self.g));
        format!(
            "M{p1}A{rd} {rd} 0 1 1 {p2}A{g} {g} 0 0 0 {p1}Z",
            p1 = self.on(xf, self.rd, t + p),
            p2 = self.on(xf, self.rd, t - p),
        )
    }

    /// The faience bead.
    pub fn bead(&self, xf: Xf) -> String {
        circle(xf, self.dx, self.dy, self.b)
    }

    /// Ink bounds of the whole mark on the 64 grid: min x, min y, max x, max y.
    pub fn bbox(&self) -> [f64; 4] {
        [
            (C - self.ro).min(self.dx - self.g),
            (C - self.ro).min(self.dy - self.g),
            (C + self.ro).max(self.dx + self.g),
            (C + self.ro).max(self.dy + self.g),
        ]
    }
}

fn circle(xf: Xf, cx: f64, cy: f64, r: f64) -> String {
    let rr = xf.len(r);
    format!(
        "M{e}A{rr} {rr} 0 1 1 {w}A{rr} {rr} 0 1 1 {e}Z",
        e = xf.pt(cx + r, cy),
        w = xf.pt(cx - r, cy),
    )
}

/// A run of outlined text. Coordinates are SVG user units (y down).
pub struct Run {
    /// Path data per input character cluster (byte offset into the text).
    pub glyphs: Vec<(u32, String)>,
    /// Ink bounds: min x, min y, max x, max y.
    pub bbox: [f64; 4],
}

pub struct Font<'a> {
    face: rustybuzz::Face<'a>,
}

impl<'a> Font<'a> {
    pub fn new(data: &'a [u8]) -> Result<Self> {
        let face =
            rustybuzz::Face::from_slice(data, 0).ok_or("not a usable TrueType/OpenType font")?;
        Ok(Self { face })
    }

    pub fn upem(&self) -> f64 {
        f64::from(self.face.units_per_em())
    }

    pub fn x_height(&self) -> Result<f64> {
        Ok(f64::from(
            self.face.x_height().ok_or("font has no x-height")?,
        ))
    }

    /// Shapes `text` (with kerning) at `size` user units, `tracking` em of extra
    /// advance after every glyph (CSS letter-spacing), pen starting at `x` on
    /// baseline `y`.
    pub fn set(&self, text: &str, size: f64, tracking: f64, x: f64, y: f64) -> Result<Run> {
        let mut buf = rustybuzz::UnicodeBuffer::new();
        buf.push_str(text);
        let shaped = rustybuzz::shape(&self.face, &[], buf);
        let s = size / self.upem();
        let mut pen = 0.0;
        let mut glyphs = Vec::new();
        let mut bbox = [f64::MAX, f64::MAX, f64::MIN, f64::MIN];
        for (info, pos) in shaped.glyph_infos().iter().zip(shaped.glyph_positions()) {
            let gx = pen + f64::from(pos.x_offset);
            let gy = f64::from(pos.y_offset);
            let mut b = Outline {
                d: String::new(),
                s,
                ox: x + gx * s,
                oy: y - gy * s,
            };
            let glyph = u16::try_from(info.glyph_id).map_err(|_| "glyph id out of range")?;
            if let Some(r) = self.face.outline_glyph(GlyphId(glyph), &mut b) {
                bbox[0] = bbox[0].min(b.ox + f64::from(r.x_min) * s);
                bbox[2] = bbox[2].max(b.ox + f64::from(r.x_max) * s);
                bbox[1] = bbox[1].min(b.oy - f64::from(r.y_max) * s);
                bbox[3] = bbox[3].max(b.oy - f64::from(r.y_min) * s);
                glyphs.push((info.cluster, b.d));
            }
            pen += f64::from(pos.x_advance) + tracking * self.upem();
        }
        if glyphs.is_empty() {
            return Err(format!("font has no outlines for {text:?}").into());
        }
        Ok(Run { glyphs, bbox })
    }
}

struct Outline {
    d: String,
    s: f64,
    ox: f64,
    oy: f64,
}

impl Outline {
    fn p(&self, x: f32, y: f32) -> String {
        format!(
            "{} {}",
            num(self.ox + f64::from(x) * self.s),
            num(self.oy - f64::from(y) * self.s)
        )
    }
}

impl OutlineBuilder for Outline {
    fn move_to(&mut self, x: f32, y: f32) {
        let p = self.p(x, y);
        let _ = write!(self.d, "M{p}");
    }
    fn line_to(&mut self, x: f32, y: f32) {
        let p = self.p(x, y);
        let _ = write!(self.d, "L{p}");
    }
    fn quad_to(&mut self, x1: f32, y1: f32, x: f32, y: f32) {
        let (c, p) = (self.p(x1, y1), self.p(x, y));
        let _ = write!(self.d, "Q{c} {p}");
    }
    fn curve_to(&mut self, x1: f32, y1: f32, x2: f32, y2: f32, x: f32, y: f32) {
        let (c1, c2, p) = (self.p(x1, y1), self.p(x2, y2), self.p(x, y));
        let _ = write!(self.d, "C{c1} {c2} {p}");
    }
    fn close(&mut self) {
        self.d.push('Z');
    }
}
