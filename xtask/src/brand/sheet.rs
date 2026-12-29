// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! QA contact sheet: the mark at every reference size on Bone and Dark Ink,
//! the lockups, and every generated platform icon read back from disk.

use std::fs::File;

use resvg::tiny_skia::{
    Color, ColorU8, FilterQuality, Paint, Pixmap, PixmapPaint, Rect, Transform,
};

use super::out::{self, Ctx, Icon, Spec, Tone};
use super::{Result, pal};

pub const NAME: &str = "contact-sheet.png";

const WIDTH: u32 = 2048;
const PAD: u32 = 32;
const GAP: u32 = 24;
const MARK_SIZES: [u32; 7] = [16, 24, 32, 48, 64, 128, 1024];
/// Windows 11 light and dark taskbar colours: platform icons must read on both.
const TASKBAR_LIGHT: &str = "#f3f3f3";
const TASKBAR_DARK: &str = "#202020";

enum Cell {
    Img(Pixmap),
    Break,
}

struct Section {
    bg: &'static str,
    cells: Vec<Cell>,
}

fn color(hex: &str) -> Color {
    let v = u32::from_str_radix(hex.trim_start_matches('#'), 16).unwrap_or(0);
    let [_, r, g, b] = v.to_be_bytes();
    Color::from_rgba8(r, g, b, 255)
}

fn scaled(src: &Pixmap, s: f32, quality: FilterQuality) -> Result<Pixmap> {
    let (w, h) = (
        (src.width() as f32 * s).round() as u32,
        (src.height() as f32 * s).round() as u32,
    );
    let mut pm = Pixmap::new(w.max(1), h.max(1)).ok_or("bad scaled size")?;
    let paint = PixmapPaint {
        quality,
        ..PixmapPaint::default()
    };
    pm.draw_pixmap(
        0,
        0,
        src.as_ref(),
        &paint,
        Transform::from_scale(s, s),
        None,
    );
    Ok(pm)
}

/// Fit into `max` px, never enlarging.
fn fit(src: Pixmap, max: u32) -> Result<Pixmap> {
    let big = src.width().max(src.height());
    if big <= max {
        Ok(src)
    } else {
        scaled(&src, max as f32 / big as f32, FilterQuality::Bicubic)
    }
}

fn zoom(src: &Pixmap, k: u32) -> Result<Pixmap> {
    scaled(src, k as f32, FilterQuality::Nearest)
}

fn from_rgba(w: u32, h: u32, data: &[u8]) -> Result<Pixmap> {
    let mut pm = Pixmap::new(w, h).ok_or("bad image size")?;
    for (dst, p) in pm.pixels_mut().iter_mut().zip(data.as_chunks::<4>().0) {
        *dst = ColorU8::from_rgba(p[0], p[1], p[2], p[3]).premultiply();
    }
    Ok(pm)
}

fn master(c: &Ctx, name: &str, tone: Tone, width: u32) -> Result<Pixmap> {
    let a = c.asset(name);
    let h = (f64::from(width) * a.vb[3] / a.vb[2]).round() as u32;
    let svg = format!(
        "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"{} {} {} {}\" width=\"{}\" height=\"{}\">{}</svg>",
        a.vb[0],
        a.vb[1],
        a.vb[2],
        a.vb[3],
        a.vb[2],
        a.vb[3],
        out::tone_body(a, tone)
    );
    out::render(&svg, width, h)
}

fn marks(c: &Ctx, tone: Tone) -> Result<Vec<Cell>> {
    let icon = Icon {
        bg: out::Bg::Clear,
        scale: 1.0,
        tone,
        gray: false,
        opaque: false,
    };
    let mut cells = Vec::new();
    let mut zooms = Vec::new();
    for px in MARK_SIZES {
        let pm = out::render_icon(c, icon, px)?;
        if px <= 32 {
            // Nearest-neighbour blow-ups for pixel-level inspection.
            zooms.push(Cell::Img(zoom(&pm, 128 / px)?));
        }
        if px == 1024 {
            cells.append(&mut zooms);
            cells.push(Cell::Break);
        }
        cells.push(Cell::Img(pm));
    }
    Ok(cells)
}

fn lockups(c: &Ctx, tone: &str, render: Tone) -> Result<Vec<Cell>> {
    Ok(vec![
        Cell::Img(master(
            c,
            &format!("lockup-horizontal-{tone}"),
            render,
            640,
        )?),
        Cell::Img(master(c, &format!("lockup-stacked-{tone}"), render, 300)?),
        Cell::Img(master(c, &format!("wordmark-{tone}"), render, 360)?),
        Cell::Img(master(
            c,
            &format!("lockup-horizontal-{tone}"),
            render,
            200,
        )?),
    ])
}

fn platform_icons(c: &Ctx) -> Result<Vec<Cell>> {
    let mut cells = Vec::new();
    let mut last = String::new();
    for job in out::plan() {
        if job.rel == NAME {
            continue;
        }
        let path = c.out.join(&job.rel);
        let group = job.rel.split('/').next().unwrap_or_default();
        let mut imgs = Vec::new();
        match &job.spec {
            Spec::Png(..) => {
                let max = if job.rel.starts_with("social/") {
                    600
                } else {
                    256
                };
                imgs.push(fit(Pixmap::decode_png(&std::fs::read(&path)?)?, max)?);
            }
            Spec::Ico(_) => {
                for e in ico::IconDir::read(File::open(&path)?)?.entries() {
                    let img = e.decode()?;
                    imgs.push(from_rgba(img.width(), img.height(), img.rgba_data())?);
                }
            }
            Spec::Icns(_) => {
                let family = icns::IconFamily::read(File::open(&path)?)?;
                for kind in family.available_icons() {
                    let img = family
                        .get_icon_with_type(kind)?
                        .convert_to(icns::PixelFormat::RGBA);
                    imgs.push(fit(from_rgba(img.width(), img.height(), img.data())?, 256)?);
                }
            }
            Spec::Svg => {
                let svg = std::fs::read_to_string(&path)?;
                imgs.push(out::render(&svg, 64, 64)?);
            }
            Spec::AnyPng | Spec::Text => {}
        }
        if imgs.is_empty() {
            continue;
        }
        if group != last || matches!(job.spec, Spec::Ico(_) | Spec::Icns(_)) {
            cells.push(Cell::Break);
            group.clone_into(&mut last);
        }
        cells.extend(imgs.into_iter().map(Cell::Img));
    }
    Ok(cells)
}

fn rows(cells: &[Cell]) -> Vec<Vec<&Pixmap>> {
    let mut rows: Vec<Vec<&Pixmap>> = vec![Vec::new()];
    let mut x = PAD;
    for cell in cells {
        match cell {
            Cell::Break => {
                if !rows.last().is_some_and(Vec::is_empty) {
                    rows.push(Vec::new());
                }
                x = PAD;
            }
            Cell::Img(pm) => {
                if x + pm.width() > WIDTH - PAD && !rows.last().is_some_and(Vec::is_empty) {
                    rows.push(Vec::new());
                    x = PAD;
                }
                rows.last_mut().expect("rows is never empty").push(pm);
                x += pm.width() + GAP;
            }
        }
    }
    rows.retain(|r| !r.is_empty());
    rows
}

fn row_height(row: &[&Pixmap]) -> u32 {
    row.iter().map(|p| p.height()).max().unwrap_or(0)
}

pub fn build(c: &Ctx) -> Result<Vec<u8>> {
    let sections = [
        Section {
            bg: pal::BONE,
            cells: marks(c, Tone::Light)?,
        },
        Section {
            bg: pal::INK,
            cells: marks(c, Tone::Dark)?,
        },
        Section {
            bg: pal::BONE,
            cells: marks(c, Tone::Mono(pal::OBSIDIAN))?,
        },
        Section {
            bg: pal::INK,
            cells: lockups(c, "dark", Tone::Dark)?,
        },
        Section {
            bg: pal::BONE,
            cells: lockups(c, "light", Tone::Light)?,
        },
        Section {
            bg: pal::BONE,
            cells: lockups(c, "mono", Tone::Mono(pal::OBSIDIAN))?,
        },
        Section {
            bg: pal::INK,
            cells: lockups(c, "mono", Tone::Mono(pal::BONE))?,
        },
        Section {
            bg: TASKBAR_LIGHT,
            cells: platform_icons(c)?,
        },
        Section {
            bg: TASKBAR_DARK,
            cells: platform_icons(c)?,
        },
    ];
    let laid: Vec<(&str, Vec<Vec<&Pixmap>>)> =
        sections.iter().map(|s| (s.bg, rows(&s.cells))).collect();
    let section_h = |rs: &[Vec<&Pixmap>]| -> u32 {
        2 * PAD
            + rs.iter().map(|r| row_height(r)).sum::<u32>()
            + GAP * (rs.len() as u32).saturating_sub(1)
    };
    let height: u32 = laid.iter().map(|(_, rs)| section_h(rs)).sum();
    let mut sheet = Pixmap::new(WIDTH, height).ok_or("contact sheet too large")?;
    let mut y = 0;
    for (bg, rs) in &laid {
        let h = section_h(rs);
        let mut paint = Paint::default();
        paint.set_color(color(bg));
        let rect =
            Rect::from_xywh(0.0, y as f32, WIDTH as f32, h as f32).ok_or("bad section rect")?;
        sheet.fill_rect(rect, &paint, Transform::identity(), None);
        let mut ry = y + PAD;
        for row in rs {
            let rh = row_height(row);
            let mut x = PAD;
            for pm in row {
                // Bottom-align so sizes read as a ramp.
                let top = ry + rh - pm.height();
                sheet.draw_pixmap(
                    x as i32,
                    top as i32,
                    pm.as_ref(),
                    &PixmapPaint::default(),
                    Transform::identity(),
                    None,
                );
                x += pm.width() + GAP;
            }
            ry += rh + GAP;
        }
        y += h;
    }
    out::encode_png(&sheet, true)
}
