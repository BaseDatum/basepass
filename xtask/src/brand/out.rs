// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! The output plan: every platform asset rendered from the masters, and the
//! checks `brand --check` runs against assets/brand/out.

use std::collections::BTreeMap;
use std::fs::File;
use std::io::BufReader;
use std::path::{Path, PathBuf};

use icns::IconType;
use resvg::tiny_skia::{self, Pixmap, PremultipliedColorU8};
use resvg::usvg;

use super::geom::num;
use super::svg::{Asset, load_all};
use super::{Result, pal, sheet};

pub struct Ctx {
    pub src: BTreeMap<String, Asset>,
    pub out: PathBuf,
}

impl Ctx {
    pub fn asset(&self, name: &str) -> &Asset {
        &self.src[name]
    }
}

/// Which master colouring to use. `Mono` paints the currentColor master.
#[derive(Clone, Copy)]
pub enum Tone {
    Dark,
    Light,
    Mono(&'static str),
}

/// Backgrounds on the 64-unit icon canvas. Every tile is Dark Ink.
#[derive(Clone, Copy)]
pub enum Bg {
    Clear,
    Square(&'static str),
    Rounded {
        inset: f64,
        r: f64,
    },
    Circle {
        inset: f64,
    },
    /// Apple macOS grid: 824/1024 continuous-corner body with a soft drop shadow.
    MacSquircle,
}

#[derive(Clone, Copy)]
pub struct Icon {
    pub bg: Bg,
    /// Mark scale about the canvas centre (1.0 = the 64 grid as drawn).
    pub scale: f64,
    pub tone: Tone,
    /// Convert to luminance (iOS tinted appearance).
    pub gray: bool,
    /// Write an RGB PNG without alpha (App Store / full-bleed icons).
    pub opaque: bool,
}

const fn icon(bg: Bg, scale: f64) -> Icon {
    Icon {
        bg,
        scale,
        tone: Tone::Dark,
        gray: false,
        opaque: false,
    }
}

/// macOS body: 824 of 1024.
const MAC_BODY: f64 = 64.0 * 824.0 / 1024.0;
pub const MAC: Icon = icon(Bg::MacSquircle, MAC_BODY / 64.0);
/// Full-canvas rounded Ink tile (Windows, Linux, web, extension <= 48 px).
pub const TILE: Icon = icon(
    Bg::Rounded {
        inset: 0.0,
        r: 10.0,
    },
    1.0,
);
/// Chrome Web Store 128: 96 px artwork with 16 px transparent padding.
const EXT_128: Icon = icon(Bg::Rounded { inset: 8.0, r: 7.5 }, 0.75);
/// Full-bleed opaque square; the platform applies its own mask.
const FULL: Icon = Icon {
    opaque: true,
    ..icon(Bg::Square(pal::INK), 1.0)
};
/// PWA maskable: mark inside the 80 % safe circle.
const MASKABLE: Icon = Icon {
    opaque: true,
    ..icon(Bg::Square(pal::INK), 0.8)
};
const IOS_DARK: Icon = icon(Bg::Clear, 1.0);
const IOS_TINTED: Icon = Icon {
    gray: true,
    opaque: true,
    ..icon(Bg::Square("#000000"), 1.0)
};
const ANDROID_LEGACY: Icon = icon(Bg::Rounded { inset: 4.0, r: 9.0 }, 0.8);
const ANDROID_ROUND: Icon = icon(Bg::Circle { inset: 3.0 }, 0.8);
const MSIX_150: Icon = Icon {
    opaque: true,
    ..icon(Bg::Square(pal::INK), 0.66)
};

/// Android adaptive icons: the 64 grid maps onto the 72 dp visible area of the 108 dp layer.
const ADAPTIVE_SCALE: f64 = 72.0 / 64.0;
const ADAPTIVE_OFFSET: f64 = 18.0;

pub const LINUX_SIZES: [u32; 9] = [16, 22, 24, 32, 48, 64, 128, 256, 512];
const ICO_SIZES: [u32; 8] = [16, 20, 24, 32, 40, 48, 64, 256];
const FAVICON_SIZES: [u32; 3] = [16, 32, 48];
const EXT_SIZES: [u32; 4] = [16, 32, 48, 128];
const ANDROID_DENSITIES: [(&str, u32); 5] = [
    ("mdpi", 48),
    ("hdpi", 72),
    ("xhdpi", 96),
    ("xxhdpi", 144),
    ("xxxhdpi", 192),
];
/// (iconset file stem, pixel size, icns element).
const MAC_SET: [(&str, u32, IconType); 10] = [
    ("icon_16x16", 16, IconType::RGBA32_16x16_ARGB),
    ("icon_16x16@2x", 32, IconType::RGBA32_16x16_2x),
    ("icon_32x32", 32, IconType::RGBA32_16x16_2x_ARGB),
    ("icon_32x32@2x", 64, IconType::RGBA32_32x32_2x),
    ("icon_128x128", 128, IconType::RGBA32_128x128),
    ("icon_128x128@2x", 256, IconType::RGBA32_128x128_2x),
    ("icon_256x256", 256, IconType::RGBA32_256x256),
    ("icon_256x256@2x", 512, IconType::RGBA32_256x256_2x),
    ("icon_512x512", 512, IconType::RGBA32_512x512),
    ("icon_512x512@2x", 1024, IconType::RGBA32_512x512_2x),
];

// ---------------------------------------------------------------- rendering

fn squircle(inset: f64) -> String {
    // Superellipse |x|^5 + |y|^5 = a^5: matches Apple's continuous-corner body.
    let a = 32.0 - inset;
    let mut d = String::new();
    for i in 0..256 {
        let t = f64::from(i) * std::f64::consts::TAU / 256.0;
        let (c, s) = (t.cos(), t.sin());
        let x = 32.0 + a * c.signum() * c.abs().powf(0.4);
        let y = 32.0 + a * s.signum() * s.abs().powf(0.4);
        d.push(if i == 0 { 'M' } else { 'L' });
        d.push_str(&format!("{} {}", num(x), num(y)));
    }
    d.push('Z');
    d
}

fn background(bg: Bg) -> String {
    let ink = pal::INK;
    match bg {
        Bg::Clear => String::new(),
        Bg::Square(fill) => format!("<rect width=\"64\" height=\"64\" fill=\"{fill}\"/>"),
        Bg::Rounded { inset, r } => format!(
            "<rect x=\"{i}\" y=\"{i}\" width=\"{w}\" height=\"{w}\" rx=\"{r}\" fill=\"{ink}\"/>",
            i = num(inset),
            w = num(64.0 - 2.0 * inset),
            r = num(r),
        ),
        Bg::Circle { inset } => format!(
            "<circle cx=\"32\" cy=\"32\" r=\"{}\" fill=\"{ink}\"/>",
            num(32.0 - inset)
        ),
        Bg::MacSquircle => {
            // The shadow is a separate blurred copy so the body colour never
            // passes through a filter (linearRGB round-trips shift dark inks).
            let body = squircle((64.0 - MAC_BODY) / 2.0);
            format!(
                "<filter id=\"shadow\" x=\"-20%\" y=\"-20%\" width=\"140%\" height=\"140%\" color-interpolation-filters=\"sRGB\">\
                 <feGaussianBlur stdDeviation=\"0.7\"/></filter>\
                 <path filter=\"url(#shadow)\" fill=\"#000\" fill-opacity=\"0.3\" transform=\"translate(0 0.6)\" d=\"{body}\"/>\
                 <path fill=\"{ink}\" d=\"{body}\"/>"
            )
        }
    }
}

/// The master body with currentColor resolved for `tone`.
pub fn tone_body(asset: &Asset, tone: Tone) -> String {
    match tone {
        Tone::Mono(color) => asset.body.replace("currentColor", color),
        _ => asset.body.clone(),
    }
}

fn tone_name(tone: Tone) -> &'static str {
    match tone {
        Tone::Dark => "dark",
        Tone::Light => "light",
        Tone::Mono(_) => "mono",
    }
}

/// Optical size: the pixel-snapped XS master whenever the mark's 64 grid
/// lands on 48 px or less.
pub fn mark_master(px: u32, scale: f64, tone: Tone) -> String {
    let size = if f64::from(px) * scale <= 48.0 {
        "XS"
    } else {
        "L"
    };
    format!("mark-{size}-{}", tone_name(tone))
}

pub fn icon_svg(c: &Ctx, icon: Icon, px: u32) -> String {
    let body = tone_body(c.asset(&mark_master(px, icon.scale, icon.tone)), icon.tone);
    let s = icon.scale;
    let t = num(32.0 - 32.0 * s);
    format!(
        "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 64 64\" width=\"64\" height=\"64\">{}<g transform=\"translate({t} {t}) scale({})\">{body}</g></svg>\n",
        background(icon.bg),
        num(s),
    )
}

pub fn render(svg: &str, w: u32, h: u32) -> Result<Pixmap> {
    let tree = usvg::Tree::from_str(svg, &usvg::Options::default(), &usvg::Resolvers::default())?;
    let mut pm = Pixmap::new(w, h).ok_or("invalid pixmap size")?;
    let size = tree.size();
    let (sx, sy) = (w as f32 / size.width(), h as f32 / size.height());
    resvg::render(
        &tree,
        tiny_skia::Transform::from_scale(sx, sy),
        &mut pm.as_mut(),
    );
    Ok(pm)
}

pub fn render_icon(c: &Ctx, icon: Icon, px: u32) -> Result<Pixmap> {
    let mut pm = render(&icon_svg(c, icon, px), px, px)?;
    if icon.gray {
        for p in pm.pixels_mut() {
            let l = 0.2126 * f64::from(p.red())
                + 0.7152 * f64::from(p.green())
                + 0.0722 * f64::from(p.blue());
            let l = l.round().clamp(0.0, f64::from(p.alpha())) as u8;
            *p = PremultipliedColorU8::from_rgba(l, l, l, p.alpha()).ok_or("luma above alpha")?;
        }
    }
    Ok(pm)
}

/// Straight (non-premultiplied) RGBA bytes.
fn rgba(pm: &Pixmap) -> Vec<u8> {
    pm.pixels()
        .iter()
        .flat_map(|p| {
            let c = p.demultiply();
            [c.red(), c.green(), c.blue(), c.alpha()]
        })
        .collect()
}

pub fn encode_png(pm: &Pixmap, opaque: bool) -> Result<Vec<u8>> {
    let data: Vec<u8> = if opaque {
        if pm.pixels().iter().any(|p| p.alpha() != 255) {
            return Err("opaque icon has transparent pixels".into());
        }
        rgba(pm)
            .as_chunks::<4>()
            .0
            .iter()
            .flat_map(|p| [p[0], p[1], p[2]])
            .collect()
    } else {
        rgba(pm)
    };
    let mut buf = Vec::new();
    let mut enc = png::Encoder::new(&mut buf, pm.width(), pm.height());
    enc.set_color(if opaque {
        png::ColorType::Rgb
    } else {
        png::ColorType::Rgba
    });
    enc.set_depth(png::BitDepth::Eight);
    let mut w = enc.write_header()?;
    w.write_image_data(&data)?;
    w.finish()?;
    Ok(buf)
}

fn ico_bytes(c: &Ctx, icon: Icon, sizes: &[u32]) -> Result<Vec<u8>> {
    let mut dir = ico::IconDir::new(ico::ResourceType::Icon);
    for &px in sizes {
        let img = ico::IconImage::from_rgba_data(px, px, rgba(&render_icon(c, icon, px)?));
        dir.add_entry(ico::IconDirEntry::encode(&img)?);
    }
    let mut buf = Vec::new();
    dir.write(&mut buf)?;
    Ok(buf)
}

fn icns_bytes(c: &Ctx) -> Result<Vec<u8>> {
    let mut family = icns::IconFamily::new();
    for (_, px, kind) in MAC_SET {
        let img = icns::Image::from_data(
            icns::PixelFormat::RGBA,
            px,
            px,
            rgba(&render_icon(c, MAC, px)?),
        )?;
        family.add_icon_with_type(&img, kind)?;
    }
    let mut buf = Vec::new();
    family.write(&mut buf)?;
    Ok(buf)
}

/// Places a master at (x, y) scaled by `s`.
pub fn place(asset: &Asset, body: &str, x: f64, y: f64, s: f64) -> String {
    format!(
        "<g transform=\"translate({} {}) scale({}) translate({} {})\">{body}</g>",
        num(x),
        num(y),
        num(s),
        num(-asset.vb[0]),
        num(-asset.vb[1]),
    )
}

fn og_image(c: &Ctx) -> Result<Vec<u8>> {
    let (w, h) = (1200.0, 630.0);
    let lockup = c.asset("lockup-horizontal-dark");
    let tagline = c.asset("tagline-dark");
    let ls = 720.0 / lockup.vb[2];
    let ts = 0.38; // tagline master is set at 100 units/em -> 38 px
    let (lh, th, gap) = (lockup.vb[3] * ls, tagline.vb[3] * ts, 56.0);
    let y0 = (h - (lh + gap + th)) / 2.0;
    let svg = format!(
        "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 {w} {h}\" width=\"{w}\" height=\"{h}\"><rect width=\"{w}\" height=\"{h}\" fill=\"{}\"/>{}{}</svg>",
        pal::INK,
        place(lockup, &lockup.body, (w - 720.0) / 2.0, y0, ls),
        place(
            tagline,
            &tagline.body,
            (w - tagline.vb[2] * ts) / 2.0,
            y0 + lh + gap,
            ts
        ),
    );
    encode_png(&render(&svg, 1200, 630)?, true)
}

fn favicon_svg(c: &Ctx) -> Result<Vec<u8>> {
    let (light, dark) = (c.asset("mark-XS-light"), c.asset("mark-XS-dark"));
    if light.paths.len() != dark.paths.len() {
        return Err("mark-XS-light and mark-XS-dark must have matching paths".into());
    }
    let (mut css_light, mut css_dark, mut paths) = (String::new(), String::new(), String::new());
    for (i, (l, d)) in light.paths.iter().zip(&dark.paths).enumerate() {
        css_light.push_str(&format!(".p{i}{{fill:{}}}", l.fill));
        css_dark.push_str(&format!(".p{i}{{fill:{}}}", d.fill));
        paths.push_str(&format!("<path class=\"p{i}\" d=\"{}\"/>", l.d));
    }
    Ok(format!(
        "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 64 64\" width=\"64\" height=\"64\"><style>{css_light}@media (prefers-color-scheme:dark){{{css_dark}}}</style>{paths}</svg>\n"
    )
    .into_bytes())
}

fn android_color(hex: &str) -> String {
    format!("#FF{}", hex.trim_start_matches('#').to_ascii_uppercase())
}

fn vector_drawable(paths: &str) -> Vec<u8> {
    format!(
        "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n\
         <!-- Generated by `cargo xtask brand`; edit assets/brand/src instead. -->\n\
         <vector xmlns:android=\"http://schemas.android.com/apk/res/android\"\n    \
         android:width=\"108dp\"\n    android:height=\"108dp\"\n    \
         android:viewportWidth=\"108\"\n    android:viewportHeight=\"108\">\n{paths}</vector>\n"
    )
    .into_bytes()
}

fn adaptive_layer(c: &Ctx, master: &str, color: Option<&str>) -> Vec<u8> {
    let mut paths = format!(
        "    <group\n        android:translateX=\"{o}\"\n        android:translateY=\"{o}\"\n        android:scaleX=\"{s}\"\n        android:scaleY=\"{s}\">\n",
        o = num(ADAPTIVE_OFFSET),
        s = num(ADAPTIVE_SCALE),
    );
    for p in &c.asset(master).paths {
        let fill = android_color(color.unwrap_or(&p.fill));
        let rule = if p.evenodd {
            "\n            android:fillType=\"evenOdd\""
        } else {
            ""
        };
        paths.push_str(&format!(
            "        <path\n            android:fillColor=\"{fill}\"{rule}\n            android:pathData=\"{}\"/>\n",
            p.d
        ));
    }
    paths.push_str("    </group>\n");
    vector_drawable(&paths)
}

const ADAPTIVE_ICON: &str = "<?xml version=\"1.0\" encoding=\"utf-8\"?>
<!-- Generated by `cargo xtask brand`. -->
<adaptive-icon xmlns:android=\"http://schemas.android.com/apk/res/android\">
    <background android:drawable=\"@drawable/ic_launcher_background\"/>
    <foreground android:drawable=\"@drawable/ic_launcher_foreground\"/>
    <monochrome android:drawable=\"@drawable/ic_launcher_monochrome\"/>
</adaptive-icon>
";

const DESKTOP: &str = "[Desktop Entry]
Type=Application
Name=BasePass
GenericName=Password Manager
Comment=End-to-end encrypted password manager
Exec=basepass %U
Icon=basepass
Terminal=false
Categories=Utility;Security;
Keywords=password;passkey;vault;2fa;
StartupWMClass=basepass
";

const IOS_CONTENTS: &str = r#"{
  "images" : [
    {
      "filename" : "AppIcon-1024.png",
      "idiom" : "universal",
      "platform" : "ios",
      "size" : "1024x1024"
    },
    {
      "appearances" : [
        {
          "appearance" : "luminosity",
          "value" : "dark"
        }
      ],
      "filename" : "AppIcon-1024-dark.png",
      "idiom" : "universal",
      "platform" : "ios",
      "size" : "1024x1024"
    },
    {
      "appearances" : [
        {
          "appearance" : "luminosity",
          "value" : "tinted"
        }
      ],
      "filename" : "AppIcon-1024-tinted.png",
      "idiom" : "universal",
      "platform" : "ios",
      "size" : "1024x1024"
    }
  ],
  "info" : {
    "author" : "xcode",
    "version" : 1
  }
}
"#;

fn webmanifest() -> String {
    format!(
        r#"{{
  "name": "BasePass",
  "short_name": "BasePass",
  "description": "End-to-end encrypted password manager",
  "start_url": "/",
  "display": "standalone",
  "background_color": "{ink}",
  "theme_color": "{ink}",
  "icons": [
    {{ "src": "/icon-192.png", "sizes": "192x192", "type": "image/png", "purpose": "any" }},
    {{ "src": "/icon-512.png", "sizes": "512x512", "type": "image/png", "purpose": "any" }},
    {{ "src": "/icon-maskable-512.png", "sizes": "512x512", "type": "image/png", "purpose": "maskable" }},
    {{ "src": "/favicon.svg", "sizes": "any", "type": "image/svg+xml" }}
  ]
}}
"#,
        ink = pal::INK
    )
}

// ---------------------------------------------------------------- plan

pub enum Spec {
    Png(u32, u32),
    AnyPng,
    Ico(Vec<u32>),
    Icns(Vec<u32>),
    Svg,
    Text,
}

type Build = Box<dyn Fn(&Ctx) -> Result<Vec<u8>>>;

pub struct Job {
    pub rel: String,
    pub spec: Spec,
    build: Build,
}

fn job(
    rel: impl Into<String>,
    spec: Spec,
    build: impl Fn(&Ctx) -> Result<Vec<u8>> + 'static,
) -> Job {
    Job {
        rel: rel.into(),
        spec,
        build: Box::new(build),
    }
}

fn png_job(rel: impl Into<String>, icon: Icon, px: u32) -> Job {
    job(rel, Spec::Png(px, px), move |c| {
        encode_png(&render_icon(c, icon, px)?, icon.opaque)
    })
}

fn text_job(rel: &str, text: String) -> Job {
    job(rel, Spec::Text, move |_| Ok(text.clone().into_bytes()))
}

pub fn plan() -> Vec<Job> {
    let mut jobs = Vec::new();

    // macOS
    for (stem, px, _) in MAC_SET {
        jobs.push(png_job(
            format!("macos/AppIcon.iconset/{stem}.png"),
            MAC,
            px,
        ));
    }
    jobs.push(job(
        "macos/AppIcon.icns",
        Spec::Icns(MAC_SET.iter().map(|m| m.1).collect()),
        icns_bytes,
    ));

    // Windows
    jobs.push(job(
        "windows/basepass.ico",
        Spec::Ico(ICO_SIZES.to_vec()),
        |c| ico_bytes(c, TILE, &ICO_SIZES),
    ));
    jobs.push(png_job("windows/Square150x150Logo.png", MSIX_150, 150));
    jobs.push(png_job("windows/Square44x44Logo.png", TILE, 44));

    // Linux
    for px in LINUX_SIZES {
        jobs.push(png_job(
            format!("linux/hicolor/{px}x{px}/apps/basepass.png"),
            TILE,
            px,
        ));
    }
    jobs.push(job(
        "linux/hicolor/scalable/apps/basepass.svg",
        Spec::Svg,
        |c| Ok(icon_svg(c, TILE, 256).into_bytes()),
    ));
    jobs.push(job("linux/hicolor/symbolic/apps/basepass-symbolic.svg", Spec::Svg, |c| {
        let body = tone_body(c.asset("mark-XS-mono"), Tone::Mono("#2e3436"));
        Ok(format!("<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 64 64\" width=\"16\" height=\"16\">{body}</svg>\n").into_bytes())
    }));
    jobs.push(text_job("linux/basepass.desktop", DESKTOP.into()));

    // iOS
    let ios = "ios/AppIcon.appiconset";
    jobs.push(png_job(format!("{ios}/AppIcon-1024.png"), FULL, 1024));
    jobs.push(png_job(
        format!("{ios}/AppIcon-1024-dark.png"),
        IOS_DARK,
        1024,
    ));
    jobs.push(png_job(
        format!("{ios}/AppIcon-1024-tinted.png"),
        IOS_TINTED,
        1024,
    ));
    jobs.push(text_job(
        &format!("{ios}/Contents.json"),
        IOS_CONTENTS.into(),
    ));

    // Android
    let res = "android/res";
    jobs.push(text_job(
        &format!("{res}/mipmap-anydpi-v26/ic_launcher.xml"),
        ADAPTIVE_ICON.into(),
    ));
    jobs.push(text_job(
        &format!("{res}/mipmap-anydpi-v26/ic_launcher_round.xml"),
        ADAPTIVE_ICON.into(),
    ));
    jobs.push(job(format!("{res}/drawable/ic_launcher_background.xml"), Spec::Text, |_| {
        Ok(vector_drawable(&format!(
            "    <path\n        android:fillColor=\"{}\"\n        android:pathData=\"M0,0h108v108h-108z\"/>\n",
            android_color(pal::INK)
        )))
    }));
    jobs.push(job(
        format!("{res}/drawable/ic_launcher_foreground.xml"),
        Spec::Text,
        |c| Ok(adaptive_layer(c, "mark-L-dark", None)),
    ));
    jobs.push(job(
        format!("{res}/drawable/ic_launcher_monochrome.xml"),
        Spec::Text,
        |c| Ok(adaptive_layer(c, "mark-L-mono", Some("#ffffff"))),
    ));
    for (dpi, px) in ANDROID_DENSITIES {
        jobs.push(png_job(
            format!("{res}/mipmap-{dpi}/ic_launcher.png"),
            ANDROID_LEGACY,
            px,
        ));
        jobs.push(png_job(
            format!("{res}/mipmap-{dpi}/ic_launcher_round.png"),
            ANDROID_ROUND,
            px,
        ));
    }
    jobs.push(png_job("android/play-store-512.png", FULL, 512));

    // Web
    jobs.push(job(
        "web/favicon.ico",
        Spec::Ico(FAVICON_SIZES.to_vec()),
        |c| ico_bytes(c, TILE, &FAVICON_SIZES),
    ));
    jobs.push(job("web/favicon.svg", Spec::Svg, favicon_svg));
    jobs.push(png_job("web/apple-touch-icon.png", FULL, 180));
    jobs.push(png_job("web/icon-192.png", TILE, 192));
    jobs.push(png_job("web/icon-512.png", TILE, 512));
    jobs.push(png_job("web/icon-maskable-512.png", MASKABLE, 512));
    jobs.push(text_job("web/site.webmanifest", webmanifest()));

    // Browser extension
    for px in EXT_SIZES {
        jobs.push(png_job(
            format!("extension/icon-{px}.png"),
            if px == 128 { EXT_128 } else { TILE },
            px,
        ));
    }

    // Social
    jobs.push(job("social/og-image.png", Spec::Png(1200, 630), og_image));

    // QA: reads the files written above, so it must stay last.
    jobs.push(job(sheet::NAME, Spec::AnyPng, sheet::build));
    jobs
}

// ---------------------------------------------------------------- run / check

fn platform(rel: &str) -> &str {
    rel.split('/').next().unwrap_or(rel)
}

fn summary(jobs: &[Job]) -> String {
    let mut counts: BTreeMap<&str, usize> = BTreeMap::new();
    for j in jobs {
        *counts.entry(platform(&j.rel)).or_default() += 1;
    }
    counts
        .iter()
        .map(|(k, v)| format!("{k}: {v}"))
        .collect::<Vec<_>>()
        .join(", ")
}

pub fn generate(src: &Path, out: &Path) -> Result<()> {
    let ctx = Ctx {
        src: load_all(src)?,
        out: out.to_path_buf(),
    };
    if out.exists() {
        std::fs::remove_dir_all(out)?;
    }
    let jobs = plan();
    for j in &jobs {
        let bytes = (j.build)(&ctx).map_err(|e| format!("{}: {e}", j.rel))?;
        let path = out.join(&j.rel);
        std::fs::create_dir_all(path.parent().ok_or("output without parent")?)?;
        std::fs::write(&path, bytes)?;
    }
    println!(
        "brand: wrote {} files to assets/brand/out ({})",
        jobs.len(),
        summary(&jobs)
    );
    check(out)
}

fn png_size(path: &Path) -> Result<(u32, u32)> {
    let mut reader = png::Decoder::new(BufReader::new(File::open(path)?)).read_info()?;
    let info = reader.info();
    let size = (info.width, info.height);
    let mut buf = vec![0; reader.output_buffer_size().ok_or("png too large")?];
    reader.next_frame(&mut buf)?;
    Ok(size)
}

fn sorted(mut v: Vec<u32>) -> Vec<u32> {
    v.sort_unstable();
    v
}

fn verify(path: &Path, spec: &Spec) -> Result<()> {
    match spec {
        Spec::Png(w, h) => {
            let got = png_size(path)?;
            if got != (*w, *h) {
                return Err(format!("is {}x{}, expected {w}x{h}", got.0, got.1).into());
            }
        }
        Spec::AnyPng => {
            png_size(path)?;
        }
        Spec::Ico(sizes) => {
            let dir = ico::IconDir::read(File::open(path)?)?;
            let mut got = Vec::new();
            for e in dir.entries() {
                let img = e.decode()?;
                if img.width() != img.height() || img.width() != e.width() {
                    return Err(
                        format!("entry {}x{} is inconsistent", e.width(), e.height()).into(),
                    );
                }
                got.push(e.width());
            }
            if sorted(got.clone()) != sorted(sizes.clone()) {
                return Err(format!("has sizes {got:?}, expected {sizes:?}").into());
            }
        }
        Spec::Icns(sizes) => {
            let family = icns::IconFamily::read(File::open(path)?)?;
            let mut got = Vec::new();
            for kind in family.available_icons() {
                let img = family.get_icon_with_type(kind)?;
                if img.width() != kind.pixel_width() || img.height() != kind.pixel_height() {
                    return Err(
                        format!("{kind:?} decodes to {}x{}", img.width(), img.height()).into(),
                    );
                }
                got.push(kind.pixel_width());
            }
            if sorted(got.clone()) != sorted(sizes.clone()) {
                return Err(format!("has sizes {got:?}, expected {sizes:?}").into());
            }
        }
        Spec::Svg => {
            usvg::Tree::from_str(
                &std::fs::read_to_string(path)?,
                &usvg::Options::default(),
                &usvg::Resolvers::default(),
            )?;
        }
        Spec::Text => {
            if std::fs::metadata(path)?.len() == 0 {
                return Err("is empty".into());
            }
        }
    }
    Ok(())
}

fn walk(dir: &Path, base: &Path, files: &mut Vec<String>) -> Result<()> {
    for entry in std::fs::read_dir(dir)? {
        let path = entry?.path();
        if path.is_dir() {
            walk(&path, base, files)?;
        } else {
            files.push(
                path.strip_prefix(base)?
                    .to_string_lossy()
                    .replace('\\', "/"),
            );
        }
    }
    Ok(())
}

pub fn check(out: &Path) -> Result<()> {
    let jobs = plan();
    let mut errs = Vec::new();
    for j in &jobs {
        let path = out.join(&j.rel);
        if !path.is_file() {
            errs.push(format!("missing {}", j.rel));
        } else if let Err(e) = verify(&path, &j.spec) {
            errs.push(format!("{}: {e}", j.rel));
        }
    }
    let mut present = Vec::new();
    if out.is_dir() {
        walk(out, out, &mut present)?;
    }
    present.sort();
    for rel in present {
        if !jobs.iter().any(|j| j.rel == rel) {
            errs.push(format!(
                "unexpected {rel} (stale output? rerun `cargo xtask brand`)"
            ));
        }
    }
    if errs.is_empty() {
        println!(
            "check: {} outputs verified ({})",
            jobs.len(),
            summary(&jobs)
        );
        Ok(())
    } else {
        Err(format!("brand check failed:\n  {}", errs.join("\n  ")).into())
    }
}
