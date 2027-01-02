// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Canonical Arxiph Faience turquoise, Dark Ink, and Bone theme crate for `anomalyco/rune`.
//!
//! Modeled on `rune-theme-opencode` and `theuth-rune`:
//! - Parses all colors and metrics from `tokens/arxiph.tokens.json` via [`rune::Theme::from_json`]
//!   with **zero raw hex literals** in Rust source.
//! - Exposes [`kit_theme`] returning a [`KitTheme`] that applies
//!   [`Kit::increased_contrast`] + [`Kit::legible_text`] and attaches [`ArxiphExt`] for
//!   password/secret syntax tints, eclipse glow, and top-edge specular rim highlights.
//! - Bundles SIL OFL 1.1 variable WOFF2 fonts (**Inter Variable**, **Space Grotesk Variable**,
//!   **JetBrains Mono Variable**) via Rune's `woff2` feature.
//! - Configures critically damped (`bounce = 0.0`) analytic springs for security-grade motion.
//! - Ships a code-generated Lucide [`rune::Icon`] vector subset (`icons`) with zero Unicode UI
//!   emojis.

#![forbid(unsafe_code)]

pub mod brand;
pub mod fonts;
#[rustfmt::skip]
pub mod icons;
pub mod tokens;

use rune::{Color, TextStyle, Theme};
pub use rune_kit_core::{
    Kit, KitCx, KitEnv, KitExt, KitTheme, Motion, Radius, StateColors, TextShortfall, Type,
};

pub use fonts::{
    DISPLAY, DISPLAY_FAMILY, FAMILIES, FONTS, MONO, MONO_FAMILY, SANS, SANS_FAMILY, SECRET_FEATURES,
};
pub use tokens::{Palette, THEME_JSON, ThemeMode, palette, theme, try_theme};
pub use typography::{
    BRAND_WORDMARK, BRAND_WORDMARK_SM, GENERATOR_MONO, ITEM_SUBTITLE, ITEM_TITLE, PHONE_TITLE,
    SECTION_LABEL, UI_TABULAR, WATCHTOWER_STAT,
};

/// Canonical Wave 8 layout metrics matching `design/ui-mock/basepass-ui-mock.html`
/// and `tokens/arxiph.tokens.json`.
pub mod metrics {
    pub const SIDEBAR_W: f32 = 200.0;
    pub const SIDEBAR_MIN_W: f32 = 180.0;
    pub const SIDEBAR_MAX_W: f32 = 280.0;
    pub const LIST_W: f32 = 300.0;
    pub const TITLEBAR_H: f32 = 38.0;
    pub const FIELD_LABEL_W: f32 = 92.0;
    pub const ROW_H: f32 = 56.0;
    pub const AVATAR_SM: f32 = 30.0;
    pub const AVATAR_LG: f32 = 44.0;
    pub const LOCK_INPUT_W: f32 = 280.0;
    pub const LOCK_INPUT_H: f32 = 40.0;
    pub const TOUCH_TARGET_MIN: f32 = 44.0;
}

/// Critically damped (`bounce = 0.0`) analytic springs and timing constants for Arxiph.
pub mod motion {
    use rune::Spring;
    use rune_kit_core::Motion;

    /// Switches, checkboxes, and segmented controls (`160 ms`, critically damped).
    pub const CONTROL: Spring = Spring::new(0.16, 0.0);
    /// Popovers, command palette, and copy-confirmation toasts (`180 ms`, critically damped).
    pub const OVERLAY: Spring = Spring::new(0.18, 0.0);
    /// Sidebar drawers, folder disclosures, and split panes (`240 ms`, critically damped).
    pub const DISCLOSURE: Spring = Spring::new(0.24, 0.0);
    /// Lock-screen eclipse reveal sweep duration in seconds.
    pub const ECLIPSE_UNLOCK_SECS: f32 = 0.32;
    /// Invalid master-password damped horizontal shake duration in seconds.
    pub const AUTH_REJECT_SECS: f32 = 0.28;

    /// Returns Arxiph's [`rune_kit_core::Motion`] bundle with critically damped springs.
    #[must_use]
    pub const fn kit_motion() -> Motion {
        Motion {
            control: CONTROL,
            overlay: OVERLAY,
            disclosure: DISCLOSURE,
            hover: None,
            press: None,
        }
    }
}

/// Canonical Arxiph typography styles built on bundled Inter Variable, Space Grotesk Variable,
/// and JetBrains Mono Variable (with slashed zero `'zero' 1` and tabular figures `'tnum' 1`).
pub mod typography {
    use rune::TextStyle;

    use crate::fonts::{DISPLAY, MONO, SANS, SECRET_FEATURES};

    /// Display / lock-screen headline: Space Grotesk Medium (500) 28 / 34, tracking -0.7 pt.
    pub const DISPLAY_H1: TextStyle = TextStyle::new(28.0, 500.0)
        .lh(34.0)
        .tracking(-0.7)
        .family(DISPLAY);

    /// Section / vault item title: Space Grotesk SemiBold (600) 20 / 26, tracking -0.4 pt.
    pub const DISPLAY_H2: TextStyle = TextStyle::new(20.0, 600.0)
        .lh(26.0)
        .tracking(-0.4)
        .family(DISPLAY);

    /// Card heading: Inter SemiBold (600) 15 / 22, tracking -0.15 pt.
    pub const CARD_HEADING: TextStyle = TextStyle::new(15.0, 600.0)
        .lh(22.0)
        .tracking(-0.15)
        .family(SANS);

    /// Primary UI body copy: Inter Regular (400) 13.5 / 20.
    pub const BODY: TextStyle = TextStyle::new(13.5, 400.0).lh(20.0).family(SANS);

    /// Medium-emphasis UI control label: Inter Medium (500) 13.5 / 20.
    pub const BODY_MEDIUM: TextStyle = TextStyle::new(13.5, 500.0).lh(20.0).family(SANS);

    /// Compact control / menu item: Inter Regular (400) 13 / 16.
    pub const COMPACT: TextStyle = TextStyle::new(13.0, 400.0).lh(16.0).family(SANS);

    /// Secondary metadata / subtitles / URLs: Inter Regular (400) 12 / 16.
    pub const METADATA: TextStyle = TextStyle::new(12.0, 400.0).lh(16.0).family(SANS);

    /// Small labels / badges: Inter Medium (500) 11 / 14, tracking +0.22 pt.
    pub const CAPTION: TextStyle = TextStyle::new(11.0, 500.0)
        .lh(14.0)
        .tracking(0.22)
        .family(SANS);

    /// Password / secret value monospace: JetBrains Mono Regular (400) 13 / 20 with slashed zero &
    /// tabular numerals.
    pub const SECRET_MONO: TextStyle = TextStyle::new(13.0, 400.0)
        .lh(20.0)
        .family(MONO)
        .features(SECRET_FEATURES);

    /// Digit & symbol emphasis inside secret wells: JetBrains Mono Medium (500) 13 / 20 with
    /// slashed zero & tabular numerals.
    pub const SECRET_MONO_MEDIUM: TextStyle = TextStyle::new(13.0, 500.0)
        .lh(20.0)
        .family(MONO)
        .features(SECRET_FEATURES);

    /// Hero TOTP 6-digit code readout: JetBrains Mono Medium (500) 24 / 30, tracking +1.44 pt
    /// (`0.06em` at `24 pt`), slashed zero & tabular numerals.
    pub const TOTP_HERO: TextStyle = TextStyle::new(24.0, 500.0)
        .lh(30.0)
        .tracking(1.44)
        .family(MONO)
        .features(SECRET_FEATURES);

    /// Tabular UI metadata / countdowns / counts: Inter Regular (400) 12 / 16 with `'tnum' 1`.
    pub const UI_TABULAR: TextStyle = TextStyle::new(12.0, 400.0)
        .lh(16.0)
        .family(SANS)
        .features("'tnum' 1");

    /// Uppercase badge / micro-label style: Inter Medium (500) 11 / 14, tracking +0.22 pt.
    pub const BADGE_CAPS: TextStyle = CAPTION;

    /// Brand wordmark ("Arxiph") for desktop sidebar & lock screen (`18/22`, Space Grotesk 700, `-0.02em`).
    pub const BRAND_WORDMARK: TextStyle = TextStyle::new(18.0, 700.0)
        .family(DISPLAY)
        .lh(22.0)
        .tracking(-0.36);

    /// Compact brand wordmark for phone topbar (`15/19`, Space Grotesk 700, `-0.02em`).
    pub const BRAND_WORDMARK_SM: TextStyle = TextStyle::new(15.0, 700.0)
        .family(DISPLAY)
        .lh(19.0)
        .tracking(-0.30);

    /// Sidebar / settings uppercase section label (`11/14`, Inter 500, `+0.04em`).
    pub const SECTION_LABEL: TextStyle = TextStyle::new(11.0, 500.0)
        .lh(14.0)
        .tracking(0.44)
        .family(SANS);

    /// Phone large page title (`26/32`, Space Grotesk 600, `-0.02em`).
    pub const PHONE_TITLE: TextStyle = TextStyle::new(26.0, 600.0)
        .family(DISPLAY)
        .lh(32.0)
        .tracking(-0.52);

    /// List item primary title (`13.5/18`, Inter 500).
    pub const ITEM_TITLE: TextStyle = TextStyle::new(13.5, 500.0).lh(18.0).family(SANS);

    /// List item secondary subtitle (`11.5/15`, Inter 400).
    pub const ITEM_SUBTITLE: TextStyle = TextStyle::new(11.5, 400.0).lh(15.0).family(SANS);

    /// Generator centered preview monospace (`17/22`, JetBrains Mono 500, `+0.04em`).
    pub const GENERATOR_MONO: TextStyle = TextStyle::new(17.0, 500.0)
        .mono()
        .lh(22.0)
        .tracking(0.68)
        .features(SECRET_FEATURES);

    /// Watchtower summary metric count (`22/26`, Space Grotesk 600, `tnum`).
    pub const WATCHTOWER_STAT: TextStyle = TextStyle::new(22.0, 600.0)
        .family(DISPLAY)
        .lh(26.0)
        .features("'tnum' 1");
}

/// Arxiph-specific design tokens attached to [`Kit`] via [`Kit::with_ext`] and read via
/// `kit.ext::<ArxiphExt>()`.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct ArxiphExt {
    /// Character-class syntax tint for alphabetic characters (`A-Z`, `a-z`).
    pub secret_alpha: Color,
    /// Character-class syntax tint for numeric digits (`0-9`, Faience accent).
    pub secret_digit: Color,
    /// Character-class syntax tint for symbols (`!@#$%^&*`, Egyptian Plum).
    pub secret_symbol: Color,
    /// Urgent TOTP countdown color (`< 5 s` remaining).
    pub totp_urgent: Color,
    /// Favorited-item star tint (`favorite` token): gold stroke and fill of the filled Lucide star.
    pub favorite: Color,
    /// Hover emphasis for primary Faience CTA surfaces.
    pub primary_hover: Color,
    /// Translucent Faience wash for selected rows and badges (`primary-soft`).
    pub primary_soft: Color,
    /// Subtle Resend-style Faience eclipse corona glow behind the lock mark (`primary-glow`).
    pub primary_glow: Color,
    /// 1 px top-edge specular rim highlight on elevated cards and secret wells.
    pub rim_specular: Color,
    /// Recessed sidebar & TOTP/generator well fill (`surface-well`).
    pub surface_well: Color,
    /// Subtle muted surface (`surface-muted`).
    pub surface_muted: Color,
    /// Control border (`border-control`).
    pub border_control: Color,
    /// Display headline style (Space Grotesk Medium 28/34, scaled with `Kit::text_scale()`).
    pub display_h1: TextStyle,
    /// Vault item / section heading style (Space Grotesk SemiBold 20/26, scaled with `Kit::text_scale()`).
    pub display_h2: TextStyle,
    /// Framed secret-well monospace style (JetBrains Mono 13/20, slashed zero + tabular figures).
    pub secret_mono: TextStyle,
    /// Emphasised digit/symbol secret-well monospace style (JetBrains Mono 500).
    pub secret_mono_medium: TextStyle,
    /// Large TOTP code display style (JetBrains Mono 24/30, slashed zero + tabular figures).
    pub totp_hero: TextStyle,
    /// Uppercase badge / micro-label style (Inter Medium 11/14, scaled with `Kit::text_scale()`).
    pub badge_caps: TextStyle,
    /// Desktop `"Arxiph"` wordmark style (`18/22`, Space Grotesk 700, scaled).
    pub wordmark: TextStyle,
    /// Compact phone `"Arxiph"` wordmark style (`15/19`, Space Grotesk 700, scaled).
    pub wordmark_sm: TextStyle,
    /// Sidebar / settings uppercase section label style (`11/14`, Inter 500, scaled).
    pub section_label: TextStyle,
    /// Phone large page title style (`26/32`, Space Grotesk 600, scaled).
    pub phone_title: TextStyle,
    /// List item primary title style (`13.5/18`, Inter 500, scaled).
    pub item_title: TextStyle,
    /// List item secondary subtitle style (`11.5/15`, Inter 400, scaled).
    pub item_subtitle: TextStyle,
    /// Generator centered preview monospace style (`17/22`, JetBrains Mono 500, scaled).
    pub generator_mono: TextStyle,
    /// Watchtower summary metric count style (`22/26`, Space Grotesk 600, `tnum`, scaled).
    pub watchtower_stat: TextStyle,
    /// Lock-screen eclipse reveal sweep duration in seconds.
    pub eclipse_unlock_secs: f32,
    /// Invalid master-password horizontal shake duration in seconds.
    pub auth_reject_secs: f32,
    /// Active theme polarity (`true` for Dark Ink, `false` for Bone light).
    pub is_dark: bool,
    /// Tabular UI metadata & countdown style (`12/16`, Inter 400, `'tnum' 1`, scaled).
    pub ui_tabular: TextStyle,
    /// 8 curated WCAG-AA monogram avatar fills sourced from `tokens/arxiph.tokens.json`.
    pub avatar_palette: [Color; 8],
    /// Crisp Parchment/Bone ink color rendered over [`Self::avatar_palette`].
    pub avatar_fg: Color,
}

const AVATAR_TOKEN_NAMES: [&str; 8] = [
    "avatar-slate",
    "avatar-teal",
    "avatar-charcoal",
    "avatar-crimson",
    "avatar-amber",
    "avatar-indigo",
    "avatar-obsidian",
    "avatar-bronze",
];

fn resolve_avatar_palette(
    section: &str,
    blend_bg: Option<Color>,
    fallback: Color,
) -> ([Color; 8], Color) {
    let palette = AVATAR_TOKEN_NAMES
        .map(|name| tokens::section_color(section, name, blend_bg).unwrap_or(fallback));
    let fg = tokens::section_color(section, "avatar-fg", blend_bg).unwrap_or(fallback);
    (palette, fg)
}

impl KitExt for ArxiphExt {
    fn derive(kit: &Kit) -> Self {
        let section = tokens::section_name(kit.dark, kit.is_increased_contrast());
        let secret_symbol = tokens::section_color(section, "secret-symbol", kit.blend_over)
            .unwrap_or(kit.c.info.fg);
        let (avatar_palette, avatar_fg) =
            resolve_avatar_palette(section, kit.blend_over, kit.c.layer_02);
        Self {
            secret_alpha: kit.c.text_base,
            secret_digit: kit.c.text_accent,
            secret_symbol,
            totp_urgent: kit.c.danger.fg,
            favorite: tokens::section_color(section, "favorite", kit.blend_over)
                .unwrap_or(kit.c.warning.fg),
            primary_hover: kit.c.bg_accent,
            primary_soft: kit.alpha(kit.c.bg_accent, 0.14),
            primary_glow: kit.alpha(kit.c.bg_accent, 0.15),
            rim_specular: kit.alpha(kit.c.text_base, 0.15),
            surface_well: kit.c.layer_03,
            surface_muted: kit.c.layer_02,
            border_control: kit.c.border_strong,
            display_h1: kit.text(typography::DISPLAY_H1),
            display_h2: kit.text(typography::DISPLAY_H2),
            secret_mono: kit.text(typography::SECRET_MONO),
            secret_mono_medium: kit.text(typography::SECRET_MONO_MEDIUM),
            totp_hero: kit.text(typography::TOTP_HERO),
            badge_caps: kit.text(typography::BADGE_CAPS),
            wordmark: kit.text(typography::BRAND_WORDMARK),
            wordmark_sm: kit.text(typography::BRAND_WORDMARK_SM),
            section_label: kit.text(typography::SECTION_LABEL),
            phone_title: kit.text(typography::PHONE_TITLE),
            item_title: kit.text(typography::ITEM_TITLE),
            item_subtitle: kit.text(typography::ITEM_SUBTITLE),
            generator_mono: kit.text(typography::GENERATOR_MONO),
            watchtower_stat: kit.text(typography::WATCHTOWER_STAT),
            eclipse_unlock_secs: motion::ECLIPSE_UNLOCK_SECS,
            auth_reject_secs: motion::AUTH_REJECT_SECS,
            is_dark: kit.dark,
            ui_tabular: kit.text(typography::UI_TABULAR),
            avatar_palette,
            avatar_fg,
        }
    }
}

/// Returns Arxiph's reactive [`KitTheme`] for [`KitCx::with_kit`].
///
/// Automatically tracks light/dark polarity, sRGB vs. linear blend mode, OS Increased Contrast
/// (via [`Kit::increased_contrast`] + [`Kit::legible_text`]), text scaling, hour cycle, and
/// 44 pt coarse touch targets across macOS, Windows, Linux, iOS, and Android.
#[must_use]
pub fn kit_theme() -> KitTheme {
    KitTheme::new(kit_for_env)
}

/// Builds a concrete Arxiph [`Kit`] for an explicit [`KitEnv`].
#[must_use]
pub fn kit_for_env(env: &KitEnv) -> Kit {
    rune::theme::with_blend(env.srgb_blend, || build_kit(env))
}

fn color_or(t: &Theme, name: &str, fallback: Color) -> Color {
    t.try_color(name).unwrap_or(fallback)
}

fn build_kit(env: &KitEnv) -> Kit {
    let Ok(t) = try_theme(env.dark) else {
        return Kit::neutral(env.dark);
    };

    let mut k = Kit::neutral(env.dark);
    if env.increased_contrast {
        // Set Rune's increased-contrast flag first, then populate our hand-authored
        // `light-contrast` / `dark-contrast` section tokens so `legible_text()` preserves
        // our calibrated WCAG AAA palette without arbitrary linear mixing drift.
        k = k.increased_contrast();
    }

    let section = tokens::section_name(env.dark, env.increased_contrast);
    let bg = tokens::section_color(section, "bg", None)
        .unwrap_or_else(|| color_or(&t, "bg", k.c.bg_base));
    let tok = |name: &str, fallback: Color| -> Color {
        tokens::section_color(section, name, Some(bg))
            .unwrap_or_else(|| color_or(&t, name, fallback))
    };

    let surface = tok("surface", k.c.layer_01);
    let surface_muted = tok("surface-muted", k.c.layer_02);
    let surface_well = tok("surface-well", k.c.layer_03);
    let text = tok("text", k.c.text_base);
    let secondary = tok("secondary", k.c.text_muted);
    let text_muted = tok("text-muted", k.c.text_faint);
    let text_inverse = tok("text-inverse", k.c.text_inverse);
    let border = tok("border", k.c.border_base);
    let border_control = tok("border-control", k.c.border_strong);
    let primary = tok("primary", k.c.bg_accent);
    let primary_hover = tok("primary-hover", primary);
    let primary_fg = tok("primary-fg", k.c.text_contrast);
    let primary_soft = tok("primary-soft", k.c.hover);
    let primary_glow = tok("primary-glow", primary_soft);
    let hover = tok("hover", k.c.hover);
    let pressed = tok("pressed", k.c.pressed);
    let scrim = tok("scrim", k.c.scrim);
    let rim_specular = tok("rim-specular", border);

    let success_fg = tok("success", k.c.success.fg);
    let success_bg = tok("success-bg", k.c.success.bg);
    let warning_fg = tok("warning", k.c.warning.fg);
    let warning_bg = tok("warning-bg", k.c.warning.bg);
    let danger_fg = tok("danger", k.c.danger.fg);
    let danger_bg = tok("danger-bg", k.c.danger.bg);
    let info_fg = tok("info", k.c.info.fg);
    let info_bg = tok("info-bg", k.c.info.bg);

    // Surfaces
    k.c.page = bg;
    k.c.bg_base = bg;
    k.c.bg_deep = surface_muted;
    k.c.layer_01 = surface;
    k.c.layer_02 = surface_muted;
    k.c.layer_03 = surface_well;
    k.c.layer_04 = surface;
    k.c.bg_accent = primary;
    k.c.bg_inverse = text;
    k.c.bg_contrast = primary;
    k.c.bg_button_neutral = surface;
    k.c.bg_icon_button_contrast = primary;
    k.c.submit_fg = primary_fg;
    k.c.submit_icon = primary_fg;
    k.c.surface_base = bg;
    k.c.surface_weak = surface;
    k.c.surface_hover = hover;
    k.c.surface_raised = surface;
    k.c.surface_raised_base = surface;
    k.c.surface_raised_hover = surface_well;
    k.c.surface_float = surface;

    // Text & icons
    k.c.text_base = text;
    k.c.text_strong = text;
    k.c.text_muted = secondary;
    k.c.text_weak = secondary;
    k.c.text_faint = text_muted;
    k.c.text_inverse = text_inverse;
    k.c.text_invert_strong = text_inverse;
    k.c.text_contrast = primary_fg;
    k.c.text_accent = primary;
    k.c.std_text = text;

    k.c.icon_base = text;
    k.c.icon_muted = secondary;
    k.c.icon_faint = text_muted;
    k.c.icon_weaker = text_muted;
    k.c.icon_inverse = text_inverse;
    k.c.icon_contrast = primary_fg;
    k.c.icon_accent = primary;
    k.c.std_icon = text;
    k.c.std_icon_invert = text_inverse;
    k.c.std_icon_strong = text;

    // Borders & overlays
    k.c.border_muted = border;
    k.c.border_weak = border;
    k.c.border_base = border;
    k.c.border_strong = border_control;
    k.c.border_hover = border_control;
    k.c.border_active = primary;
    k.c.border_focus = primary;
    k.c.std_border = border_control;
    k.c.hover = hover;
    k.c.pressed = pressed;
    k.c.scrim = scrim;

    // Status roles (distinct from sibling BaseDatum product accents)
    k.c.success = StateColors {
        bg: success_bg,
        fg: success_fg,
        border: success_fg,
        icon: success_fg,
    };
    k.c.warning = StateColors {
        bg: warning_bg,
        fg: warning_fg,
        border: warning_fg,
        icon: warning_fg,
    };
    k.c.danger = StateColors {
        bg: danger_bg,
        fg: danger_fg,
        border: danger_fg,
        icon: danger_fg,
    };
    k.c.info = StateColors {
        bg: info_bg,
        fg: info_fg,
        border: info_fg,
        icon: info_fg,
    };

    // Typography, glyphs, radii & critically damped motion
    k.glyph = icons::GLYPHS;
    k.ty = Type {
        ui: typography::BODY,
        ui_medium: typography::BODY_MEDIUM,
        ui_compact: typography::COMPACT,
        small: typography::CAPTION,
        small_medium: typography::CAPTION,
        body: typography::BODY,
        body_medium: typography::BODY_MEDIUM,
        text_small: typography::COMPACT,
        text_small_medium: typography::BODY_MEDIUM,
        text_xsmall: typography::METADATA,
        text_xsmall_medium: typography::METADATA,
        mono: typography::SECRET_MONO,
    };
    k.radius = Radius {
        xs: t.num("radius-xs"),
        sm: t.num("radius-sm"),
        md: t.num("radius-md"),
        lg: t.num("radius-lg"),
        xl: t.num("radius-xl"),
    };
    k.motion = motion::kit_motion();
    k.blend_over = Some(bg);
    let k = k
        .with_hour_cycle(env.hour_cycle)
        .with_touch_controls(env.touch_controls)
        .legible_text();
    let k = if (env.text_scale - 1.0).abs() > f32::EPSILON {
        k.with_text_scale(env.text_scale)
    } else {
        k
    };

    // Attach ArxiphExt after text scaling so every TextStyle field honors `Kit::text_scale()`,
    // using curated AAA contrast section tokens when `increased_contrast` is enabled.
    let (avatar_palette, avatar_fg) = resolve_avatar_palette(section, Some(bg), surface_muted);
    let ext = ArxiphExt {
        secret_alpha: tok("secret-alpha", text),
        secret_digit: tok("secret-digit", primary),
        secret_symbol: tok("secret-symbol", info_fg),
        totp_urgent: tok("totp-urgent", danger_fg),
        favorite: tok("favorite", warning_fg),
        primary_hover,
        primary_soft,
        primary_glow,
        rim_specular,
        surface_well,
        surface_muted,
        border_control,
        display_h1: k.text(typography::DISPLAY_H1),
        display_h2: k.text(typography::DISPLAY_H2),
        secret_mono: k.text(typography::SECRET_MONO),
        secret_mono_medium: k.text(typography::SECRET_MONO_MEDIUM),
        totp_hero: k.text(typography::TOTP_HERO),
        badge_caps: k.text(typography::BADGE_CAPS),
        wordmark: k.text(typography::BRAND_WORDMARK),
        wordmark_sm: k.text(typography::BRAND_WORDMARK_SM),
        section_label: k.text(typography::SECTION_LABEL),
        phone_title: k.text(typography::PHONE_TITLE),
        item_title: k.text(typography::ITEM_TITLE),
        item_subtitle: k.text(typography::ITEM_SUBTITLE),
        generator_mono: k.text(typography::GENERATOR_MONO),
        watchtower_stat: k.text(typography::WATCHTOWER_STAT),
        eclipse_unlock_secs: motion::ECLIPSE_UNLOCK_SECS,
        auth_reject_secs: motion::AUTH_REJECT_SECS,
        is_dark: env.dark,
        ui_tabular: k.text(typography::UI_TABULAR),
        avatar_palette,
        avatar_fg,
    };

    k.with_ext(ext)
}
