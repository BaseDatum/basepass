// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Unit and invariant tests for `basepass-theme`:
//! - `rune::Theme::from_json` parses light and dark appearances cleanly
//! - `kit.text_short_of_floor().is_empty()` across light, dark, increased-contrast, and blend modes
//! - `BasePassExt`, critically damped springs, radii, and bundled WOFF2 metadata
//! - Static source audit enforcing zero raw hex literals and zero Unicode UI emojis in crate source

use std::borrow::Cow;
use std::path::Path;

use basepass_theme::{
    BasePassExt, Kit, KitEnv, THEME_JSON, ThemeMode, fonts, icons, kit_for_env, kit_theme, palette,
    try_theme,
};
use rune::{Theme, hex};

#[test]
fn rune_theme_from_json_parses_light_and_dark() {
    let required_colors = [
        "bg",
        "surface",
        "surface-muted",
        "surface-well",
        "text",
        "secondary",
        "text-muted",
        "text-inverse",
        "border",
        "border-control",
        "primary",
        "primary-hover",
        "primary-fg",
        "primary-soft",
        "primary-glow",
        "success",
        "success-bg",
        "warning",
        "warning-bg",
        "danger",
        "danger-fg",
        "danger-bg",
        "info",
        "info-bg",
        "secret-alpha",
        "secret-digit",
        "secret-symbol",
        "totp-urgent",
        "rim-specular",
        "scrim",
        "hover",
        "pressed",
    ];
    let required_numbers = [
        "radius-xs",
        "radius-sm",
        "radius-md",
        "radius-lg",
        "radius-xl",
        "radius-full",
        "spacing-unit",
        "sidebar-w",
        "list-w",
        "row-h",
        "touch-target-min",
    ];

    for dark in [false, true] {
        let parsed = Theme::from_json(THEME_JSON, dark).expect("basepass.tokens.json parses");
        assert_eq!(parsed.name, "BasePass");
        assert_eq!(parsed.dark, dark);
        for name in required_colors {
            assert!(
                parsed.try_color(name).is_some(),
                "missing color token {name:?} in dark={dark}"
            );
        }
        for num in required_numbers {
            assert!(
                parsed.num(num) > 0.0,
                "expected positive number token {num:?} in dark={dark}"
            );
        }
    }
}

#[test]
fn kit_text_short_of_floor_is_empty_across_all_kit_envs() {
    let theme = kit_theme();

    for dark in [false, true] {
        for increased_contrast in [false, true] {
            for srgb_blend in [true, false] {
                for touch_controls in [false, true] {
                    let env = KitEnv::new(dark)
                        .increased_contrast(increased_contrast)
                        .srgb_blend(srgb_blend)
                        .touch_controls(touch_controls);
                    let kit = theme.kit(&env);
                    let shortfalls = kit.text_short_of_floor();
                    assert!(
                        shortfalls.is_empty(),
                        "contrast shortfalls for dark={dark} increased={increased_contrast} srgb={srgb_blend} touch={touch_controls}: {shortfalls:?}"
                    );
                    assert_eq!(kit.dark, dark);
                    assert_eq!(kit.is_increased_contrast(), increased_contrast);
                    assert_eq!(kit.touch_controls(), touch_controls);
                }
            }
        }
    }
}

#[test]
fn kit_ext_and_motion_springs_match_design_contract() {
    let theme = kit_theme();

    for dark in [false, true] {
        for increased in [false, true] {
            let env = KitEnv::new(dark).increased_contrast(increased);
            let kit = theme.kit(&env);

            // BasePassExt must be explicitly attached (borrowed, not fallback-derived).
            let ext = kit.ext::<BasePassExt>();
            assert!(
                matches!(ext, Cow::Borrowed(_)),
                "BasePassExt should be attached directly to BasePass Kit"
            );
            assert!(ext.primary_glow.a > 0.0 && ext.primary_glow.a < 1.0);
            assert!(ext.rim_specular.a > 0.0 && ext.rim_specular.a < 1.0);
            assert!(ext.secret_mono.features.contains("'zero' 1"));
            assert!(ext.secret_mono.features.contains("'tnum' 1"));
            assert!(ext.totp_hero.features.contains("'zero' 1"));
            assert!(ext.totp_hero.features.contains("'tnum' 1"));

            // All springs must be critically damped (zero playful bounce).
            assert_eq!(kit.motion.control.bounce, 0.0);
            assert_eq!(kit.motion.overlay.bounce, 0.0);
            assert_eq!(kit.motion.disclosure.bounce, 0.0);
        }
    }

    // Fallback derivation on neutral Kit also succeeds cleanly.
    let neutral = Kit::neutral(true);
    let derived = neutral.ext::<BasePassExt>();
    assert!(matches!(derived, Cow::Owned(_)));
    assert_eq!(derived.secret_alpha, neutral.c.text_base);
}

#[test]
fn kit_respects_dynamic_text_scaling() {
    let base = kit_for_env(&KitEnv::new(true));
    let scaled = kit_for_env(&KitEnv::new(true).text_scale(1.5));
    assert!(
        scaled.ty.ui.size > base.ty.ui.size,
        "text_scale(1.5) must scale UI typography ({} vs {})",
        scaled.ty.ui.size,
        base.ty.ui.size
    );
    assert!(scaled.text_short_of_floor().is_empty());
}

#[test]
fn string_palette_matches_rune_theme_tokens() {
    for (mode, dark) in [(ThemeMode::Light, false), (ThemeMode::Dark, true)] {
        let p = palette(mode);
        let t = try_theme(dark).expect("valid THEME_JSON");
        assert_eq!(hex(p.background), t.authored("bg"));
        assert_eq!(hex(p.surface), t.authored("surface"));
        assert_eq!(hex(p.muted), t.authored("surface-muted"));
        assert_eq!(hex(p.well), t.authored("surface-well"));
        assert_eq!(hex(p.text), t.authored("text"));
        assert_eq!(hex(p.accent), t.authored("primary"));
        assert_eq!(hex(p.accent_fg), t.authored("primary-fg"));
        assert_eq!(hex(p.success), t.authored("success"));
        assert_eq!(hex(p.warning), t.authored("warning"));
        assert_eq!(hex(p.danger), t.authored("danger"));
        assert_eq!(hex(p.info), t.authored("info"));
        assert_eq!(hex(p.secret_alpha), t.authored("secret-alpha"));
        assert_eq!(hex(p.secret_digit), t.authored("secret-digit"));
        assert_eq!(hex(p.secret_symbol), t.authored("secret-symbol"));
    }
}

#[test]
fn bundled_fonts_and_required_icons_are_present() {
    assert_eq!(fonts::FONTS.len(), 3);
    for slice in fonts::FONTS {
        assert!(
            rune::text::is_woff2(slice),
            "every bundled font must be valid WOFF2"
        );
    }

    let required_icons = [
        "lock",
        "unlock",
        "key",
        "key-round",
        "shield",
        "shield-check",
        "fingerprint",
        "eye",
        "eye-off",
        "copy",
        "clipboard",
        "search",
        "plus",
        "trash",
        "pencil",
        "folder",
        "tag",
        "star",
        "settings",
        "user",
        "users",
        "link",
        "globe",
        "file",
        "paperclip",
        "send",
        "inbox",
        "clock",
        "refresh-cw",
        "download",
        "upload",
        "terminal",
        "bot",
        "alert-triangle",
        "check",
        "x",
        "chevron-down",
        "chevron-up",
        "chevron-left",
        "chevron-right",
        "chevrons-up-down",
        "more-horizontal",
        "log-out",
        "wifi-off",
        "smartphone",
        "monitor",
    ];
    for slug in required_icons {
        assert!(
            icons::named(slug).is_some(),
            "missing required Lucide icon {slug:?}"
        );
    }
}

#[test]
fn crate_sources_contain_zero_raw_hex_literals_and_zero_unicode_emojis() {
    let src_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut files: Vec<_> = std::fs::read_dir(&src_dir)
        .expect("read src dir")
        .map(|e| e.expect("dir entry").path())
        .filter(|p| p.extension().is_some_and(|e| e == "rs"))
        .collect();
    files.sort();
    assert!(!files.is_empty());

    for file in files {
        let content = std::fs::read_to_string(&file).expect("read source file");
        let bytes = content.as_bytes();
        for i in 0..bytes.len() {
            if bytes[i] == b'#' {
                let hex_run = bytes[i + 1..]
                    .iter()
                    .take_while(|b| b.is_ascii_hexdigit())
                    .count();
                assert!(
                    hex_run != 6 && hex_run != 8,
                    "raw hex color literal found in {} at byte {i}",
                    file.display()
                );
            }
        }
        for ch in content.chars() {
            let cp = ch as u32;
            let is_emoji = (0x1F300..=0x1FAFF).contains(&cp) || (0x2600..=0x27BF).contains(&cp);
            assert!(
                !is_emoji,
                "Unicode UI emoji U+{cp:04X} found in {}",
                file.display()
            );
        }
    }
}
