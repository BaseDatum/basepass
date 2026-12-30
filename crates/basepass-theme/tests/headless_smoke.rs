// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Headless Rune smoke test rendering BasePass's bundled SIL OFL variable WOFF2 fonts
//! (Inter Variable, Space Grotesk Variable, JetBrains Mono Variable with slashed zero `'zero' 1`)
//! and code-generated Lucide `rune::Icon` vector subset inside an isolated `TextSystem`.

use basepass_theme::{BasePassExt, KitCx, KitTheme, brand, fonts, icons, kit_theme};
use rune::text::{TextSystem, decode_woff2, icon_coverage};
use rune::{Cx, El, Env, PaintCommand, Runtime, col, row, text};

struct SmokeState {
    theme: KitTheme,
}

fn smoke_view(state: &SmokeState, cx: &mut Cx<SmokeState>) -> El {
    cx.with_kit(&state.theme, |cx| {
        let kit = cx.kit();
        let ext = kit.ext::<BasePassExt>();

        let body = col()
            .key("bp/smoke-root")
            .w_full()
            .h_full()
            .padding(24.0)
            .gap(12.0)
            .fill(kit.c.bg_base)
            .child(
                row()
                    .key("bp/header")
                    .gap(8.0)
                    .items_center()
                    .child(icons::lock(20.0, kit.c.icon_accent).key("bp/icon-lock"))
                    .child(
                        text("BasePass Vault")
                            .key("bp/display-heading")
                            .font(ext.display_h1)
                            .color(kit.c.text_strong),
                    )
                    .child(icons::shield_check(18.0, kit.c.success.icon).key("bp/icon-shield")),
            )
            .child(
                text("End-to-end encrypted credentials on Private Base")
                    .key("bp/body-copy")
                    .font(kit.ty.ui)
                    .color(kit.c.text_muted),
            )
            .child(
                row()
                    .key("bp/secret-well")
                    .padding(12.0)
                    .gap(8.0)
                    .radius(kit.radius.lg)
                    .fill(kit.c.layer_01)
                    .border_gradient(1.0, ext.rim_specular, kit.c.border_base)
                    .items_center()
                    .child(
                        text("0O1lI-9482!@#")
                            .key("bp/secret-mono")
                            .font(ext.secret_mono)
                            .color(ext.secret_digit),
                    )
                    .child(
                        text("482 917")
                            .key("bp/totp-hero")
                            .font(ext.totp_hero)
                            .color(kit.c.text_accent),
                    )
                    .child(icons::eye(16.0, kit.c.icon_muted).key("bp/icon-eye"))
                    .child(icons::copy(16.0, kit.c.icon_muted).key("bp/icon-copy"))
                    .child(icons::fingerprint(16.0, kit.c.icon_accent).key("bp/icon-fingerprint")),
            );

        rune_headless::root(body, [])
    })
}

#[test]
fn woff2_fonts_decode_cleanly() {
    for (label, bytes) in [
        ("InterVariable.woff2", fonts::INTER_VARIABLE.as_slice()),
        (
            "SpaceGrotesk-Variable.woff2",
            fonts::SPACE_GROTESK_VARIABLE.as_slice(),
        ),
        (
            "JetBrainsMono-Variable.woff2",
            fonts::JETBRAINS_MONO_VARIABLE.as_slice(),
        ),
    ] {
        let sfnt = decode_woff2(bytes)
            .unwrap_or_else(|e| panic!("bundled {label} failed WOFF2 decode: {e}"));
        assert!(
            sfnt.len() > 1024,
            "decoded SFNT for {label} unexpectedly small ({} bytes)",
            sfnt.len()
        );
    }
}

#[test]
fn headless_smoke_renders_bundled_fonts_slashed_zero_and_lucide_icons() {
    let ts = TextSystem::with_config(fonts::isolated_font_config());
    let mut rt = Runtime::with_text(
        SmokeState { theme: kit_theme() },
        smoke_view,
        (720.0, 320.0),
        Env::new(true, 2.0),
        ts,
    )
    .strict_keys(true);

    let frame = rt.frame_snapshot(0.0);
    let mut saw_display = false;
    let mut saw_inter = false;
    let mut saw_mono_secret = false;
    let mut saw_totp = false;
    let mut icon_names = Vec::new();

    for cmd in &frame.snapshot.commands {
        match cmd {
            PaintCommand::Text(run) => {
                assert!(
                    !run.clusters.is_empty(),
                    "text run {:?} shaped zero clusters",
                    run.display
                );
                let total_adv: f32 = run.clusters.iter().map(|c| c.advance).sum();
                assert!(total_adv > 0.0, "text run {:?} had zero width", run.display);

                match run.key.as_deref() {
                    Some("bp/display-heading") => {
                        assert!(
                            run.resolved_family.contains("Space Grotesk"),
                            "expected Space Grotesk, got {:?}",
                            run.resolved_family
                        );
                        saw_display = true;
                    }
                    Some("bp/body-copy") => {
                        assert!(
                            run.resolved_family.contains("Inter"),
                            "expected Inter, got {:?}",
                            run.resolved_family
                        );
                        saw_inter = true;
                    }
                    Some("bp/secret-mono") => {
                        assert!(
                            run.resolved_family.contains("JetBrains Mono"),
                            "expected JetBrains Mono, got {:?}",
                            run.resolved_family
                        );
                        assert!(
                            run.style.features.contains("'zero' 1"),
                            "secret mono run must enable slashed zero ('zero' 1)"
                        );
                        assert!(
                            run.style.features.contains("'tnum' 1"),
                            "secret mono run must enable tabular figures ('tnum' 1)"
                        );
                        saw_mono_secret = true;
                    }
                    Some("bp/totp-hero") => {
                        assert!(
                            run.resolved_family.contains("JetBrains Mono"),
                            "expected JetBrains Mono for TOTP, got {:?}",
                            run.resolved_family
                        );
                        assert!(run.style.features.contains("'zero' 1"));
                        saw_totp = true;
                    }
                    _ => {}
                }
            }
            PaintCommand::Icon { name, view_box, .. } => {
                assert_eq!(*view_box, [0.0, 0.0, 24.0, 24.0]);
                icon_names.push(name.clone());
            }
            _ => {}
        }
    }

    assert!(saw_display, "Space Grotesk display heading did not render");
    assert!(saw_inter, "Inter Variable body copy did not render");
    assert!(saw_mono_secret, "JetBrains Mono secret text did not render");
    assert!(saw_totp, "JetBrains Mono TOTP hero did not render");
    assert!(
        icon_names.len() >= 5,
        "expected >= 5 Lucide icon paint commands, got {icon_names:?}"
    );

    // Live switch to light mode + OS increased contrast renders cleanly without panic or drift.
    rt.set_system_dark(false);
    rt.set_system_increased_contrast(true);
    let light_hc = rt.frame_snapshot(1.0 / 60.0);
    assert!(
        !light_hc.snapshot.commands.is_empty(),
        "light increased-contrast frame produced no paint commands"
    );
}

#[test]
fn every_bundled_lucide_icon_rasterizes_with_ink() {
    assert!(!icons::ALL.is_empty());
    for icon in icons::ALL {
        assert_eq!(icon.view, 24.0, "icon {} must have 24.0 viewBox", icon.name);
        let mask = icon_coverage(icon, 32);
        assert_eq!(mask.len(), 32 * 32);
        let lit_pixels = mask.iter().filter(|&&a| a > 0).count();
        assert!(
            lit_pixels > 0,
            "Lucide icon {} rasterized completely empty at 32px",
            icon.name
        );
    }
}

fn brand_smoke_view(state: &SmokeState, cx: &mut Cx<SmokeState>) -> El {
    cx.with_kit(&state.theme, |cx| {
        let kit = cx.kit();
        let ext = kit.ext::<BasePassExt>();

        let body = col()
            .key("bp/brand/root")
            .w_full()
            .h_full()
            .padding(24.0)
            .gap(12.0)
            .fill(kit.c.bg_base)
            .child(
                row()
                    .key("bp/brand/marks")
                    .gap(12.0)
                    .items_center()
                    .child(brand::mark_l(kit.dark, 56.0).key("bp/brand/mark-l"))
                    .child(brand::mark_xs(kit.dark, 20.0).key("bp/brand/mark-xs"))
                    .child(brand::mark_mono(20.0, kit.c.icon_accent).key("bp/brand/mark-mono"))
                    .child(brand::mark_mono_l(36.0, kit.c.icon_faint).key("bp/brand/mark-mono-l")),
            )
            .child(brand::lockup(
                &kit,
                &ext,
                20.0,
                false,
                "bp/brand/lockup-desktop",
            ))
            .child(brand::lockup(
                &kit,
                &ext,
                18.0,
                true,
                "bp/brand/lockup-compact",
            ));

        rune_headless::root(body, [])
    })
}

#[test]
fn brand_marks_and_lockups_render_cleanly_in_dark_and_light() {
    let window_size = (720.0, 320.0);

    for dark in [true, false] {
        let ts = TextSystem::with_config(fonts::isolated_font_config());
        let mut rt = Runtime::with_text(
            SmokeState { theme: kit_theme() },
            brand_smoke_view,
            window_size,
            Env::new(dark, 2.0),
            ts,
        )
        .strict_keys(true);

        let frame = rt.frame_snapshot(0.0);
        let warnings = rt.key_warnings().unwrap_or(&[]);
        assert!(
            warnings.is_empty(),
            "unexpected Rune key warnings in dark={dark}: {warnings:?}"
        );

        let elements = rt.elements();
        assert!(
            !elements.is_empty(),
            "expected mounted elements in dark={dark}"
        );
        for el in &elements {
            if el.exiting || el.virtual_extent {
                continue;
            }
            let [vx, vy, vw, vh] = el.visible;
            if vw <= 0.0 || vh <= 0.0 {
                continue;
            }
            assert!(
                vx >= -1.5
                    && vy >= -1.5
                    && (vx + vw) <= window_size.0 + 1.5
                    && (vy + vh) <= window_size.1 + 1.5,
                "element {:?} visible rect {:?} overflows {:?} in dark={dark}",
                el.path,
                el.visible,
                window_size
            );
        }

        let mut icon_names = Vec::new();
        let mut saw_desktop_wordmark = false;
        let mut saw_compact_wordmark = false;
        for cmd in &frame.snapshot.commands {
            match cmd {
                PaintCommand::Icon { name, view_box, .. } => {
                    assert_eq!(
                        *view_box,
                        [0.0, 0.0, 64.0, 64.0],
                        "brand icon {name:?} must use 64x64 viewBox"
                    );
                    icon_names.push(name.to_string());
                }
                PaintCommand::Text(run) => {
                    let total_adv: f32 = run.clusters.iter().map(|c| c.advance).sum();
                    assert!(
                        total_adv > 0.0,
                        "brand text {:?} had zero width",
                        run.display
                    );
                    match run.key.as_deref() {
                        Some("bp/brand/lockup-desktop/text") => {
                            assert!(run.resolved_family.contains("Space Grotesk"));
                            saw_desktop_wordmark = true;
                        }
                        Some("bp/brand/lockup-compact/text") => {
                            assert!(run.resolved_family.contains("Space Grotesk"));
                            saw_compact_wordmark = true;
                        }
                        _ => {}
                    }
                }
                _ => {}
            }
        }

        let expected_l = if dark {
            "basepass-mark-l-dark"
        } else {
            "basepass-mark-l-light"
        };
        let expected_xs = if dark {
            "basepass-mark-xs-dark"
        } else {
            "basepass-mark-xs-light"
        };
        assert!(
            icon_names.iter().any(|n| n == expected_l),
            "missing {expected_l} in {icon_names:?}"
        );
        assert!(
            icon_names.iter().any(|n| n == expected_xs),
            "missing {expected_xs} in {icon_names:?}"
        );
        assert!(
            icon_names.iter().any(|n| n == "basepass-mark-xs-mono"),
            "missing basepass-mark-xs-mono in {icon_names:?}"
        );
        assert!(
            icon_names.iter().any(|n| n == "basepass-mark-l-mono"),
            "missing basepass-mark-l-mono in {icon_names:?}"
        );
        assert!(
            saw_desktop_wordmark,
            "desktop lockup wordmark did not render"
        );
        assert!(
            saw_compact_wordmark,
            "compact lockup wordmark did not render"
        );
    }
}

#[test]
fn brand_mono_marks_rasterize_with_ink() {
    for (mark, px) in [
        (&brand::MARK_XS_MONO, 22),
        (&brand::MARK_XS_MONO, 44),
        (&brand::MARK_L_MONO, 64),
    ] {
        let mask = icon_coverage(mark, px);
        assert_eq!(mask.len(), (px * px) as usize);
        let lit_pixels = mask.iter().filter(|&&a| a > 0).count();
        assert!(
            lit_pixels > 0,
            "brand mono mark {} rasterized completely empty at {px}px",
            mark.name
        );
    }
}
