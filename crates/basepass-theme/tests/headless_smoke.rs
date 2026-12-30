// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Headless Rune smoke test rendering BasePass's bundled SIL OFL variable WOFF2 fonts
//! (Inter Variable, Space Grotesk Variable, JetBrains Mono Variable with slashed zero `'zero' 1`)
//! and code-generated Lucide `rune::Icon` vector subset inside an isolated `TextSystem`.

use basepass_theme::{BasePassExt, KitCx, KitTheme, fonts, icons, kit_theme};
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
