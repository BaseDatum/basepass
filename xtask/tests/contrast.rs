// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! CI WCAG 2.2 (AA 4.5:1, AAA 7.0:1, SC 1.4.11 3.0:1) & APCA-W3 0.1.9 contrast assertions for
//! `tokens/basepass.tokens.json`.

use xtask_tokens::contrast::{
    APCA_BODY_FLOOR, APCA_INCREASED_TEXT_FLOOR, APCA_SECONDARY_FLOOR, APCA_UI_TEXT_FLOOR,
    BUTTON_PAIRS, SURFACES, TEXT_TOKENS, WCAG_AA_TEXT, WCAG_AAA_TEXT, WCAG_NON_TEXT, apca_lc,
    audit_tokens, wcag_contrast_ratio, wcag_relative_luminance,
};
use xtask_tokens::repo_root;
use xtask_tokens::schema::{Rgba, TokenDocument};

fn load_tokens() -> xtask_tokens::schema::ResolvedTokens {
    let path = repo_root()
        .expect("repo root")
        .join(xtask_tokens::TOKENS_JSON_REL);
    let raw = std::fs::read_to_string(&path).expect("read tokens/basepass.tokens.json");
    TokenDocument::parse(&raw)
        .expect("parse tokens/basepass.tokens.json")
        .resolve()
        .expect("resolve tokens/basepass.tokens.json")
}

#[test]
fn wcag_2_2_reference_vectors() {
    let black = Rgba::rgb(0, 0, 0);
    let white = Rgba::rgb(255, 255, 255);
    assert!((wcag_relative_luminance(black) - 0.0).abs() < 1e-9);
    assert!((wcag_relative_luminance(white) - 1.0).abs() < 1e-9);
    assert!((wcag_contrast_ratio(black, white) - 21.0).abs() < 1e-9);
    assert!((wcag_contrast_ratio(white, black) - 21.0).abs() < 1e-9);
    assert!((wcag_contrast_ratio(black, black) - 1.0).abs() < 1e-9);
    assert!((wcag_contrast_ratio(white, white) - 1.0).abs() < 1e-9);

    // Symmetry: opaque WCAG contrast ratio is symmetric.
    let faience_light = Rgba::rgb(11, 93, 99);
    let bone = Rgba::rgb(232, 220, 200);
    let cr_ab = wcag_contrast_ratio(faience_light, bone);
    let cr_ba = wcag_contrast_ratio(bone, faience_light);
    assert!((cr_ab - cr_ba).abs() < 1e-9);
    // Report 04 audited Faience Deep on Bone = 5.62:1.
    assert!(
        (cr_ab - 5.62).abs() < 0.02,
        "expected ~5.62, got {cr_ab:.4}"
    );
}

#[test]
fn apca_w3_0_1_9_reference_vectors() {
    let black = Rgba::rgb(0, 0, 0);
    let white = Rgba::rgb(255, 255, 255);

    // Published APCA-W3 0.1.9 (SA98G 0.0.98G-4g) reference endpoints:
    // Black on White -> Lc ≈ +106.04; White on Black -> Lc ≈ -107.88.
    let bow = apca_lc(black, white);
    let wob = apca_lc(white, black);
    assert!(
        (bow - 106.04).abs() < 0.05,
        "expected +106.04, got {bow:.4}"
    );
    assert!(
        (wob + 107.88).abs() < 0.05,
        "expected -107.88, got {wob:.4}"
    );

    // Identical colors return exact 0.0.
    assert_eq!(apca_lc(black, black), 0.0);
    assert_eq!(apca_lc(white, white), 0.0);

    // Published mid-gray rgb(136, 136, 136) on white rgb(255, 255, 255): Lc ≈ +63.06.
    let mid = Rgba::rgb(136, 136, 136);
    let mid_bow = apca_lc(mid, white);
    assert!(
        (mid_bow - 63.06).abs() < 0.1,
        "expected ~63.06, got {mid_bow:.4}"
    );
}

#[test]
fn all_surfaces_meet_wcag_aa_aaa_control_borders_and_apca() {
    let tokens = load_tokens();
    let violations = audit_tokens(&tokens);
    assert!(
        violations.is_empty(),
        "contrast audit failures:\n{}",
        violations
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join("\n")
    );
}

#[test]
fn explicit_aa_on_light_and_dark_surfaces() {
    let tokens = load_tokens();
    for (mode, map) in [("light", &tokens.light), ("dark", &tokens.dark)] {
        for &fg_name in TEXT_TOKENS {
            let fg = map[fg_name];
            for &bg_name in SURFACES {
                let bg = map[bg_name];
                let cr = wcag_contrast_ratio(fg, bg);
                assert!(
                    cr >= WCAG_AA_TEXT,
                    "{mode}: {fg_name} on {bg_name} CR={cr:.3} < {WCAG_AA_TEXT}"
                );
            }
        }
        for &(fg_name, bg_name) in BUTTON_PAIRS {
            let cr = wcag_contrast_ratio(map[fg_name], map[bg_name]);
            assert!(
                cr >= WCAG_AA_TEXT,
                "{mode}: {fg_name} on {bg_name} CR={cr:.3} < {WCAG_AA_TEXT}"
            );
        }
    }
}

#[test]
fn explicit_aaa_under_increased_contrast() {
    let tokens = load_tokens();
    for (mode, map) in [
        ("light-contrast", &tokens.light_contrast),
        ("dark-contrast", &tokens.dark_contrast),
    ] {
        for &fg_name in TEXT_TOKENS {
            let fg = map[fg_name];
            for &bg_name in SURFACES {
                let bg = map[bg_name];
                let cr = wcag_contrast_ratio(fg, bg);
                assert!(
                    cr >= WCAG_AAA_TEXT,
                    "{mode}: {fg_name} on {bg_name} CR={cr:.3} < {WCAG_AAA_TEXT}"
                );
            }
        }
        for &(fg_name, bg_name) in BUTTON_PAIRS {
            let cr = wcag_contrast_ratio(map[fg_name], map[bg_name]);
            assert!(
                cr >= WCAG_AAA_TEXT,
                "{mode}: {fg_name} on {bg_name} CR={cr:.3} < {WCAG_AAA_TEXT}"
            );
        }
    }
}

#[test]
fn control_borders_clear_wcag_1_4_11_on_every_surface() {
    let tokens = load_tokens();
    for (mode, map) in [
        ("light", &tokens.light),
        ("dark", &tokens.dark),
        ("light-contrast", &tokens.light_contrast),
        ("dark-contrast", &tokens.dark_contrast),
    ] {
        let border = map["border-control"];
        for &bg_name in SURFACES {
            let cr = wcag_contrast_ratio(border, map[bg_name]);
            assert!(
                cr >= WCAG_NON_TEXT,
                "{mode}: border-control on {bg_name} CR={cr:.3} < {WCAG_NON_TEXT}"
            );
        }
    }
}

#[test]
fn apca_floors_and_polarities_hold_across_all_modes() {
    let tokens = load_tokens();
    let cases = [
        ("light", &tokens.light, false, APCA_UI_TEXT_FLOOR),
        ("dark", &tokens.dark, true, APCA_UI_TEXT_FLOOR),
        (
            "light-contrast",
            &tokens.light_contrast,
            false,
            APCA_INCREASED_TEXT_FLOOR,
        ),
        (
            "dark-contrast",
            &tokens.dark_contrast,
            true,
            APCA_INCREASED_TEXT_FLOOR,
        ),
    ];
    for (mode, map, dark, ui_floor) in cases {
        for &bg_name in SURFACES {
            let bg = map[bg_name];
            let body_lc = apca_lc(map["text"], bg);
            assert!(
                body_lc.abs() >= APCA_BODY_FLOOR,
                "{mode}: text on {bg_name} |Lc|={:.2} < {APCA_BODY_FLOOR}",
                body_lc.abs()
            );
            assert_eq!(
                body_lc < 0.0,
                dark,
                "{mode}: wrong APCA polarity on {bg_name}"
            );

            let sec_lc = apca_lc(map["secondary"], bg);
            assert!(
                sec_lc.abs() >= APCA_SECONDARY_FLOOR,
                "{mode}: secondary on {bg_name} |Lc|={:.2} < {APCA_SECONDARY_FLOOR}",
                sec_lc.abs()
            );

            for &tok in TEXT_TOKENS {
                let lc = apca_lc(map[tok], bg);
                assert!(
                    lc.abs() >= ui_floor,
                    "{mode}: {tok} on {bg_name} |Lc|={:.2} < {ui_floor}",
                    lc.abs()
                );
            }
        }
    }
}
