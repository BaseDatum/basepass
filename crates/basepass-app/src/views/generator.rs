// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Anchored frosted Password / Passphrase / PIN generator popover (`"generator/popover"`).
//!
//! Renders:
//! - Mode switcher (`Password` / `Passphrase` / `PIN`) via `rune_kit_core::SegmentedControl`
//! - Character-class syntax-colored preview (`detail::build_password_spans`)
//! - Offline `zxcvbn` strength meter pairing icon + text label + `Progress` bar (WCAG 1.4.1)
//! - Interactive length / word-count / character-class controls
//! - Concealed auto-clearing clipboard copy (`Tx::copy_secret`) and `"Use in Field"` action

use basepass_core::generator::{GeneratorConfig, WordCasing, Wordlist};
use basepass_core::strength::StrengthScore;
use basepass_crypto::secret::ExposeSecret;
use basepass_theme::{BasePassExt, Kit, icons};
use rune::{Color, El, Icon, ScrollSpec, Tx, col, rich, row, text};
use rune_kit_core::{
    Badge, BadgeVariant, Button, ButtonVariant, ControlSize, Divider, IconButton,
    IconButtonVariant, Placement, Popover, Progress, SegmentedControl, Slider, Switch,
};

use crate::state::{AppState, ZeroizingVaultState};
use crate::views::detail::build_password_spans;
use crate::views_state::{apply_generated_secret_to_field, switch_generator_mode};

/// Render the generator trigger button and mount its anchored frosted popover into `layer`
/// when open (Seam W3-S3 frozen signature).
#[must_use]
pub fn popover_trigger_and_overlay(
    unlocked: &ZeroizingVaultState,
    k: &Kit,
    ext: &BasePassExt,
    layer: &mut Vec<El>,
) -> El {
    let gen_state = &unlocked.views.generator;

    let trigger = Button::new("Generate")
        .variant(ButtonVariant::Outline)
        .control_size(ControlSize::Regular)
        .icon(&icons::raw::SPARKLES)
        .press_on_return(true)
        .on_press(|s: &mut AppState| {
            if let Some(u) = s.unlocked_mut() {
                u.views.generator.open = !u.views.generator.open;
                if u.views.generator.open && u.views.generator.preview.is_none() {
                    u.views.generator.regenerate();
                }
            }
        })
        .build(k)
        .key("generator/trigger-btn");

    let mut pop = Popover::new("generator/popover")
        .content_key("generator/popover-content")
        .trigger(trigger)
        .title("Secret Generator")
        .description("CSPRNG passwords, EFF Diceware passphrases, and numeric PINs.")
        .open(gen_state.open)
        .placement(Placement::BottomEnd)
        .width(380.0)
        .backdrop_blur(12.0)
        .on_close(|s: &mut AppState| {
            if let Some(u) = s.unlocked_mut() {
                u.views.generator.open = false;
            }
        });

    if gen_state.open {
        pop = pop.child(popover_body(unlocked, k, ext));
    }

    pop.build(k, layer)
}

fn popover_body(unlocked: &ZeroizingVaultState, k: &Kit, ext: &BasePassExt) -> El {
    let gen_state = &unlocked.views.generator;
    let mode_idx = gen_state.mode_index();

    let mode_switch = SegmentedControl::new(&["Password", "Passphrase", "PIN"], Some(mode_idx))
        .key("generator/mode")
        .width(None)
        .label("Generator mode")
        .on_pick(|s: &mut AppState, idx, _tx| switch_generator_mode(s, idx))
        .build(k);

    let preview_str = gen_state
        .preview
        .as_ref()
        .map(|p| p.value.expose_secret().to_owned())
        .unwrap_or_default();
    let entropy_bits = gen_state.preview.as_ref().map_or_else(
        || gen_state.config.estimated_entropy_bits(),
        |p| p.entropy_bits,
    );

    let preview_value_el = if preview_str.is_empty() {
        text("Press Regenerate to create a secret")
            .key("generator/preview-empty")
            .font(ext.secret_mono)
            .color(k.c.text_faint)
            .grow(1.0)
            .min_w(0.0)
    } else {
        let spans = build_password_spans(&preview_str, ext);
        rich(preview_str.clone(), spans)
            .key("generator/preview-text")
            .font(ext.secret_mono)
            .color(ext.secret_alpha)
            .selectable(true)
            .wrap()
            .grow(1.0)
            .min_w(0.0)
    };

    let preview_well = row()
        .key("generator/preview-well")
        .w_full()
        .px(12.0)
        .py(10.0)
        .gap(8.0)
        .items_center()
        .radius(k.radius.lg)
        .fill(k.c.layer_03)
        .border_gradient(1.0, ext.rim_specular, k.c.border_base)
        .child(preview_value_el)
        .child(
            IconButton::new(&icons::raw::REFRESH_CW)
                .variant(IconButtonVariant::GhostMuted)
                .label("Regenerate secret")
                .press_on_return(true)
                .on_press(|s: &mut AppState| {
                    if let Some(u) = s.unlocked_mut() {
                        u.views.generator.regenerate();
                    }
                })
                .build(k)
                .key("generator/regenerate-btn"),
        );

    let strength_section = strength_meter(gen_state.preview_strength, entropy_bits, k);
    let config_controls = match &gen_state.config {
        GeneratorConfig::Password(cfg) => password_controls(cfg, k),
        GeneratorConfig::Passphrase(cfg) => passphrase_controls(cfg, k),
        GeneratorConfig::Pin(cfg) => pin_controls(cfg, k),
    };

    let has_preview = !preview_str.is_empty();
    let copy_value = preview_str;

    let action_row = row()
        .key("generator/actions")
        .w_full()
        .gap(8.0)
        .justify_end()
        .items_center()
        .child(
            Button::new("Copy")
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Regular)
                .icon(&icons::raw::COPY)
                .disabled(!has_preview)
                .press_on_return(true)
                .on_press(move |s: &mut AppState, tx: &mut Tx| {
                    s.copy_secret_value("Generated secret", &copy_value, tx);
                })
                .build(k)
                .key("generator/copy-btn"),
        )
        .child(
            Button::new("Use in Field")
                .variant(ButtonVariant::Contrast)
                .control_size(ControlSize::Regular)
                .icon(&icons::raw::CHECK)
                .disabled(!has_preview)
                .press_on_return(true)
                .on_press(|s: &mut AppState, tx: &mut Tx| apply_generated_secret_to_field(s, tx))
                .build(k)
                .key("generator/use-btn"),
        );

    col()
        .key("generator/body")
        .w_full()
        .max_h(360.0)
        .min_h(0.0)
        .scroll(ScrollSpec::default())
        .gap(12.0)
        .child(mode_switch)
        .child(preview_well)
        .child(strength_section)
        .child(Divider::horizontal().build(k).key("generator/divider"))
        .child(config_controls)
        .child(action_row)
}

fn strength_visuals(score: StrengthScore, k: &Kit) -> (f32, Color, BadgeVariant, &'static Icon) {
    match score {
        StrengthScore::VeryStrong => (
            1.0,
            k.c.success.fg,
            BadgeVariant::Success,
            &icons::raw::SHIELD_CHECK,
        ),
        StrengthScore::Strong => (
            0.8,
            k.c.success.fg,
            BadgeVariant::Success,
            &icons::raw::SHIELD_CHECK,
        ),
        StrengthScore::Fair => (
            0.55,
            k.c.warning.fg,
            BadgeVariant::Warning,
            &icons::raw::INFO,
        ),
        StrengthScore::Weak => (
            0.30,
            k.c.danger.fg,
            BadgeVariant::Danger,
            &icons::raw::TRIANGLE_ALERT,
        ),
        StrengthScore::VeryWeak => (
            0.12,
            k.c.danger.fg,
            BadgeVariant::Danger,
            &icons::raw::TRIANGLE_ALERT,
        ),
    }
}

fn strength_meter(score: Option<StrengthScore>, entropy_bits: f64, k: &Kit) -> El {
    let resolved = score.unwrap_or(StrengthScore::VeryWeak);
    let (frac, color, badge_variant, icon) = strength_visuals(resolved, k);

    col()
        .key("generator/strength")
        .w_full()
        .gap(6.0)
        .child(
            row()
                .key("generator/strength-row")
                .w_full()
                .justify_between()
                .items_center()
                .gap(8.0)
                .child(
                    Badge::new(resolved.label())
                        .variant(badge_variant)
                        .icon(icon)
                        .build(k)
                        .key("generator/strength-badge"),
                )
                .child(
                    text(format!("~{entropy_bits:.0} bits entropy"))
                        .key("generator/entropy-label")
                        .font(k.ty.text_xsmall)
                        .color(k.c.text_muted),
                ),
        )
        .child(
            Progress::new(Some(frac))
                .color(color)
                .track_color(k.c.layer_02)
                .height(6.0)
                .label("Password strength")
                .value_text(resolved.label())
                .build(k)
                .key("generator/strength-bar"),
        )
}

fn password_controls(cfg: &basepass_core::generator::PasswordConfig, k: &Kit) -> El {
    let length_slider = Slider::new("generator/length-slider", cfg.length as f32)
        .range(8.0..=64.0)
        .step(1.0)
        .label(format!("Length: {} characters", cfg.length))
        .value_text(format!("{} characters", cfg.length))
        .fill()
        .on_change(|s: &mut AppState, val, _done| {
            if let Some(u) = s.unlocked_mut()
                && let GeneratorConfig::Password(ref mut p) = u.views.generator.config
            {
                let next = (val.round() as usize).clamp(8, 64);
                if p.length != next {
                    p.length = next;
                    u.views.generator.regenerate();
                }
            }
        })
        .build(k);

    col()
        .key("generator/password-controls")
        .w_full()
        .gap(8.0)
        .child(length_slider)
        .child(
            Switch::new(cfg.uppercase)
                .label("Uppercase (A–Z)")
                .on_toggle(|s: &mut AppState| {
                    toggle_password_class(s, PasswordClass::Upper);
                })
                .build(k)
                .key("generator/opt-upper"),
        )
        .child(
            Switch::new(cfg.lowercase)
                .label("Lowercase (a–z)")
                .on_toggle(|s: &mut AppState| {
                    toggle_password_class(s, PasswordClass::Lower);
                })
                .build(k)
                .key("generator/opt-lower"),
        )
        .child(
            Switch::new(cfg.digits)
                .label("Digits (0–9)")
                .on_toggle(|s: &mut AppState| {
                    toggle_password_class(s, PasswordClass::Digits);
                })
                .build(k)
                .key("generator/opt-digits"),
        )
        .child(
            Switch::new(cfg.symbols)
                .label("Symbols (!@#$%^&*)")
                .on_toggle(|s: &mut AppState| {
                    toggle_password_class(s, PasswordClass::Symbols);
                })
                .build(k)
                .key("generator/opt-symbols"),
        )
        .child(
            Switch::new(cfg.exclude_ambiguous)
                .label("Exclude ambiguous (I, l, 1, O, 0)")
                .on_toggle(|s: &mut AppState| {
                    if let Some(u) = s.unlocked_mut()
                        && let GeneratorConfig::Password(ref mut p) = u.views.generator.config
                    {
                        p.exclude_ambiguous = !p.exclude_ambiguous;
                        u.views.generator.regenerate();
                    }
                })
                .build(k)
                .key("generator/opt-ambiguous"),
        )
}

#[derive(Clone, Copy)]
enum PasswordClass {
    Upper,
    Lower,
    Digits,
    Symbols,
}

fn toggle_password_class(state: &mut AppState, class: PasswordClass) {
    if let Some(u) = state.unlocked_mut()
        && let GeneratorConfig::Password(ref mut p) = u.views.generator.config
    {
        let mut next = p.clone();
        match class {
            PasswordClass::Upper => next.uppercase = !next.uppercase,
            PasswordClass::Lower => next.lowercase = !next.lowercase,
            PasswordClass::Digits => next.digits = !next.digits,
            PasswordClass::Symbols => next.symbols = !next.symbols,
        }
        // Keep at least one character class active so generation never produces an empty pool.
        if next.uppercase || next.lowercase || next.digits || next.symbols {
            *p = next;
            u.views.generator.regenerate();
        }
    }
}

fn passphrase_controls(cfg: &basepass_core::generator::PassphraseConfig, k: &Kit) -> El {
    let words_slider = Slider::new("generator/words-slider", cfg.word_count as f32)
        .range(3.0..=12.0)
        .step(1.0)
        .label(format!("Words: {}", cfg.word_count))
        .value_text(format!("{} words", cfg.word_count))
        .fill()
        .on_change(|s: &mut AppState, val, _done| {
            if let Some(u) = s.unlocked_mut()
                && let GeneratorConfig::Passphrase(ref mut p) = u.views.generator.config
            {
                let next = (val.round() as usize).clamp(3, 12);
                if p.word_count != next {
                    p.word_count = next;
                    u.views.generator.regenerate();
                }
            }
        })
        .build(k);

    let casing_row = row()
        .key("generator/casing-row")
        .w_full()
        .gap(6.0)
        .items_center()
        .child(casing_button("lower", WordCasing::Lowercase, cfg.casing, k))
        .child(casing_button("Title", WordCasing::TitleCase, cfg.casing, k))
        .child(casing_button("UPPER", WordCasing::Uppercase, cfg.casing, k));

    let list_row = row()
        .key("generator/wordlist-row")
        .w_full()
        .gap(6.0)
        .items_center()
        .child(wordlist_button(
            "EFF Large",
            Wordlist::EffLarge,
            cfg.wordlist,
            k,
        ))
        .child(wordlist_button(
            "EFF Short",
            Wordlist::EffShort,
            cfg.wordlist,
            k,
        ));

    col()
        .key("generator/passphrase-controls")
        .w_full()
        .gap(8.0)
        .child(words_slider)
        .child(casing_row)
        .child(list_row)
        .child(
            Switch::new(cfg.include_number)
                .label("Include a random digit")
                .on_toggle(|s: &mut AppState| {
                    if let Some(u) = s.unlocked_mut()
                        && let GeneratorConfig::Passphrase(ref mut p) = u.views.generator.config
                    {
                        p.include_number = !p.include_number;
                        u.views.generator.regenerate();
                    }
                })
                .build(k)
                .key("generator/opt-phrase-num"),
        )
}

fn casing_button(label: &str, target: WordCasing, current: WordCasing, k: &Kit) -> El {
    Button::new(label)
        .variant(if current == target {
            ButtonVariant::Contrast
        } else {
            ButtonVariant::Outline
        })
        .control_size(ControlSize::Small)
        .press_on_return(true)
        .on_press(move |s: &mut AppState| {
            if let Some(u) = s.unlocked_mut()
                && let GeneratorConfig::Passphrase(ref mut p) = u.views.generator.config
            {
                p.casing = target;
                u.views.generator.regenerate();
            }
        })
        .build(k)
        .key(format!("generator/casing/{label}"))
}

fn wordlist_button(label: &str, target: Wordlist, current: Wordlist, k: &Kit) -> El {
    Button::new(label)
        .variant(if current == target {
            ButtonVariant::Contrast
        } else {
            ButtonVariant::Outline
        })
        .control_size(ControlSize::Small)
        .press_on_return(true)
        .on_press(move |s: &mut AppState| {
            if let Some(u) = s.unlocked_mut()
                && let GeneratorConfig::Passphrase(ref mut p) = u.views.generator.config
            {
                p.wordlist = target;
                u.views.generator.regenerate();
            }
        })
        .build(k)
        .key(format!("generator/wordlist/{label}"))
}

fn pin_controls(cfg: &basepass_core::generator::PinConfig, k: &Kit) -> El {
    let slider = Slider::new("generator/pin-slider", cfg.length as f32)
        .range(4.0..=16.0)
        .step(1.0)
        .label(format!("PIN Length: {} digits", cfg.length))
        .value_text(format!("{} digits", cfg.length))
        .fill()
        .on_change(|s: &mut AppState, val, _done| {
            if let Some(u) = s.unlocked_mut()
                && let GeneratorConfig::Pin(ref mut p) = u.views.generator.config
            {
                let next = (val.round() as usize).clamp(4, 16);
                if p.length != next {
                    p.length = next;
                    u.views.generator.regenerate();
                }
            }
        })
        .build(k);

    col()
        .key("generator/pin-controls")
        .w_full()
        .gap(8.0)
        .child(slider)
}
