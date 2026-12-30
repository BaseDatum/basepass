// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Password / Passphrase / PIN generator:
//! - Anchored frosted popover (`"generator/popover"`) used in the item detail inspector
//! - Standalone desktop view (`main_view`, with `38 pt` drag strip) for `NavSection::Generator`
//! - Standalone compact mobile view (`compact_main_view`, `>= 44 pt` touch targets) for the phone
//!   `Generator` tab
//!
//! Renders:
//! - Recessed `.gen` preview well (`ext.surface_well`, `radius: 12`, centered `ext.generator_mono`
//!   with character-class syntax spans via `detail::build_password_spans`)
//! - Mode `SegmentedControl` (`Password` / `Passphrase` / `PIN`, `key("generator/mode")`)
//! - Native `Slider` for length (`8..=64`), word count (`3..=10`), and PIN length (`4..=16`) with
//!   tabular value + entropy readout
//! - Native `Switch` toggle rows for character classes, look-alike exclusion, capitalization,
//!   separator selection, and digits
//! - Offline `zxcvbn` strength meter pairing icon + text `status_pill` + `Progress` bar
//!   (WCAG 1.4.1)
//! - Concealed auto-clearing clipboard copy (`AppState::copy_secret_value`) and `"Use password"`
//!   insertion action

use cipharx_core::generator::{GeneratorConfig, WordCasing, Wordlist};
use cipharx_core::strength::StrengthScore;
use cipharx_crypto::secret::ExposeSecret;
use cipharx_theme::{CipharxExt, Kit, icons, metrics};
use rune::{Align, Color, El, Icon, ScrollSpec, Tx, col, el, rich, row, text};
use rune_kit_core::{
    Button, ButtonVariant, ControlSize, IconButton, IconButtonVariant, Placement, Popover,
    Progress, SegmentedControl, Slider, Switch,
};

use crate::state::{AppState, ZeroizingVaultState};
use crate::views::components::{FieldCard, PillTone, status_pill};
use crate::views::detail::build_password_spans;
use crate::views_state::{apply_generated_secret_to_field, switch_generator_mode};

/// Render the generator trigger button and mount its anchored frosted popover into `layer`
/// when open (Seam W3-S3 frozen signature).
#[must_use]
pub fn popover_trigger_and_overlay(
    unlocked: &ZeroizingVaultState,
    k: &Kit,
    ext: &CipharxExt,
    layer: &mut Vec<El>,
) -> El {
    let gen_state = &unlocked.views.generator;

    let trigger = IconButton::new(&icons::raw::SPARKLES)
        .variant(IconButtonVariant::GhostMuted)
        .pressed(gen_state.open)
        .label("Password Generator")
        .help("Generate password, passphrase, or PIN")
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
        .title("New password")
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
        pop = pop.child(
            col()
                .key("generator/body")
                .w_full()
                .max_h(390.0)
                .min_h(0.0)
                .scroll(ScrollSpec::default())
                .child(generator_panel_body(unlocked, true, false, k, ext)),
        );
    }

    pop.build(k, layer)
}

/// Standalone desktop Password & Passphrase Generator view (`NavSection::Generator`, Seam W8-S3).
#[must_use]
pub fn main_view(unlocked: &ZeroizingVaultState, k: &Kit, ext: &CipharxExt) -> El {
    let header = col()
        .key("generator/header")
        .w_full()
        .gap(4.0)
        .child(
            text("New password")
                .key("generator/title")
                .font(ext.display_h2)
                .color(k.c.text_strong),
        )
        .child(
            text("CSPRNG passwords, EFF Diceware passphrases, and numeric PINs.")
                .key("generator/subtitle")
                .font(k.ty.text_xsmall)
                .color(k.c.text_muted)
                .wrap()
                .w_full(),
        );

    let card = FieldCard::new("generator/card")
        .gap(12.0)
        .child(generator_panel_body(unlocked, false, false, k, ext))
        .build(k, ext)
        .padding(16.0);

    col()
        .key("generator/root")
        .w_full()
        .h_full()
        .min_h(0.0)
        .fill(k.c.layer_01)
        .child(
            col()
                .key("generator/scroll")
                .w_full()
                .grow(1.0)
                .min_h(0.0)
                .scroll(ScrollSpec::default())
                .child(
                    col()
                        .key("generator/content")
                        .w_full()
                        .max_w(540.0)
                        .self_center()
                        .px(24.0)
                        .pt(20.0)
                        .pb(24.0)
                        .gap(16.0)
                        .child(header)
                        .child(card),
                ),
        )
}

/// Standalone compact phone/tablet Generator view (`NavSection::Generator`, Seam W8-S3).
#[must_use]
pub fn compact_main_view(unlocked: &ZeroizingVaultState, k: &Kit, ext: &CipharxExt) -> El {
    let card = FieldCard::new("generator/card")
        .gap(12.0)
        .child(generator_panel_body(unlocked, false, true, k, ext))
        .build(k, ext)
        .fill(k.c.layer_01)
        .padding(14.0);

    col()
        .key("generator/compact-root")
        .w_full()
        .h_full()
        .min_h(0.0)
        .fill(k.c.bg_base)
        .scroll(ScrollSpec::default())
        .child(
            col()
                .key("generator/compact-body")
                .w_full()
                .px(16.0)
                .pt(8.0)
                .pb(24.0)
                .gap(12.0)
                .child(
                    text("Generator")
                        .key("generator/compact-title")
                        .font(ext.phone_title)
                        .color(k.c.text_strong),
                )
                .child(card),
        )
}

fn generator_panel_body(
    unlocked: &ZeroizingVaultState,
    in_popover: bool,
    compact: bool,
    k: &Kit,
    ext: &CipharxExt,
) -> El {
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
            .font(ext.generator_mono)
            .color(k.c.text_faint)
            .align(Align::Center)
            .wrap()
            .w_full()
    } else {
        let spans = build_password_spans(&preview_str, ext);
        rich(preview_str.clone(), spans)
            .key("generator/preview-text")
            .font(ext.generator_mono)
            .color(ext.secret_alpha)
            .align(Align::Center)
            .selectable(true)
            .wrap()
            .w_full()
    };

    let border = if k.is_increased_contrast() {
        k.c.border_base
    } else {
        k.c.border_muted
    };

    // Mockup `.gen`: recessed `--bg` / `--well`, 1 pt border, 12 pt radius, 12 pt padding, centered mono.
    let preview_well = col()
        .key("generator/preview-well")
        .w_full()
        .padding(12.0)
        .radius(12.0)
        .fill(if in_popover {
            ext.surface_well
        } else {
            k.c.bg_base
        })
        .border(1.0, border)
        .center()
        .child(preview_value_el);

    let strength_section = strength_meter(gen_state.preview_strength, entropy_bits, k, ext);
    let config_controls = match &gen_state.config {
        GeneratorConfig::Password(cfg) => password_controls(cfg, entropy_bits, compact, k),
        GeneratorConfig::Passphrase(cfg) => passphrase_controls(cfg, entropy_bits, compact, k),
        GeneratorConfig::Pin(cfg) => pin_controls(cfg, entropy_bits, k),
    };

    let has_preview = !preview_str.is_empty();
    let copy_value = preview_str;
    let btn_size = if compact {
        ControlSize::Large
    } else {
        ControlSize::Regular
    };

    let mut regen_btn = Button::new("Regenerate")
        .variant(ButtonVariant::Outline)
        .control_size(btn_size)
        .icon(&icons::raw::REFRESH_CW)
        .press_on_return(true)
        .on_press(|s: &mut AppState| {
            if let Some(u) = s.unlocked_mut() {
                u.views.generator.regenerate();
            }
        })
        .build(k)
        .key("generator/regenerate-btn")
        .radius(8.0);

    let mut copy_btn = Button::new("Copy")
        .variant(if in_popover {
            ButtonVariant::Outline
        } else {
            ButtonVariant::Contrast
        })
        .control_size(btn_size)
        .icon(&icons::raw::COPY)
        .disabled(!has_preview)
        .press_on_return(true)
        .on_press(move |s: &mut AppState, tx: &mut Tx| {
            s.copy_secret_value("Generated secret", &copy_value, tx);
        })
        .build(k)
        .key("generator/copy-btn")
        .radius(8.0);

    if compact {
        regen_btn = regen_btn.min_h(metrics::TOUCH_TARGET_MIN).grow(1.0);
        copy_btn = copy_btn.min_h(metrics::TOUCH_TARGET_MIN).grow(1.0);
    }

    let mut action_row = row()
        .key("generator/actions")
        .w_full()
        .gap(8.0)
        .items_center()
        .child(regen_btn)
        .child(copy_btn);

    if in_popover {
        let mut use_btn = Button::new("Use password")
            .variant(ButtonVariant::Contrast)
            .control_size(btn_size)
            .icon(&icons::raw::CHECK)
            .disabled(!has_preview)
            .press_on_return(true)
            .on_press(|s: &mut AppState, tx: &mut Tx| apply_generated_secret_to_field(s, tx))
            .build(k)
            .key("generator/use-btn")
            .radius(8.0);
        if compact {
            use_btn = use_btn.min_h(metrics::TOUCH_TARGET_MIN);
        }
        action_row = action_row.child(use_btn);
    }

    col()
        .key("generator/panel-body")
        .w_full()
        .gap(12.0)
        .child(mode_switch)
        .child(preview_well)
        .child(strength_section)
        .child(
            el().key("generator/divider")
                .w_full()
                .h(1.0)
                .fill(border)
                .a11y_hidden(),
        )
        .child(config_controls)
        .child(action_row)
}

fn strength_visuals(score: StrengthScore, k: &Kit) -> (f32, Color, PillTone, &'static Icon) {
    match score {
        StrengthScore::VeryStrong => (
            1.0,
            k.c.success.fg,
            PillTone::Success,
            &icons::raw::SHIELD_CHECK,
        ),
        StrengthScore::Strong => (
            0.8,
            k.c.success.fg,
            PillTone::Success,
            &icons::raw::SHIELD_CHECK,
        ),
        StrengthScore::Fair => (0.55, k.c.warning.fg, PillTone::Warning, &icons::raw::INFO),
        StrengthScore::Weak => (
            0.30,
            k.c.danger.fg,
            PillTone::Danger,
            &icons::raw::TRIANGLE_ALERT,
        ),
        StrengthScore::VeryWeak => (
            0.12,
            k.c.danger.fg,
            PillTone::Danger,
            &icons::raw::TRIANGLE_ALERT,
        ),
    }
}

fn strength_meter(
    score: Option<StrengthScore>,
    entropy_bits: f64,
    k: &Kit,
    ext: &CipharxExt,
) -> El {
    let (label, frac, color, tone, icon) = match score {
        Some(resolved) => {
            let (f, c, t, ic) = strength_visuals(resolved, k);
            (resolved.label(), f, c, t, ic)
        }
        None => (
            "Ready",
            0.0,
            k.c.border_muted,
            PillTone::Muted,
            &icons::raw::SPARKLES,
        ),
    };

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
                .child(status_pill(
                    "generator/strength-badge",
                    label,
                    Some(icon),
                    tone,
                    k,
                    ext,
                ))
                .child(
                    text(format!("~{entropy_bits:.0} bits entropy"))
                        .key("generator/entropy-label")
                        .font(k.ty.text_xsmall)
                        .color(k.c.text_faint)
                        .nowrap(),
                ),
        )
        .child(
            Progress::new(Some(frac))
                .color(color)
                .track_color(k.c.layer_02)
                .height(4.0)
                .label("Password strength")
                .value_text(label)
                .build(k)
                .key("generator/strength-bar"),
        )
}

fn switch_row(
    row_key: &'static str,
    switch_key: &'static str,
    label: &'static str,
    checked: bool,
    compact: bool,
    k: &Kit,
    on_toggle: impl Fn(&mut AppState) + 'static,
) -> El {
    let switch = Switch::new(checked)
        .label(label)
        .hide_label()
        .track_on_color(k.c.bg_accent)
        .on_toggle(on_toggle)
        .build(k)
        .key(switch_key);

    let line = row()
        .key(row_key)
        .w_full()
        .justify_between()
        .items_center()
        .gap(12.0)
        .py(4.0)
        .child(
            text(label)
                .key(format!("{row_key}/label"))
                .font(k.ty.ui_compact)
                .color(k.c.text_muted)
                .truncate()
                .grow(1.0)
                .min_w(0.0),
        )
        .child(switch);

    if compact {
        line.min_h(metrics::TOUCH_TARGET_MIN)
    } else {
        line
    }
}

fn password_controls(
    cfg: &cipharx_core::generator::PasswordConfig,
    entropy_bits: f64,
    compact: bool,
    k: &Kit,
) -> El {
    let length_slider = Slider::new("generator/length-slider", cfg.length as f32)
        .range(8.0..=64.0)
        .step(1.0)
        .label(format!("Length {}", cfg.length))
        .hide_label()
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

    let readout = row()
        .key("generator/length-readout")
        .w_full()
        .justify_between()
        .items_center()
        .child(
            text(format!("Length {} · ~{entropy_bits:.0} bits", cfg.length))
                .key("generator/length-summary")
                .font(k.ty.text_xsmall)
                .color(k.c.text_faint)
                .nowrap(),
        );

    col()
        .key("generator/password-controls")
        .w_full()
        .gap(4.0)
        .child(length_slider)
        .child(readout)
        .child(switch_row(
            "generator/row-upper",
            "generator/opt-upper",
            "Uppercase (A–Z)",
            cfg.uppercase,
            compact,
            k,
            |s: &mut AppState| toggle_password_class(s, PasswordClass::Upper),
        ))
        .child(switch_row(
            "generator/row-lower",
            "generator/opt-lower",
            "Lowercase (a–z)",
            cfg.lowercase,
            compact,
            k,
            |s: &mut AppState| toggle_password_class(s, PasswordClass::Lower),
        ))
        .child(switch_row(
            "generator/row-digits",
            "generator/opt-digits",
            "Digits (0–9)",
            cfg.digits,
            compact,
            k,
            |s: &mut AppState| toggle_password_class(s, PasswordClass::Digits),
        ))
        .child(switch_row(
            "generator/row-symbols",
            "generator/opt-symbols",
            "Symbols (!@#$%^&*)",
            cfg.symbols,
            compact,
            k,
            |s: &mut AppState| toggle_password_class(s, PasswordClass::Symbols),
        ))
        .child(switch_row(
            "generator/row-ambiguous",
            "generator/opt-ambiguous",
            "Avoid look-alikes (0 O 1 l I)",
            cfg.exclude_ambiguous,
            compact,
            k,
            |s: &mut AppState| {
                if let Some(u) = s.unlocked_mut()
                    && let GeneratorConfig::Password(ref mut p) = u.views.generator.config
                {
                    p.exclude_ambiguous = !p.exclude_ambiguous;
                    u.views.generator.regenerate();
                }
            },
        ))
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

fn passphrase_controls(
    cfg: &cipharx_core::generator::PassphraseConfig,
    entropy_bits: f64,
    compact: bool,
    k: &Kit,
) -> El {
    let words_slider = Slider::new("generator/words-slider", cfg.word_count as f32)
        .range(3.0..=10.0)
        .step(1.0)
        .label(format!("Words {}", cfg.word_count))
        .hide_label()
        .value_text(format!("{} words", cfg.word_count))
        .fill()
        .on_change(|s: &mut AppState, val, _done| {
            if let Some(u) = s.unlocked_mut()
                && let GeneratorConfig::Passphrase(ref mut p) = u.views.generator.config
            {
                let next = (val.round() as usize).clamp(3, 10);
                if p.word_count != next {
                    p.word_count = next;
                    u.views.generator.regenerate();
                }
            }
        })
        .build(k);

    let readout = row()
        .key("generator/words-readout")
        .w_full()
        .justify_between()
        .items_center()
        .child(
            text(format!(
                "{} words · ~{entropy_bits:.0} bits",
                cfg.word_count
            ))
            .key("generator/words-summary")
            .font(k.ty.text_xsmall)
            .color(k.c.text_faint)
            .nowrap(),
        );

    let capitalize_on = !matches!(cfg.casing, WordCasing::Lowercase);

    let separator_row = row()
        .key("generator/separator-row")
        .w_full()
        .justify_between()
        .items_center()
        .gap(8.0)
        .py(4.0)
        .child(
            text("Separator")
                .key("generator/separator-label")
                .font(k.ty.ui_compact)
                .color(k.c.text_muted),
        )
        .child(
            row()
                .key("generator/separator-btns")
                .gap(4.0)
                .items_center()
                .child(separator_button(
                    "-",
                    "Hyphen (-)",
                    "-",
                    &cfg.separator,
                    compact,
                    k,
                ))
                .child(separator_button(
                    "Space",
                    "Space",
                    " ",
                    &cfg.separator,
                    compact,
                    k,
                ))
                .child(separator_button(
                    ".",
                    "Period (.)",
                    ".",
                    &cfg.separator,
                    compact,
                    k,
                ))
                .child(separator_button(
                    "_",
                    "Underscore (_)",
                    "_",
                    &cfg.separator,
                    compact,
                    k,
                )),
        );

    let wordlist_row = row()
        .key("generator/wordlist-row")
        .w_full()
        .justify_between()
        .items_center()
        .gap(8.0)
        .py(4.0)
        .child(
            text("Wordlist")
                .key("generator/wordlist-label")
                .font(k.ty.ui_compact)
                .color(k.c.text_muted),
        )
        .child(
            row()
                .key("generator/wordlist-btns")
                .gap(6.0)
                .items_center()
                .child(wordlist_button(
                    "EFF Large",
                    Wordlist::EffLarge,
                    cfg.wordlist,
                    compact,
                    k,
                ))
                .child(wordlist_button(
                    "EFF Short",
                    Wordlist::EffShort,
                    cfg.wordlist,
                    compact,
                    k,
                )),
        );

    col()
        .key("generator/passphrase-controls")
        .w_full()
        .gap(4.0)
        .child(words_slider)
        .child(readout)
        .child(switch_row(
            "generator/row-capitalize",
            "generator/opt-capitalize",
            "Capitalize words",
            capitalize_on,
            compact,
            k,
            |s: &mut AppState| {
                if let Some(u) = s.unlocked_mut()
                    && let GeneratorConfig::Passphrase(ref mut p) = u.views.generator.config
                {
                    p.casing = match p.casing {
                        WordCasing::Lowercase => WordCasing::TitleCase,
                        WordCasing::TitleCase | WordCasing::Uppercase => WordCasing::Lowercase,
                    };
                    u.views.generator.regenerate();
                }
            },
        ))
        .child(switch_row(
            "generator/row-phrase-num",
            "generator/opt-phrase-num",
            "Include a random digit",
            cfg.include_number,
            compact,
            k,
            |s: &mut AppState| {
                if let Some(u) = s.unlocked_mut()
                    && let GeneratorConfig::Passphrase(ref mut p) = u.views.generator.config
                {
                    p.include_number = !p.include_number;
                    u.views.generator.regenerate();
                }
            },
        ))
        .child(separator_row)
        .child(wordlist_row)
}

fn separator_button(
    label: &'static str,
    help: &'static str,
    target: &'static str,
    current: &str,
    compact: bool,
    k: &Kit,
) -> El {
    let mut btn = Button::new(label)
        .variant(if current == target {
            ButtonVariant::Contrast
        } else {
            ButtonVariant::Outline
        })
        .control_size(if compact {
            ControlSize::Regular
        } else {
            ControlSize::Small
        })
        .help(help)
        .press_on_return(true)
        .on_press(move |s: &mut AppState| {
            if let Some(u) = s.unlocked_mut()
                && let GeneratorConfig::Passphrase(ref mut p) = u.views.generator.config
                && p.separator != target
            {
                target.clone_into(&mut p.separator);
                u.views.generator.regenerate();
            }
        })
        .build(k)
        .key(format!("generator/sep/{label}"));

    if compact {
        btn = btn.min_h(metrics::TOUCH_TARGET_MIN);
    }
    btn
}

fn wordlist_button(
    label: &'static str,
    target: Wordlist,
    current: Wordlist,
    compact: bool,
    k: &Kit,
) -> El {
    let mut btn = Button::new(label)
        .variant(if current == target {
            ButtonVariant::Contrast
        } else {
            ButtonVariant::Outline
        })
        .control_size(if compact {
            ControlSize::Regular
        } else {
            ControlSize::Small
        })
        .press_on_return(true)
        .on_press(move |s: &mut AppState| {
            if let Some(u) = s.unlocked_mut()
                && let GeneratorConfig::Passphrase(ref mut p) = u.views.generator.config
                && p.wordlist != target
            {
                p.wordlist = target;
                u.views.generator.regenerate();
            }
        })
        .build(k)
        .key(format!("generator/wordlist/{label}"));

    if compact {
        btn = btn.min_h(metrics::TOUCH_TARGET_MIN);
    }
    btn
}

fn pin_controls(cfg: &cipharx_core::generator::PinConfig, entropy_bits: f64, k: &Kit) -> El {
    let slider = Slider::new("generator/pin-slider", cfg.length as f32)
        .range(4.0..=16.0)
        .step(1.0)
        .label(format!("PIN length {}", cfg.length))
        .hide_label()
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
        .gap(4.0)
        .child(slider)
        .child(
            text(format!("{} digits · ~{entropy_bits:.0} bits", cfg.length))
                .key("generator/pin-summary")
                .font(k.ty.text_xsmall)
                .color(k.c.text_faint)
                .nowrap(),
        )
}
