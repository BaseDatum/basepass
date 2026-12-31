// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Hero TOTP well (`"detail/totp"`) built on recessed `components::FieldCard::well()`,
//! `rune_kit_core::ProgressCircle` (`32 pt`), zero-rebuild `Live<f32>` countdown updates,
//! `<= 5s` urgency icon + text + danger tint (WCAG 1.4.1), concealed auto-clearing clipboard copy
//! (`Tx::copy_secret`), and vector `fast_qr` `otpauth://` QR export modal.

use arxiph_core::qr::{ErrorCorrection, QrMatrix};
use arxiph_core::totp::TotpSecret;
use arxiph_crypto::secret::ExposeSecret;
use arxiph_theme::{ArxiphExt, Kit, icons};
use rune::{El, Shape, Tx, canvas, col, el, row, text};
use rune_kit_core::{
    Button, ButtonVariant, Callout, ControlSize, Dialog, IconButton, IconButtonVariant,
    ProgressCircle,
};

use crate::state::{AppState, ZeroizingVaultState};
use crate::views::components::{
    FieldCard, FieldRow, PillTone, field_card::micro_action_btn, status_pill,
};

/// Remaining seconds threshold at or below which the TOTP well switches to urgent danger styling.
pub const TOTP_URGENT_SECS: u32 = 5;

/// Render a [`QrMatrix`] as a crisp GPU vector [`Shape`] using only canonical `arxiph-theme`
/// tokens (zero raw hex literals, zero PNG decoding).
///
/// Guarantees a light quiet zone with dark modules in both Dark Ink and Light Bone themes so
/// mobile cameras scan reliably regardless of OS polarity.
#[must_use]
pub fn qr_canvas(matrix: &QrMatrix, target_size_pt: f32, accessible_label: &str, k: &Kit) -> El {
    qr_canvas_with_prefix("qr", matrix, target_size_pt, accessible_label, k)
}

/// Render a high-contrast QR matrix with custom key prefix (`"{key_prefix}-frame"` /
/// `"{key_prefix}-canvas"`) so multiple QR cards can coexist cleanly under strict keys.
#[must_use]
pub fn qr_canvas_with_prefix(
    key_prefix: &str,
    matrix: &QrMatrix,
    target_size_pt: f32,
    accessible_label: &str,
    k: &Kit,
) -> El {
    qr_canvas_with_quiet(key_prefix, matrix, target_size_pt, 2, accessible_label, k)
}

/// [`qr_canvas_with_prefix`] with an explicit quiet zone in modules (4 is the ISO/IEC 18004
/// minimum; camera scanners read dense animated frames more reliably with it).
#[must_use]
pub fn qr_canvas_with_quiet(
    key_prefix: &str,
    matrix: &QrMatrix,
    target_size_pt: f32,
    quiet: usize,
    accessible_label: &str,
    k: &Kit,
) -> El {
    let total_modules = matrix.size().saturating_add(quiet.saturating_mul(2)).max(1);
    let module_pt = (target_size_pt / total_modules as f32).floor().max(2.0);
    let canvas_pt = module_pt * total_modules as f32;

    // Pick light quiet-zone background and dark ink modules solely from Kit semantic tokens.
    let bg_lum = k.c.bg_base.r + k.c.bg_base.g + k.c.bg_base.b;
    let fg_lum = k.c.text_base.r + k.c.text_base.g + k.c.text_base.b;
    let (qr_bg, qr_fg) = if bg_lum < fg_lum {
        (k.c.text_base, k.c.bg_base)
    } else {
        (k.c.bg_base, k.c.text_base)
    };

    let dark_count = matrix.dark_modules().count();
    let mut shape =
        Shape::with_capacity(1 + dark_count).rect([0.0, 0.0, canvas_pt, canvas_pt], qr_bg);
    for (r, c) in matrix.dark_modules() {
        let x = (c + quiet) as f32 * module_pt;
        let y = (r + quiet) as f32 * module_pt;
        shape = shape.rect([x, y, module_pt, module_pt], qr_fg);
    }

    el().key(format!("{key_prefix}-frame"))
        .radius(k.radius.lg)
        .fill(qr_bg)
        .border(1.0, k.c.border_strong)
        .padding(10.0)
        .center()
        .child(
            canvas(shape)
                .key(format!("{key_prefix}-canvas"))
                .size(canvas_pt, canvas_pt)
                .role("img")
                .label(accessible_label.to_owned()),
        )
}

/// Format an OTP code with human-scannable grouping (e.g. `"123 456"` or `"1234 5678"`).
#[must_use]
pub fn format_totp_code(code: &str) -> String {
    match code.len() {
        6 => format!("{} {}", &code[..3], &code[3..]),
        8 => format!("{} {}", &code[..4], &code[4..]),
        _ => code.to_owned(),
    }
}

/// Render the recessed Hero TOTP well (`"detail/totp"`) and optionally mount the `otpauth://` QR
/// export modal into `layer` (Seam W3-S3 frozen signature).
#[must_use]
pub fn view(
    unlocked: &ZeroizingVaultState,
    totp: &TotpSecret,
    k: &Kit,
    ext: &ArxiphExt,
    layer: &mut Vec<El>,
) -> El {
    let evaluated = totp.code_at(unlocked.totp_now_unix_secs);
    let period = totp.period().max(1);
    let (raw_code, remaining_secs) = match &evaluated {
        Ok(c) => (c.code.expose_secret().to_owned(), c.remaining_secs),
        Err(_) => ("------".to_owned(), 0),
    };

    let formatted = format_totp_code(&raw_code);
    let progress_frac = (remaining_secs as f32 / period as f32).clamp(0.0, 1.0);
    let urgent = remaining_secs <= TOTP_URGENT_SECS;

    let accent_color = if urgent {
        ext.totp_urgent
    } else {
        k.c.text_accent
    };
    let code_color = if urgent {
        ext.totp_urgent
    } else {
        k.c.text_strong
    };
    let track_color = k.alpha(accent_color, 0.22);

    // Pair every status indicator with icon + text unconditionally (WCAG 1.4.1).
    let countdown_label = if urgent {
        format!("{remaining_secs}s · Expiring")
    } else {
        format!("{remaining_secs}s")
    };
    let countdown_icon = if urgent {
        &icons::raw::TRIANGLE_ALERT
    } else {
        &icons::raw::CLOCK
    };
    let countdown_tone = if urgent {
        PillTone::Danger
    } else {
        PillTone::Muted
    };

    let caption = match (totp.issuer(), totp.account()) {
        (Some(iss), Some(acc)) => format!("{iss} · {acc}"),
        (Some(iss), None) => format!("{iss} · {} · {period}s", totp.algorithm().as_str()),
        (None, Some(acc)) => format!("{acc} · {} · {period}s", totp.algorithm().as_str()),
        (None, None) => format!("{} · {period}s step", totp.algorithm().as_str()),
    };

    let ring = ProgressCircle::new(progress_frac)
        .size(32.0)
        .thickness(3.0)
        .color(accent_color)
        .track_color(track_color)
        .label("TOTP time remaining")
        .value_text(format!("{remaining_secs}s of {period}s remaining"))
        .build(k)
        .key("totp/ring")
        .live_range_value(&unlocked.views.totp.progress);

    let live_bar = el()
        .key("totp/live-bar-track")
        .w_full()
        .h(2.0)
        .radius(1.0)
        .fill(k.c.border_muted)
        .clip_rounded(1.0)
        .child(
            el().key("totp/live-bar-fill")
                .w_full()
                .h_full()
                .radius(1.0)
                .fill(accent_color)
                .origin(0.0, 0.5)
                .live_w_frac(&unlocked.views.totp.progress)
                .a11y_hidden(),
        );

    let copy_code = raw_code;

    if unlocked.views.totp.show_qr_modal {
        mount_totp_qr_modal(totp, k, ext, layer);
    }

    let header_row = row()
        .key("totp/header")
        .w_full()
        .gap(8.0)
        .items_center()
        .child(
            text("ONE-TIME PASSWORD")
                .key("totp/label")
                .font(ext.section_label)
                .color(k.c.text_faint)
                .nowrap(),
        )
        .child(
            text(caption)
                .key("totp/alg")
                .font(ext.item_subtitle)
                .color(k.c.text_faint)
                .truncate()
                .grow(1.0)
                .min_w(0.0),
        );

    let code_row = row()
        .key("totp/code-row")
        .w_full()
        .gap(12.0)
        .justify_between()
        .items_center()
        .child(
            text(formatted)
                .key("totp/code")
                .font(ext.totp_hero)
                .color(code_color)
                .selectable(true)
                .truncate()
                .grow(1.0)
                .min_w(0.0),
        )
        .child(
            row()
                .key("totp/right")
                .gap(8.0)
                .items_center()
                .child(ring)
                .child(status_pill(
                    "totp/countdown",
                    countdown_label,
                    Some(countdown_icon),
                    countdown_tone,
                    k,
                    ext,
                ))
                .child(
                    row()
                        .key("totp/actions")
                        .gap(4.0)
                        .items_center()
                        .child(
                            IconButton::new(&icons::raw::QR_CODE)
                                .variant(IconButtonVariant::GhostMuted)
                                .control_size(ControlSize::Small)
                                .label("Show TOTP QR code")
                                .help("Show TOTP QR code")
                                .press_on_return(true)
                                .on_press(|s: &mut AppState| {
                                    if let Some(u) = s.unlocked_mut() {
                                        u.views.totp.show_qr_modal = true;
                                    }
                                })
                                .build(k)
                                .key("totp/qr-btn"),
                        )
                        .child(
                            IconButton::new(&icons::raw::COPY)
                                .variant(IconButtonVariant::GhostMuted)
                                .control_size(ControlSize::Small)
                                .label("Copy TOTP code")
                                .help("Copy TOTP code")
                                .press_on_return(true)
                                .on_press(move |s: &mut AppState, tx: &mut Tx| {
                                    s.copy_secret_value("TOTP code", &copy_code, tx);
                                })
                                .build(k)
                                .key("totp/copy-btn"),
                        ),
                ),
        );

    let well = FieldCard::new("detail/totp")
        .well()
        .gap(8.0)
        .child(header_row)
        .child(code_row)
        .child(live_bar)
        .build(k, ext)
        .px(14.0)
        .py(12.0);

    if urgent {
        well.border(1.0, k.c.danger.border)
    } else {
        well
    }
}

/// Render the mockup-faithful inline `.f` TOTP row inside Card 1 of the detail inspector (`G25`):
/// `92 pt` `"one-time code"` label | `24 pt` `ext.totp_hero` (`0.06em` tracking) + `26x26`
/// `ProgressCircle` (`Live<f32>`) + tabular countdown (`18 s`, danger icon+text at `<= 5 s`) |
/// subtle QR button + `micro_action_btn("Copy")`.
#[must_use]
pub fn inline_row(
    unlocked: &ZeroizingVaultState,
    totp: &TotpSecret,
    k: &Kit,
    ext: &ArxiphExt,
    layer: &mut Vec<El>,
) -> El {
    let evaluated = totp.code_at(unlocked.totp_now_unix_secs);
    let period = totp.period().max(1);
    let (raw_code, remaining_secs) = match &evaluated {
        Ok(c) => (c.code.expose_secret().to_owned(), c.remaining_secs),
        Err(_) => ("------".to_owned(), 0),
    };

    let formatted = format_totp_code(&raw_code);
    let progress_frac = (remaining_secs as f32 / period as f32).clamp(0.0, 1.0);
    let urgent = remaining_secs <= TOTP_URGENT_SECS;

    let accent_color = if urgent {
        ext.totp_urgent
    } else {
        k.c.text_accent
    };
    let code_color = if urgent {
        ext.totp_urgent
    } else {
        k.c.text_strong
    };
    let track_color = k.alpha(accent_color, 0.22);

    if unlocked.views.totp.show_qr_modal {
        mount_totp_qr_modal(totp, k, ext, layer);
    }

    let ring = ProgressCircle::new(progress_frac)
        .size(26.0)
        .thickness(2.5)
        .color(accent_color)
        .track_color(track_color)
        .label("TOTP time remaining")
        .value_text(format!("{remaining_secs}s of {period}s remaining"))
        .build(k)
        .key("totp/ring")
        .live_range_value(&unlocked.views.totp.progress);

    let countdown_el = if urgent {
        status_pill(
            "totp/countdown",
            format!("{remaining_secs}s · Expiring"),
            Some(&icons::raw::TRIANGLE_ALERT),
            PillTone::Danger,
            k,
            ext,
        )
    } else {
        text(format!("{remaining_secs} s"))
            .key("totp/countdown")
            .font(ext.ui_tabular)
            .color(k.c.text_faint)
            .nowrap()
    };

    let value_row = row()
        .key("detail/totp/value-row")
        .w_full()
        .items_center()
        .gap(10.0)
        .child(
            text(formatted)
                .key("totp/code")
                .font(ext.totp_hero)
                .color(code_color)
                .selectable(true)
                .nowrap(),
        )
        .child(ring)
        .child(countdown_el);

    let qr_btn = IconButton::new(&icons::raw::QR_CODE)
        .variant(IconButtonVariant::GhostMuted)
        .control_size(ControlSize::Small)
        .label("Show TOTP QR code")
        .help("Show TOTP QR code")
        .press_on_return(true)
        .on_press(|s: &mut AppState| {
            if let Some(u) = s.unlocked_mut() {
                u.views.totp.show_qr_modal = true;
            }
        })
        .build(k)
        .key("totp/qr-btn");

    let copy_code = raw_code;
    let copy_btn = micro_action_btn(
        "totp/copy-btn",
        "Copy",
        "Copy one-time code",
        k,
        move |s: &mut AppState, tx: &mut Tx| {
            s.copy_secret_value("TOTP code", &copy_code, tx);
        },
    );

    FieldRow::new("detail/totp", "one-time code", value_row)
        .trailing(qr_btn)
        .trailing(copy_btn)
        .build(k)
}

fn mount_totp_qr_modal(totp: &TotpSecret, k: &Kit, ext: &ArxiphExt, layer: &mut Vec<El>) {
    let qr_body = match QrMatrix::encode_totp(totp, ErrorCorrection::Medium) {
        Ok(matrix) => qr_canvas(&matrix, 220.0, "TOTP otpauth QR code", k),
        Err(err) => Callout::danger()
            .title("QR Encoding Failed")
            .description(err.to_string())
            .role("alert")
            .build(k)
            .key("totp/qr-error"),
    };

    let uri_secret = totp.to_otpauth_uri();
    let copy_uri = uri_secret.expose_secret().to_owned();
    let account_meta = match (totp.issuer(), totp.account()) {
        (Some(iss), Some(acc)) => format!("{iss} ({acc})"),
        (Some(iss), None) => iss.to_owned(),
        (None, Some(acc)) => acc.to_owned(),
        (None, None) => "TOTP Credential".to_owned(),
    };

    let content = col()
        .key("totp/qr-modal-body")
        .w_full()
        .items_center()
        .gap(12.0)
        .child(
            FieldCard::new("totp/qr-card")
                .gap(10.0)
                .child(
                    text(account_meta)
                        .key("totp/qr-account")
                        .font(k.ty.ui_medium)
                        .color(k.c.text_strong)
                        .self_center(),
                )
                .child(qr_body)
                .build(k, ext),
        )
        .child(
            Callout::warning()
                .title("Sensitive Seed Material")
                .description(
                    "Anyone who scans this QR code can generate your one-time codes. \
                     Keep your screen private while exporting.",
                )
                .icon(&icons::raw::SHIELD_ALERT)
                .build(k)
                .key("totp/qr-warning"),
        );

    let footer = row()
        .key("totp/qr-modal-footer")
        .gap(8.0)
        .items_center()
        .child(
            Button::new("Copy otpauth URI")
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Regular)
                .icon(&icons::raw::COPY)
                .press_on_return(true)
                .on_press(move |s: &mut AppState, tx: &mut Tx| {
                    s.copy_secret_value("otpauth URI", &copy_uri, tx);
                })
                .build(k)
                .key("totp/qr-copy-uri-btn"),
        )
        .child(
            Button::new("Done")
                .variant(ButtonVariant::Contrast)
                .control_size(ControlSize::Regular)
                .press_on_return(true)
                .on_press(|s: &mut AppState| {
                    if let Some(u) = s.unlocked_mut() {
                        u.views.totp.show_qr_modal = false;
                    }
                })
                .build(k)
                .key("totp/qr-close-btn"),
        );

    Dialog::new("totp/qr-modal", "Export Authenticator QR")
        .content_key("totp/qr-modal")
        .description("Scan with another authenticator app to transfer this TOTP secret.")
        .open(true)
        .width(420.0)
        .fit()
        .body_padded(true)
        .body_scrollable(true)
        .child(content)
        .footer(footer)
        .on_close(|s: &mut AppState| {
            if let Some(u) = s.unlocked_mut() {
                u.views.totp.show_qr_modal = false;
            }
        })
        .build(k, layer);
}
