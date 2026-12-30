// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Onboarding Step 5 (Optional platform biometrics / security key) and Step 6 (Optional Bitwarden
//! export import via the existing importer).

use std::io::Read as _;

use cipharx_crypto::secret::{secret_bytes, secret_string};
use cipharx_import::ImportFormat;
use cipharx_theme::{CipharxExt, Kit, icons};
use rune::{El, FileDialogOptions, FileHandle, LiveRegion, Tx, col, el, icon, row, text};
use rune_kit_core::{Button, ButtonVariant, ControlSize, Field, TextInput};
use zeroize::Zeroizing;

use crate::feature_views_state::{
    FeatureViewsCommand, FeatureViewsEvent, MAX_IMPORT_FILE_BYTES, import_format_label,
    import_format_slug, import_format_uses_password,
};
use crate::onboarding_state::OnboardingState;
use crate::state::AppState;
use crate::views::components::{self, PillTone, field_card, scroll_safe_disabled};
use crate::worker::{VaultWorkerHandle, WorkerCommand, WorkerEvent};

use super::{STEP_TITLE_STYLE, control_height};

/// Step 5: Optional biometrics / passkey unlock (platform-gated; default OFF unless user opts in).
pub(super) fn biometrics_step(
    ob: &OnboardingState,
    k: &Kit,
    ext: &CipharxExt,
    compact: bool,
) -> El {
    let cta_h = control_height(k, compact);
    let border = if k.is_increased_contrast() {
        k.c.border_strong
    } else {
        k.c.border_muted
    };

    let mut options_col = col()
        .key("onboarding/biometrics-options")
        .w_full()
        .gap(10.0);

    if ob.biometric_available {
        let label = ob.biometric_label.clone();
        let trailing = if ob.biometric_enabled {
            components::status_pill(
                "onboarding/biometric-enabled-pill",
                "Enabled",
                Some(&icons::raw::CIRCLE_CHECK),
                PillTone::Success,
                k,
                ext,
            )
        } else {
            scroll_safe_disabled(
                Button::new(if ob.biometric_enrolling {
                    "Enabling..."
                } else {
                    "Enable"
                })
                .variant(ButtonVariant::Contrast)
                .control_size(ControlSize::Small)
                .press_on_return(true)
                .on_press(|s: &mut AppState, tx: &mut Tx| {
                    s.trigger_onboarding_biometric_enroll(tx);
                }),
                ob.biometric_enrolling,
                ButtonVariant::Contrast,
                k,
            )
            .build(k)
            .key("onboarding/enable-biometric-btn")
            .min_w(84.0)
        };

        options_col = options_col.child(unlock_option_row(
            "onboarding/biometric-row",
            &label,
            "Unlock your local vault quickly with OS biometrics (off by default).",
            &icons::raw::FINGERPRINT_PATTERN,
            trailing,
            border,
            k,
            ext,
        ));
    }

    if ob.passkey_available {
        let trailing = if ob.passkey_enabled {
            components::status_pill(
                "onboarding/passkey-enabled-pill",
                "Enrolled",
                Some(&icons::raw::CIRCLE_CHECK),
                PillTone::Success,
                k,
                ext,
            )
        } else {
            scroll_safe_disabled(
                Button::new(if ob.passkey_enrolling {
                    "Waiting for key..."
                } else {
                    "Set Up"
                })
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .press_on_return(true)
                .on_press(|s: &mut AppState, tx: &mut Tx| {
                    s.trigger_onboarding_passkey_enroll(tx);
                }),
                ob.passkey_enrolling,
                ButtonVariant::Outline,
                k,
            )
            .build(k)
            .key("onboarding/enable-passkey-btn")
            .min_w(84.0)
        };

        options_col = options_col.child(unlock_option_row(
            "onboarding/passkey-row",
            "Hardware security key (FIDO2)",
            "Enroll a CTAP2 security key with PRF support for hardware-backed unlock.",
            &icons::raw::KEY_ROUND,
            trailing,
            border,
            k,
            ext,
        ));
    }

    let any_enabled = ob.biometric_enabled || ob.passkey_enabled;
    let primary_label = if any_enabled {
        "Continue"
    } else {
        "Skip for now"
    };
    let primary_variant = if any_enabled {
        ButtonVariant::Contrast
    } else {
        ButtonVariant::Outline
    };

    let skip_or_continue = Button::new(primary_label)
        .variant(primary_variant)
        .control_size(ControlSize::Large)
        .press_on_return(true)
        .on_press(|s: &mut AppState, tx: &mut Tx| s.advance_from_onboarding_biometrics(tx))
        .build(k)
        .key("onboarding/biometrics-skip-btn")
        .w_full()
        .h(cta_h)
        .radius(k.radius.md)
        .default_button();

    col()
        .key("onboarding/step-biometrics")
        .w_full()
        .gap(14.0)
        .child(
            col()
                .key("onboarding/biometrics-header")
                .w_full()
                .gap(4.0)
                .child(
                    text("Faster unlock on this device")
                        .key("onboarding/biometrics-title")
                        .role("heading")
                        .font(k.text(STEP_TITLE_STYLE))
                        .color(k.c.text_strong)
                        .wrap()
                        .w_full(),
                )
                .child(
                    text("Optional. Your master password remains your primary unlock method. You can change this anytime in Settings -> Security.")
                        .key("onboarding/biometrics-subtitle")
                        .font(k.ty.small)
                        .color(k.c.text_muted)
                        .wrap()
                        .w_full(),
                ),
        )
        .child(options_col)
        .child(skip_or_continue)
}

/// Step 6: Optional Bitwarden export import via the existing importer with result count.
pub(super) fn import_step(ob: &OnboardingState, k: &Kit, ext: &CipharxExt, compact: bool) -> El {
    let cta_h = control_height(k, compact);
    let ie = &ob.import_state;
    let selected_fmt = ie.selected_import_format;

    let bitwarden_formats: [ImportFormat; 4] = [
        ImportFormat::BitwardenJson,
        ImportFormat::BitwardenEncryptedJson,
        ImportFormat::BitwardenCsv,
        ImportFormat::BitwardenZip,
    ];

    let mut fmt_row = row()
        .key("onboarding/import-format-row")
        .w_full()
        .flex_wrap()
        .gap(6.0);
    for fmt in bitwarden_formats {
        let is_selected = selected_fmt == fmt;
        let slug = import_format_slug(fmt);
        let short_label = match fmt {
            ImportFormat::BitwardenJson => "Bitwarden JSON",
            ImportFormat::BitwardenEncryptedJson => "Encrypted JSON",
            ImportFormat::BitwardenCsv => "Bitwarden CSV",
            ImportFormat::BitwardenZip => "Bitwarden ZIP",
            _ => import_format_label(fmt),
        };
        fmt_row = fmt_row.child(
            Button::new(short_label)
                .variant(if is_selected {
                    ButtonVariant::Contrast
                } else {
                    ButtonVariant::Outline
                })
                .control_size(ControlSize::Small)
                .press_on_return(true)
                .on_press(move |s: &mut AppState| {
                    if let Some(o) = s.onboarding_mut() {
                        o.import_state.selected_import_format = fmt;
                        o.import_state.error_message = None;
                        o.error_message = None;
                    }
                })
                .build(k)
                .key(format!("onboarding/import-fmt/{slug}")),
        );
    }

    let mut import_card = field_card("onboarding/import-card")
        .gap(10.0)
        .child(fmt_row);

    if import_format_uses_password(selected_fmt) {
        let pw_input = TextInput::new(&ie.import_password_edit)
            .secure()
            .height(cta_h)
            .placeholder("Bitwarden export password")
            .label("Bitwarden export password")
            .width(None)
            .disabled(ie.busy)
            .on_edit_opt(|s: &mut AppState| {
                s.onboarding_mut()
                    .map(|o| &mut o.import_state.import_password_edit)
            })
            .build(k)
            .key("onboarding/import-password")
            .w_full();
        import_card = import_card.child(
            Field::new()
                .label("Export file password")
                .control(pw_input)
                .build(k)
                .key("onboarding/import-password-field"),
        );
    }

    if let Some(report) = &ie.last_import_report {
        let summary = format!(
            "Imported {} item{} ({} folder{}, {} skipped)",
            report.imported_items,
            if report.imported_items == 1 { "" } else { "s" },
            report.imported_folders,
            if report.imported_folders == 1 {
                ""
            } else {
                "s"
            },
            report.skipped.len(),
        );
        import_card = import_card.child(
            row()
                .key("onboarding/import-result")
                .role("status")
                .live_region(LiveRegion::Polite)
                .w_full()
                .px(12.0)
                .py(10.0)
                .gap(8.0)
                .items_center()
                .radius(8.0)
                .fill(k.c.success.bg)
                .border(1.0, k.c.success.border)
                .child(
                    icon(&icons::raw::CIRCLE_CHECK, 16.0)
                        .key("onboarding/import-result-icon")
                        .color(k.c.success.icon)
                        .a11y_hidden(),
                )
                .child(
                    text(summary)
                        .key("onboarding/import-result-text")
                        .font(k.ty.small_medium)
                        .color(k.c.success.fg)
                        .wrap()
                        .grow(1.0)
                        .min_w(0.0),
                ),
        );
    } else if let Some(preview) = &ie.preview {
        let preview_summary = format!(
            "{} item{} ready to import ({} folder{}, {} skipped)",
            preview.total_items,
            if preview.total_items == 1 { "" } else { "s" },
            preview.folder_count,
            if preview.folder_count == 1 { "" } else { "s" },
            preview.skipped.len(),
        );
        let commit_btn = scroll_safe_disabled(
            Button::new(if ie.busy {
                "Importing..."
            } else {
                "Import Into Vault"
            })
            .variant(ButtonVariant::Contrast)
            .control_size(ControlSize::Regular)
            .icon(&icons::raw::CHECK)
            .press_on_return(true)
            .on_press(|s: &mut AppState, tx: &mut Tx| {
                submit_onboarding_import_commit(s, tx);
            }),
            ie.busy,
            ButtonVariant::Contrast,
            k,
        )
        .build(k)
        .key("onboarding/import-commit-btn")
        .w_full();

        import_card = import_card
            .child(
                text(preview_summary)
                    .key("onboarding/import-preview-text")
                    .font(k.ty.small_medium)
                    .color(k.c.text_base)
                    .wrap()
                    .w_full(),
            )
            .child(commit_btn);
    } else {
        let pick_btn = scroll_safe_disabled(
            Button::new(if ie.busy {
                "Reading Export..."
            } else {
                "Choose Bitwarden Export File"
            })
            .variant(ButtonVariant::Outline)
            .control_size(ControlSize::Regular)
            .icon(&icons::raw::UPLOAD)
            .press_on_return(true)
            .on_press(move |s: &mut AppState, tx: &mut Tx| {
                trigger_onboarding_import_pick(s, selected_fmt, tx);
            }),
            ie.busy,
            ButtonVariant::Outline,
            k,
        )
        .build(k)
        .key("onboarding/import-pick-btn")
        .w_full();

        import_card = import_card.child(pick_btn);
    }

    let imported = ie.last_import_report.is_some();
    let finish_btn = Button::new(if imported {
        "Open Your Vault"
    } else {
        "Skip & Open Vault"
    })
    .variant(ButtonVariant::Contrast)
    .control_size(ControlSize::Large)
    .press_on_return(true)
    .on_press(|s: &mut AppState, tx: &mut Tx| {
        let _ = s.finish_onboarding(tx);
    })
    .build(k)
    .key(if imported {
        "onboarding/finish-btn"
    } else {
        "onboarding/import-skip-btn"
    })
    .w_full()
    .h(cta_h)
    .radius(k.radius.md)
    .default_button();

    col()
        .key("onboarding/step-import")
        .w_full()
        .gap(14.0)
        .child(
            col()
                .key("onboarding/import-header")
                .w_full()
                .gap(4.0)
                .child(
                    text("Import from Bitwarden")
                        .key("onboarding/import-title")
                        .role("heading")
                        .font(k.text(STEP_TITLE_STYLE))
                        .color(k.c.text_strong)
                        .wrap()
                        .w_full(),
                )
                .child(
                    text("Optional. Import an existing Bitwarden export now, or skip and import from Settings -> Import & Export later.")
                        .key("onboarding/import-subtitle")
                        .font(k.ty.small)
                        .color(k.c.text_muted)
                        .wrap()
                        .w_full(),
                ),
        )
        .child(import_card.build(k, ext))
        .child(finish_btn)
}

#[allow(clippy::too_many_arguments)]
fn unlock_option_row(
    key: &'static str,
    title: &str,
    description: &'static str,
    glyph: &'static rune::Icon,
    trailing: El,
    border: rune::Color,
    k: &Kit,
    ext: &CipharxExt,
) -> El {
    row()
        .key(key)
        .w_full()
        .px(14.0)
        .py(12.0)
        .gap(12.0)
        .items_center()
        .radius(10.0)
        .fill(k.c.bg_base)
        .border(1.0, border)
        .child(
            el().key(format!("{key}/icon-wrap"))
                .size(36.0, 36.0)
                .min_w(36.0)
                .min_h(36.0)
                .center()
                .radius(8.0)
                .fill(ext.primary_soft)
                .a11y_hidden()
                .child(
                    icon(glyph, 17.0)
                        .key(format!("{key}/icon"))
                        .color(k.c.icon_accent),
                ),
        )
        .child(
            col()
                .key(format!("{key}/copy"))
                .grow(1.0)
                .shrink()
                .min_w(0.0)
                .gap(2.0)
                .child(
                    text(title.to_owned())
                        .key(format!("{key}/title"))
                        .font(k.ty.ui_medium)
                        .color(k.c.text_strong)
                        .wrap()
                        .w_full(),
                )
                .child(
                    text(description)
                        .key(format!("{key}/desc"))
                        .font(k.ty.text_xsmall)
                        .color(k.c.text_muted)
                        .wrap()
                        .w_full(),
                ),
        )
        .child(trailing)
}

fn trigger_onboarding_import_pick(state: &mut AppState, format: ImportFormat, tx: &mut Tx) {
    let password = state.onboarding().and_then(|o| {
        let raw = o.import_state.import_password_edit.text.clone();
        (!raw.is_empty()).then(|| secret_string(raw))
    });
    let mut opts = FileDialogOptions::new().add_to_recent(false);
    opts.title = format!("Choose {} File to Import", import_format_label(format));
    tx.pick_file(opts, move |s: &mut AppState, result, _tx: &mut Tx| {
        let handle = match result {
            Ok(Some(h)) => h,
            Ok(None) => return,
            Err(err) => {
                if let Some(o) = s.onboarding_mut() {
                    o.error_message = Some(format!("File picker error: {err}"));
                }
                return;
            }
        };
        let file_name = handle.name().to_owned();
        if let Some(o) = s.onboarding_mut() {
            o.import_state.source_file_name = Some(file_name);
            o.import_state.error_message = None;
            o.error_message = None;
            o.import_state.busy = true;
        }
        if let Some(worker) = s.worker.clone() {
            spawn_onboarding_import_read(format, password, handle, worker);
        } else if let Some(o) = s.onboarding_mut() {
            o.import_state.busy = false;
        }
    });
}

fn spawn_onboarding_import_read(
    format: ImportFormat,
    password: Option<cipharx_crypto::secret::SecretString>,
    handle: FileHandle,
    worker: VaultWorkerHandle,
) {
    let inbox = worker.inbox().clone();
    let _ = std::thread::Builder::new()
        .name("cipharx-onboarding-import-read".to_owned())
        .spawn(move || {
            let reader = match handle.reader() {
                Ok(r) => r,
                Err(err) => {
                    inbox.push(WorkerEvent::FeatureViews(FeatureViewsEvent::Error {
                        message: format!("Unable to open import file: {err}"),
                    }));
                    return;
                }
            };
            let mut buf = Zeroizing::new(Vec::new());
            let limit = (MAX_IMPORT_FILE_BYTES as u64).saturating_add(1);
            if let Err(err) = reader.take(limit).read_to_end(&mut buf) {
                inbox.push(WorkerEvent::FeatureViews(FeatureViewsEvent::Error {
                    message: format!("Unable to read import file: {err}"),
                }));
                return;
            }
            if buf.len() > MAX_IMPORT_FILE_BYTES {
                inbox.push(WorkerEvent::FeatureViews(FeatureViewsEvent::Error {
                    message: "Import file exceeds the 64 MiB maximum size.".to_owned(),
                }));
                return;
            }
            let raw = std::mem::take(&mut *buf);
            let _ = worker.send(WorkerCommand::FeatureViews(
                FeatureViewsCommand::PreviewImport {
                    format,
                    bytes: secret_bytes(raw),
                    password,
                },
            ));
        });
}

fn submit_onboarding_import_commit(state: &mut AppState, tx: &mut Tx) {
    let has_worker = state.worker.is_some();
    let cmd = {
        let Some(ob) = state.onboarding_mut() else {
            return;
        };
        let ie = &mut ob.import_state;
        let bytes = if let Some(b) = ie.source_bytes.clone() {
            b
        } else if has_worker && ie.preview.is_some() {
            secret_bytes(Vec::new())
        } else {
            ob.error_message = Some("Choose a Bitwarden export file first.".to_owned());
            return;
        };
        let pw_text = ie.import_password_edit.text.clone();
        let password = (!pw_text.is_empty()).then(|| secret_string(pw_text));
        let folders_as_tags = ie.folders_as_tags;
        ie.busy = true;
        ie.error_message = None;
        ob.error_message = None;
        FeatureViewsCommand::CommitPendingImport {
            format: ie.selected_import_format,
            bytes,
            password,
            folders_as_tags,
        }
    };
    if let Some(worker) = &state.worker {
        let _ = worker.send(WorkerCommand::FeatureViews(cmd));
        tx.announce("Importing items into vault", LiveRegion::Polite);
    }
}
