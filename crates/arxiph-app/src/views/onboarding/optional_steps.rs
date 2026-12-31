// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Onboarding Step 5 (Optional platform biometrics / security key) and Step 6 (Optional generic
//! import from another password manager or browser, driven by the `arxiph-import` source
//! registry with automatic format detection and Generic CSV column-mapping preview).

use std::io::Read as _;

use arxiph_crypto::secret::{secret_bytes, secret_string};
use arxiph_import::{
    CsvColumnKind, CsvColumnMappingPreview, ImportFormat, all_importer_sources,
    find_importer_source,
};
use arxiph_theme::{ArxiphExt, Kit, icons};
use rune::{El, FileDialogOptions, FileHandle, LiveRegion, Tx, col, el, icon, row, text};
use rune_kit_core::{Button, ButtonVariant, Callout, ControlSize, Field, TextInput};
use zeroize::Zeroizing;

use crate::feature_views_state::{
    FeatureViewsCommand, FeatureViewsEvent, MAX_IMPORT_FILE_BYTES, import_format_label,
    import_format_uses_password,
};
use crate::onboarding_state::OnboardingState;
use crate::state::AppState;
use crate::views::components::{self, PillTone, field_card, scroll_safe_disabled};
use crate::worker::{VaultWorkerHandle, WorkerCommand, WorkerEvent};

use super::{STEP_TITLE_STYLE, control_height};

/// Step 5: Optional biometrics / passkey unlock (platform-gated; default OFF unless user opts in).
pub(super) fn biometrics_step(ob: &OnboardingState, k: &Kit, ext: &ArxiphExt, compact: bool) -> El {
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
                    "Touch key..."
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

        #[cfg(target_os = "ios")]
        let (passkey_title, passkey_desc) = (
            "Passkey or security key (PRF)",
            "Enroll an iCloud Passkey or NFC/USB FIDO2 security key with PRF support for unlock.",
        );
        #[cfg(not(target_os = "ios"))]
        let (passkey_title, passkey_desc) = (
            "Hardware security key (FIDO2)",
            "Enroll a CTAP2 security key with PRF support for hardware-backed unlock.",
        );
        options_col = options_col.child(unlock_option_row(
            "onboarding/passkey-row",
            passkey_title,
            passkey_desc,
            &icons::raw::KEY_ROUND,
            trailing,
            border,
            k,
            ext,
        ));
        if ob.passkey_enrolling {
            options_col = options_col.child(
                Callout::info()
                    .title("Touch your security key now")
                    .description("Connect and touch your USB or NFC FIDO2 security key to finish enrollment.")
                    .icon(&icons::raw::KEY_ROUND)
                    .build(k)
                    .key("onboarding/passkey-touch-prompt")
                    .w_full(),
            );
        }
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

/// Step 6: Optional generic import from another password manager or browser.
///
/// Driven entirely by [`arxiph_import::all_importer_sources()`] with automatic format detection
/// on file selection and an interactive Generic CSV column-mapping preview.
pub(super) fn import_step(ob: &OnboardingState, k: &Kit, ext: &ArxiphExt, compact: bool) -> El {
    let cta_h = control_height(k, compact);
    let ie = &ob.import_state;
    let auto_detect = ie.auto_detect_format;
    let selected_fmt = ie.selected_import_format;

    let mut fmt_row = row()
        .key("onboarding/import-format-row")
        .w_full()
        .flex_wrap()
        .gap(6.0)
        .child(
            Button::new("Auto-detect")
                .variant(if auto_detect {
                    ButtonVariant::Contrast
                } else {
                    ButtonVariant::Outline
                })
                .control_size(ControlSize::Small)
                .press_on_return(true)
                .on_press(|s: &mut AppState| {
                    if let Some(o) = s.onboarding_mut() {
                        o.import_state.auto_detect_format = true;
                        o.import_state.error_message = None;
                        o.error_message = None;
                    }
                })
                .build(k)
                .key("onboarding/import-fmt/auto"),
        );

    for source in all_importer_sources() {
        let fmt = source.format;
        let is_selected = !auto_detect && selected_fmt == fmt;
        fmt_row = fmt_row.child(
            Button::new(source.short_name)
                .variant(if is_selected {
                    ButtonVariant::Contrast
                } else {
                    ButtonVariant::Outline
                })
                .control_size(ControlSize::Small)
                .press_on_return(true)
                .on_press(move |s: &mut AppState| {
                    if let Some(o) = s.onboarding_mut() {
                        o.import_state.auto_detect_format = false;
                        o.import_state.selected_import_format = fmt;
                        o.import_state.error_message = None;
                        o.error_message = None;
                    }
                })
                .build(k)
                .key(format!("onboarding/import-fmt/{}", source.id)),
        );
    }

    let source_hint = if auto_detect {
        "Format is detected automatically from your file (CSV, JSON, ZIP, .1pux, .kdbx, .cxf)."
            .to_owned()
    } else if let Some(desc) = find_importer_source(selected_fmt) {
        desc.note.to_owned()
    } else {
        "Choose an export file to preview before importing.".to_owned()
    };

    let has_loaded_file = ie.preview.is_some() || ie.last_import_report.is_some();
    let mut import_card = field_card("onboarding/import-card").gap(10.0);
    if !has_loaded_file {
        import_card = import_card
            .child(
                text("SOURCE FORMAT")
                    .key("onboarding/import-source-label")
                    .font(ext.section_label)
                    .color(k.c.text_faint)
                    .nowrap(),
            )
            .child(fmt_row)
            .child(
                text(source_hint)
                    .key("onboarding/import-source-hint")
                    .font(k.ty.text_xsmall)
                    .color(k.c.text_muted)
                    .wrap()
                    .w_full(),
            );
    }

    let active_format = ie.detected_import_format.unwrap_or(selected_fmt);
    let show_password_field = (!auto_detect && import_format_uses_password(selected_fmt))
        || ie
            .detected_import_format
            .is_some_and(import_format_uses_password)
        || ob
            .error_message
            .as_deref()
            .is_some_and(|e| e.to_ascii_lowercase().contains("password"));

    if show_password_field {
        let pw_input = TextInput::new(&ie.import_password_edit)
            .secure()
            .height(cta_h)
            .placeholder("Export decryption password (if encrypted)")
            .label("Export file password")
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

    if let Some(csv_preview) = &ie.csv_mapping_preview
        && ie.last_import_report.is_none()
    {
        import_card = import_card.child(csv_mapping_preview_panel(
            csv_preview,
            &ie.csv_column_mapping,
            ie.busy,
            compact,
            k,
            ext,
        ));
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
        let detected_label = import_format_label(preview.format);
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
        .grow(1.0)
        .min_w(0.0);

        let reset_btn = scroll_safe_disabled(
            Button::new("Other File")
                .variant(ButtonVariant::GhostMuted)
                .control_size(ControlSize::Regular)
                .press_on_return(true)
                .on_press(|s: &mut AppState| {
                    if let Some(o) = s.onboarding_mut() {
                        o.import_state.reset_import_wizard();
                        o.error_message = None;
                        o.status_message = None;
                    }
                }),
            ie.busy,
            ButtonVariant::GhostMuted,
            k,
        )
        .build(k)
        .key("onboarding/import-reset-btn");

        let action_bar = if compact {
            col()
                .key("onboarding/import-preview-actions")
                .w_full()
                .gap(6.0)
                .child(commit_btn.w_full())
                .child(reset_btn.w_full())
        } else {
            row()
                .key("onboarding/import-preview-actions")
                .w_full()
                .gap(8.0)
                .items_center()
                .child(commit_btn)
                .child(reset_btn)
        };

        import_card = import_card
            .child(
                row()
                    .key("onboarding/import-preview-header")
                    .w_full()
                    .gap(8.0)
                    .flex_wrap()
                    .items_center()
                    .child(components::status_pill(
                        "onboarding/import-detected-pill",
                        detected_label,
                        Some(&icons::raw::FILE_TEXT),
                        PillTone::Accent,
                        k,
                        ext,
                    ))
                    .child(
                        text(preview_summary)
                            .key("onboarding/import-preview-text")
                            .font(k.ty.small_medium)
                            .color(k.c.text_base)
                            .wrap()
                            .grow(1.0)
                            .min_w(0.0),
                    ),
            )
            .child(action_bar);
    } else {
        let explicit_format = (!auto_detect).then_some(active_format);
        let pick_btn = scroll_safe_disabled(
            Button::new(if ie.busy {
                "Reading Export..."
            } else {
                "Choose Export File"
            })
            .variant(ButtonVariant::Outline)
            .control_size(ControlSize::Regular)
            .icon(&icons::raw::DOWNLOAD)
            .press_on_return(true)
            .on_press(move |s: &mut AppState, tx: &mut Tx| {
                trigger_onboarding_import_pick(s, explicit_format, tx);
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
    .variant(if imported {
        ButtonVariant::Contrast
    } else {
        ButtonVariant::Outline
    })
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
                    text("Import from another password manager")
                        .key("onboarding/import-title")
                        .role("heading")
                        .font(k.text(STEP_TITLE_STYLE))
                        .color(k.c.text_strong)
                        .wrap()
                        .w_full(),
                )
                .child(
                    text("Optional. Pick an export file from your current password manager or browser — we detect the format automatically — or skip and import later.")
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

/// Interactive Generic CSV column-mapping preview panel with secret columns masked.
fn csv_mapping_preview_panel(
    preview: &CsvColumnMappingPreview,
    current_mapping: &[CsvColumnKind],
    busy: bool,
    compact: bool,
    k: &Kit,
    ext: &ArxiphExt,
) -> El {
    let border = if k.is_increased_contrast() {
        k.c.border_strong
    } else {
        k.c.border_muted
    };

    let header_summary = format!(
        "CSV column mapping ({}-delimited · {} row{})",
        preview.delimiter_label(),
        preview.total_rows,
        if preview.total_rows == 1 { "" } else { "s" },
    );

    let mut rows_col = col().key("onboarding/csv-mapping-rows").w_full().gap(6.0);

    for (idx, header) in preview.headers.iter().enumerate() {
        let kind = current_mapping
            .get(idx)
            .copied()
            .or_else(|| preview.column_kinds.get(idx).copied())
            .unwrap_or(CsvColumnKind::CustomField);
        let sample = preview
            .sample_rows
            .first()
            .and_then(|r| r.get(idx))
            .map(String::as_str)
            .filter(|s| !s.is_empty())
            .unwrap_or("—");

        let header_display = if header.is_empty() {
            format!("Column {}", idx + 1)
        } else {
            header.clone()
        };

        let map_btn = scroll_safe_disabled(
            Button::new(kind.label())
                .variant(if kind == CsvColumnKind::Ignore {
                    ButtonVariant::GhostMuted
                } else {
                    ButtonVariant::Outline
                })
                .control_size(ControlSize::Small)
                .press_on_return(true)
                .on_press(move |s: &mut AppState, tx: &mut Tx| {
                    cycle_csv_column_mapping(s, idx, tx);
                }),
            busy,
            if kind == CsvColumnKind::Ignore {
                ButtonVariant::GhostMuted
            } else {
                ButtonVariant::Outline
            },
            k,
        )
        .build(k)
        .key(format!("onboarding/csv-col-map/{idx}"))
        .min_w(if compact { 88.0 } else { 104.0 });

        rows_col = rows_col.child(
            row()
                .key(format!("onboarding/csv-col/{idx}"))
                .w_full()
                .px(10.0)
                .py(6.0)
                .gap(8.0)
                .items_center()
                .justify_between()
                .radius(6.0)
                .fill(k.c.bg_base)
                .border(1.0, border)
                .child(
                    col()
                        .key(format!("onboarding/csv-col-info/{idx}"))
                        .grow(1.0)
                        .shrink()
                        .min_w(0.0)
                        .gap(1.0)
                        .child(
                            text(header_display)
                                .key(format!("onboarding/csv-col-header/{idx}"))
                                .font(k.ty.small_medium)
                                .color(k.c.text_strong)
                                .truncate()
                                .w_full(),
                        )
                        .child(
                            text(format!("Sample: {sample}"))
                                .key(format!("onboarding/csv-col-sample/{idx}"))
                                .font(if kind.is_secret() {
                                    ext.secret_mono
                                } else {
                                    k.ty.text_xsmall
                                })
                                .color(k.c.text_faint)
                                .truncate()
                                .w_full(),
                        ),
                )
                .child(map_btn),
        );
    }

    col()
        .key("onboarding/csv-mapping-preview")
        .w_full()
        .px(12.0)
        .py(10.0)
        .gap(8.0)
        .radius(8.0)
        .fill(ext.surface_well)
        .border(1.0, border)
        .child(
            row()
                .key("onboarding/csv-mapping-header")
                .w_full()
                .gap(8.0)
                .flex_wrap()
                .justify_between()
                .items_center()
                .child(
                    text(header_summary)
                        .key("onboarding/csv-mapping-title")
                        .font(k.ty.small_medium)
                        .color(k.c.text_strong)
                        .wrap(),
                )
                .child(
                    text("Click a field to remap")
                        .key("onboarding/csv-mapping-hint")
                        .font(k.ty.text_xsmall)
                        .color(k.c.text_faint)
                        .nowrap(),
                ),
        )
        .child(rows_col)
}

fn cycle_csv_column_mapping(state: &mut AppState, col_idx: usize, tx: &mut Tx) {
    let cmd = {
        let Some(ob) = state.onboarding_mut() else {
            return;
        };
        let ie = &mut ob.import_state;
        if ie.csv_column_mapping.is_empty()
            && let Some(prev) = &ie.csv_mapping_preview
        {
            ie.csv_column_mapping = prev.column_kinds.clone();
        }
        let Some(slot) = ie.csv_column_mapping.get_mut(col_idx) else {
            return;
        };
        let next = slot.next();
        *slot = next;
        if let Some(prev) = &mut ie.csv_mapping_preview
            && let Some(p_slot) = prev.column_kinds.get_mut(col_idx)
        {
            *p_slot = next;
        }
        let mapping = ie.csv_column_mapping.clone();
        let file_name = ie.source_file_name.clone();
        let bytes = ie
            .source_bytes
            .clone()
            .unwrap_or_else(|| secret_bytes(Vec::new()));
        let pw_text = ie.import_password_edit.text.clone();
        let password = (!pw_text.is_empty()).then(|| secret_string(pw_text));
        ie.error_message = None;
        ob.error_message = None;
        FeatureViewsCommand::PreviewAutoImport {
            explicit_format: Some(ImportFormat::GenericCsv),
            file_name,
            bytes,
            password,
            csv_mapping: Some(mapping),
        }
    };
    if let Some(worker) = &state.worker {
        let _ = worker.send(WorkerCommand::FeatureViews(cmd));
        tx.announce("Updated CSV column mapping", LiveRegion::Polite);
    }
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
    ext: &ArxiphExt,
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

fn trigger_onboarding_import_pick(
    state: &mut AppState,
    explicit_format: Option<ImportFormat>,
    tx: &mut Tx,
) {
    let password = state.onboarding().and_then(|o| {
        let raw = o.import_state.import_password_edit.text.clone();
        (!raw.is_empty()).then(|| secret_string(raw))
    });
    let mut opts = FileDialogOptions::new().add_to_recent(false);
    opts.title = match explicit_format {
        Some(fmt) => format!("Choose {} Export File", import_format_label(fmt)),
        None => "Choose Password Manager Export File".to_owned(),
    };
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
            o.import_state.source_file_name = Some(file_name.clone());
            o.import_state.error_message = None;
            o.error_message = None;
            o.import_state.busy = true;
        }
        if let Some(worker) = s.worker.clone() {
            spawn_onboarding_import_read(
                explicit_format,
                Some(file_name),
                password,
                handle,
                worker,
            );
        } else if let Some(o) = s.onboarding_mut() {
            o.import_state.busy = false;
        }
    });
}

fn spawn_onboarding_import_read(
    explicit_format: Option<ImportFormat>,
    file_name: Option<String>,
    password: Option<arxiph_crypto::secret::SecretString>,
    handle: FileHandle,
    worker: VaultWorkerHandle,
) {
    let inbox = worker.inbox().clone();
    let _ = std::thread::Builder::new()
        .name("arxiph-onboarding-import-read".to_owned())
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
                FeatureViewsCommand::PreviewAutoImport {
                    explicit_format,
                    file_name,
                    bytes: secret_bytes(raw),
                    password,
                    csv_mapping: None,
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
            ob.error_message = Some("Choose an export file first.".to_owned());
            return;
        };
        let pw_text = ie.import_password_edit.text.clone();
        let password = (!pw_text.is_empty()).then(|| secret_string(pw_text));
        let folders_as_tags = ie.folders_as_tags;
        let format = ie
            .detected_import_format
            .unwrap_or(ie.selected_import_format);
        let csv_mapping = (format == ImportFormat::GenericCsv && !ie.csv_column_mapping.is_empty())
            .then(|| ie.csv_column_mapping.clone());
        ie.busy = true;
        ie.error_message = None;
        ob.error_message = None;
        FeatureViewsCommand::CommitMappedImport {
            format,
            bytes,
            password,
            folders_as_tags,
            csv_mapping,
        }
    };
    if let Some(worker) = &state.worker {
        let _ = worker.send(WorkerCommand::FeatureViews(cmd));
        tx.announce("Importing items into vault", LiveRegion::Polite);
    }
}
