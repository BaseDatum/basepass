// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Import & Export wizard views (`"import-export/root"`, `"import-export/titlebar-drag"`,
//! `"import-export/bitwarden-section"`, `"import-export/other-formats"`,
//! `"import-export/preview-card"`, `"import-export/inspector-root"`,
//! `"import-export/backup-v1-callout"`).
//!
//! Features Bitwarden as first-class across all formats (JSON, Encrypted JSON PBKDF2/Argon2id,
//! CSV, ZIP with attachments, and explicit account-restricted re-export guidance), alongside
//! KeePass KDBX, 1Password 1PUX, Proton Pass, Dashlane, Browser CSVs, Generic CSV, and FIDO CXF.
//! Enforces strict Preview-Before-Write and surfaces the mandatory `.privatebase-backup` v1
//! attachment-exclusion callout. Supports both standalone desktop rendering (`main_view`) and
//! Settings-embedded rendering (`embedded_view`) without duplicate titlebar drag strips.

use std::io::Read as _;

use cipharx_core::ItemType;
use cipharx_crypto::secret::{ExposeSecret, secret_bytes, secret_string};
use cipharx_import::backup::PRIVATEBASE_BACKUP_V1_ATTACHMENTS_WARNING;
use cipharx_import::{
    BITWARDEN_ACCOUNT_RESTRICTED_MESSAGE, BrowserFlavor, ExportFormat, ImportFormat, ImportPreview,
    ImportReport,
};
use cipharx_theme::{CipharxExt, Kit, icons, metrics};
use rune::{Color, El, FileDialogOptions, FileHandle, LiveRegion, ScrollSpec, Tx, col, row, text};
use rune_kit_core::{
    Button, ButtonVariant, Callout, ControlSize, Divider, Field, Switch, TextInput,
};
use zeroize::Zeroizing;

use crate::feature_views_state::{
    FeatureViewsCommand, FeatureViewsEvent, ImportWizardStep, MAX_IMPORT_FILE_BYTES,
    dispatch_feature_views_command, export_default_filename, export_format_label,
    export_format_slug, import_format_label, import_format_slug, import_format_uses_password,
    submit_import_commit, submit_import_preview,
};
use crate::state::{AppState, ZeroizingVaultState, item_type_short_label};
use crate::views::components::field_card::field_card;
use crate::views::components::status_pill::{PillTone, status_pill};
use crate::views::responsive::{compact_button, compact_inspector_button, compact_switch_row};
use crate::views_state::format_byte_size;
use crate::worker::{WorkerCommand, WorkerEvent};

/// Render the Import & Export wizard main pane (Seam W4-S5 frozen signature).
#[must_use]
pub fn main_view(
    unlocked: &ZeroizingVaultState,
    k: &Kit,
    ext: &CipharxExt,
    layer: &mut Vec<El>,
) -> El {
    let _ = layer;
    desktop_view_inner(unlocked, k, ext, true)
}

/// Render the desktop Import & Export wizard embedded inside `Settings -> Import & Export`
/// without a duplicate `38 pt` titlebar drag strip (Wave 8 §5.6).
#[must_use]
pub fn embedded_view(
    unlocked: &ZeroizingVaultState,
    k: &Kit,
    ext: &CipharxExt,
    layer: &mut Vec<El>,
) -> El {
    let _ = layer;
    desktop_view_inner(unlocked, k, ext, false)
}

fn desktop_view_inner(
    unlocked: &ZeroizingVaultState,
    k: &Kit,
    ext: &CipharxExt,
    _include_titlebar: bool,
) -> El {
    let ie = &unlocked.feature_views.import_export;

    let header = row()
        .key("import-export/header")
        .w_full()
        .px(20.0)
        .pt(14.0)
        .pb(14.0)
        .gap(12.0)
        .items_center()
        .justify_between()
        .child(
            col()
                .key("import-export/header-copy")
                .grow(1.0)
                .min_w(0.0)
                .gap(2.0)
                .child(
                    text("Import & Export")
                        .key("import-export/title")
                        .font(ext.display_h2)
                        .color(k.c.text_strong),
                )
                .child(
                    text("In-memory preview-before-write vault migration (Bitwarden first-class).")
                        .key("import-export/subtitle")
                        .font(k.ty.text_xsmall)
                        .color(k.c.text_muted)
                        .truncate()
                        .w_full(),
                ),
        )
        .child(
            Button::new("Start Over")
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .icon(&icons::raw::REFRESH_CW)
                .press_on_return(true)
                .on_press(|s: &mut AppState| {
                    if let Some(u) = s.unlocked_mut() {
                        u.feature_views.import_export.reset_import_wizard();
                    }
                })
                .build(k)
                .key("import-export/reset-btn"),
        );

    let mut body = col()
        .key("import-export/body")
        .w_full()
        .padding(20.0)
        .gap(14.0)
        .child(wizard_step_strip(ie.step, k, ext));

    if let Some(err) = &ie.error_message {
        let is_account_restricted = err.contains("account-restricted");
        body = body.child(
            Callout::danger()
                .title(if is_account_restricted {
                    "Bitwarden Account-Restricted Export Detected"
                } else {
                    "Import / Export Error"
                })
                .description(err.clone())
                .icon(&icons::raw::OCTAGON_ALERT)
                .role("alert")
                .build(k)
                .key("import-export/error-callout"),
        );
    }

    body = match ie.step {
        ImportWizardStep::ChooseFormat => body
            .child(bitwarden_featured_section(
                ie.selected_import_format,
                k,
                ext,
            ))
            .child(other_formats_section(ie.selected_import_format, k, ext)),
        ImportWizardStep::Configure => body.child(configure_step_card(unlocked, k, ext)),
        ImportWizardStep::Preview => {
            if let Some(preview) = &ie.preview {
                body.child(preview_step_card(unlocked, preview, k, ext))
            } else {
                body.child(configure_step_card(unlocked, k, ext))
            }
        }
        ImportWizardStep::Complete => {
            if let Some(report) = &ie.last_import_report {
                body.child(complete_step_card(report, k, ext))
            } else {
                body.child(bitwarden_featured_section(
                    ie.selected_import_format,
                    k,
                    ext,
                ))
            }
        }
    };

    let root = col()
        .key("import-export/root")
        .w_full()
        .h_full()
        .min_h(0.0)
        .fill(k.c.layer_01);

    root.child(header)
        .child(Divider::horizontal().build(k).key("import-export/divider"))
        .child(
            col()
                .key("import-export/scroll")
                .w_full()
                .grow(1.0)
                .min_h(0.0)
                .scroll(ScrollSpec::default())
                .child(body),
        )
}

/// Render the Compact (`< 640 pt`) phone Import & Export wizard main pane (Seam W6-S6).
///
/// Surfaces the `"Export Vault"` inspector button (`key: "responsive/open-inspector-btn"`) so
/// `SEC-10` Export Vault (`KDBX4`, `CXF`, `.privatebase-backup`) is directly reachable on phones
/// by pushing `MobilePane::Detail`, and adapts all wizard steps for `320 pt` / `2.0x` text scale.
#[must_use]
pub fn compact_main_view(
    unlocked: &ZeroizingVaultState,
    k: &Kit,
    ext: &CipharxExt,
    layer: &mut Vec<El>,
) -> El {
    let _ = layer;
    let ie = &unlocked.feature_views.import_export;

    let header = col()
        .key("import-export/header")
        .w_full()
        .px(14.0)
        .py(12.0)
        .gap(8.0)
        .child(
            text("Import & Export")
                .key("import-export/title")
                .font(ext.display_h2)
                .color(k.c.text_strong)
                .wrap()
                .w_full(),
        )
        .child(
            text("In-memory preview-before-write vault migration (Bitwarden first-class).")
                .key("import-export/subtitle")
                .font(k.ty.text_xsmall)
                .color(k.c.text_muted)
                .wrap()
                .w_full(),
        )
        .child(
            row()
                .key("import-export/header-actions")
                .w_full()
                .gap(8.0)
                .flex_wrap()
                .items_center()
                .child(compact_inspector_button(
                    "Export Vault",
                    "Export Vault",
                    &icons::raw::DOWNLOAD,
                    ButtonVariant::Contrast,
                    k,
                ))
                .child(
                    compact_button(
                        "Start Over",
                        ButtonVariant::Outline,
                        Some(&icons::raw::REFRESH_CW),
                        false,
                        k,
                        |s: &mut AppState, tx: &mut Tx| {
                            if let Some(u) = s.unlocked_mut() {
                                u.feature_views.import_export.reset_import_wizard();
                            }
                            tx.announce("Reset import wizard", LiveRegion::Polite);
                        },
                    )
                    .key("import-export/reset-btn"),
                ),
        );

    let mut body = col()
        .key("import-export/body")
        .w_full()
        .padding(14.0)
        .gap(12.0)
        .child(wizard_step_strip(ie.step, k, ext));

    if let Some(err) = &ie.error_message {
        let is_account_restricted = err.contains("account-restricted");
        body = body.child(
            Callout::danger()
                .title(if is_account_restricted {
                    "Bitwarden Account-Restricted Export Detected"
                } else {
                    "Import / Export Error"
                })
                .description(err.clone())
                .icon(&icons::raw::OCTAGON_ALERT)
                .role("alert")
                .build(k)
                .key("import-export/error-callout"),
        );
    }

    body = match ie.step {
        ImportWizardStep::ChooseFormat => body
            .child(compact_bitwarden_featured_section(
                ie.selected_import_format,
                k,
                ext,
            ))
            .child(compact_other_formats_section(
                ie.selected_import_format,
                k,
                ext,
            )),
        ImportWizardStep::Configure => body.child(compact_configure_step_card(unlocked, k, ext)),
        ImportWizardStep::Preview => {
            if let Some(preview) = &ie.preview {
                body.child(compact_preview_step_card(unlocked, preview, k, ext))
            } else {
                body.child(compact_configure_step_card(unlocked, k, ext))
            }
        }
        ImportWizardStep::Complete => {
            if let Some(report) = &ie.last_import_report {
                body.child(compact_complete_step_card(report, k, ext))
            } else {
                body.child(compact_bitwarden_featured_section(
                    ie.selected_import_format,
                    k,
                    ext,
                ))
            }
        }
    };

    col()
        .key("import-export/root")
        .w_full()
        .h_full()
        .min_h(0.0)
        .fill(k.c.layer_01)
        .child(header)
        .child(Divider::horizontal().build(k).key("import-export/divider"))
        .child(
            col()
                .key("import-export/scroll")
                .w_full()
                .grow(1.0)
                .min_h(0.0)
                .scroll(ScrollSpec::default())
                .child(body),
        )
}

fn compact_bitwarden_featured_section(selected: ImportFormat, k: &Kit, ext: &CipharxExt) -> El {
    let bw_formats = [
        (
            ImportFormat::BitwardenJson,
            "Personal or organization unencrypted JSON",
        ),
        (
            ImportFormat::BitwardenEncryptedJson,
            "Password-protected JSON (PBKDF2 / Argon2id)",
        ),
        (ImportFormat::BitwardenCsv, "Personal or organization CSV"),
        (
            ImportFormat::BitwardenZip,
            "ZIP archive with data.json & attachments/",
        ),
    ];

    let mut grid_col = col()
        .key("import-export/bitwarden-formats")
        .w_full()
        .gap(8.0);
    for (fmt, desc) in bw_formats {
        grid_col = grid_col.child(compact_format_option_row(
            fmt,
            desc,
            selected == fmt,
            k,
            ext,
        ));
    }

    field_card("import-export/bitwarden-section")
        .gap(10.0)
        .child(
            row()
                .key("head")
                .w_full()
                .gap(6.0)
                .flex_wrap()
                .items_center()
                .justify_between()
                .child(
                    row()
                        .key("title-group")
                        .gap(6.0)
                        .items_center()
                        .grow(1.0)
                        .min_w(0.0)
                        .child(icons::upload(16.0, k.c.icon_accent).key("icon"))
                        .child(
                            text("Bitwarden Import (First-Class)")
                                .key("title")
                                .font(ext.item_title)
                                .color(k.c.text_strong)
                                .truncate()
                                .grow(1.0)
                                .min_w(0.0),
                        ),
                )
                .child(status_pill(
                    "featured-badge",
                    "Recommended",
                    Some(&icons::raw::SHIELD_CHECK),
                    PillTone::Accent,
                    k,
                    ext,
                )),
        )
        .child(
            text("Full fidelity for logins, TOTP seeds, passkeys, cards, identities, SSH keys, custom fields, folders, organization collections, and attachments — decrypted strictly in RAM.")
                .key("desc")
                .font(k.ty.text_xsmall)
                .color(k.c.text_muted)
                .wrap()
                .w_full(),
        )
        .child(grid_col)
        .child(
            Callout::info()
                .title("Account-Restricted Bitwarden Exports")
                .description(BITWARDEN_ACCOUNT_RESTRICTED_MESSAGE)
                .icon(&icons::raw::INFO)
                .build(k)
                .key("import-export/bitwarden-restricted-note"),
        )
        .build(k, ext)
}

fn compact_other_formats_section(selected: ImportFormat, k: &Kit, ext: &CipharxExt) -> El {
    let other_formats = [
        (
            ImportFormat::KeePassKdbx,
            "KeePass .kdbx v3/v4 databases with groups, TOTP, and attachments",
        ),
        (
            ImportFormat::OnePassword1Pux,
            "1Password .1pux archives preserving vaults, SSH keys, and files",
        ),
        (
            ImportFormat::ProtonPassZip,
            "Proton Pass unencrypted ZIP / data.json exports with passkeys",
        ),
        (
            ImportFormat::DashlaneJson,
            "Dashlane JSON export (logins, cards, notes, identities)",
        ),
        (ImportFormat::DashlaneCsv, "Dashlane CSV export"),
        (
            ImportFormat::BrowserCsv(BrowserFlavor::AutoDetect),
            "Chrome, Safari, Firefox, or Edge password CSV",
        ),
        (
            ImportFormat::GenericCsv,
            "Generic CSV with automatic delimiter and header mapping",
        ),
        (
            ImportFormat::FidoCxf,
            "FIDO Credential Exchange Format (CXF) JSON with passkeys",
        ),
    ];

    let mut list = col()
        .key("import-export/other-formats")
        .w_full()
        .gap(8.0)
        .child(
            text("OTHER PASSWORD MANAGERS & BROWSERS")
                .key("heading")
                .font(ext.section_label)
                .color(k.c.text_faint)
                .wrap()
                .w_full(),
        );

    for (fmt, desc) in other_formats {
        list = list.child(compact_format_option_row(
            fmt,
            desc,
            selected == fmt,
            k,
            ext,
        ));
    }

    list
}

fn compact_format_option_row(
    fmt: ImportFormat,
    desc: &str,
    selected: bool,
    k: &Kit,
    ext: &CipharxExt,
) -> El {
    let label = import_format_label(fmt);
    row()
        .key(format!("import-export/format/{}", import_format_slug(fmt)))
        .role("button")
        .label(label)
        .a11y_selected(selected)
        .focusable(true)
        .press_on_return()
        .w_full()
        .min_h(metrics::TOUCH_TARGET_MIN)
        .px(12.0)
        .py(10.0)
        .gap(8.0)
        .items_center()
        .justify_between()
        .radius(10.0)
        .fill(if selected {
            ext.primary_soft
        } else {
            k.c.bg_base
        })
        .hover_fill(if selected {
            ext.primary_soft
        } else {
            k.c.hover
        })
        .press_fill(k.c.pressed)
        .border(1.0, row_border(selected, k))
        .on_press(move |s: &mut AppState, tx: &mut Tx| {
            if let Some(u) = s.unlocked_mut() {
                u.feature_views.import_export.selected_import_format = fmt;
                u.feature_views.import_export.step = ImportWizardStep::Configure;
                u.feature_views.import_export.error_message = None;
            }
            tx.announce(format!("Selected {label}"), LiveRegion::Polite);
        })
        .child(
            col()
                .key("copy")
                .grow(1.0)
                .min_w(0.0)
                .gap(2.0)
                .child(
                    text(label)
                        .key("label")
                        .font(ext.item_title)
                        .color(k.c.text_strong)
                        .truncate()
                        .w_full(),
                )
                .child(
                    text(desc)
                        .key("desc")
                        .font(ext.item_subtitle)
                        .color(k.c.text_muted)
                        .wrap()
                        .w_full(),
                ),
        )
        .child(icons::chevron_right(14.0, k.c.icon_faint).key("chevron"))
}

fn compact_configure_step_card(unlocked: &ZeroizingVaultState, k: &Kit, ext: &CipharxExt) -> El {
    let ie = &unlocked.feature_views.import_export;
    let fmt = ie.selected_import_format;
    let file_summary = match (&ie.source_file_name, &ie.source_bytes) {
        (Some(name), Some(bytes)) => format!(
            "{name} ({})",
            format_byte_size(bytes.expose_secret().len() as u64)
        ),
        (Some(name), None) => name.clone(),
        _ => "No file selected yet".to_owned(),
    };

    let mut card = field_card("import-export/configure-card")
        .gap(12.0)
        .child(
            col()
                .key("head")
                .w_full()
                .gap(8.0)
                .child(
                    text(format!("Configure {}", import_format_label(fmt)))
                        .key("title")
                        .font(ext.item_title)
                        .color(k.c.text_strong)
                        .wrap()
                        .w_full(),
                )
                .child(
                    compact_button(
                        "Change Format",
                        ButtonVariant::GhostMuted,
                        None,
                        false,
                        k,
                        |s: &mut AppState, tx: &mut Tx| {
                            if let Some(u) = s.unlocked_mut() {
                                u.feature_views.import_export.step = ImportWizardStep::ChooseFormat;
                            }
                            tx.announce("Returned to format selection", LiveRegion::Polite);
                        },
                    )
                    .key("import-export/change-format-btn")
                    .w_full(),
                ),
        )
        .child(
            col()
                .key("file-row")
                .w_full()
                .padding(10.0)
                .gap(8.0)
                .radius(8.0)
                .fill(ext.surface_well)
                .border(1.0, card_border(k))
                .child(
                    row()
                        .key("file-info")
                        .w_full()
                        .gap(6.0)
                        .items_center()
                        .child(icons::file_text(15.0, k.c.icon_accent).key("icon"))
                        .child(
                            text(file_summary)
                                .key("name")
                                .font(k.ty.ui_compact)
                                .color(k.c.text_base)
                                .truncate()
                                .grow(1.0)
                                .min_w(0.0),
                        ),
                )
                .child(
                    compact_button(
                        "Choose File",
                        ButtonVariant::Outline,
                        Some(&icons::raw::UPLOAD),
                        ie.busy,
                        k,
                        move |s: &mut AppState, tx: &mut Tx| {
                            trigger_pick_import_file(s, fmt, tx);
                        },
                    )
                    .key("import-export/pick-file-btn")
                    .w_full(),
                ),
        );

    if import_format_uses_password(fmt) {
        card = card.child(
            Field::new()
                .label("Export Decryption Password")
                .control(
                    TextInput::new(&ie.import_password_edit)
                        .secure()
                        .label("Import Password")
                        .placeholder("Enter password to decrypt in RAM...")
                        .width(None)
                        .on_edit_opt(|s: &mut AppState| {
                            s.unlocked_mut()
                                .map(|u| &mut u.feature_views.import_export.import_password_edit)
                        })
                        .build(k)
                        .key("import-export/import-password-input"),
                )
                .build(k)
                .key("import-export/import-password-field"),
        );
    }

    card.child(compact_switch_row(
        "import-export/folders-as-tags-row",
        "import-export/folders-as-tags-switch",
        "Import source folders as CiphArx tags",
        ie.folders_as_tags,
        k,
        |s: &mut AppState, tx: &mut Tx| {
            let enabled = if let Some(u) = s.unlocked_mut() {
                u.feature_views.import_export.folders_as_tags =
                    !u.feature_views.import_export.folders_as_tags;
                u.feature_views.import_export.folders_as_tags
            } else {
                false
            };
            tx.announce(
                if enabled {
                    "Folders will import as tags"
                } else {
                    "Folders will import as folders"
                },
                LiveRegion::Polite,
            );
        },
    ))
    .child(
        compact_button(
            if ie.busy {
                "Parsing..."
            } else {
                "Preview Import"
            },
            ButtonVariant::Contrast,
            Some(&icons::raw::SEARCH),
            ie.busy || ie.source_bytes.is_none(),
            k,
            |s: &mut AppState, tx: &mut Tx| submit_import_preview(s, tx),
        )
        .key("import-export/preview-btn")
        .w_full(),
    )
    .build(k, ext)
}

fn compact_preview_step_card(
    unlocked: &ZeroizingVaultState,
    preview: &ImportPreview,
    k: &Kit,
    ext: &CipharxExt,
) -> El {
    let ie = &unlocked.feature_views.import_export;
    let source_name = ie.source_file_name.as_deref().unwrap_or("Selected Export");

    let summary_badges = preview_metrics_row(preview, k, ext);
    let type_table = preview_types_panel(preview, k, ext);

    let mut card = field_card("import-export/preview-card")
        .gap(12.0)
        .child(
            col()
                .key("head")
                .w_full()
                .gap(6.0)
                .child(
                    text(format!("Preview: {}", import_format_label(preview.format)))
                        .key("title")
                        .font(ext.item_title)
                        .color(k.c.text_strong)
                        .wrap()
                        .w_full(),
                )
                .child(
                    text(source_name)
                        .key("source")
                        .font(ext.secret_mono)
                        .color(k.c.text_muted)
                        .truncate()
                        .w_full(),
                )
                .child(status_pill(
                    "ready-badge",
                    "Preview Ready",
                    Some(&icons::raw::CIRCLE_CHECK),
                    PillTone::Success,
                    k,
                    ext,
                )),
        )
        .child(summary_badges)
        .child(type_table);

    if !preview.warnings.is_empty() {
        let mut warn_col = col()
            .key("import-export/preview-warnings")
            .w_full()
            .gap(6.0);
        for (idx, w) in preview.warnings.iter().enumerate() {
            warn_col = warn_col.child(
                Callout::warning()
                    .title(format!("Import Warning ({})", w.code))
                    .description(w.message.clone())
                    .icon(&icons::raw::TRIANGLE_ALERT)
                    .build(k)
                    .key(format!("import-export/preview-warning/{idx}")),
            );
        }
        card = card.child(warn_col);
    }

    if !preview.skipped.is_empty() {
        card = card.child(preview_skipped_panel(preview, k, ext));
    }

    card.child(compact_switch_row(
        "import-export/preview-folders-row",
        "import-export/preview-folders-as-tags",
        "Map source folders to CiphArx tags",
        ie.folders_as_tags,
        k,
        |s: &mut AppState, tx: &mut Tx| {
            let enabled = if let Some(u) = s.unlocked_mut() {
                u.feature_views.import_export.folders_as_tags =
                    !u.feature_views.import_export.folders_as_tags;
                u.feature_views.import_export.folders_as_tags
            } else {
                false
            };
            tx.announce(
                if enabled {
                    "Folders will map to tags"
                } else {
                    "Folders will import as folders"
                },
                LiveRegion::Polite,
            );
        },
    ))
    .child(
        col()
            .key("import-export/preview-actions")
            .w_full()
            .gap(8.0)
            .child(
                compact_button(
                    if ie.busy {
                        "Importing..."
                    } else {
                        "Commit Import to Vault"
                    },
                    ButtonVariant::Contrast,
                    Some(&icons::raw::CHECK),
                    ie.busy,
                    k,
                    |s: &mut AppState, tx: &mut Tx| submit_import_commit(s, tx),
                )
                .key("import-export/commit-btn")
                .w_full(),
            )
            .child(
                compact_button(
                    "Back",
                    ButtonVariant::Outline,
                    None,
                    false,
                    k,
                    |s: &mut AppState, tx: &mut Tx| {
                        if let Some(u) = s.unlocked_mut() {
                            u.feature_views.import_export.step = ImportWizardStep::Configure;
                        }
                        tx.announce("Returned to import configuration", LiveRegion::Polite);
                    },
                )
                .key("import-export/preview-back-btn")
                .w_full(),
            ),
    )
    .build(k, ext)
}

fn compact_complete_step_card(report: &ImportReport, k: &Kit, ext: &CipharxExt) -> El {
    let mut card = field_card("import-export/complete-card")
        .gap(12.0)
        .child(
            Callout::success()
                .title(format!(
                    "Imported {} Item(s) from {}",
                    report.imported_items,
                    import_format_label(report.format)
                ))
                .description(format!(
                    "Created {} folder(s), sealed {} attachment(s), skipped {} entry(ies). Raw import bytes and passwords were wiped from memory.",
                    report.imported_folders,
                    report.imported_attachments,
                    report.skipped.len()
                ))
                .icon(&icons::raw::CIRCLE_CHECK)
                .role("status")
                .build(k)
                .key("import-export/complete-callout"),
        );

    if !report.collections_requiring_shared_vaults.is_empty() {
        card = card.child(
            Callout::info()
                .title("Organization Collections Detected")
                .description(format!(
                    "Create or link Shared Vaults for: {}",
                    report.collections_requiring_shared_vaults.join(", ")
                ))
                .icon(&icons::raw::USERS)
                .build(k)
                .key("import-export/collections-callout"),
        );
    }

    card.child(
        compact_button(
            "Import Another File",
            ButtonVariant::Outline,
            Some(&icons::raw::UPLOAD),
            false,
            k,
            |s: &mut AppState, tx: &mut Tx| {
                if let Some(u) = s.unlocked_mut() {
                    u.feature_views.import_export.reset_import_wizard();
                }
                tx.announce("Started new import", LiveRegion::Polite);
            },
        )
        .key("import-export/import-another-btn")
        .w_full(),
    )
    .build(k, ext)
}

/// Render the right-hand Export Vault panel (`KDBX4`, `CXF`, `.privatebase-backup`) with
/// mandatory v1 attachment-exclusion warning callout (Seam W4-S5 frozen signature).
#[must_use]
pub fn inspector_view(unlocked: &ZeroizingVaultState, k: &Kit, ext: &CipharxExt) -> El {
    let ie = &unlocked.feature_views.import_export;
    let export_formats = [
        ExportFormat::KeePassKdbx4,
        ExportFormat::BitwardenJson,
        ExportFormat::BitwardenCsv,
        ExportFormat::GenericCsv,
        ExportFormat::FidoCxf,
        ExportFormat::PrivateBaseBackup,
    ];

    let mut format_buttons = col().key("import-export/export-formats").w_full().gap(8.0);

    for fmt in export_formats {
        let active = ie.selected_export_format == fmt;
        let fmt_label = export_format_label(fmt);
        let (subtitle, pill_text, pill_tone, pill_icon) = match fmt {
            ExportFormat::KeePassKdbx4 => (
                "Encrypted KDBX 4.1 archive preserving passwords, TOTP, passkeys, and attachments.",
                "Encrypted",
                PillTone::Success,
                &icons::raw::LOCK,
            ),
            ExportFormat::BitwardenJson => (
                "Bitwarden-compatible JSON export preserving folders, logins, cards, identities, notes, and custom fields.",
                "Plaintext",
                PillTone::Warning,
                &icons::raw::TRIANGLE_ALERT,
            ),
            ExportFormat::BitwardenCsv => (
                "Bitwarden CSV table for spreadsheet inspection or cross-manager migration.",
                "Plaintext",
                PillTone::Warning,
                &icons::raw::TRIANGLE_ALERT,
            ),
            ExportFormat::GenericCsv => (
                "Standard CSV columns (name, url, username, password, totp, notes) for universal import.",
                "Plaintext",
                PillTone::Warning,
                &icons::raw::TRIANGLE_ALERT,
            ),
            ExportFormat::FidoCxf => (
                "FIDO Credential Exchange Format JSON (unencrypted portability for passkeys & logins).",
                "Unencrypted",
                PillTone::Warning,
                &icons::raw::TRIANGLE_ALERT,
            ),
            ExportFormat::PrivateBaseBackup => (
                "Post-quantum signed & encrypted .privatebase-backup recoverable via 24-word Recovery Kit.",
                "PQ Signed",
                PillTone::Accent,
                &icons::raw::SHIELD_CHECK,
            ),
        };
        format_buttons = format_buttons.child(
            row()
                .key(format!(
                    "import-export/export-format/{}",
                    export_format_slug(fmt)
                ))
                .role("button")
                .label(format!("{fmt_label} ({pill_text})"))
                .a11y_selected(active)
                .w_full()
                .min_h(metrics::TOUCH_TARGET_MIN)
                .px(12.0)
                .py(10.0)
                .gap(8.0)
                .flex_wrap()
                .items_center()
                .justify_between()
                .radius(10.0)
                .focusable(true)
                .press_on_return()
                .fill(if active {
                    ext.primary_soft
                } else {
                    k.c.bg_base
                })
                .hover_fill(if active { ext.primary_soft } else { k.c.hover })
                .press_fill(k.c.pressed)
                .border(1.0, row_border(active, k))
                .on_press(move |s: &mut AppState, tx: &mut Tx| {
                    if let Some(u) = s.unlocked_mut() {
                        u.feature_views.import_export.selected_export_format = fmt;
                        u.feature_views.import_export.error_message = None;
                    }
                    tx.announce(
                        format!("Selected export format {fmt_label}"),
                        LiveRegion::Polite,
                    );
                })
                .child(
                    col()
                        .key("copy")
                        .grow(1.0)
                        .min_w(0.0)
                        .gap(2.0)
                        .child(
                            text(fmt_label)
                                .key("label")
                                .font(ext.item_title)
                                .color(k.c.text_strong)
                                .wrap()
                                .w_full(),
                        )
                        .child(
                            text(subtitle)
                                .key("desc")
                                .font(ext.item_subtitle)
                                .color(k.c.text_muted)
                                .wrap()
                                .w_full(),
                        ),
                )
                .child(status_pill(
                    "badge",
                    pill_text,
                    Some(pill_icon),
                    pill_tone,
                    k,
                    ext,
                )),
        );
    }

    let mut body = col()
        .key("import-export/inspector-body")
        .w_full()
        .padding(20.0)
        .gap(14.0)
        .child(
            text("Export Vault")
                .key("import-export/export-title")
                .font(ext.display_h2)
                .color(k.c.text_strong)
                .wrap()
                .w_full(),
        )
        .child(
            text("Export files are written atomically with owner-only permissions (0600 on Unix). Decrypted data never touches temporary caches.")
                .key("import-export/export-desc")
                .font(k.ty.text_xsmall)
                .color(k.c.text_muted)
                .wrap()
                .w_full(),
        )
        .child(format_buttons);

    if ie.selected_export_format == ExportFormat::KeePassKdbx4 {
        body = body.child(
            Field::new()
                .label("KDBX 4.1 Encryption Password")
                .control(
                    TextInput::new(&ie.export_password_edit)
                        .secure()
                        .label("Export Password")
                        .placeholder("Enter strong password to encrypt KDBX...")
                        .width(None)
                        .on_edit_opt(|s: &mut AppState| {
                            s.unlocked_mut()
                                .map(|u| &mut u.feature_views.import_export.export_password_edit)
                        })
                        .build(k)
                        .key("import-export/export-password-input"),
                )
                .build(k)
                .key("import-export/export-password-field"),
        );
    }

    if matches!(
        ie.selected_export_format,
        ExportFormat::FidoCxf
            | ExportFormat::BitwardenJson
            | ExportFormat::BitwardenCsv
            | ExportFormat::GenericCsv
    ) {
        body = body.child(
            Callout::warning()
                .title("Unencrypted Plaintext Export")
                .description(format!(
                    "{} stores secrets in plaintext for portability. Delete the exported file immediately after transferring it to your destination manager.",
                    export_format_label(ie.selected_export_format),
                ))
                .icon(&icons::raw::TRIANGLE_ALERT)
                .build(k)
                .key("import-export/cxf-warning-callout"),
        );
    }

    if ie.selected_export_format == ExportFormat::PrivateBaseBackup {
        body = body.child(
            Callout::warning()
                .title("v1 Portable Backup Attachment Notice")
                .description(PRIVATEBASE_BACKUP_V1_ATTACHMENTS_WARNING)
                .icon(&icons::raw::TRIANGLE_ALERT)
                .build(k)
                .key("import-export/backup-v1-callout"),
        );
    }

    let selected_export_fmt = ie.selected_export_format;
    let export_disabled = ie.busy
        || (selected_export_fmt == ExportFormat::KeePassKdbx4
            && ie.export_password_edit.text.is_empty());

    body = body.child(
        compact_button(
            format!("Export as {}", export_format_label(selected_export_fmt)),
            ButtonVariant::Contrast,
            Some(&icons::raw::DOWNLOAD),
            export_disabled,
            k,
            move |s: &mut AppState, tx: &mut Tx| {
                trigger_export_save_dialog(s, selected_export_fmt, tx);
            },
        )
        .key("import-export/export-btn")
        .w_full(),
    );

    if !ie.last_export_warnings.is_empty() {
        let mut warn_col = col().key("import-export/export-warnings").w_full().gap(8.0);
        for (idx, w) in ie.last_export_warnings.iter().enumerate() {
            warn_col = warn_col.child(
                Callout::warning()
                    .title(format!("Export Notice ({})", w.code))
                    .description(w.message.clone())
                    .icon(&icons::raw::TRIANGLE_ALERT)
                    .build(k)
                    .key(format!("import-export/export-warning/{idx}")),
            );
        }
        body = body.child(warn_col);
    }

    col()
        .key("import-export/inspector-root")
        .w_full()
        .h_full()
        .min_h(0.0)
        .fill(k.c.layer_01)
        .scroll(ScrollSpec::default())
        .child(body)
}

fn wizard_step_strip(active: ImportWizardStep, k: &Kit, ext: &CipharxExt) -> El {
    let steps = [
        (ImportWizardStep::ChooseFormat, "1. Format", "choose"),
        (ImportWizardStep::Configure, "2. Configure", "configure"),
        (ImportWizardStep::Preview, "3. Preview", "preview"),
        (ImportWizardStep::Complete, "4. Complete", "complete"),
    ];
    let active_rank = step_rank(active);
    let mut strip = row()
        .key("import-export/steps")
        .w_full()
        .gap(6.0)
        .flex_wrap()
        .items_center();

    for (step, label, slug) in steps {
        let rank = step_rank(step);
        let (tone, icon) = if rank < active_rank {
            (PillTone::Success, &icons::raw::CIRCLE_CHECK)
        } else if rank == active_rank {
            (PillTone::Accent, &icons::raw::CHECK)
        } else {
            (PillTone::Muted, &icons::raw::CLOCK)
        };
        strip = strip.child(status_pill(
            format!("import-export/step/{slug}"),
            label,
            Some(icon),
            tone,
            k,
            ext,
        ));
    }
    strip
}

const fn step_rank(step: ImportWizardStep) -> u8 {
    match step {
        ImportWizardStep::ChooseFormat => 0,
        ImportWizardStep::Configure => 1,
        ImportWizardStep::Preview => 2,
        ImportWizardStep::Complete => 3,
    }
}

fn bitwarden_featured_section(selected: ImportFormat, k: &Kit, ext: &CipharxExt) -> El {
    let bw_formats = [
        (
            ImportFormat::BitwardenJson,
            "Personal or organization unencrypted JSON",
        ),
        (
            ImportFormat::BitwardenEncryptedJson,
            "Password-protected JSON (PBKDF2 / Argon2id)",
        ),
        (ImportFormat::BitwardenCsv, "Personal or organization CSV"),
        (
            ImportFormat::BitwardenZip,
            "ZIP archive with data.json & attachments/",
        ),
    ];

    let mut grid_col = col()
        .key("import-export/bitwarden-formats")
        .w_full()
        .gap(8.0);
    for (fmt, desc) in bw_formats {
        grid_col = grid_col.child(format_option_row(fmt, desc, selected == fmt, k, ext));
    }

    field_card("import-export/bitwarden-section")
        .gap(10.0)
        .child(
            row()
                .key("head")
                .w_full()
                .gap(8.0)
                .items_center()
                .justify_between()
                .child(
                    row()
                        .key("title-group")
                        .gap(8.0)
                        .items_center()
                        .grow(1.0)
                        .min_w(0.0)
                        .child(icons::upload(16.0, k.c.icon_accent).key("icon"))
                        .child(
                            text("Bitwarden Import (First-Class)")
                                .key("title")
                                .font(ext.item_title)
                                .color(k.c.text_strong)
                                .truncate()
                                .grow(1.0)
                                .min_w(0.0),
                        ),
                )
                .child(status_pill(
                    "featured-badge",
                    "Recommended",
                    Some(&icons::raw::SHIELD_CHECK),
                    PillTone::Accent,
                    k,
                    ext,
                )),
        )
        .child(
            text("Full fidelity for logins, TOTP seeds, passkeys, cards, identities, SSH keys, custom fields, folders, organization collections, and attachments — decrypted strictly in RAM.")
                .key("desc")
                .font(k.ty.text_xsmall)
                .color(k.c.text_muted)
                .wrap()
                .w_full(),
        )
        .child(grid_col)
        .child(
            Callout::info()
                .title("Account-Restricted Bitwarden Exports")
                .description(BITWARDEN_ACCOUNT_RESTRICTED_MESSAGE)
                .icon(&icons::raw::INFO)
                .build(k)
                .key("import-export/bitwarden-restricted-note"),
        )
        .build(k, ext)
}

fn other_formats_section(selected: ImportFormat, k: &Kit, ext: &CipharxExt) -> El {
    let other_formats = [
        (
            ImportFormat::KeePassKdbx,
            "KeePass .kdbx v3/v4 databases with groups, TOTP, and attachments",
        ),
        (
            ImportFormat::OnePassword1Pux,
            "1Password .1pux archives preserving vaults, SSH keys, and files",
        ),
        (
            ImportFormat::ProtonPassZip,
            "Proton Pass unencrypted ZIP / data.json exports with passkeys",
        ),
        (
            ImportFormat::DashlaneJson,
            "Dashlane JSON export (logins, cards, notes, identities)",
        ),
        (ImportFormat::DashlaneCsv, "Dashlane CSV export"),
        (
            ImportFormat::BrowserCsv(BrowserFlavor::AutoDetect),
            "Chrome, Safari, Firefox, or Edge password CSV",
        ),
        (
            ImportFormat::GenericCsv,
            "Generic CSV with automatic delimiter and header mapping",
        ),
        (
            ImportFormat::FidoCxf,
            "FIDO Credential Exchange Format (CXF) JSON with passkeys",
        ),
    ];

    let mut list = col()
        .key("import-export/other-formats")
        .w_full()
        .gap(8.0)
        .child(
            text("OTHER PASSWORD MANAGERS & BROWSERS")
                .key("heading")
                .font(ext.section_label)
                .color(k.c.text_faint),
        );

    for (fmt, desc) in other_formats {
        list = list.child(format_option_row(fmt, desc, selected == fmt, k, ext));
    }

    list
}

fn format_option_row(
    fmt: ImportFormat,
    desc: &str,
    selected: bool,
    k: &Kit,
    ext: &CipharxExt,
) -> El {
    let label = import_format_label(fmt);
    let mut trailing = row().key("trailing").gap(8.0).items_center();
    if selected {
        trailing = trailing.child(status_pill(
            "selected-pill",
            "Selected",
            Some(&icons::raw::CHECK),
            PillTone::Accent,
            k,
            ext,
        ));
    }
    trailing = trailing.child(icons::chevron_right(14.0, k.c.icon_faint).key("chevron"));

    row()
        .key(format!("import-export/format/{}", import_format_slug(fmt)))
        .role("button")
        .label(label)
        .a11y_selected(selected)
        .focusable(true)
        .press_on_return()
        .w_full()
        .px(12.0)
        .py(10.0)
        .gap(10.0)
        .items_center()
        .justify_between()
        .radius(10.0)
        .fill(if selected {
            ext.primary_soft
        } else {
            k.c.bg_base
        })
        .hover_fill(if selected {
            ext.primary_soft
        } else {
            k.c.hover
        })
        .press_fill(k.c.pressed)
        .border(1.0, row_border(selected, k))
        .on_press(move |s: &mut AppState| {
            if let Some(u) = s.unlocked_mut() {
                u.feature_views.import_export.selected_import_format = fmt;
                u.feature_views.import_export.step = ImportWizardStep::Configure;
                u.feature_views.import_export.error_message = None;
            }
        })
        .child(
            col()
                .key("copy")
                .grow(1.0)
                .min_w(0.0)
                .gap(2.0)
                .child(
                    text(label)
                        .key("label")
                        .font(ext.item_title)
                        .color(k.c.text_strong)
                        .truncate()
                        .w_full(),
                )
                .child(
                    text(desc)
                        .key("desc")
                        .font(ext.item_subtitle)
                        .color(k.c.text_muted)
                        .truncate()
                        .w_full(),
                ),
        )
        .child(trailing)
}

fn configure_step_card(unlocked: &ZeroizingVaultState, k: &Kit, ext: &CipharxExt) -> El {
    let ie = &unlocked.feature_views.import_export;
    let fmt = ie.selected_import_format;
    let file_summary = match (&ie.source_file_name, &ie.source_bytes) {
        (Some(name), Some(bytes)) => format!(
            "{name} ({})",
            format_byte_size(bytes.expose_secret().len() as u64)
        ),
        (Some(name), None) => name.clone(),
        _ => "No file selected yet".to_owned(),
    };

    let mut card = field_card("import-export/configure-card")
        .gap(12.0)
        .child(
            row()
                .key("head")
                .w_full()
                .gap(8.0)
                .items_center()
                .justify_between()
                .child(
                    text(format!("Configure {}", import_format_label(fmt)))
                        .key("title")
                        .font(ext.item_title)
                        .color(k.c.text_strong)
                        .truncate()
                        .grow(1.0)
                        .min_w(0.0),
                )
                .child(
                    Button::new("Change Format")
                        .variant(ButtonVariant::GhostMuted)
                        .control_size(ControlSize::Small)
                        .press_on_return(true)
                        .on_press(|s: &mut AppState| {
                            if let Some(u) = s.unlocked_mut() {
                                u.feature_views.import_export.step = ImportWizardStep::ChooseFormat;
                            }
                        })
                        .build(k)
                        .key("import-export/change-format-btn"),
                ),
        )
        .child(
            row()
                .key("file-row")
                .w_full()
                .px(12.0)
                .py(10.0)
                .gap(10.0)
                .items_center()
                .justify_between()
                .radius(8.0)
                .fill(ext.surface_well)
                .border(1.0, card_border(k))
                .child(
                    row()
                        .key("file-info")
                        .gap(6.0)
                        .items_center()
                        .grow(1.0)
                        .min_w(0.0)
                        .child(icons::file_text(15.0, k.c.icon_accent).key("icon"))
                        .child(
                            text(file_summary)
                                .key("name")
                                .font(k.ty.ui_compact)
                                .color(k.c.text_base)
                                .truncate()
                                .grow(1.0)
                                .min_w(0.0),
                        ),
                )
                .child(
                    crate::views::components::scroll_safe_disabled(
                        Button::new("Choose File")
                            .variant(ButtonVariant::Outline)
                            .control_size(ControlSize::Small)
                            .icon(&icons::raw::UPLOAD)
                            .press_on_return(true)
                            .on_press(move |s: &mut AppState, tx: &mut Tx| {
                                trigger_pick_import_file(s, fmt, tx);
                            }),
                        ie.busy,
                        ButtonVariant::Outline,
                        k,
                    )
                    .build(k)
                    .key("import-export/pick-file-btn"),
                ),
        );

    if import_format_uses_password(fmt) {
        card = card.child(
            Field::new()
                .label("Export Decryption Password")
                .control(
                    TextInput::new(&ie.import_password_edit)
                        .secure()
                        .label("Import Password")
                        .placeholder("Enter password to decrypt in RAM...")
                        .width(None)
                        .on_edit_opt(|s: &mut AppState| {
                            s.unlocked_mut()
                                .map(|u| &mut u.feature_views.import_export.import_password_edit)
                        })
                        .build(k)
                        .key("import-export/import-password-input"),
                )
                .build(k)
                .key("import-export/import-password-field"),
        );
    }

    card.child(
        Switch::new(ie.folders_as_tags)
            .label("Import source folders as CiphArx tags instead of folders")
            .on_toggle(|s: &mut AppState| {
                if let Some(u) = s.unlocked_mut() {
                    u.feature_views.import_export.folders_as_tags =
                        !u.feature_views.import_export.folders_as_tags;
                }
            })
            .build(k)
            .key("import-export/folders-as-tags-switch"),
    )
    .child(
        row()
            .key("actions")
            .w_full()
            .gap(8.0)
            .justify_end()
            .items_center()
            .child(
                crate::views::components::scroll_safe_disabled(
                    Button::new(if ie.busy {
                        "Parsing..."
                    } else {
                        "Preview Import"
                    })
                    .variant(ButtonVariant::Contrast)
                    .icon(&icons::raw::SEARCH)
                    .press_on_return(true)
                    .on_press(|s: &mut AppState, tx: &mut Tx| submit_import_preview(s, tx)),
                    ie.busy || ie.source_bytes.is_none(),
                    ButtonVariant::Contrast,
                    k,
                )
                .build(k)
                .key("import-export/preview-btn"),
            ),
    )
    .build(k, ext)
}

fn preview_metrics_row(preview: &ImportPreview, k: &Kit, ext: &CipharxExt) -> El {
    let mut summary_badges = row()
        .key("import-export/preview-metrics")
        .w_full()
        .gap(6.0)
        .flex_wrap()
        .items_center()
        .child(status_pill(
            "total-items",
            format!("{} Items", preview.total_items),
            Some(&icons::raw::CHECK),
            PillTone::Accent,
            k,
            ext,
        ))
        .child(status_pill(
            "folders",
            format!("{} Folders", preview.folder_count),
            Some(&icons::raw::FOLDER),
            PillTone::Muted,
            k,
            ext,
        ))
        .child(status_pill(
            "collections",
            format!("{} Collections", preview.collection_count),
            Some(&icons::raw::USERS),
            PillTone::Muted,
            k,
            ext,
        ))
        .child(status_pill(
            "attachments",
            format!("{} Attachments", preview.attachment_count),
            Some(&icons::raw::PAPERCLIP),
            PillTone::Muted,
            k,
            ext,
        ))
        .child(status_pill(
            "passkeys",
            format!("{} Passkeys", preview.passkey_count),
            Some(&icons::raw::KEY_ROUND),
            if preview.passkey_count > 0 {
                PillTone::Success
            } else {
                PillTone::Muted
            },
            k,
            ext,
        ));

    if !preview.skipped.is_empty() {
        summary_badges = summary_badges.child(status_pill(
            "skipped",
            format!("{} Skipped", preview.skipped.len()),
            Some(&icons::raw::TRIANGLE_ALERT),
            PillTone::Warning,
            k,
            ext,
        ));
    }

    summary_badges
}

fn preview_types_panel(preview: &ImportPreview, k: &Kit, ext: &CipharxExt) -> El {
    let mut type_table = col()
        .key("import-export/preview-types")
        .w_full()
        .padding(10.0)
        .gap(6.0)
        .radius(8.0)
        .fill(ext.surface_well)
        .border(1.0, card_border(k))
        .child(
            text("Items by Type (Dry-Run Preview — Nothing Written Yet)")
                .key("heading")
                .font(k.ty.small_medium)
                .color(k.c.text_muted)
                .wrap()
                .w_full(),
        );

    for kind in ItemType::ALL.iter().copied() {
        let count = preview.counts_by_type.get(&kind).copied().unwrap_or(0);
        if count == 0 {
            continue;
        }
        type_table = type_table.child(
            row()
                .key(format!("import-export/type/{kind:?}"))
                .w_full()
                .gap(8.0)
                .items_center()
                .justify_between()
                .child(
                    text(item_type_short_label(kind))
                        .key("label")
                        .font(k.ty.ui_compact)
                        .color(k.c.text_base)
                        .truncate()
                        .grow(1.0)
                        .min_w(0.0),
                )
                .child(status_pill(
                    "count",
                    count.to_string(),
                    None,
                    PillTone::Muted,
                    k,
                    ext,
                )),
        );
    }

    type_table
}

fn preview_skipped_panel(preview: &ImportPreview, k: &Kit, ext: &CipharxExt) -> El {
    let mut skipped_col = col()
        .key("import-export/preview-skipped")
        .w_full()
        .padding(10.0)
        .gap(4.0)
        .radius(8.0)
        .fill(ext.surface_well)
        .border(1.0, card_border(k))
        .child(
            text(format!("Skipped Entries ({})", preview.skipped.len()))
                .key("heading")
                .font(k.ty.small_medium)
                .color(k.c.warning.fg)
                .wrap()
                .w_full(),
        );
    for (idx, skip) in preview.skipped.iter().take(5).enumerate() {
        let label = skip.title.as_deref().unwrap_or("Untitled entry");
        skipped_col = skipped_col.child(
            text(format!("#{} {label}: {}", skip.index, skip.reason))
                .key(format!("skip-{idx}"))
                .font(k.ty.text_xsmall)
                .color(k.c.text_muted)
                .wrap()
                .w_full(),
        );
    }
    skipped_col
}

fn preview_step_card(
    unlocked: &ZeroizingVaultState,
    preview: &ImportPreview,
    k: &Kit,
    ext: &CipharxExt,
) -> El {
    let ie = &unlocked.feature_views.import_export;
    let source_name = ie.source_file_name.as_deref().unwrap_or("Selected Export");

    let mut card = field_card("import-export/preview-card")
        .gap(12.0)
        .child(
            row()
                .key("head")
                .w_full()
                .gap(8.0)
                .items_center()
                .justify_between()
                .child(
                    col()
                        .key("copy")
                        .grow(1.0)
                        .min_w(0.0)
                        .gap(2.0)
                        .child(
                            text(format!("Preview: {}", import_format_label(preview.format)))
                                .key("title")
                                .font(ext.item_title)
                                .color(k.c.text_strong),
                        )
                        .child(
                            text(source_name)
                                .key("source")
                                .font(ext.secret_mono)
                                .color(k.c.text_muted)
                                .truncate()
                                .w_full(),
                        ),
                )
                .child(status_pill(
                    "ready-badge",
                    "Preview Ready",
                    Some(&icons::raw::CIRCLE_CHECK),
                    PillTone::Success,
                    k,
                    ext,
                )),
        )
        .child(preview_metrics_row(preview, k, ext))
        .child(preview_types_panel(preview, k, ext));

    if !preview.warnings.is_empty() {
        let mut warn_col = col()
            .key("import-export/preview-warnings")
            .w_full()
            .gap(6.0);
        for (idx, w) in preview.warnings.iter().enumerate() {
            warn_col = warn_col.child(
                Callout::warning()
                    .title(format!("Import Warning ({})", w.code))
                    .description(w.message.clone())
                    .icon(&icons::raw::TRIANGLE_ALERT)
                    .build(k)
                    .key(format!("import-export/preview-warning/{idx}")),
            );
        }
        card = card.child(warn_col);
    }

    if !preview.skipped.is_empty() {
        card = card.child(preview_skipped_panel(preview, k, ext));
    }

    card.child(
        Switch::new(ie.folders_as_tags)
            .label("Map source folders to CiphArx tags")
            .on_toggle(|s: &mut AppState| {
                if let Some(u) = s.unlocked_mut() {
                    u.feature_views.import_export.folders_as_tags =
                        !u.feature_views.import_export.folders_as_tags;
                }
            })
            .build(k)
            .key("import-export/preview-folders-as-tags"),
    )
    .child(
        row()
            .key("import-export/preview-actions")
            .w_full()
            .gap(8.0)
            .justify_end()
            .items_center()
            .child(
                Button::new("Back")
                    .variant(ButtonVariant::Outline)
                    .press_on_return(true)
                    .on_press(|s: &mut AppState| {
                        if let Some(u) = s.unlocked_mut() {
                            u.feature_views.import_export.step = ImportWizardStep::Configure;
                        }
                    })
                    .build(k)
                    .key("import-export/preview-back-btn"),
            )
            .child(
                crate::views::components::scroll_safe_disabled(
                    Button::new(if ie.busy {
                        "Importing..."
                    } else {
                        "Commit Import to Vault"
                    })
                    .variant(ButtonVariant::Contrast)
                    .icon(&icons::raw::CHECK)
                    .press_on_return(true)
                    .on_press(|s: &mut AppState, tx: &mut Tx| submit_import_commit(s, tx)),
                    ie.busy,
                    ButtonVariant::Contrast,
                    k,
                )
                .build(k)
                .key("import-export/commit-btn"),
            ),
    )
    .build(k, ext)
}

fn complete_step_card(report: &ImportReport, k: &Kit, ext: &CipharxExt) -> El {
    let mut card = field_card("import-export/complete-card")
        .gap(12.0)
        .child(
            Callout::success()
                .title(format!(
                    "Imported {} Item(s) from {}",
                    report.imported_items,
                    import_format_label(report.format)
                ))
                .description(format!(
                    "Created {} folder(s), sealed {} attachment(s), skipped {} entry(ies). Raw import bytes and passwords were wiped from memory.",
                    report.imported_folders,
                    report.imported_attachments,
                    report.skipped.len()
                ))
                .icon(&icons::raw::CIRCLE_CHECK)
                .build(k)
                .key("import-export/complete-callout"),
        );

    if !report.collections_requiring_shared_vaults.is_empty() {
        card = card.child(
            Callout::info()
                .title("Organization Collections Detected")
                .description(format!(
                    "Create or link Shared Vaults for: {}",
                    report.collections_requiring_shared_vaults.join(", ")
                ))
                .icon(&icons::raw::USERS)
                .build(k)
                .key("import-export/collections-callout"),
        );
    }

    card.child(
        Button::new("Import Another File")
            .variant(ButtonVariant::Outline)
            .icon(&icons::raw::UPLOAD)
            .press_on_return(true)
            .on_press(|s: &mut AppState| {
                if let Some(u) = s.unlocked_mut() {
                    u.feature_views.import_export.reset_import_wizard();
                }
            })
            .build(k)
            .key("import-export/import-another-btn"),
    )
    .build(k, ext)
}

fn card_border(k: &Kit) -> Color {
    if k.is_increased_contrast() {
        k.c.border_base
    } else {
        k.c.border_muted
    }
}

fn row_border(selected: bool, k: &Kit) -> Color {
    if selected {
        if k.is_increased_contrast() {
            k.c.text_accent
        } else {
            k.alpha(k.c.text_accent, 0.35)
        }
    } else {
        card_border(k)
    }
}

fn trigger_pick_import_file(state: &mut AppState, format: ImportFormat, tx: &mut Tx) {
    let password = state.unlocked().and_then(|u| {
        let raw = u
            .feature_views
            .import_export
            .import_password_edit
            .text
            .clone();
        (!raw.is_empty()).then(|| secret_string(raw))
    });
    let mut opts = FileDialogOptions::new().add_to_recent(false);
    opts.title = format!("Choose {} File to Import", import_format_label(format));
    tx.pick_file(opts, move |s: &mut AppState, result, tx: &mut Tx| {
        let handle = match result {
            Ok(Some(h)) => h,
            Ok(None) => return,
            Err(err) => {
                if let Some(u) = s.unlocked_mut() {
                    u.feature_views.import_export.error_message =
                        Some(format!("File picker error: {err}"));
                }
                return;
            }
        };
        let file_name = handle.name().to_owned();
        if let Some(u) = s.unlocked_mut() {
            u.feature_views.import_export.source_file_name = Some(file_name);
            u.feature_views.import_export.error_message = None;
            u.feature_views.import_export.busy = true;
        }
        if let Some(worker) = s.worker.clone() {
            spawn_import_file_read(format, password, handle, worker);
        } else {
            // Standalone/headless fixture path: zero filesystem I/O on UI thread.
            if let Some(u) = s.unlocked_mut() {
                u.feature_views.import_export.busy = false;
            }
            let _ = tx;
        }
    });
}

fn spawn_import_file_read(
    format: ImportFormat,
    password: Option<cipharx_crypto::secret::SecretString>,
    handle: FileHandle,
    worker: crate::worker::VaultWorkerHandle,
) {
    let inbox = worker.inbox().clone();
    let _ = std::thread::Builder::new()
        .name("cipharx-import-read".to_owned())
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

fn trigger_export_save_dialog(state: &mut AppState, format: ExportFormat, tx: &mut Tx) {
    let password = state.unlocked().and_then(|u| {
        let raw = u
            .feature_views
            .import_export
            .export_password_edit
            .text
            .clone();
        (!raw.is_empty()).then(|| secret_string(raw))
    });
    let mut opts = FileDialogOptions::new().add_to_recent(false);
    opts.title = format!("Export Vault as {}", export_format_label(format));
    opts.file_name = Some(export_default_filename(format).to_owned());

    tx.save_file(opts, move |s: &mut AppState, result, tx: &mut Tx| {
        let dest_path = match result {
            Ok(Some(path)) => path,
            Ok(None) => return,
            Err(err) => {
                if let Some(u) = s.unlocked_mut() {
                    u.feature_views.import_export.error_message =
                        Some(format!("Save dialog error: {err}"));
                }
                return;
            }
        };
        if let Some(u) = s.unlocked_mut() {
            u.feature_views.import_export.busy = true;
            u.feature_views.import_export.error_message = None;
        }
        dispatch_feature_views_command(
            s,
            FeatureViewsCommand::ExportVault {
                format,
                dest_path,
                password,
            },
            tx,
        );
    });
}
