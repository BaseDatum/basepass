// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Watchtower security dashboard views (`"watchtower/root"`, `"watchtower/titlebar-drag"`,
//! `"watchtower/hero-card"`, `"watchtower/filters"`, `"watchtower/hibp-card"`,
//! `"watchtower/findings"`, `"watchtower/inspector-root"`).
//!
//! Displays the overall 0..=100 vault health score gauge (`ProgressCircle`), a recessed
//! Watchtower summary metric card (`ext.watchtower_stat`), severity pills paired with icons
//! and text (WCAG 1.4.1), category filter controls, an explicit opt-in HIBP k-anonymity
//! privacy card (5-char SHA-1 prefix + `Add-Padding: true` over PQ TLS), and single-target
//! finding rows that open the inspector and jump directly to the affected vault item.

use arxiph_theme::{ArxiphExt, Kit, icons, metrics};
use arxiph_watchtower::{
    IssueSeverity, QUANTUM_EXPOSURE_CLASSICAL_BADGE, QUANTUM_EXPOSURE_EMPTY_STATE,
    QUANTUM_EXPOSURE_SECTION_TITLE, QUANTUM_EXPOSURE_TOOLTIP, QuantumExposureEntry,
    QuantumExposureReport, WatchtowerFinding, WatchtowerIssueKind, WatchtowerReport,
};
use rune::{Color, El, Icon, LiveRegion, ScrollSpec, Tx, col, row, text};
use rune_kit_core::{Button, ButtonVariant, Callout, ControlSize, Divider, ProgressCircle, Switch};

use crate::feature_views_state::{
    FeatureViewsCommand, WatchtowerFilter, dispatch_feature_views_command,
};
use crate::state::{AppState, NavSection, ZeroizingVaultState};
use crate::views::components::field_card::{field_card, field_row};
use crate::views::components::status_pill::{PillTone, status_pill};
use crate::views::responsive::{compact_button, compact_inspector_button, compact_switch_row};

/// Render the Watchtower security dashboard main pane (Seam W4-S5 frozen signature).
#[must_use]
pub fn main_view(unlocked: &ZeroizingVaultState, k: &Kit, ext: &ArxiphExt) -> El {
    let wt = &unlocked.feature_views.watchtower;

    let header = row()
        .key("watchtower/header")
        .w_full()
        .px(20.0)
        .pt(4.0)
        .pb(14.0)
        .gap(12.0)
        .items_center()
        .justify_between()
        .child(
            col()
                .key("watchtower/header-copy")
                .grow(1.0)
                .min_w(0.0)
                .gap(2.0)
                .child(
                    text("Watchtower")
                        .key("watchtower/title")
                        .font(ext.display_h2)
                        .color(k.c.text_strong),
                )
                .child(
                    text("Offline vault hygiene and opt-in HIBP breach screening.")
                        .key("watchtower/subtitle")
                        .font(k.ty.text_xsmall)
                        .color(k.c.text_muted)
                        .wrap()
                        .w_full(),
                ),
        )
        .child(
            Button::new("Run Audit")
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Regular)
                .icon(&icons::raw::REFRESH_CW)
                .press_on_return(true)
                .on_press(|s: &mut AppState, tx: &mut Tx| {
                    dispatch_feature_views_command(
                        s,
                        FeatureViewsCommand::RunOfflineWatchtower,
                        tx,
                    );
                })
                .build(k)
                .key("watchtower/refresh-btn"),
        );

    let mut content = col()
        .key("watchtower/content")
        .w_full()
        .padding(14.0)
        .gap(10.0);

    if let Some(report) = &wt.report {
        content = content
            .child(hero_score_card(report, k, ext))
            .child(filter_pills_row(report, wt.filter, k))
            .child(hibp_privacy_card(
                wt.hibp_opt_in,
                wt.hibp_scanning,
                wt.last_hibp_error.as_deref(),
                k,
                ext,
            ))
            .child(findings_list(
                report,
                wt.filter,
                wt.selected_finding_index,
                k,
                ext,
            ));
    } else {
        content = content
            .child(
                field_card("watchtower/empty-report")
                    .gap(10.0)
                    .child(
                        col()
                            .key("watchtower/empty-inner")
                            .w_full()
                            .py(12.0)
                            .items_center()
                            .gap(10.0)
                            .child(icons::shield_check(28.0, k.c.icon_accent).key("empty-icon"))
                            .child(
                                text("No Watchtower audit run yet")
                                    .key("empty-title")
                                    .font(ext.item_title)
                                    .color(k.c.text_strong),
                            )
                            .child(
                                text("Run an offline security audit to check for weak, reused, or aged passwords, insecure HTTP URLs, expiring cards, and missing 2FA without touching the network.")
                                    .key("empty-desc")
                                    .font(k.ty.text_xsmall)
                                    .color(k.c.text_muted)
                                    .wrap()
                                    .w_full(),
                            )
                            .child(
                                Button::new("Run Offline Audit")
                                    .variant(ButtonVariant::Contrast)
                                    .control_size(ControlSize::Regular)
                                    .icon(&icons::raw::SHIELD_CHECK)
                                    .press_on_return(true)
                                    .on_press(|s: &mut AppState, tx: &mut Tx| {
                                        dispatch_feature_views_command(
                                            s,
                                            FeatureViewsCommand::RunOfflineWatchtower,
                                            tx,
                                        );
                                    })
                                    .build(k)
                                    .key("watchtower/empty-run-btn"),
                            ),
                    )
                    .build(k, ext),
            )
            .child(hibp_privacy_card(
                wt.hibp_opt_in,
                wt.hibp_scanning,
                wt.last_hibp_error.as_deref(),
                k,
                ext,
            ));
    }

    col()
        .key("watchtower/root")
        .w_full()
        .h_full()
        .min_h(0.0)
        .fill(k.c.layer_01)
        .child(header)
        .child(Divider::horizontal().build(k).key("watchtower/divider"))
        .child(
            col()
                .key("watchtower/scroll")
                .w_full()
                .grow(1.0)
                .min_h(0.0)
                .scroll(ScrollSpec::default())
                .child(content),
        )
}

/// Render the Compact (`< 640 pt`) phone Watchtower security dashboard main pane (Seam W6-S6).
///
/// Stacks header actions and controls vertically for narrow phones and `2.0x` text scaling,
/// enforces `>= 44 pt` touch targets, and pushes `MobilePane::Detail` on finding tap or via
/// `"responsive/open-inspector-btn"`.
#[must_use]
pub fn compact_main_view(unlocked: &ZeroizingVaultState, k: &Kit, ext: &ArxiphExt) -> El {
    compact_main_view_inner(unlocked, true, k, ext)
}

/// Render the Medium tablet Watchtower left pane (paired side-by-side with [`inspector_view`],
/// which hosts the Quantum exposure section in the right column without duplicate Rune keys).
#[must_use]
pub(crate) fn tablet_main_view(unlocked: &ZeroizingVaultState, k: &Kit, ext: &ArxiphExt) -> El {
    compact_main_view_inner(unlocked, false, k, ext)
}

fn compact_main_view_inner(
    unlocked: &ZeroizingVaultState,
    include_quantum_exposure: bool,
    k: &Kit,
    ext: &ArxiphExt,
) -> El {
    let wt = &unlocked.feature_views.watchtower;

    let header = col()
        .key("watchtower/header")
        .w_full()
        .px(14.0)
        .py(12.0)
        .gap(8.0)
        .child(
            text("Watchtower")
                .key("watchtower/title")
                .font(ext.display_h2)
                .color(k.c.text_strong)
                .wrap()
                .w_full(),
        )
        .child(
            text("Offline vault hygiene and opt-in HIBP breach screening.")
                .key("watchtower/subtitle")
                .font(k.ty.text_xsmall)
                .color(k.c.text_muted)
                .wrap()
                .w_full(),
        )
        .child(
            row()
                .key("watchtower/header-actions")
                .w_full()
                .gap(8.0)
                .flex_wrap()
                .items_center()
                .child(
                    compact_button(
                        "Run Audit",
                        ButtonVariant::Outline,
                        Some(&icons::raw::REFRESH_CW),
                        false,
                        k,
                        |s: &mut AppState, tx: &mut Tx| {
                            dispatch_feature_views_command(
                                s,
                                FeatureViewsCommand::RunOfflineWatchtower,
                                tx,
                            );
                        },
                    )
                    .key("watchtower/refresh-btn"),
                )
                .child(compact_inspector_button(
                    "Details",
                    "Watchtower",
                    &icons::raw::INFO,
                    ButtonVariant::Outline,
                    k,
                )),
        );

    let mut content = col()
        .key("watchtower/content")
        .w_full()
        .padding(14.0)
        .gap(12.0);

    if let Some(report) = &wt.report {
        content = content.child(compact_hero_score_card(report, k, ext));
        if include_quantum_exposure {
            content = content.child(quantum_exposure_card(&wt.quantum_exposure, true, k, ext));
        }
        content = content
            .child(compact_filter_pills_row(report, wt.filter, k))
            .child(compact_hibp_privacy_card(
                wt.hibp_opt_in,
                wt.hibp_scanning,
                wt.last_hibp_error.as_deref(),
                k,
                ext,
            ))
            .child(compact_findings_list(
                report,
                wt.filter,
                wt.selected_finding_index,
                k,
                ext,
            ));
    } else {
        if include_quantum_exposure {
            content = content.child(quantum_exposure_card(&wt.quantum_exposure, true, k, ext));
        }
        content = content
            .child(
                field_card("watchtower/empty-report")
                    .gap(10.0)
                    .child(
                        col()
                            .key("watchtower/empty-inner")
                            .role("status")
                            .live_region(LiveRegion::Polite)
                            .w_full()
                            .py(6.0)
                            .items_center()
                            .gap(10.0)
                            .child(icons::shield_check(28.0, k.c.icon_accent).key("empty-icon"))
                            .child(
                                text("No Watchtower audit run yet")
                                    .key("empty-title")
                                    .font(ext.item_title)
                                    .color(k.c.text_strong)
                                    .wrap()
                                    .w_full(),
                            )
                            .child(
                                text("Run an offline security audit to check for weak, reused, or aged passwords, insecure HTTP URLs, expiring cards, and missing 2FA without touching the network.")
                                    .key("empty-desc")
                                    .font(k.ty.text_xsmall)
                                    .color(k.c.text_muted)
                                    .wrap()
                                    .w_full(),
                            )
                            .child(
                                compact_button(
                                    "Run Offline Audit",
                                    ButtonVariant::Contrast,
                                    Some(&icons::raw::SHIELD_CHECK),
                                    false,
                                    k,
                                    |s: &mut AppState, tx: &mut Tx| {
                                        dispatch_feature_views_command(
                                            s,
                                            FeatureViewsCommand::RunOfflineWatchtower,
                                            tx,
                                        );
                                    },
                                )
                                .key("watchtower/empty-run-btn")
                                .w_full(),
                            ),
                    )
                    .build(k, ext),
            )
            .child(compact_hibp_privacy_card(
                wt.hibp_opt_in,
                wt.hibp_scanning,
                wt.last_hibp_error.as_deref(),
                k,
                ext,
            ));
    }

    col()
        .key("watchtower/root")
        .w_full()
        .h_full()
        .min_h(0.0)
        .fill(k.c.layer_01)
        .child(header)
        .child(Divider::horizontal().build(k).key("watchtower/divider"))
        .child(
            col()
                .key("watchtower/scroll")
                .w_full()
                .grow(1.0)
                .min_h(0.0)
                .scroll(ScrollSpec::default())
                .child(content),
        )
}

fn watchtower_summary_rows(report: &WatchtowerReport, k: &Kit, ext: &ArxiphExt) -> El {
    let s = &report.summary;
    let metrics_rows: [(&str, usize, &str, &str, Color); 5] = [
        (
            "breached",
            s.breached_count,
            "Breached passwords",
            "Matched in opt-in HIBP k-anonymity screening",
            if s.breached_count > 0 {
                k.c.danger.fg
            } else {
                k.c.text_faint
            },
        ),
        (
            "reused",
            s.reused_count,
            "Reused passwords",
            "Shared across two or more vault items",
            if s.reused_count > 0 {
                k.c.warning.fg
            } else {
                k.c.text_faint
            },
        ),
        (
            "weak",
            s.weak_count,
            "Weak passwords",
            "Below recommended offline cracking entropy",
            if s.weak_count > 0 {
                k.c.warning.fg
            } else {
                k.c.text_faint
            },
        ),
        (
            "missing-2fa",
            s.missing_2fa_count,
            "Missing 2FA",
            "Accounts supporting passkeys or TOTP",
            if s.missing_2fa_count > 0 {
                k.c.text_accent
            } else {
                k.c.text_faint
            },
        ),
        (
            "passkey-available",
            s.passkey_available_count,
            "Passkeys available",
            "Logins on passkey-capable domains without a passkey yet",
            if s.passkey_available_count > 0 {
                k.c.text_accent
            } else {
                k.c.text_faint
            },
        ),
    ];

    let divider_color = card_border(k);
    let total = metrics_rows.len();
    let mut stack = col().key("watchtower/summary-rows").w_full();

    for (idx, (slug, count, title, desc, stat_color)) in metrics_rows.into_iter().enumerate() {
        let mut wt_row = row()
            .key(format!("watchtower/summary/{slug}"))
            .w_full()
            .gap(12.0)
            .py(5.0)
            .items_center()
            .child(
                text(count.to_string())
                    .key("stat")
                    .w(36.0)
                    .font(ext.watchtower_stat)
                    .color(stat_color),
            )
            .child(
                col()
                    .key("copy")
                    .grow(1.0)
                    .min_w(0.0)
                    .gap(2.0)
                    .child(
                        text(title)
                            .key("label")
                            .font(ext.item_title)
                            .color(k.c.text_strong)
                            .wrap()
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
            );

        if idx + 1 < total {
            wt_row = wt_row.border_sides([0.0, 0.0, 1.0, 0.0], divider_color);
        }

        stack = stack.child(wt_row);
    }

    stack
}

fn compact_hero_score_card(report: &WatchtowerReport, k: &Kit, ext: &ArxiphExt) -> El {
    let score = report.summary.health_score;
    let (score_color, status_label, status_tone, status_icon) = score_presentation(score, k);
    let track_color = k.alpha(score_color, 0.2);

    let critical_count = report
        .findings
        .iter()
        .filter(|f| f.severity == IssueSeverity::Critical)
        .count();
    let warning_count = report
        .findings
        .iter()
        .filter(|f| f.severity == IssueSeverity::Warning)
        .count();
    let info_count = report
        .findings
        .iter()
        .filter(|f| f.severity == IssueSeverity::Info)
        .count();

    let gauge = ProgressCircle::new(f32::from(score) / 100.0)
        .size(52.0)
        .thickness(5.0)
        .color(score_color)
        .track_color(track_color)
        .label("Vault Health Score")
        .value_text(format!("{score} out of 100"))
        .build(k)
        .key("watchtower/score-ring");

    col()
        .key("watchtower/hero-card")
        .role("status")
        .live_region(LiveRegion::Polite)
        .w_full()
        .padding(16.0)
        .gap(12.0)
        .radius(12.0)
        .fill(k.c.bg_base)
        .border(1.0, card_border(k))
        .child(
            row()
                .key("watchtower/hero-top")
                .w_full()
                .gap(12.0)
                .flex_wrap()
                .items_center()
                .child(gauge)
                .child(
                    col()
                        .key("watchtower/hero-copy")
                        .grow(1.0)
                        .min_w(0.0)
                        .gap(4.0)
                        .child(
                            text(format!("{score} / 100"))
                                .key("watchtower/score-value")
                                .font(ext.display_h2)
                                .color(k.c.text_strong)
                                .truncate()
                                .w_full(),
                        )
                        .child(status_pill(
                            "watchtower/score-status-badge",
                            status_label,
                            Some(status_icon),
                            status_tone,
                            k,
                            ext,
                        ))
                        .child(
                            text(format!(
                                "{} item(s) audited",
                                report.summary.total_items_scanned
                            ))
                            .key("watchtower/scanned-count")
                            .font(k.ty.text_xsmall)
                            .color(k.c.text_muted)
                            .wrap()
                            .w_full(),
                        ),
                ),
        )
        .child(
            Divider::horizontal()
                .build(k)
                .key("watchtower/hero-divider"),
        )
        .child(watchtower_summary_rows(report, k, ext))
        .child(
            row()
                .key("watchtower/severity-counts")
                .w_full()
                .gap(6.0)
                .flex_wrap()
                .items_center()
                .child(status_pill(
                    "watchtower/count-critical",
                    format!("{critical_count} Critical"),
                    Some(&icons::raw::OCTAGON_ALERT),
                    if critical_count > 0 {
                        PillTone::Danger
                    } else {
                        PillTone::Muted
                    },
                    k,
                    ext,
                ))
                .child(status_pill(
                    "watchtower/count-warning",
                    format!("{warning_count} Warnings"),
                    Some(&icons::raw::TRIANGLE_ALERT),
                    if warning_count > 0 {
                        PillTone::Warning
                    } else {
                        PillTone::Muted
                    },
                    k,
                    ext,
                ))
                .child(status_pill(
                    "watchtower/count-info",
                    format!("{info_count} Info"),
                    Some(&icons::raw::INFO),
                    PillTone::Muted,
                    k,
                    ext,
                )),
        )
}

fn compact_filter_pills_row(report: &WatchtowerReport, active: WatchtowerFilter, k: &Kit) -> El {
    let mut pills = row()
        .key("watchtower/filters")
        .role("tablist")
        .label("Watchtower finding filters")
        .w_full()
        .gap(6.0)
        .flex_wrap()
        .items_center();

    for &filter in WatchtowerFilter::ALL {
        let count = filter.count_in_report(report);
        let is_active = active == filter;
        pills = pills.child(
            compact_button(
                format!("{} ({count})", filter.label()),
                if is_active {
                    ButtonVariant::Contrast
                } else {
                    ButtonVariant::Outline
                },
                None,
                false,
                k,
                move |s: &mut AppState, tx: &mut Tx| {
                    if let Some(u) = s.unlocked_mut() {
                        u.feature_views.watchtower.filter = filter;
                        u.feature_views.watchtower.selected_finding_index =
                            u.feature_views.watchtower.report.as_ref().and_then(|r| {
                                r.findings
                                    .iter()
                                    .position(|finding| filter.matches_finding(finding))
                            });
                    }
                    tx.announce(
                        format!("Filtered Watchtower by {}", filter.label()),
                        LiveRegion::Polite,
                    );
                },
            )
            .key(format!("watchtower/filter/{}", filter.slug()))
            .a11y_selected(is_active),
        );
    }

    pills
}

fn compact_hibp_privacy_card(
    opt_in: bool,
    scanning: bool,
    last_error: Option<&str>,
    k: &Kit,
    ext: &ArxiphExt,
) -> El {
    let mut card = field_card("watchtower/hibp-card")
        .title("BREACH SCREENING")
        .gap(8.0)
        .child(
            row()
                .key("watchtower/hibp-privacy-callout")
                .w_full()
                .gap(8.0)
                .items_center()
                .child(icons::shield(14.0, k.c.icon_accent).key("hibp-shield").a11y_hidden())
                .child(
                    text(
                        "Opt-in HIBP k-anonymity: sends only a 5-char SHA-1 prefix with Add-Padding: true over PQ TLS (X25519MLKEM768).",
                    )
                    .key("watchtower/hibp-privacy-text")
                    .font(k.ty.text_xsmall)
                    .color(k.c.text_muted)
                    .wrap()
                    .grow(1.0)
                    .min_w(0.0),
                ),
        )
        .child(compact_switch_row(
            "watchtower/hibp-controls",
            "watchtower/hibp-opt-in-switch",
            "Allow opt-in HIBP range queries",
            opt_in,
            k,
            |s: &mut AppState, tx: &mut Tx| {
                let enabled = if let Some(u) = s.unlocked_mut() {
                    u.feature_views.watchtower.hibp_opt_in = !u.feature_views.watchtower.hibp_opt_in;
                    u.feature_views.watchtower.last_hibp_error = None;
                    u.feature_views.watchtower.hibp_opt_in
                } else {
                    false
                };
                tx.announce(
                    if enabled {
                        "Enabled opt-in HIBP range queries"
                    } else {
                        "Disabled opt-in HIBP range queries"
                    },
                    LiveRegion::Polite,
                );
            },
        ))
        .child(
            compact_button(
                if scanning {
                    "Scanning HIBP..."
                } else {
                    "Run HIBP Breach Scan"
                },
                ButtonVariant::Outline,
                Some(&icons::raw::SHIELD_ALERT),
                !opt_in || scanning,
                k,
                |s: &mut AppState, tx: &mut Tx| {
                    if let Some(u) = s.unlocked_mut() {
                        if !u.feature_views.watchtower.hibp_opt_in {
                            return;
                        }
                        u.feature_views.watchtower.hibp_scanning = true;
                        u.feature_views.watchtower.last_hibp_error = None;
                    }
                    dispatch_feature_views_command(s, FeatureViewsCommand::RunOptInHibpScan, tx);
                },
            )
            .key("watchtower/hibp-scan-btn")
            .w_full(),
        );

    if let Some(err) = last_error {
        card = card.child(
            Callout::warning()
                .title("HIBP Scan Notice")
                .description(err.to_owned())
                .icon(&icons::raw::TRIANGLE_ALERT)
                .role("alert")
                .build(k)
                .key("watchtower/hibp-error"),
        );
    }

    card.build(k, ext)
}

fn compact_findings_list(
    report: &WatchtowerReport,
    filter: WatchtowerFilter,
    selected_idx: Option<usize>,
    k: &Kit,
    ext: &ArxiphExt,
) -> El {
    let mut list = col()
        .key("watchtower/findings")
        .role("list")
        .label("Watchtower findings")
        .w_full()
        .gap(8.0);
    let mut shown = 0usize;

    for (orig_idx, finding) in report.findings.iter().enumerate() {
        if !filter.matches_finding(finding) {
            continue;
        }
        shown += 1;
        let selected = selected_idx == Some(orig_idx);
        let (sev_label, sev_tone, sev_icon) = severity_presentation(finding.severity);
        let (cat_label, summary_line, _, _) = finding_copy(finding);
        let card_label = format!("{} — {sev_label}: {cat_label}", finding.item_title);

        list = list.child(
            col()
                .key(format!("watchtower/finding/{orig_idx}"))
                .role("button")
                .label(card_label)
                .a11y_selected(selected)
                .focusable(true)
                .press_on_return()
                .w_full()
                .min_h(metrics::TOUCH_TARGET_MIN)
                .px(12.0)
                .py(10.0)
                .gap(6.0)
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
                        u.feature_views.watchtower.selected_finding_index = Some(orig_idx);
                    }
                    s.responsive.open_detail();
                    tx.announce("Opened Watchtower details", LiveRegion::Polite);
                })
                .child(
                    row()
                        .key("title-row")
                        .w_full()
                        .gap(6.0)
                        .items_center()
                        .child(
                            text(finding.item_title.as_str())
                                .key("item-title")
                                .font(ext.item_title)
                                .color(k.c.text_strong)
                                .truncate()
                                .grow(1.0)
                                .min_w(0.0),
                        )
                        .child(icons::chevron_right(14.0, k.c.icon_faint).key("chevron")),
                )
                .child(
                    row()
                        .key("badge-row")
                        .w_full()
                        .gap(6.0)
                        .flex_wrap()
                        .items_center()
                        .child(status_pill(
                            "sev-badge",
                            sev_label,
                            Some(sev_icon),
                            sev_tone,
                            k,
                            ext,
                        ))
                        .child(status_pill(
                            "cat-badge",
                            cat_label,
                            Some(issue_icon(&finding.issue)),
                            PillTone::Muted,
                            k,
                            ext,
                        )),
                )
                .child(
                    text(summary_line)
                        .key("summary")
                        .font(ext.item_subtitle)
                        .color(k.c.text_muted)
                        .wrap()
                        .w_full(),
                ),
        );
    }

    if shown == 0 {
        list = list.child(
            field_card("watchtower/findings-empty")
                .gap(6.0)
                .child(
                    col()
                        .key("watchtower/findings-empty-inner")
                        .role("status")
                        .live_region(LiveRegion::Polite)
                        .w_full()
                        .py(8.0)
                        .items_center()
                        .gap(6.0)
                        .child(icons::circle_check(24.0, k.c.success.icon).key("ok-icon"))
                        .child(
                            text(format!("No {} findings detected", filter.label()))
                                .key("ok-title")
                                .font(ext.item_title)
                                .color(k.c.text_strong)
                                .wrap()
                                .w_full(),
                        ),
                )
                .build(k, ext),
        );
    }

    list
}

/// Render the Watchtower right-hand finding inspector & category breakdown pane
/// (Seam W4-S5 frozen signature).
#[must_use]
pub fn inspector_view(unlocked: &ZeroizingVaultState, k: &Kit, ext: &ArxiphExt) -> El {
    let wt = &unlocked.feature_views.watchtower;
    let mut body = col()
        .key("watchtower/inspector-body")
        .w_full()
        .padding(20.0)
        .gap(14.0);

    let selected_finding = wt.report.as_ref().and_then(|report| {
        wt.selected_finding_index
            .and_then(|idx| report.findings.get(idx))
            .or_else(|| {
                report
                    .findings
                    .iter()
                    .find(|finding| wt.filter.matches_finding(finding))
            })
            .or_else(|| report.findings.first())
    });

    if let Some(finding) = selected_finding {
        let item_id = finding.item_id;
        let (sev_label, sev_tone, sev_icon) = severity_presentation(finding.severity);
        let (cat_label, detail_copy, remediation, docs_url) = finding_copy(finding);

        let mut detail_card = field_card("watchtower/inspector-detail")
            .title("FINDING")
            .gap(10.0)
            .child(
                text(finding.item_title.as_str())
                    .key("watchtower/inspector-title")
                    .font(ext.display_h2)
                    .color(k.c.text_strong)
                    .wrap()
                    .w_full(),
            )
            .child(
                row()
                    .key("watchtower/inspector-badges")
                    .w_full()
                    .gap(6.0)
                    .flex_wrap()
                    .items_center()
                    .child(status_pill(
                        "severity",
                        sev_label,
                        Some(sev_icon),
                        sev_tone,
                        k,
                        ext,
                    ))
                    .child(status_pill(
                        "category",
                        cat_label,
                        Some(issue_icon(&finding.issue)),
                        PillTone::Muted,
                        k,
                        ext,
                    )),
            )
            .child(
                text(detail_copy)
                    .key("watchtower/inspector-summary")
                    .font(k.ty.ui)
                    .color(k.c.text_base)
                    .wrap()
                    .w_full(),
            )
            .child(
                Callout::info()
                    .title("Recommended Action")
                    .description(remediation)
                    .icon(&icons::raw::SHIELD_CHECK)
                    .build(k)
                    .key("watchtower/inspector-remediation"),
            );

        if let Some(url) = docs_url {
            let open_url = url.clone();
            let can_open = open_url.starts_with("https://");
            detail_card = detail_card.child(
                field_row(
                    "watchtower/inspector-docs",
                    "Setup guide",
                    row()
                        .key("docs-inner")
                        .w_full()
                        .gap(8.0)
                        .items_center()
                        .child(
                            text(url)
                                .key("docs-url")
                                .font(ext.secret_mono)
                                .color(k.c.text_muted)
                                .truncate()
                                .grow(1.0)
                                .min_w(0.0),
                        )
                        .child(
                            crate::views::components::scroll_safe_disabled(
                                Button::new("Open Guide")
                                    .variant(ButtonVariant::Outline)
                                    .control_size(ControlSize::Small)
                                    .icon(&icons::raw::EXTERNAL_LINK)
                                    .press_on_return(true)
                                    .on_press(move |_s: &mut AppState, tx: &mut Tx| {
                                        if open_url.starts_with("https://") {
                                            let _ = tx.open_url(&open_url);
                                        }
                                    }),
                                !can_open,
                                ButtonVariant::Outline,
                                k,
                            )
                            .build(k)
                            .key("watchtower/inspector-docs-open-btn"),
                        ),
                )
                .build(k),
            );
        }

        detail_card = detail_card.child(
            compact_button(
                "Open Affected Vault Item",
                ButtonVariant::Contrast,
                Some(&icons::raw::KEY),
                false,
                k,
                move |s: &mut AppState, tx: &mut Tx| {
                    s.select_nav(NavSection::All);
                    s.select_item(item_id, tx);
                    tx.announce("Opened affected vault item", LiveRegion::Polite);
                },
            )
            .key("watchtower/inspector-open-item-btn")
            .w_full(),
        );

        body = body
            .child(detail_card.build(k, ext))
            .child(quantum_exposure_card(&wt.quantum_exposure, false, k, ext));
    } else {
        if wt.quantum_exposure.is_vault_clear() {
            body = body.child(
                Callout::success()
                    .title("All Checked Items Look Healthy")
                    .description(
                        "No findings match the current filter. Run an offline audit or opt-in HIBP scan anytime to re-check your vault.",
                    )
                    .icon(&icons::raw::CIRCLE_CHECK)
                    .build(k)
                    .key("watchtower/inspector-empty"),
            );
        } else {
            body = body.child(
                Callout::info()
                    .title("Password Hygiene Clear · Review Quantum Exposure")
                    .description(
                        "No weak, reused, or breached passwords match the current filter. Review classical public-key items below.",
                    )
                    .icon(&icons::raw::SHIELD_ALERT)
                    .build(k)
                    .key("watchtower/inspector-empty"),
            );
        }
        body = body.child(quantum_exposure_card(&wt.quantum_exposure, false, k, ext));
    }

    if let Some(report) = &wt.report {
        body = body.child(category_breakdown_card(report, k, ext));
    }

    col()
        .key("watchtower/inspector-root")
        .w_full()
        .h_full()
        .min_h(0.0)
        .fill(k.c.layer_01)
        .scroll(ScrollSpec::default())
        .child(body)
}

fn hero_score_card(report: &WatchtowerReport, k: &Kit, ext: &ArxiphExt) -> El {
    let score = report.summary.health_score;
    let (score_color, status_label, status_tone, status_icon) = score_presentation(score, k);
    let track_color = k.alpha(score_color, 0.2);

    let critical_count = report
        .findings
        .iter()
        .filter(|f| f.severity == IssueSeverity::Critical)
        .count();
    let warning_count = report
        .findings
        .iter()
        .filter(|f| f.severity == IssueSeverity::Warning)
        .count();
    let info_count = report
        .findings
        .iter()
        .filter(|f| f.severity == IssueSeverity::Info)
        .count();

    let gauge = ProgressCircle::new(f32::from(score) / 100.0)
        .size(48.0)
        .thickness(5.0)
        .color(score_color)
        .track_color(track_color)
        .label("Vault Health Score")
        .value_text(format!("{score} out of 100"))
        .build(k)
        .key("watchtower/score-ring");

    col()
        .key("watchtower/hero-card")
        .w_full()
        .padding(12.0)
        .gap(8.0)
        .radius(12.0)
        .fill(k.c.bg_base)
        .border(1.0, card_border(k))
        .child(
            row()
                .key("watchtower/hero-top")
                .w_full()
                .gap(14.0)
                .items_center()
                .child(gauge)
                .child(
                    col()
                        .key("watchtower/hero-copy")
                        .grow(1.0)
                        .min_w(0.0)
                        .gap(6.0)
                        .child(
                            row()
                                .key("watchtower/hero-score-row")
                                .w_full()
                                .gap(10.0)
                                .items_center()
                                .flex_wrap()
                                .child(
                                    text(format!("{score} / 100"))
                                        .key("watchtower/score-value")
                                        .font(ext.display_h2)
                                        .color(k.c.text_strong),
                                )
                                .child(status_pill(
                                    "watchtower/score-status-badge",
                                    status_label,
                                    Some(status_icon),
                                    status_tone,
                                    k,
                                    ext,
                                ))
                                .child(
                                    text(format!(
                                        "{} item(s) audited",
                                        report.summary.total_items_scanned
                                    ))
                                    .key("watchtower/scanned-count")
                                    .font(k.ty.text_xsmall)
                                    .color(k.c.text_muted),
                                ),
                        )
                        .child(
                            row()
                                .key("watchtower/severity-counts")
                                .w_full()
                                .gap(6.0)
                                .flex_wrap()
                                .items_center()
                                .child(status_pill(
                                    "watchtower/count-critical",
                                    format!("{critical_count} Critical"),
                                    Some(&icons::raw::OCTAGON_ALERT),
                                    if critical_count > 0 {
                                        PillTone::Danger
                                    } else {
                                        PillTone::Muted
                                    },
                                    k,
                                    ext,
                                ))
                                .child(status_pill(
                                    "watchtower/count-warning",
                                    format!("{warning_count} Warnings"),
                                    Some(&icons::raw::TRIANGLE_ALERT),
                                    if warning_count > 0 {
                                        PillTone::Warning
                                    } else {
                                        PillTone::Muted
                                    },
                                    k,
                                    ext,
                                ))
                                .child(status_pill(
                                    "watchtower/count-info",
                                    format!("{info_count} Info"),
                                    Some(&icons::raw::INFO),
                                    PillTone::Muted,
                                    k,
                                    ext,
                                )),
                        ),
                ),
        )
        .child(
            Divider::horizontal()
                .build(k)
                .key("watchtower/hero-divider"),
        )
        .child(watchtower_summary_rows(report, k, ext))
}

fn filter_pills_row(report: &WatchtowerReport, active: WatchtowerFilter, k: &Kit) -> El {
    let mut pills = row()
        .key("watchtower/filters")
        .role("tablist")
        .label("Watchtower finding filters")
        .w_full()
        .gap(6.0)
        .flex_wrap()
        .items_center();

    for &filter in WatchtowerFilter::ALL {
        let count = filter.count_in_report(report);
        let is_active = active == filter;
        pills = pills.child(
            Button::new(format!("{} ({count})", filter.label()))
                .variant(if is_active {
                    ButtonVariant::Contrast
                } else {
                    ButtonVariant::Outline
                })
                .control_size(ControlSize::Small)
                .press_on_return(true)
                .on_press(move |s: &mut AppState| {
                    if let Some(u) = s.unlocked_mut() {
                        u.feature_views.watchtower.filter = filter;
                        u.feature_views.watchtower.selected_finding_index =
                            u.feature_views.watchtower.report.as_ref().and_then(|r| {
                                r.findings
                                    .iter()
                                    .position(|finding| filter.matches_finding(finding))
                            });
                    }
                })
                .build(k)
                .key(format!("watchtower/filter/{}", filter.slug()))
                .a11y_selected(is_active),
        );
    }

    pills
}

fn hibp_privacy_card(
    opt_in: bool,
    scanning: bool,
    last_error: Option<&str>,
    k: &Kit,
    ext: &ArxiphExt,
) -> El {
    let mut card = field_card("watchtower/hibp-card")
        .title("BREACH SCREENING")
        .gap(8.0)
        .child(
            row()
                .key("watchtower/hibp-privacy-callout")
                .w_full()
                .gap(8.0)
                .items_center()
                .child(icons::shield(14.0, k.c.icon_accent).key("hibp-shield").a11y_hidden())
                .child(
                    text(
                        "Opt-in HIBP k-anonymity: sends only a 5-char SHA-1 prefix with Add-Padding: true over PQ TLS (X25519MLKEM768).",
                    )
                    .key("watchtower/hibp-privacy-text")
                    .font(k.ty.text_xsmall)
                    .color(k.c.text_muted)
                    .wrap()
                    .grow(1.0)
                    .min_w(0.0),
                ),
        )
        .child(
            row()
                .key("watchtower/hibp-controls")
                .w_full()
                .gap(10.0)
                .items_center()
                .justify_between()
                .flex_wrap()
                .child(
                    Switch::new(opt_in)
                        .label("Allow opt-in HIBP range queries")
                        .on_toggle(|s: &mut AppState| {
                            if let Some(u) = s.unlocked_mut() {
                                u.feature_views.watchtower.hibp_opt_in =
                                    !u.feature_views.watchtower.hibp_opt_in;
                                u.feature_views.watchtower.last_hibp_error = None;
                            }
                        })
                        .build(k)
                        .key("watchtower/hibp-opt-in-switch"),
                )
                .child(
                    crate::views::components::scroll_safe_disabled(
                        Button::new(if scanning {
                            "Scanning HIBP..."
                        } else {
                            "Run HIBP Breach Scan"
                        })
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Small)
                        .icon(&icons::raw::SHIELD_ALERT)
                        .press_on_return(true)
                        .on_press(|s: &mut AppState, tx: &mut Tx| {
                            if let Some(u) = s.unlocked_mut() {
                                if !u.feature_views.watchtower.hibp_opt_in {
                                    return;
                                }
                                u.feature_views.watchtower.hibp_scanning = true;
                                u.feature_views.watchtower.last_hibp_error = None;
                            }
                            dispatch_feature_views_command(
                                s,
                                FeatureViewsCommand::RunOptInHibpScan,
                                tx,
                            );
                        }),
                        !opt_in || scanning,
                        ButtonVariant::Outline,
                        k,
                    )
                    .build(k)
                    .key("watchtower/hibp-scan-btn"),
                ),
        );

    if let Some(err) = last_error {
        card = card.child(
            Callout::warning()
                .title("HIBP Scan Notice")
                .description(err.to_owned())
                .icon(&icons::raw::TRIANGLE_ALERT)
                .role("alert")
                .build(k)
                .key("watchtower/hibp-error"),
        );
    }

    card.build(k, ext)
}

fn findings_list(
    report: &WatchtowerReport,
    filter: WatchtowerFilter,
    selected_idx: Option<usize>,
    k: &Kit,
    ext: &ArxiphExt,
) -> El {
    let mut list = col()
        .key("watchtower/findings")
        .role("list")
        .label("Watchtower findings")
        .w_full()
        .gap(8.0);
    let mut shown = 0usize;

    for (orig_idx, finding) in report.findings.iter().enumerate() {
        if !filter.matches_finding(finding) {
            continue;
        }
        shown += 1;
        let selected = selected_idx == Some(orig_idx);
        list = list.child(finding_row(finding, orig_idx, selected, k, ext));
    }

    if shown == 0 {
        list = list.child(
            field_card("watchtower/findings-empty")
                .gap(6.0)
                .child(
                    col()
                        .key("watchtower/findings-empty-inner")
                        .w_full()
                        .py(8.0)
                        .items_center()
                        .gap(6.0)
                        .child(icons::circle_check(24.0, k.c.success.icon).key("ok-icon"))
                        .child(
                            text(format!("No {} findings detected", filter.label()))
                                .key("ok-title")
                                .font(ext.item_title)
                                .color(k.c.text_strong),
                        ),
                )
                .build(k, ext),
        );
    }

    list
}

fn finding_row(
    finding: &WatchtowerFinding,
    orig_idx: usize,
    selected: bool,
    k: &Kit,
    ext: &ArxiphExt,
) -> El {
    let (sev_label, sev_tone, sev_icon) = severity_presentation(finding.severity);
    let (cat_label, summary_line, _, _) = finding_copy(finding);
    let row_label = format!("{} — {sev_label}: {cat_label}", finding.item_title);

    row()
        .key(format!("watchtower/finding/{orig_idx}"))
        .role("button")
        .label(row_label)
        .a11y_selected(selected)
        .focusable(true)
        .press_on_return()
        .w_full()
        .px(14.0)
        .py(11.0)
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
                u.feature_views.watchtower.selected_finding_index = Some(orig_idx);
            }
        })
        .child(
            col()
                .key("info")
                .grow(1.0)
                .min_w(0.0)
                .gap(3.0)
                .child(
                    text(finding.item_title.as_str())
                        .key("item-title")
                        .font(ext.item_title)
                        .color(k.c.text_strong)
                        .truncate()
                        .w_full(),
                )
                .child(
                    text(format!("{cat_label} · {summary_line}"))
                        .key("summary")
                        .font(ext.item_subtitle)
                        .color(k.c.text_muted)
                        .truncate()
                        .w_full(),
                ),
        )
        .child(
            row()
                .key("trailing")
                .gap(8.0)
                .items_center()
                .child(status_pill(
                    "sev-badge",
                    sev_label,
                    Some(sev_icon),
                    sev_tone,
                    k,
                    ext,
                ))
                .child(icons::chevron_right(14.0, k.c.icon_faint).key("chevron")),
        )
}

fn category_breakdown_card(report: &WatchtowerReport, k: &Kit, ext: &ArxiphExt) -> El {
    let s = &report.summary;
    let rows: [(&str, &str, usize, &'static Icon); 8] = [
        (
            "breached",
            "Breached (HIBP)",
            s.breached_count,
            &icons::raw::OCTAGON_ALERT,
        ),
        (
            "weak",
            "Weak Passwords",
            s.weak_count,
            &icons::raw::SHIELD_ALERT,
        ),
        (
            "reused",
            "Reused Passwords",
            s.reused_count,
            &icons::raw::COPY,
        ),
        (
            "insecure",
            "Insecure HTTP URIs",
            s.insecure_uri_count,
            &icons::raw::GLOBE,
        ),
        (
            "cards",
            "Expiring / Expired Cards",
            s.expiring_card_count,
            &icons::raw::CREDIT_CARD,
        ),
        ("aged", "Aged Passwords", s.aged_count, &icons::raw::CLOCK),
        (
            "missing-2fa",
            "Missing 2FA",
            s.missing_2fa_count,
            &icons::raw::KEY_ROUND,
        ),
        (
            "passkey-available",
            "Passkey Available",
            s.passkey_available_count,
            &icons::raw::FINGERPRINT_PATTERN,
        ),
    ];

    let divider_color = card_border(k);
    let total = rows.len();
    let mut card = field_card("watchtower/breakdown-card")
        .title("CATEGORY BREAKDOWN")
        .gap(0.0);

    for (idx, (slug, label, count, icon)) in rows.into_iter().enumerate() {
        let mut r = row()
            .key(format!("watchtower/breakdown/{slug}"))
            .w_full()
            .py(7.0)
            .gap(8.0)
            .items_center()
            .justify_between()
            .child(
                row()
                    .key("label-group")
                    .gap(6.0)
                    .items_center()
                    .grow(1.0)
                    .min_w(0.0)
                    .child(icons::render(icon, 14.0, k.c.icon_muted).key("icon"))
                    .child(
                        text(label)
                            .key("label")
                            .font(k.ty.ui_compact)
                            .color(k.c.text_base)
                            .truncate()
                            .grow(1.0)
                            .min_w(0.0),
                    ),
            )
            .child(status_pill(
                "count",
                count.to_string(),
                None,
                if count > 0 {
                    PillTone::Warning
                } else {
                    PillTone::Muted
                },
                k,
                ext,
            ));

        if idx + 1 < total {
            r = r.border_sides([0.0, 0.0, 1.0, 0.0], divider_color);
        }

        card = card.child(r);
    }

    card.build(k, ext)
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

fn score_presentation(score: u8, k: &Kit) -> (Color, &'static str, PillTone, &'static Icon) {
    if score >= 85 {
        (
            k.c.success.fg,
            "Strong Health",
            PillTone::Success,
            &icons::raw::SHIELD_CHECK,
        )
    } else if score >= 60 {
        (
            k.c.warning.fg,
            "Needs Attention",
            PillTone::Warning,
            &icons::raw::SHIELD_ALERT,
        )
    } else {
        (
            k.c.danger.fg,
            "At Risk",
            PillTone::Danger,
            &icons::raw::OCTAGON_ALERT,
        )
    }
}

fn severity_presentation(severity: IssueSeverity) -> (&'static str, PillTone, &'static Icon) {
    match severity {
        IssueSeverity::Critical => ("Critical", PillTone::Danger, &icons::raw::OCTAGON_ALERT),
        IssueSeverity::Warning => ("Warning", PillTone::Warning, &icons::raw::TRIANGLE_ALERT),
        IssueSeverity::Info => ("Info", PillTone::Muted, &icons::raw::INFO),
    }
}

fn issue_icon(issue: &WatchtowerIssueKind) -> &'static Icon {
    match issue {
        WatchtowerIssueKind::WeakPassword { .. } => &icons::raw::SHIELD_ALERT,
        WatchtowerIssueKind::ReusedPassword { .. } => &icons::raw::COPY,
        WatchtowerIssueKind::AgedPassword { .. } => &icons::raw::CLOCK,
        WatchtowerIssueKind::InsecureHttpUri { .. } => &icons::raw::GLOBE,
        WatchtowerIssueKind::ExpiringCard { .. } => &icons::raw::CREDIT_CARD,
        WatchtowerIssueKind::MissingTwoFactor { .. } => &icons::raw::KEY_ROUND,
        WatchtowerIssueKind::PasskeyAvailable { .. } => &icons::raw::FINGERPRINT_PATTERN,
        WatchtowerIssueKind::BreachedPassword { .. } => &icons::raw::OCTAGON_ALERT,
    }
}

fn finding_copy(finding: &WatchtowerFinding) -> (&'static str, String, String, Option<String>) {
    match &finding.issue {
        WatchtowerIssueKind::WeakPassword { score, warning } => {
            let reason = warning
                .as_deref()
                .unwrap_or("Low estimated entropy against offline cracking");
            (
                "Weak Password",
                format!("zxcvbn score {score}/4 — {reason}"),
                "Open this item and replace the password using Arxiph's CSPRNG generator (20+ characters or 5+ Diceware words)."
                    .to_owned(),
                None,
            )
        }
        WatchtowerIssueKind::ReusedPassword {
            reuse_group_id,
            count,
        } => (
            "Reused Password",
            format!(
                "Shared across {count} vault items (group {}...)",
                reuse_group_id.chars().take(8).collect::<String>()
            ),
            "Generate a unique password for each account so a breach on one service cannot compromise others."
                .to_owned(),
            None,
        ),
        WatchtowerIssueKind::AgedPassword { age_days } => (
            "Aged Password",
            format!("Password has not been rotated in {age_days} days"),
            "Consider rotating this credential or enrolling a passkey / TOTP second factor."
                .to_owned(),
            None,
        ),
        WatchtowerIssueKind::InsecureHttpUri { uri } => (
            "Insecure HTTP URI",
            format!("Login URL uses plaintext http:// ({uri})"),
            "Verify whether the site supports HTTPS and update the saved URI to https:// to prevent credential interception."
                .to_owned(),
            None,
        ),
        WatchtowerIssueKind::ExpiringCard {
            exp_month,
            exp_year,
            expired,
        } => {
            let summary = if *expired {
                format!("Card expired ({exp_month:02}/{exp_year})")
            } else {
                format!("Card expires soon ({exp_month:02}/{exp_year})")
            };
            (
                if *expired {
                    "Expired Card"
                } else {
                    "Expiring Card"
                },
                summary,
                "Update the card's expiration date and CVV once your replacement card arrives."
                    .to_owned(),
                None,
            )
        }
        WatchtowerIssueKind::MissingTwoFactor { domain, docs_url } => (
            "Missing 2FA",
            format!("{domain} supports passkeys or TOTP two-factor authentication"),
            "Enroll a passkey or scan a TOTP QR code into this login item to strengthen account protection."
                .to_owned(),
            docs_url.clone(),
        ),
        WatchtowerIssueKind::PasskeyAvailable { domain, docs_url } => (
            "Passkey Available",
            format!("{domain} supports phishing-resistant WebAuthn passkeys"),
            "Upgrade this login by enrolling a passkey on the service and storing it directly in Arxiph."
                .to_owned(),
            docs_url.clone(),
        ),
        WatchtowerIssueKind::BreachedPassword { prevalence } => (
            "Breached Password",
            format!("Appeared {prevalence} time(s) in known public breach corpora (HIBP)"),
            "Change this password immediately on the target service and replace it in Arxiph with a freshly generated secret."
                .to_owned(),
            None,
        ),
    }
}

/// Reusable **Quantum exposure** section rendered in both Watchtower and Settings › Security.
///
/// Flags classical passkeys, SSH keys, and FIDO2 hardware keys (never TOTP or symmetric items),
/// shows the exact canonical empty state when no vault credentials depend on classical public-key
/// cryptography, and honestly lists Private Base's named ratchet exception and pending transport
/// paths (`"classical (pending Private Base)"`).
#[must_use]
pub(crate) fn quantum_exposure_card(
    report: &QuantumExposureReport,
    compact: bool,
    k: &Kit,
    ext: &ArxiphExt,
) -> El {
    let vault_count = report.vault_exposure_count();
    let header_badge = if report.is_vault_clear() {
        status_pill(
            "quantum-exposure/summary-badge",
            "No vault exposure",
            Some(&icons::raw::SHIELD_CHECK),
            PillTone::Success,
            k,
            ext,
        )
    } else {
        status_pill(
            "quantum-exposure/summary-badge",
            format!("{vault_count} {QUANTUM_EXPOSURE_CLASSICAL_BADGE}"),
            Some(&icons::raw::TRIANGLE_ALERT),
            PillTone::Warning,
            k,
            ext,
        )
        .help(QUANTUM_EXPOSURE_TOOLTIP)
    };

    let header = row()
        .key("quantum-exposure/header")
        .w_full()
        .gap(8.0)
        .flex_wrap()
        .items_center()
        .justify_between()
        .child(
            text(QUANTUM_EXPOSURE_SECTION_TITLE)
                .key("quantum-exposure/title")
                .font(ext.item_title)
                .color(k.c.text_strong),
        )
        .child(header_badge);

    let mut card = field_card("watchtower/quantum-exposure-card")
        .gap(8.0)
        .child(header)
        .child(
            text("Credentials, keys, and transport paths that still rely on classical public-key algorithms. Symmetric items and TOTP secrets are post-quantum safe.")
                .key("quantum-exposure/subtitle")
                .font(k.ty.text_xsmall)
                .color(k.c.text_muted)
                .wrap()
                .w_full(),
        );

    if report.vault_items.is_empty() {
        card = card.child(
            row()
                .key("quantum-exposure/empty-row")
                .role("status")
                .live_region(LiveRegion::Polite)
                .w_full()
                .px(10.0)
                .py(8.0)
                .gap(8.0)
                .items_center()
                .radius(8.0)
                .fill(k.c.layer_01)
                .border(1.0, card_border(k))
                .child(
                    icons::circle_check(16.0, k.c.success.icon)
                        .key("quantum-exposure/empty-icon")
                        .a11y_hidden(),
                )
                .child(
                    text(QUANTUM_EXPOSURE_EMPTY_STATE)
                        .key("quantum-exposure/empty-state")
                        .font(k.ty.ui)
                        .color(k.c.text_strong)
                        .wrap()
                        .grow(1.0)
                        .min_w(0.0),
                ),
        );
    } else {
        let mut vault_list = col().key("quantum-exposure/vault-list").w_full().gap(6.0);
        for entry in &report.vault_items {
            vault_list = vault_list.child(quantum_exposure_row(entry, compact, k, ext));
        }
        card = card.child(vault_list);
    }

    if !report.platform_exceptions.is_empty() {
        card = card
            .child(
                Divider::horizontal()
                    .build(k)
                    .key("quantum-exposure/platform-divider"),
            )
            .child(
                text("Sync & transport exceptions (Private Base)")
                    .key("quantum-exposure/platform-heading")
                    .font(k.ty.text_xsmall)
                    .color(k.c.text_muted)
                    .wrap()
                    .w_full(),
            );
        let mut platform_list = col()
            .key("quantum-exposure/platform-list")
            .w_full()
            .gap(6.0);
        for entry in &report.platform_exceptions {
            platform_list = platform_list.child(quantum_exposure_row(entry, compact, k, ext));
        }
        card = card.child(platform_list);
    }

    card.build(k, ext)
}

fn quantum_exposure_row(
    entry: &QuantumExposureEntry,
    compact: bool,
    k: &Kit,
    ext: &ArxiphExt,
) -> El {
    let badge = status_pill(
        format!("quantum-exposure/badge/{}", entry.id),
        QUANTUM_EXPOSURE_CLASSICAL_BADGE,
        Some(&icons::raw::TRIANGLE_ALERT),
        PillTone::Warning,
        k,
        ext,
    )
    .help(QUANTUM_EXPOSURE_TOOLTIP);

    let mut actions = row()
        .key(format!("quantum-exposure/actions/{}", entry.id))
        .gap(6.0)
        .flex_wrap()
        .items_center()
        .child(badge);
    if compact {
        actions = actions.w_full().justify_between();
    }

    if entry.can_rotate
        && let Some(item_id) = entry.item_id
    {
        let label = entry.rotate_label.as_deref().unwrap_or("Rotate");
        let rotate_btn = Button::new(label)
            .variant(ButtonVariant::Outline)
            .control_size(ControlSize::Small)
            .icon(&icons::raw::REFRESH_CW)
            .press_on_return(true)
            .on_press(move |s: &mut AppState, tx: &mut Tx| {
                s.select_nav(NavSection::All);
                s.select_item(item_id, tx);
                tx.announce("Opened item to rotate classical key", LiveRegion::Polite);
            })
            .build(k)
            .key(format!("quantum-exposure/rotate/{}", entry.id));
        actions = actions.child(rotate_btn);
    }

    let copy = col()
        .key(format!("quantum-exposure/copy/{}", entry.id))
        .grow(1.0)
        .min_w(0.0)
        .gap(2.0)
        .child(
            text(entry.title.as_str())
                .key("title")
                .font(ext.item_title)
                .color(k.c.text_strong)
                .wrap()
                .w_full(),
        )
        .child(
            text(entry.algorithm_label.as_str())
                .key("algorithm")
                .font(ext.secret_mono)
                .color(k.c.text_muted)
                .wrap()
                .w_full(),
        )
        .child(
            text(entry.reason.as_str())
                .key("reason")
                .font(k.ty.text_xsmall)
                .color(k.c.text_muted)
                .wrap()
                .w_full(),
        );

    let inner = if compact {
        col()
            .key(format!("quantum-exposure/row-inner/{}", entry.id))
            .w_full()
            .gap(6.0)
            .child(copy)
            .child(actions)
    } else {
        row()
            .key(format!("quantum-exposure/row-inner/{}", entry.id))
            .w_full()
            .gap(10.0)
            .items_start()
            .justify_between()
            .child(copy)
            .child(actions)
    };

    col()
        .key(format!("quantum-exposure/row/{}", entry.id))
        .w_full()
        .px(10.0)
        .py(7.0)
        .radius(8.0)
        .fill(k.c.layer_01)
        .border(1.0, card_border(k))
        .child(inner)
}
