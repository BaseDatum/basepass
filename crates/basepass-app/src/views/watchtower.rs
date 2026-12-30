// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Watchtower security dashboard views (`"watchtower/root"`, `"watchtower/hero-card"`,
//! `"watchtower/filters"`, `"watchtower/hibp-card"`, `"watchtower/findings"`,
//! `"watchtower/inspector-root"`).
//!
//! Displays the overall 0..=100 vault health score gauge (`ProgressCircle`), severity counts
//! paired with icons + text (WCAG 1.4.1), category filter pills, an explicit opt-in HIBP
//! k-anonymity privacy card (5-char SHA-1 prefix + `Add-Padding: true` over PQ TLS), and
//! actionable finding rows that jump directly to the affected vault item.

use basepass_theme::{BasePassExt, Kit, icons};
use basepass_watchtower::{
    IssueSeverity, WatchtowerFinding, WatchtowerIssueKind, WatchtowerReport,
};
use rune::{Color, El, Icon, LiveRegion, ScrollSpec, Tx, col, row, text};
use rune_kit_core::{
    Badge, BadgeVariant, Button, ButtonVariant, Callout, ControlSize, Divider, ProgressCircle,
    Switch,
};

use crate::responsive_state::MOBILE_TOUCH_TARGET_PT;
use crate::state::{AppState, NavSection, ZeroizingVaultState};
use crate::views::responsive::{compact_button, compact_inspector_button, compact_switch_row};
use crate::w4_views_state::{W4ViewsCommand, WatchtowerFilter, dispatch_w4_views_command};

/// Render the Watchtower security dashboard main pane (Seam W4-S5 frozen signature).
#[must_use]
pub fn main_view(unlocked: &ZeroizingVaultState, k: &Kit, ext: &BasePassExt) -> El {
    let wt = &unlocked.w4_views.watchtower;

    let header = row()
        .key("watchtower/header")
        .w_full()
        .px(16.0)
        .py(12.0)
        .gap(8.0)
        .items_center()
        .justify_between()
        .child(
            col()
                .key("watchtower/header-copy")
                .grow(1.0)
                .min_w(0.0)
                .gap(2.0)
                .child(
                    text("Watchtower Security Dashboard")
                        .key("watchtower/title")
                        .font(k.ty.ui_medium)
                        .color(k.c.text_strong),
                )
                .child(
                    text("Offline vault hygiene checks plus opt-in padded HIBP breach screening.")
                        .key("watchtower/subtitle")
                        .font(k.ty.text_xsmall)
                        .color(k.c.text_muted)
                        .truncate()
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
                    dispatch_w4_views_command(s, W4ViewsCommand::RunOfflineWatchtower, tx);
                })
                .build(k)
                .key("watchtower/refresh-btn"),
        );

    let mut content = col()
        .key("watchtower/content")
        .w_full()
        .padding(16.0)
        .gap(14.0);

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
                col()
                    .key("watchtower/empty-report")
                    .w_full()
                    .padding(24.0)
                    .items_center()
                    .gap(10.0)
                    .radius(k.radius.lg)
                    .fill(k.c.layer_01)
                    .border_gradient(1.0, ext.rim_specular, k.c.border_base)
                    .child(icons::shield_check(30.0, k.c.icon_accent).key("empty-icon"))
                    .child(
                        text("No Watchtower audit run yet")
                            .key("empty-title")
                            .font(k.ty.ui_medium)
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
                                dispatch_w4_views_command(
                                    s,
                                    W4ViewsCommand::RunOfflineWatchtower,
                                    tx,
                                );
                            })
                            .build(k)
                            .key("watchtower/empty-run-btn"),
                    ),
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
        .fill(k.c.bg_base)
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
pub fn compact_main_view(unlocked: &ZeroizingVaultState, k: &Kit, ext: &BasePassExt) -> El {
    let wt = &unlocked.w4_views.watchtower;

    let header = col()
        .key("watchtower/header")
        .w_full()
        .px(14.0)
        .py(12.0)
        .gap(8.0)
        .child(
            text("Watchtower Security Dashboard")
                .key("watchtower/title")
                .font(k.ty.ui_medium)
                .color(k.c.text_strong)
                .wrap()
                .w_full(),
        )
        .child(
            text("Offline vault hygiene checks plus opt-in padded HIBP breach screening.")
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
                            dispatch_w4_views_command(s, W4ViewsCommand::RunOfflineWatchtower, tx);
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
        content = content
            .child(compact_hero_score_card(report, k, ext))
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
        content = content
            .child(
                col()
                    .key("watchtower/empty-report")
                    .role("status")
                    .live_region(LiveRegion::Polite)
                    .w_full()
                    .padding(16.0)
                    .items_center()
                    .gap(10.0)
                    .radius(k.radius.lg)
                    .fill(k.c.layer_01)
                    .border_gradient(1.0, ext.rim_specular, k.c.border_base)
                    .child(icons::shield_check(28.0, k.c.icon_accent).key("empty-icon"))
                    .child(
                        text("No Watchtower audit run yet")
                            .key("empty-title")
                            .font(k.ty.ui_medium)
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
                                dispatch_w4_views_command(
                                    s,
                                    W4ViewsCommand::RunOfflineWatchtower,
                                    tx,
                                );
                            },
                        )
                        .key("watchtower/empty-run-btn")
                        .w_full(),
                    ),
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
        .fill(k.c.bg_base)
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

fn compact_hero_score_card(report: &WatchtowerReport, k: &Kit, ext: &BasePassExt) -> El {
    let score = report.summary.health_score;
    let (score_color, status_label, status_variant, status_icon) = score_presentation(score, k);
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
        .size(56.0)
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
        .padding(14.0)
        .gap(10.0)
        .radius(k.radius.lg)
        .fill(k.c.layer_01)
        .border_gradient(1.0, ext.rim_specular, k.c.border_base)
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
                        .child(
                            Badge::new(status_label)
                                .variant(status_variant)
                                .icon(status_icon)
                                .truncate()
                                .build(k)
                                .key("watchtower/score-status-badge")
                                .max_w_full(),
                        )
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
            row()
                .key("watchtower/severity-counts")
                .w_full()
                .gap(6.0)
                .flex_wrap()
                .items_center()
                .child(
                    Badge::new(format!("{critical_count} Critical"))
                        .variant(if critical_count > 0 {
                            BadgeVariant::Danger
                        } else {
                            BadgeVariant::Subtle
                        })
                        .icon(&icons::raw::OCTAGON_ALERT)
                        .truncate()
                        .build(k)
                        .key("watchtower/count-critical")
                        .max_w_full(),
                )
                .child(
                    Badge::new(format!("{warning_count} Warnings"))
                        .variant(if warning_count > 0 {
                            BadgeVariant::Warning
                        } else {
                            BadgeVariant::Subtle
                        })
                        .icon(&icons::raw::TRIANGLE_ALERT)
                        .truncate()
                        .build(k)
                        .key("watchtower/count-warning")
                        .max_w_full(),
                )
                .child(
                    Badge::new(format!("{info_count} Info"))
                        .variant(BadgeVariant::Subtle)
                        .icon(&icons::raw::INFO)
                        .truncate()
                        .build(k)
                        .key("watchtower/count-info")
                        .max_w_full(),
                ),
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
                        u.w4_views.watchtower.filter = filter;
                        u.w4_views.watchtower.selected_finding_index =
                            u.w4_views.watchtower.report.as_ref().and_then(|r| {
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
    ext: &BasePassExt,
) -> El {
    let mut card = col()
        .key("watchtower/hibp-card")
        .w_full()
        .padding(14.0)
        .gap(10.0)
        .radius(k.radius.lg)
        .fill(k.c.layer_01)
        .border_gradient(1.0, ext.rim_specular, k.c.border_base)
        .child(
            Callout::info()
                .title("Opt-In Breach Screening (HIBP k-Anonymity + PQ TLS)")
                .description(
                    "Disabled by default. When enabled, BasePass sends only the first 5 uppercase SHA-1 hex characters with Add-Padding: true over post-quantum rustls TLS (X25519MLKEM768). Plaintext passwords and 35-character suffixes never leave your device.",
                )
                .icon(&icons::raw::SHIELD)
                .build(k)
                .key("watchtower/hibp-privacy-callout"),
        )
        .child(compact_switch_row(
            "watchtower/hibp-controls",
            "watchtower/hibp-opt-in-switch",
            "Allow opt-in HIBP range queries",
            opt_in,
            k,
            |s: &mut AppState, tx: &mut Tx| {
                let enabled = if let Some(u) = s.unlocked_mut() {
                    u.w4_views.watchtower.hibp_opt_in = !u.w4_views.watchtower.hibp_opt_in;
                    u.w4_views.watchtower.last_hibp_error = None;
                    u.w4_views.watchtower.hibp_opt_in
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
                        if !u.w4_views.watchtower.hibp_opt_in {
                            return;
                        }
                        u.w4_views.watchtower.hibp_scanning = true;
                        u.w4_views.watchtower.last_hibp_error = None;
                    }
                    dispatch_w4_views_command(s, W4ViewsCommand::RunOptInHibpScan, tx);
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

    card
}

fn compact_findings_list(
    report: &WatchtowerReport,
    filter: WatchtowerFilter,
    selected_idx: Option<usize>,
    k: &Kit,
    ext: &BasePassExt,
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
        let (sev_label, sev_variant, sev_icon) = severity_presentation(finding.severity);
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
                .min_h(MOBILE_TOUCH_TARGET_PT)
                .px(12.0)
                .py(10.0)
                .gap(6.0)
                .radius(k.radius.lg)
                .fill(if selected {
                    ext.primary_soft
                } else {
                    k.c.layer_01
                })
                .hover_fill(if selected {
                    ext.primary_soft
                } else {
                    k.c.hover
                })
                .press_fill(k.c.pressed)
                .border_gradient(1.0, ext.rim_specular, k.c.border_base)
                .on_press(move |s: &mut AppState, tx: &mut Tx| {
                    if let Some(u) = s.unlocked_mut() {
                        u.w4_views.watchtower.selected_finding_index = Some(orig_idx);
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
                                .font(k.ty.ui_medium)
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
                        .child(
                            Badge::new(sev_label)
                                .variant(sev_variant)
                                .icon(sev_icon)
                                .truncate()
                                .build(k)
                                .key("sev-badge")
                                .max_w_full(),
                        )
                        .child(
                            Badge::new(cat_label)
                                .variant(BadgeVariant::Subtle)
                                .icon(issue_icon(&finding.issue))
                                .truncate()
                                .build(k)
                                .key("cat-badge")
                                .max_w_full(),
                        ),
                )
                .child(
                    text(summary_line)
                        .key("summary")
                        .font(k.ty.text_xsmall)
                        .color(k.c.text_muted)
                        .wrap()
                        .w_full(),
                ),
        );
    }

    if shown == 0 {
        list = list.child(
            col()
                .key("watchtower/findings-empty")
                .role("status")
                .live_region(LiveRegion::Polite)
                .w_full()
                .padding(16.0)
                .items_center()
                .gap(6.0)
                .radius(k.radius.lg)
                .fill(k.c.layer_01)
                .child(icons::circle_check(24.0, k.c.success.icon).key("ok-icon"))
                .child(
                    text(format!("No {} findings detected", filter.label()))
                        .key("ok-title")
                        .font(k.ty.ui_medium)
                        .color(k.c.text_strong)
                        .wrap()
                        .w_full(),
                ),
        );
    }

    list
}

/// Render the Watchtower right-hand finding inspector & category breakdown pane
/// (Seam W4-S5 frozen signature).
#[must_use]
pub fn inspector_view(unlocked: &ZeroizingVaultState, k: &Kit, ext: &BasePassExt) -> El {
    let wt = &unlocked.w4_views.watchtower;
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
        let (sev_label, sev_variant, sev_icon) = severity_presentation(finding.severity);
        let (cat_label, detail_copy, remediation, docs_url) = finding_copy(finding);

        let mut detail_card = col()
            .key("watchtower/inspector-detail")
            .w_full()
            .padding(14.0)
            .gap(10.0)
            .radius(k.radius.lg)
            .fill(k.c.layer_01)
            .border_gradient(1.0, ext.rim_specular, k.c.border_base)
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
                    .child(
                        Badge::new(sev_label)
                            .variant(sev_variant)
                            .icon(sev_icon)
                            .truncate()
                            .build(k)
                            .key("severity")
                            .max_w_full(),
                    )
                    .child(
                        Badge::new(cat_label)
                            .variant(BadgeVariant::Subtle)
                            .icon(issue_icon(&finding.issue))
                            .truncate()
                            .build(k)
                            .key("category")
                            .max_w_full(),
                    ),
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
            detail_card = detail_card.child(
                row()
                    .key("watchtower/inspector-docs")
                    .w_full()
                    .gap(6.0)
                    .items_center()
                    .child(icons::external_link(14.0, k.c.icon_accent).key("docs-icon"))
                    .child(
                        text(format!("2FA setup guide: {url}"))
                            .key("docs-url")
                            .font(ext.secret_mono)
                            .color(k.c.text_muted)
                            .truncate()
                            .grow(1.0)
                            .min_w(0.0),
                    ),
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

        body = body.child(detail_card);
    } else {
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
    }

    if let Some(report) = &wt.report {
        body = body.child(category_breakdown_card(report, k, ext));
    }

    col()
        .key("watchtower/inspector-root")
        .w_full()
        .h_full()
        .min_h(0.0)
        .fill(k.c.bg_base)
        .scroll(ScrollSpec::default())
        .child(body)
}

fn hero_score_card(report: &WatchtowerReport, k: &Kit, ext: &BasePassExt) -> El {
    let score = report.summary.health_score;
    let (score_color, status_label, status_variant, status_icon) = score_presentation(score, k);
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
        .size(64.0)
        .thickness(5.5)
        .color(score_color)
        .track_color(track_color)
        .label("Vault Health Score")
        .value_text(format!("{score} out of 100"))
        .build(k)
        .key("watchtower/score-ring");

    row()
        .key("watchtower/hero-card")
        .w_full()
        .padding(16.0)
        .gap(16.0)
        .items_center()
        .radius(k.radius.lg)
        .fill(k.c.layer_01)
        .border_gradient(1.0, ext.rim_specular, k.c.border_base)
        .child(gauge)
        .child(
            col()
                .key("watchtower/hero-copy")
                .grow(1.0)
                .min_w(0.0)
                .gap(8.0)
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
                        .child(
                            Badge::new(status_label)
                                .variant(status_variant)
                                .icon(status_icon)
                                .build(k)
                                .key("watchtower/score-status-badge"),
                        )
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
                        .child(
                            Badge::new(format!("{critical_count} Critical"))
                                .variant(if critical_count > 0 {
                                    BadgeVariant::Danger
                                } else {
                                    BadgeVariant::Subtle
                                })
                                .icon(&icons::raw::OCTAGON_ALERT)
                                .build(k)
                                .key("watchtower/count-critical"),
                        )
                        .child(
                            Badge::new(format!("{warning_count} Warnings"))
                                .variant(if warning_count > 0 {
                                    BadgeVariant::Warning
                                } else {
                                    BadgeVariant::Subtle
                                })
                                .icon(&icons::raw::TRIANGLE_ALERT)
                                .build(k)
                                .key("watchtower/count-warning"),
                        )
                        .child(
                            Badge::new(format!("{info_count} Info"))
                                .variant(BadgeVariant::Subtle)
                                .icon(&icons::raw::INFO)
                                .build(k)
                                .key("watchtower/count-info"),
                        ),
                ),
        )
}

fn filter_pills_row(report: &WatchtowerReport, active: WatchtowerFilter, k: &Kit) -> El {
    let mut pills = row()
        .key("watchtower/filters")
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
                        u.w4_views.watchtower.filter = filter;
                        u.w4_views.watchtower.selected_finding_index =
                            u.w4_views.watchtower.report.as_ref().and_then(|r| {
                                r.findings
                                    .iter()
                                    .position(|finding| filter.matches_finding(finding))
                            });
                    }
                })
                .build(k)
                .key(format!("watchtower/filter/{}", filter.slug())),
        );
    }

    pills
}

fn hibp_privacy_card(
    opt_in: bool,
    scanning: bool,
    last_error: Option<&str>,
    k: &Kit,
    ext: &BasePassExt,
) -> El {
    let mut card = col()
        .key("watchtower/hibp-card")
        .w_full()
        .padding(14.0)
        .gap(10.0)
        .radius(k.radius.lg)
        .fill(k.c.layer_01)
        .border_gradient(1.0, ext.rim_specular, k.c.border_base)
        .child(
            Callout::info()
                .title("Opt-In Breach Screening (HIBP k-Anonymity + PQ TLS)")
                .description(
                    "Disabled by default. When enabled, BasePass sends only the first 5 uppercase SHA-1 hex characters with Add-Padding: true over post-quantum rustls TLS (X25519MLKEM768). Plaintext passwords and 35-character suffixes never leave your device.",
                )
                .icon(&icons::raw::SHIELD)
                .build(k)
                .key("watchtower/hibp-privacy-callout"),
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
                                u.w4_views.watchtower.hibp_opt_in =
                                    !u.w4_views.watchtower.hibp_opt_in;
                                u.w4_views.watchtower.last_hibp_error = None;
                            }
                        })
                        .build(k)
                        .key("watchtower/hibp-opt-in-switch"),
                )
                .child(
                    Button::new(if scanning {
                        "Scanning HIBP..."
                    } else {
                        "Run HIBP Breach Scan"
                    })
                    .variant(ButtonVariant::Outline)
                    .control_size(ControlSize::Small)
                    .icon(&icons::raw::SHIELD_ALERT)
                    .disabled(!opt_in || scanning)
                    .press_on_return(true)
                    .on_press(|s: &mut AppState, tx: &mut Tx| {
                        if let Some(u) = s.unlocked_mut() {
                            if !u.w4_views.watchtower.hibp_opt_in {
                                return;
                            }
                            u.w4_views.watchtower.hibp_scanning = true;
                            u.w4_views.watchtower.last_hibp_error = None;
                        }
                        dispatch_w4_views_command(s, W4ViewsCommand::RunOptInHibpScan, tx);
                    })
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

    card
}

fn findings_list(
    report: &WatchtowerReport,
    filter: WatchtowerFilter,
    selected_idx: Option<usize>,
    k: &Kit,
    ext: &BasePassExt,
) -> El {
    let mut list = col().key("watchtower/findings").w_full().gap(8.0);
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
            col()
                .key("watchtower/findings-empty")
                .w_full()
                .padding(20.0)
                .items_center()
                .gap(6.0)
                .radius(k.radius.lg)
                .fill(k.c.layer_01)
                .child(icons::circle_check(24.0, k.c.success.icon).key("ok-icon"))
                .child(
                    text(format!("No {} findings detected", filter.label()))
                        .key("ok-title")
                        .font(k.ty.ui_medium)
                        .color(k.c.text_strong),
                ),
        );
    }

    list
}

fn finding_row(
    finding: &WatchtowerFinding,
    orig_idx: usize,
    selected: bool,
    k: &Kit,
    ext: &BasePassExt,
) -> El {
    let (sev_label, sev_variant, sev_icon) = severity_presentation(finding.severity);
    let (cat_label, summary_line, _, _) = finding_copy(finding);
    let item_id = finding.item_id;

    row()
        .key(format!("watchtower/finding/{orig_idx}"))
        .w_full()
        .px(14.0)
        .py(11.0)
        .gap(10.0)
        .items_center()
        .justify_between()
        .radius(k.radius.lg)
        .focusable(true)
        .press_on_return()
        .fill(if selected {
            ext.primary_soft
        } else {
            k.c.layer_01
        })
        .hover_fill(if selected {
            ext.primary_soft
        } else {
            k.c.hover
        })
        .press_fill(k.c.pressed)
        .border_gradient(1.0, ext.rim_specular, k.c.border_base)
        .on_press(move |s: &mut AppState| {
            if let Some(u) = s.unlocked_mut() {
                u.w4_views.watchtower.selected_finding_index = Some(orig_idx);
            }
        })
        .child(
            col()
                .key("info")
                .grow(1.0)
                .min_w(0.0)
                .gap(4.0)
                .child(
                    row()
                        .key("title-row")
                        .w_full()
                        .gap(6.0)
                        .items_center()
                        .child(
                            text(finding.item_title.as_str())
                                .key("item-title")
                                .font(k.ty.ui_medium)
                                .color(k.c.text_strong)
                                .truncate()
                                .grow(1.0)
                                .min_w(0.0),
                        )
                        .child(
                            Badge::new(sev_label)
                                .variant(sev_variant)
                                .icon(sev_icon)
                                .build(k)
                                .key("sev-badge"),
                        ),
                )
                .child(
                    text(format!("{cat_label} · {summary_line}"))
                        .key("summary")
                        .font(k.ty.text_xsmall)
                        .color(k.c.text_muted)
                        .truncate()
                        .w_full(),
                ),
        )
        .child(
            Button::new("Open")
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .press_on_return(true)
                .on_press(move |s: &mut AppState, tx: &mut Tx| {
                    s.select_nav(NavSection::All);
                    s.select_item(item_id, tx);
                })
                .build(k)
                .key("open-btn"),
        )
}

fn category_breakdown_card(report: &WatchtowerReport, k: &Kit, ext: &BasePassExt) -> El {
    let s = &report.summary;
    let rows: [(&str, &str, usize, &'static Icon); 7] = [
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
    ];

    let mut card = col()
        .key("watchtower/breakdown-card")
        .w_full()
        .padding(14.0)
        .gap(8.0)
        .radius(k.radius.lg)
        .fill(k.c.layer_01)
        .border_gradient(1.0, ext.rim_specular, k.c.border_base)
        .child(
            text("Category Breakdown")
                .key("heading")
                .font(k.ty.ui_medium)
                .color(k.c.text_strong)
                .wrap()
                .w_full(),
        );

    for (slug, label, count, icon) in rows {
        card = card.child(
            row()
                .key(format!("watchtower/breakdown/{slug}"))
                .w_full()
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
                .child(
                    Badge::new(count.to_string())
                        .variant(if count > 0 {
                            BadgeVariant::Warning
                        } else {
                            BadgeVariant::Subtle
                        })
                        .mono()
                        .build(k)
                        .key("count"),
                ),
        );
    }

    card
}

fn score_presentation(score: u8, k: &Kit) -> (Color, &'static str, BadgeVariant, &'static Icon) {
    if score >= 85 {
        (
            k.c.success.fg,
            "Strong Health",
            BadgeVariant::Success,
            &icons::raw::SHIELD_CHECK,
        )
    } else if score >= 60 {
        (
            k.c.warning.fg,
            "Needs Attention",
            BadgeVariant::Warning,
            &icons::raw::SHIELD_ALERT,
        )
    } else {
        (
            k.c.danger.fg,
            "At Risk",
            BadgeVariant::Danger,
            &icons::raw::OCTAGON_ALERT,
        )
    }
}

fn severity_presentation(severity: IssueSeverity) -> (&'static str, BadgeVariant, &'static Icon) {
    match severity {
        IssueSeverity::Critical => ("Critical", BadgeVariant::Danger, &icons::raw::OCTAGON_ALERT),
        IssueSeverity::Warning => (
            "Warning",
            BadgeVariant::Warning,
            &icons::raw::TRIANGLE_ALERT,
        ),
        IssueSeverity::Info => ("Info", BadgeVariant::Subtle, &icons::raw::INFO),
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
                "Open this item and replace the password using BasePass's CSPRNG generator (20+ characters or 5+ Diceware words)."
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
        WatchtowerIssueKind::BreachedPassword { prevalence } => (
            "Breached Password",
            format!("Appeared {prevalence} time(s) in known public breach corpora (HIBP)"),
            "Change this password immediately on the target service and replace it in BasePass with a freshly generated secret."
                .to_owned(),
            None,
        ),
    }
}
