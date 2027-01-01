// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Desktop camera scanner panel (**Scan Device Invite** on macOS, Windows, Linux): live
//! mirrored camera preview, the invite frame progress the worker reports, a camera picker when
//! more than one camera exists, and Cancel. Camera problems (none, access off, busy) show one
//! plain line and a way back; the clipboard / paste join stays on the screen underneath.

use arxiph_theme::{ArxiphExt, Kit, icons};
use rune::{El, SurfaceFit, Tx, col, el, row, text};
use rune_kit_core::{
    Button, ButtonVariant, Callout, ControlSize, Dialog, Progress, SegmentedControl,
};

use crate::desktop_scanner::{CameraProblem, CameraScanPhase, CameraScanSheet};
use crate::invite_scan_state::PhoneScanView;
use crate::state::AppState;

/// Preview height: about 16:9 across the 480 pt panel's content width (the picture fills and
/// crops, so the camera's own aspect is kept).
const PREVIEW_H: f32 = 252.0;

fn active_scan(state: &AppState) -> Option<&PhoneScanView> {
    state
        .unlocked()
        .and_then(|u| u.settings_invite_scan.as_ref())
        .or_else(|| state.onboarding().map(|ob| &ob.scan))
}

fn preview_box(sheet: &CameraScanSheet, k: &Kit) -> El {
    let frame = el()
        .key("camera-scan/preview")
        .w_full()
        .h(PREVIEW_H)
        .radius(k.radius.md)
        .fill(k.c.bg_base)
        .border(1.0, k.c.border_strong)
        .role("image")
        .label("Camera preview");
    match (&sheet.phase, &sheet.preview) {
        (CameraScanPhase::Live, Some(pixels)) => frame.pixels_fit(pixels, SurfaceFit::Fill),
        _ => frame.center().child(
            text("Starting camera...")
                .key("camera-scan/preview-status")
                .role("status")
                .font(k.ty.text_xsmall)
                .color(k.c.text_muted)
                .nowrap(),
        ),
    }
}

fn progress(scan: Option<&PhoneScanView>, k: &Kit) -> El {
    let (recovered, total) = scan.map_or((0, 0), |v| (v.recovered, v.total));
    #[allow(clippy::cast_precision_loss)]
    let frac = (total > 0).then(|| (recovered as f32 / total as f32).clamp(0.0, 1.0));
    let title = if total == 0 {
        "Looking for the device invite QR".to_owned()
    } else {
        format!("Receiving invite · {recovered} of {total}")
    };
    col()
        .key("camera-scan/progress-block")
        .w_full()
        .gap(6.0)
        .child(
            text(title)
                .key("camera-scan/progress-title")
                .role("status")
                .font(k.ty.small_medium)
                .color(k.c.text_strong)
                .wrap()
                .w_full(),
        )
        .child(
            Progress::new(frac)
                .height(8.0)
                .color(k.c.bg_accent)
                .track_color(k.c.layer_03)
                .build(k)
                .key("camera-scan/progress")
                .label(if total == 0 {
                    "Waiting for the first invite frame".to_owned()
                } else {
                    format!("Received {recovered} of {total} invite frames")
                })
                .w_full(),
        )
}

fn camera_picker(sheet: &CameraScanSheet, k: &Kit) -> Option<El> {
    if sheet.cameras.len() < 2 {
        return None;
    }
    let names: Vec<&str> = sheet.cameras.iter().map(|c| c.name.as_str()).collect();
    let selected = sheet
        .selected
        .as_ref()
        .and_then(|id| sheet.cameras.iter().position(|c| &c.id == id))
        .unwrap_or(0);
    let ids: Vec<String> = sheet.cameras.iter().map(|c| c.id.clone()).collect();
    Some(
        SegmentedControl::new(&names, Some(selected))
            .key("camera-scan/camera-picker")
            .width(None)
            .label("Camera")
            .on_pick(move |_s: &mut AppState, idx: usize, _tx: &mut Tx| {
                if let Some(id) = ids.get(idx) {
                    crate::desktop_scanner::select_camera(id.clone());
                }
            })
            .build(k),
    )
}

fn problem_body(problem: CameraProblem, onboarding: bool, k: &Kit) -> El {
    col()
        .key("camera-scan/problem")
        .w_full()
        .gap(8.0)
        .child(
            Callout::warning()
                .description(problem.message())
                .icon(&icons::raw::TRIANGLE_ALERT)
                .role("alert")
                .build(k)
                .key("camera-scan/problem-callout")
                .w_full(),
        )
        .child(
            text(if onboarding {
                "You can paste the invite code instead."
            } else {
                "You can use Join with Clipboard Invite instead."
            })
            .key("camera-scan/problem-hint")
            .font(k.ty.text_xsmall)
            .color(k.c.text_muted)
            .wrap()
            .w_full(),
        )
}

/// Mount the camera panel into the root overlay layer while it is open.
pub fn mount(state: &AppState, k: &Kit, _ext: &ArxiphExt, layer: &mut Vec<El>) {
    let sheet = &state.desktop.camera_scan;
    if !sheet.open {
        return;
    }
    let onboarding = state.session.is_onboarding();
    let mut content = col().key("camera-scan/body").w_full().gap(12.0);
    let problem = match sheet.phase {
        CameraScanPhase::Problem(p) => Some(p),
        CameraScanPhase::Starting | CameraScanPhase::Live => None,
    };
    if let Some(problem) = problem {
        content = content.child(problem_body(problem, onboarding, k));
    } else {
        content = content
            .child(preview_box(sheet, k))
            .child(
                text("Point the QR your other device shows at this computer's camera.")
                    .key("camera-scan/instructions")
                    .font(k.ty.small)
                    .color(k.c.text_muted)
                    .wrap()
                    .w_full(),
            )
            .child(progress(active_scan(state), k))
            .children(camera_picker(sheet, k));
    }
    let footer = row()
        .key("camera-scan/footer")
        .w_full()
        .justify_end()
        .gap(8.0)
        .child(
            Button::new(if problem.is_some() { "Back" } else { "Cancel" })
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .icon(if problem.is_some() {
                    &icons::raw::CHEVRON_LEFT
                } else {
                    &icons::raw::X
                })
                .press_on_return(true)
                .on_press(|s: &mut AppState, tx: &mut Tx| {
                    crate::desktop_scanner::cancel_scan(s, tx);
                })
                .build(k)
                .key("camera-scan/cancel-btn"),
        );

    Dialog::new("camera-scan/sheet", "Scan Device Invite")
        .content_key("camera-scan/sheet")
        .open(true)
        .width(480.0)
        .fit()
        .body_padded(true)
        .body_scrollable(true)
        .child(content)
        .footer(footer)
        .on_close(|s: &mut AppState| {
            // Closing the panel ends the scan it feeds, like Cancel.
            crate::desktop_scanner::close_sheet(s);
            if let Some(worker) = &s.worker {
                let _ = worker.send(crate::worker::WorkerCommand::InviteScanCancel);
            }
        })
        .build(k, layer);
}
