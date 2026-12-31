// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Real-scan check for the animated device-invite QR (driven by
//! `platforms/apple/Scripts/verify-invite-qr-realscan.sh`; both tests are `#[ignore]`d because
//! they exchange files with Apple's Vision decoder).
//!
//! 1. `render_invite_frames` creates a real Private Base device invite on a throwaway vault
//!    (in-memory keystore), starts the real broadcast, and renders frames through the desktop
//!    Settings -> Sync & Devices card at the exact drawn size (1280x900 window, Retina 2x),
//!    capturing the QR subtree pixels to `$ARXIPH_REALSCAN_DIR/frame-NNNN.rgba`.
//! 2. The Swift script emulates a phone camera sampling the 10 fps animation at 30 fps
//!    (downscale, blur, noise, and a 50/50 blend for captures that straddle a frame change) and
//!    decodes each capture with Vision, writing the QR data codewords.
//! 3. `decode_camera_captures` parses those codewords exactly as the iOS host does and feeds them
//!    to the fountain decoder, asserting the invite reassembles (checksum verified) and reporting
//!    how long a camera needs at 10 fps.

#![cfg(not(target_os = "ios"))]

use std::path::PathBuf;
use std::sync::Arc;

use arxiph_app::AppState;
use arxiph_app::DEFAULT_WINDOW_SIZE;
use arxiph_app::invite_scan_state::InviteBroadcastView;
use arxiph_core::invite_qr::{FountainDecoder, decode_qr_data_codewords, parse_frame};
use arxiph_crypto::secret::ExposeSecret;
use arxiph_store::invite_transfer::{ANIMATION_FPS, InviteBroadcast};
use arxiph_store::{ArxiphVault, VaultOpenOptions};
use rune::Env;

fn out_dir() -> PathBuf {
    PathBuf::from(std::env::var("ARXIPH_REALSCAN_DIR").expect("set ARXIPH_REALSCAN_DIR"))
}

#[test]
#[ignore = "run via platforms/apple/Scripts/verify-invite-qr-realscan.sh"]
fn render_invite_frames() {
    let dir = out_dir();
    std::fs::create_dir_all(&dir).expect("out dir");
    let frames: u32 = std::env::var("ARXIPH_REALSCAN_FRAMES")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(120);

    let rt = tokio::runtime::Runtime::new().expect("tokio");
    let vault_dir = tempfile::tempdir().expect("tmp");
    let (invite_len, broadcast) = rt.block_on(async {
        let vault = ArxiphVault::open(
            vault_dir.path().join("desktop.db"),
            VaultOpenOptions::new("Real-scan Vault").with_privatebase_options(
                privatebase::Options::new()
                    .keystore(privatebase::QuickstartKeystore::InMemoryTest)
                    .lan_discovery(false),
            ),
        )
        .await
        .expect("open vault");
        vault
            .privatebase()
            .configure_master_password("realscan-throwaway-passphrase!")
            .expect("pw");
        vault
            .privatebase()
            .unlock_with_password("realscan-throwaway-passphrase!")
            .expect("unlock");
        vault.on_unlocked().expect("schema");
        let invite = vault.create_device_invite().expect("invite");
        let (b, _events) = InviteBroadcast::start(invite.expose_secret(), None)
            .await
            .expect("broadcast");
        (invite.expose_secret().len(), b)
    });
    let encoder = broadcast.encoder();
    eprintln!(
        "real invite: {invite_len} chars -> {} fragments, frame bytes {}",
        encoder.fragment_count(),
        encoder.frame(1).len()
    );

    let mut state = AppState::default();
    arxiph_app::invite_scan_state::scene_sync_invite_animated(&mut state);
    let mut runtime =
        arxiph_app::build_app(state).headless_runtime(DEFAULT_WINDOW_SIZE, Env::new(true, 2.0));
    let mut meta = String::new();
    for seq in 1..=frames {
        runtime.update(|s, _tx| {
            if let Some(u) = s.unlocked_mut() {
                let mut view = InviteBroadcastView::new(Arc::clone(&encoder));
                view.set_seq(seq);
                u.invite_broadcast = Some(view);
            }
        });
        runtime.frame(f64::from(seq) / ANIMATION_FPS);
        let px = runtime
            .capture_subtree_pixels("sync-invite-qr-frame")
            .expect("capture QR");
        let (w, h) = px.size();
        std::fs::write(dir.join(format!("frame-{seq:04}.rgba")), px.rgba()).expect("write");
        if seq == 1 {
            meta = format!("{w} {h}\n");
            eprintln!("drawn QR: {w}x{h} device px at 2x ({}x{} pt)", w / 2, h / 2);
        }
    }
    std::fs::write(dir.join("frames.meta"), meta).expect("meta");
    rt.block_on(broadcast.close());
}

#[test]
#[ignore = "run via platforms/apple/Scripts/verify-invite-qr-realscan.sh"]
fn decode_camera_captures() {
    let dir = out_dir();
    let text = std::fs::read_to_string(dir.join("captures.txt")).expect("captures.txt");
    let camera_fps: f64 = 30.0;
    let mut dec = FountainDecoder::new();
    let (mut captures, mut read, mut blended_read, mut blended) = (0usize, 0usize, 0usize, 0usize);
    let mut done_at = None;
    for line in text.lines() {
        // `<capture> <seq> <blend:0|1> <version|-> <hex|->`
        let parts: Vec<&str> = line.split_whitespace().collect();
        assert_eq!(parts.len(), 5, "bad line {line}");
        captures += 1;
        let is_blend = parts[2] == "1";
        blended += usize::from(is_blend);
        if parts[3] == "-" {
            continue;
        }
        let version: u8 = parts[3].parse().expect("version");
        let bytes: Vec<u8> = (0..parts[4].len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&parts[4][i..i + 2], 16).expect("hex"))
            .collect();
        let payload = decode_qr_data_codewords(&bytes, version).expect("codewords");
        let frame = parse_frame(&payload).expect("a Vision read must be a whole, valid frame");
        read += 1;
        blended_read += usize::from(is_blend);
        let progress = dec.receive(&frame).expect("frame accepted");
        if progress.complete && done_at.is_none() {
            done_at = Some(captures);
        }
    }
    let p = dec.progress();
    eprintln!(
        "camera captures: {captures} ({blended} straddling a frame change); Vision read {read} \
         (incl. {blended_read} straddled); recovered {}/{}",
        p.recovered, p.total
    );
    let done =
        done_at.expect("the camera emulation must reassemble and checksum-verify the invite");
    eprintln!(
        "invite complete after {done} captures = {:.1} s at {camera_fps} fps camera / {ANIMATION_FPS} fps display",
        done as f64 / camera_fps
    );
    assert!(
        read * 10 >= captures * 6,
        "Vision must read most captures at drawn size"
    );
}
