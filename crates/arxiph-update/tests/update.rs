// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Manifest + payload verification, downgrade refusal, stall/retry behaviour and the
//! controller's check → download → stage → install cycle, all against a loopback mock server.

mod common;

use std::time::{Duration, Instant};

use arxiph_update::UpdateError;
use arxiph_update::download::{self, DownloadPolicy};
use arxiph_update::manifest::{self, HybridSignature};
use arxiph_update::verify::TrustedKeys;
use common::{MockServer, Route, Signer, manifest};
use semver::Version;

fn fast_policy() -> DownloadPolicy {
    DownloadPolicy {
        connect_timeout: Duration::from_secs(2),
        idle_timeout: Duration::from_millis(400),
        attempts: 2,
        backoff: Duration::from_millis(50),
        max_payload: 1 << 20,
    }
}

fn client() -> reqwest::Client {
    download::build_client(&fast_policy(), false).expect("client")
}

fn sample(signer: &Signer) -> (manifest::Manifest, Vec<u8>) {
    let payload = b"payload bytes".repeat(1000);
    let asset = signer.asset("Arxiph-test.tar.gz", "https://example.invalid/a", &payload);
    (manifest("0.2.0", vec![("linux-x86_64", asset)]), payload)
}

#[test]
fn signed_manifest_verifies_and_parses() {
    let signer = Signer::new(1);
    let (m, _) = sample(&signer);
    let parsed = manifest::parse_verified(&signer.latest_json(&m), &signer.keys(), None)
        .expect("valid manifest");
    assert_eq!(parsed, m);
}

#[test]
fn manifest_rejects_tampered_body() {
    let signer = Signer::new(1);
    let (m, _) = sample(&signer);
    let mut env = signer.envelope(&m);
    env.manifest = env.manifest.replace("0.2.0", "9.9.9");
    let body = serde_json::to_vec(&env).unwrap();
    let err = manifest::parse_verified(&body, &signer.keys(), None).unwrap_err();
    assert!(matches!(err, UpdateError::Signature(_)), "{err}");
}

#[test]
fn manifest_requires_both_signatures() {
    let signer = Signer::new(1);
    let (m, _) = sample(&signer);
    let good = signer.envelope(&m);

    let mut no_ml = good.clone();
    no_ml.signatures.ml_dsa_65.clear();
    let mut no_minisign = good.clone();
    no_minisign.signatures.minisign.clear();
    let mut neither = good.clone();
    neither.signatures = HybridSignature::default();

    for env in [no_ml, no_minisign, neither] {
        let body = serde_json::to_vec(&env).unwrap();
        let err = manifest::parse_verified(&body, &signer.keys(), None).unwrap_err();
        assert!(matches!(err, UpdateError::Signature(_)), "{err}");
    }
}

#[test]
fn manifest_rejects_either_signature_from_another_key() {
    let signer = Signer::new(1);
    let other = Signer::new(2);
    let (m, _) = sample(&signer);
    let good = signer.envelope(&m);
    let forged = other.envelope(&m);

    // Good minisign + foreign ML-DSA, and foreign minisign + good ML-DSA.
    let mut bad_ml = good.clone();
    bad_ml.signatures.ml_dsa_65 = forged.signatures.ml_dsa_65.clone();
    let mut bad_minisign = good.clone();
    bad_minisign.signatures.minisign = forged.signatures.minisign.clone();

    for env in [bad_ml, bad_minisign, forged] {
        let body = serde_json::to_vec(&env).unwrap();
        let err = manifest::parse_verified(&body, &signer.keys(), None).unwrap_err();
        assert!(matches!(err, UpdateError::Signature(_)), "{err}");
    }
}

#[test]
fn manifest_rejects_garbage_and_wrong_schema() {
    let signer = Signer::new(1);
    let (m, _) = sample(&signer);
    assert!(matches!(
        manifest::parse_verified(b"not json", &signer.keys(), None),
        Err(UpdateError::Manifest(_))
    ));
    let mut env = signer.envelope(&m);
    env.schema = manifest::SCHEMA + 1;
    let body = serde_json::to_vec(&env).unwrap();
    assert!(matches!(
        manifest::parse_verified(&body, &signer.keys(), None),
        Err(UpdateError::Manifest(_))
    ));
    env.schema = 1;
    let old_body = serde_json::to_vec(&env).unwrap();
    assert!(matches!(
        manifest::parse_verified(&old_body, &signer.keys(), None),
        Err(UpdateError::Manifest(_))
    ));
}

#[test]
fn manifest_rejects_expired_and_excessive_ttl_manifests() {
    let signer = Signer::new(1);
    let (mut m, _) = sample(&signer);
    let base: u64 = 1_800_000_000;
    m.pub_date = manifest::format_rfc3339_utc(base);
    m.expires_at = manifest::format_rfc3339_utc(base + 3_600);
    let body = signer.latest_json(&m);

    // Valid before expiry.
    assert!(manifest::parse_verified_at(&body, &signer.keys(), None, base + 1_800).is_ok());

    // Expired at or after expires_at (freeze-attack protection).
    assert!(matches!(
        manifest::parse_verified_at(&body, &signer.keys(), None, base + 3_600),
        Err(UpdateError::Manifest(_))
    ));
    assert!(matches!(
        manifest::parse_verified_at(&body, &signer.keys(), None, base + 7_200),
        Err(UpdateError::Manifest(_))
    ));

    // Excessive TTL (> MAX_MANIFEST_TTL_SECS) must fail closed.
    let mut long_ttl = m.clone();
    long_ttl.expires_at = manifest::format_rfc3339_utc(base + manifest::MAX_MANIFEST_TTL_SECS + 1);
    assert!(matches!(
        manifest::parse_verified_at(
            &signer.latest_json(&long_ttl),
            &signer.keys(),
            None,
            base + 10
        ),
        Err(UpdateError::Manifest(_))
    ));

    // expires_at <= pub_date must fail closed.
    let mut inverted = m.clone();
    inverted.expires_at = inverted.pub_date.clone();
    assert!(matches!(
        manifest::parse_verified_at(&signer.latest_json(&inverted), &signer.keys(), None, base),
        Err(UpdateError::Manifest(_))
    ));

    // Malformed expires_at must fail closed.
    let mut bad_ts = m;
    bad_ts.expires_at = "not-a-timestamp".to_owned();
    assert!(matches!(
        manifest::parse_verified_at(&signer.latest_json(&bad_ts), &signer.keys(), None, base),
        Err(UpdateError::Manifest(_))
    ));
}

#[test]
fn production_prefix_pins_payload_urls() {
    let signer = Signer::new(1);
    let (m, _) = sample(&signer);
    let err = manifest::parse_verified(
        &signer.latest_json(&m),
        &signer.keys(),
        Some("https://github.com/BaseDatum/arxiph/releases/download/"),
    )
    .unwrap_err();
    assert!(matches!(err, UpdateError::Manifest(_)), "{err}");
}

#[test]
fn compiled_release_keys_parse() {
    TrustedKeys::release().expect("release public keys compiled into the app");
}

#[test]
fn only_strictly_newer_versions_are_updates() {
    let v = |s: &str| Version::parse(s).unwrap();
    assert!(manifest::is_newer(&v("0.1.0"), &v("0.1.1")));
    assert!(manifest::is_newer(&v("0.1.1-rc.1"), &v("0.1.1")));
    assert!(!manifest::is_newer(&v("0.1.1"), &v("0.1.1")));
    assert!(!manifest::is_newer(&v("0.1.1"), &v("0.1.0")));
    assert!(!manifest::is_newer(&v("0.1.1"), &v("0.1.1-rc.2")));
}

#[tokio::test]
async fn payload_downloads_with_progress_and_verifies() {
    let server = MockServer::start().await;
    let signer = Signer::new(1);
    let payload = vec![7u8; 300_000];
    server.route("/p", Route::Body(payload.clone()));
    let asset = signer.asset("p.tar.gz", &server.url("/p"), &payload);
    let dir = tempfile::tempdir().unwrap();
    let dest = dir.path().join("p");
    let mut seen = Vec::new();
    download::download_payload(
        &client(),
        &asset,
        &signer.keys(),
        &dest,
        &fast_policy(),
        &mut |r, t| seen.push((r, t)),
    )
    .await
    .expect("download");
    assert_eq!(std::fs::read(&dest).unwrap(), payload);
    assert_eq!(seen.last(), Some(&(300_000, 300_000)));
    assert!(seen.windows(2).all(|w| w[0].0 <= w[1].0));
}

#[tokio::test]
async fn tampered_payload_is_rejected_without_retry() {
    let server = MockServer::start().await;
    let signer = Signer::new(1);
    let payload = vec![7u8; 50_000];
    let mut evil = payload.clone();
    evil[100] ^= 1;
    server.route("/p", Route::Body(evil));
    let asset = signer.asset("p.tar.gz", &server.url("/p"), &payload);
    let dir = tempfile::tempdir().unwrap();
    let err = download::download_payload(
        &client(),
        &asset,
        &signer.keys(),
        &dir.path().join("p"),
        &fast_policy(),
        &mut |_, _| {},
    )
    .await
    .unwrap_err();
    assert!(matches!(err, UpdateError::Integrity(_)), "{err}");
    assert_eq!(server.hits.load(std::sync::atomic::Ordering::SeqCst), 1);
}

#[tokio::test]
async fn payload_needs_both_signatures() {
    let server = MockServer::start().await;
    let signer = Signer::new(1);
    let other = Signer::new(2);
    let payload = vec![9u8; 20_000];
    server.route("/p", Route::Body(payload.clone()));
    let good = signer.asset("p.tar.gz", &server.url("/p"), &payload);
    let forged = other.asset("p.tar.gz", &server.url("/p"), &payload);

    let mut bad_ml = good.clone();
    bad_ml.signature.ml_dsa_65 = forged.signature.ml_dsa_65.clone();
    let mut bad_minisign = good.clone();
    bad_minisign.signature.minisign = forged.signature.minisign.clone();
    let mut missing_ml = good.clone();
    missing_ml.signature.ml_dsa_65.clear();
    let mut missing_minisign = good;
    missing_minisign.signature.minisign.clear();

    let dir = tempfile::tempdir().unwrap();
    for asset in [bad_ml, bad_minisign, missing_ml, missing_minisign] {
        let err = download::download_payload(
            &client(),
            &asset,
            &signer.keys(),
            &dir.path().join("p"),
            &fast_policy(),
            &mut |_, _| {},
        )
        .await
        .unwrap_err();
        assert!(matches!(err, UpdateError::Signature(_)), "{err}");
    }
}

#[tokio::test]
async fn stalled_transfer_times_out_and_retries() {
    let server = MockServer::start().await;
    let signer = Signer::new(1);
    let payload = vec![1u8; 100_000];
    server.route(
        "/p",
        Route::Stall {
            body: payload.clone(),
            sent: 10_000,
        },
    );
    let asset = signer.asset("p.tar.gz", &server.url("/p"), &payload);
    let dir = tempfile::tempdir().unwrap();
    let started = Instant::now();
    let err = download::download_payload(
        &client(),
        &asset,
        &signer.keys(),
        &dir.path().join("p"),
        &fast_policy(),
        &mut |_, _| {},
    )
    .await
    .unwrap_err();
    assert!(matches!(err, UpdateError::Stalled(_)), "{err}");
    // Two attempts × 400 ms idle timeout + backoff, far below the 600 s the server stalls.
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "{:?}",
        started.elapsed()
    );
    assert_eq!(server.hits.load(std::sync::atomic::Ordering::SeqCst), 2);
}

#[tokio::test]
async fn transient_server_error_is_retried() {
    let server = MockServer::start().await;
    let signer = Signer::new(1);
    let payload = vec![3u8; 10_000];
    server.route(
        "/p",
        Route::FailFirst {
            n: 1,
            body: payload.clone(),
        },
    );
    let asset = signer.asset("p.tar.gz", &server.url("/p"), &payload);
    let dir = tempfile::tempdir().unwrap();
    download::download_payload(
        &client(),
        &asset,
        &signer.keys(),
        &dir.path().join("p"),
        &fast_policy(),
        &mut |_, _| {},
    )
    .await
    .expect("second attempt succeeds");
}

#[tokio::test]
async fn missing_manifest_is_not_retried() {
    let server = MockServer::start().await;
    server.route("/latest.json", Route::Status(404));
    let err = download::fetch_manifest(&client(), &server.url("/latest.json"), &fast_policy())
        .await
        .unwrap_err();
    assert!(
        matches!(err, UpdateError::Http { status: 404, .. }),
        "{err}"
    );
}

#[cfg(unix)]
mod controller {
    use std::path::Path;
    use std::sync::Arc;

    use arxiph_update::install::InstallKind;
    use arxiph_update::updater::{UpdatePhase, Updater, UpdaterConfig};

    use super::*;

    fn tar_gz(files: &[(&str, &[u8])]) -> Vec<u8> {
        let mut builder = tar::Builder::new(flate2::write::GzEncoder::new(
            Vec::new(),
            flate2::Compression::fast(),
        ));
        for (name, data) in files {
            let mut header = tar::Header::new_gnu();
            header.set_size(data.len() as u64);
            header.set_mode(0o755);
            header.set_cksum();
            builder.append_data(&mut header, name, *data).unwrap();
        }
        builder.into_inner().unwrap().finish().unwrap()
    }

    fn no_exchange(_: &Path, _: &Path) -> std::io::Result<()> {
        Err(std::io::ErrorKind::Unsupported.into())
    }

    fn config(server: &MockServer, signer: &Signer, dir: &Path, current: &str) -> UpdaterConfig {
        UpdaterConfig {
            manifest_url: server.url("/latest.json"),
            payload_url_prefix: None,
            current_version: Version::parse(current).unwrap(),
            auto_check: false,
            first_check_delay: Duration::from_secs(3600),
            check_interval: Duration::from_secs(3600),
            work_dir: dir.join("work"),
            install: InstallKind::Portable {
                dir: dir.join("app"),
                app: "arxiph-app".to_owned(),
            },
            keys: signer.keys(),
            policy: fast_policy(),
            exchange: no_exchange,
        }
    }

    async fn wait_for(updater: &Updater, done: impl Fn(&UpdatePhase) -> bool) -> UpdatePhase {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let phase = updater.status().phase;
            if done(&phase) {
                return phase;
            }
            assert!(Instant::now() < deadline, "timed out in {phase:?}");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    fn platform_key() -> String {
        let os = if cfg!(target_os = "macos") {
            "darwin"
        } else {
            "linux"
        };
        format!("{os}-{}", std::env::consts::ARCH)
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn check_download_stage_install() {
        let server = MockServer::start().await;
        let signer = Signer::new(1);
        let dir = tempfile::tempdir().unwrap();
        let app_dir = dir.path().join("app");
        std::fs::create_dir_all(&app_dir).unwrap();
        std::fs::write(app_dir.join("arxiph-app"), b"#!/bin/sh\nexit 0\n# old\n").unwrap();

        let payload = tar_gz(&[
            ("arxiph/arxiph-app", b"#!/bin/sh\nexit 0\n# new\n"),
            ("arxiph/arx", b"#!/bin/sh\nexit 0\n# cli\n"),
            ("arxiph/README", b"ignored"),
        ]);
        server.route("/pkg.tar.gz", Route::Body(payload.clone()));
        let asset = signer.asset("pkg.tar.gz", &server.url("/pkg.tar.gz"), &payload);
        let m = manifest("0.2.0", vec![(platform_key().as_str(), asset)]);
        server.route("/latest.json", Route::Body(signer.latest_json(&m)));

        let updater = Updater::spawn(
            config(&server, &signer, dir.path(), "0.1.0"),
            Arc::new(|| {}),
        )
        .unwrap();
        updater.check_now();
        let phase = wait_for(&updater, |p| {
            matches!(p, UpdatePhase::Ready { .. } | UpdatePhase::Failed { .. })
        })
        .await;
        assert_eq!(
            phase,
            UpdatePhase::Ready {
                version: "0.2.0".into()
            }
        );
        // Nothing replaced before the user restarts.
        assert!(
            std::fs::read_to_string(app_dir.join("arxiph-app"))
                .unwrap()
                .contains("old")
        );

        updater.restart_to_update();
        let phase = wait_for(&updater, |p| {
            matches!(
                p,
                UpdatePhase::Restarting { .. } | UpdatePhase::Failed { .. }
            )
        })
        .await;
        assert_eq!(
            phase,
            UpdatePhase::Restarting {
                version: "0.2.0".into()
            }
        );
        assert!(
            std::fs::read_to_string(app_dir.join("arxiph-app"))
                .unwrap()
                .contains("new")
        );
        assert!(
            std::fs::read_to_string(app_dir.join("arx"))
                .unwrap()
                .contains("cli")
        );
        assert!(!app_dir.join("README").exists());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn same_or_older_release_is_up_to_date() {
        let server = MockServer::start().await;
        let signer = Signer::new(1);
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("app")).unwrap();
        let (m, _) = super::sample(&signer); // version 0.2.0
        server.route("/latest.json", Route::Body(signer.latest_json(&m)));
        for current in ["0.2.0", "0.3.0"] {
            let updater = Updater::spawn(
                config(&server, &signer, dir.path(), current),
                Arc::new(|| {}),
            )
            .unwrap();
            updater.check_now();
            let phase = wait_for(&updater, |p| {
                !matches!(p, UpdatePhase::Idle | UpdatePhase::Checking)
            })
            .await;
            assert_eq!(phase, UpdatePhase::UpToDate, "current {current}");
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn tampered_payload_leaves_install_untouched() {
        let server = MockServer::start().await;
        let signer = Signer::new(1);
        let dir = tempfile::tempdir().unwrap();
        let app_dir = dir.path().join("app");
        std::fs::create_dir_all(&app_dir).unwrap();
        std::fs::write(app_dir.join("arxiph-app"), b"old").unwrap();
        let payload = tar_gz(&[("arxiph/arxiph-app", b"new")]);
        let evil = tar_gz(&[("arxiph/arxiph-app", b"bad")]);
        assert_eq!(payload.len(), evil.len());
        server.route("/pkg.tar.gz", Route::Body(evil));
        let asset = signer.asset("pkg.tar.gz", &server.url("/pkg.tar.gz"), &payload);
        let m = manifest("0.2.0", vec![(platform_key().as_str(), asset)]);
        server.route("/latest.json", Route::Body(signer.latest_json(&m)));

        let updater = Updater::spawn(
            config(&server, &signer, dir.path(), "0.1.0"),
            Arc::new(|| {}),
        )
        .unwrap();
        updater.check_now();
        let phase = wait_for(&updater, |p| {
            matches!(p, UpdatePhase::Ready { .. } | UpdatePhase::Failed { .. })
        })
        .await;
        assert!(matches!(phase, UpdatePhase::Failed { .. }), "{phase:?}");
        assert_eq!(std::fs::read(app_dir.join("arxiph-app")).unwrap(), b"old");
        assert!(!app_dir.join(".arxiph-update").exists());
        assert!(
            std::fs::read_dir(dir.path().join("work"))
                .unwrap()
                .next()
                .is_none()
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn toctou_tampering_of_staged_update_before_apply_is_rejected() {
        let server = MockServer::start().await;
        let signer = Signer::new(1);
        let dir = tempfile::tempdir().unwrap();
        let app_dir = dir.path().join("app");
        std::fs::create_dir_all(&app_dir).unwrap();
        std::fs::write(app_dir.join("arxiph-app"), b"#!/bin/sh\nexit 0\n# old\n").unwrap();

        let payload = tar_gz(&[("arxiph/arxiph-app", b"#!/bin/sh\nexit 0\n# new\n")]);
        server.route("/pkg.tar.gz", Route::Body(payload.clone()));
        let asset = signer.asset("pkg.tar.gz", &server.url("/pkg.tar.gz"), &payload);
        let m = manifest("0.2.0", vec![(platform_key().as_str(), asset)]);
        server.route("/latest.json", Route::Body(signer.latest_json(&m)));

        let updater = Updater::spawn(
            config(&server, &signer, dir.path(), "0.1.0"),
            Arc::new(|| {}),
        )
        .unwrap();
        updater.check_now();
        let phase = wait_for(&updater, |p| {
            matches!(p, UpdatePhase::Ready { .. } | UpdatePhase::Failed { .. })
        })
        .await;
        assert_eq!(
            phase,
            UpdatePhase::Ready {
                version: "0.2.0".into()
            }
        );

        // Simulate a local attacker tampering with the staged binary before restart_to_update().
        let staged_bin = app_dir.join(".arxiph-update").join("arxiph-app");
        assert!(staged_bin.is_file());
        std::fs::write(&staged_bin, b"#!/bin/sh\nexit 0\n# evil-toctou\n").unwrap();

        updater.restart_to_update();
        let after = wait_for(&updater, |p| {
            matches!(
                p,
                UpdatePhase::Restarting { .. } | UpdatePhase::Failed { .. }
            )
        })
        .await;
        assert!(
            matches!(after, UpdatePhase::Failed { .. }),
            "tampered staged update must fail closed on apply, got {after:?}"
        );
        assert!(
            std::fs::read_to_string(app_dir.join("arxiph-app"))
                .unwrap()
                .contains("old"),
            "original binary must remain untouched when staged update was tampered with"
        );
    }
}
