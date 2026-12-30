// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Integration tests verifying BasePass's Private Base Branded Link Viewer theme release
//! (`web/branded-viewer/theme.json` + PNG logo/favicon assets) directly against `link-core`'s
//! frozen v1 theme validator and ML-DSA-65 + Ed25519 composite release signing/verification API.

#![forbid(unsafe_code)]

use std::path::{Path, PathBuf};

use basepass_core::DEFAULT_PRIVATEBASE_APP_ID_BYTES;
use basepass_crypto::sealed_envelope::generate_signing_key;
use link_core::{
    LinkError, VIEWER_ALL_TOKENS, VIEWER_COPY_KEYS, VIEWER_MAX_FAVICON_BYTES,
    VIEWER_MAX_LOGO_BYTES, VIEWER_MAX_RELEASE_BYTES, VIEWER_MAX_THEME_JSON_BYTES,
    VIEWER_MIN_CONTRAST_RATIO, VIEWER_RELEASE_MAGIC, VIEWER_THEME_SCHEMA_V1, ViewerFileRole,
    ViewerFont, ViewerReleaseFile, ViewerReleaseKind, ViewerReleaseV1, check_viewer_file,
    contrast_ratio_hex, detect_image_content_type, sha256_digest, sign_viewer_release,
    validate_theme, verify_viewer_release, viewer_key_id, viewer_release_digest,
};

fn branded_viewer_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../web/branded-viewer")
}

fn read_asset(relative: &str) -> Vec<u8> {
    let full = branded_viewer_dir().join(relative);
    std::fs::read(&full).unwrap_or_else(|err| panic!("failed to read {}: {err}", full.display()))
}

fn build_release_file(role: ViewerFileRole, bytes: &[u8], content_type: &str) -> ViewerReleaseFile {
    let size = u32::try_from(bytes.len()).expect("viewer asset size fits u32");
    ViewerReleaseFile {
        role,
        sha256: sha256_digest(bytes),
        size,
        content_type: content_type.to_owned(),
    }
}

#[test]
fn branded_viewer_theme_and_png_assets_pass_link_core_validation() {
    let theme_bytes = read_asset("theme.json");
    let logo_bytes = read_asset("assets/logo.png");
    let logo_dark_bytes = read_asset("assets/logo-dark.png");
    let favicon_bytes = read_asset("assets/favicon.png");

    // Size caps (contract §4.1).
    assert!(!theme_bytes.is_empty());
    assert!(theme_bytes.len() <= VIEWER_MAX_THEME_JSON_BYTES);
    assert!(logo_bytes.len() <= VIEWER_MAX_LOGO_BYTES);
    assert!(logo_dark_bytes.len() <= VIEWER_MAX_LOGO_BYTES);
    assert!(favicon_bytes.len() <= VIEWER_MAX_FAVICON_BYTES);

    // Every image asset must be PNG (zero SVG, per Private Base I1).
    assert_eq!(
        detect_image_content_type(&logo_bytes).expect("logo.png magic"),
        "image/png"
    );
    assert_eq!(
        detect_image_content_type(&logo_dark_bytes).expect("logo-dark.png magic"),
        "image/png"
    );
    assert_eq!(
        detect_image_content_type(&favicon_bytes).expect("favicon.png magic"),
        "image/png"
    );

    let files = vec![
        build_release_file(ViewerFileRole::ThemeJson, &theme_bytes, "application/json"),
        build_release_file(ViewerFileRole::Logo, &logo_bytes, "image/png"),
        build_release_file(ViewerFileRole::LogoDark, &logo_dark_bytes, "image/png"),
        build_release_file(ViewerFileRole::Favicon, &favicon_bytes, "image/png"),
    ];

    // Check every individual release file via `link_core::check_viewer_file`.
    check_viewer_file(&files[0], &theme_bytes).expect("ThemeJson file check");
    check_viewer_file(&files[1], &logo_bytes).expect("Logo file check");
    check_viewer_file(&files[2], &logo_dark_bytes).expect("LogoDark file check");
    check_viewer_file(&files[3], &favicon_bytes).expect("Favicon file check");

    // Validate theme.json schema, tokens, copy keys, NFC normalization, and WCAG AA contrast.
    let theme = validate_theme(&theme_bytes, &files).expect("BasePass theme.json must be valid");
    assert_eq!(theme.schema, VIEWER_THEME_SCHEMA_V1);
    assert_eq!(theme.app_name, "BasePass");
    assert_eq!(theme.font, ViewerFont::System);
    assert_eq!(
        theme.logo.as_ref().map(|l| l.alt.as_str()),
        Some("BasePass")
    );
    assert_eq!(
        theme.links.as_ref().and_then(|l| l.home.as_deref()),
        Some("https://basepass.app")
    );
    assert_eq!(
        theme.links.as_ref().and_then(|l| l.help.as_deref()),
        Some("https://basepass.app/help")
    );

    // Every one of the 19 allowed CSS custom properties must be explicitly populated in light & dark.
    assert_eq!(theme.tokens.light.len(), VIEWER_ALL_TOKENS.len());
    assert_eq!(theme.tokens.dark.len(), VIEWER_ALL_TOKENS.len());
    for token in VIEWER_ALL_TOKENS {
        assert!(
            theme.tokens.light.contains_key(*token),
            "missing light token {token}"
        );
        assert!(
            theme.tokens.dark.contains_key(*token),
            "missing dark token {token}"
        );
    }

    // Explicitly verify Faience canonical palette & WCAG 2.1 AA >= 4.5:1 contrast on all checked pairs.
    assert_eq!(
        theme.tokens.light.get("--accent").map(String::as_str),
        Some("#0b5d63")
    );
    assert_eq!(
        theme.tokens.dark.get("--accent").map(String::as_str),
        Some("#44c4c0")
    );
    assert_eq!(
        theme.tokens.dark.get("--bg").map(String::as_str),
        Some("#12100e")
    );
    assert_eq!(
        theme.tokens.light.get("--bg").map(String::as_str),
        Some("#e8dcc8")
    );

    let min_ratio = VIEWER_MIN_CONTRAST_RATIO;
    for (scheme_name, scheme) in [("light", &theme.tokens.light), ("dark", &theme.tokens.dark)] {
        for (fg_key, bg_key) in [
            ("--text", "--bg"),
            ("--text", "--surface"),
            ("--accent-fg", "--accent"),
        ] {
            let ratio = contrast_ratio_hex(&scheme[fg_key], &scheme[bg_key])
                .expect("valid hex contrast pair");
            assert!(
                ratio >= min_ratio,
                "{scheme_name} {fg_key}/{bg_key} contrast {ratio:.2}:1 < {min_ratio}:1"
            );
        }
    }

    // Every one of the 10 allowed copy keys must be populated under `"en"`.
    let en = theme.copy.get("en").expect("en locale table present");
    assert_eq!(en.len(), VIEWER_COPY_KEYS.len());
    for key in VIEWER_COPY_KEYS {
        assert!(en.contains_key(*key), "missing copy.en.{key}");
    }

    // Confirm zero SVG files exist anywhere under `web/branded-viewer/assets/`.
    let assets_dir = branded_viewer_dir().join("assets");
    for entry in std::fs::read_dir(&assets_dir).expect("read branded-viewer/assets") {
        let path = entry.expect("dir entry").path();
        if let Some(ext) = path.extension().and_then(|e| e.to_str()) {
            assert_ne!(
                ext.to_ascii_lowercase(),
                "svg",
                "SVG assets are forbidden in Private Base v1 Theme releases: {}",
                path.display()
            );
        }
    }
}

#[test]
fn branded_viewer_release_ml_dsa_65_ed25519_sign_verify_and_tamper_rejection() {
    let theme_bytes = read_asset("theme.json");
    let logo_bytes = read_asset("assets/logo.png");
    let logo_dark_bytes = read_asset("assets/logo-dark.png");
    let favicon_bytes = read_asset("assets/favicon.png");

    let files = vec![
        build_release_file(ViewerFileRole::ThemeJson, &theme_bytes, "application/json"),
        build_release_file(ViewerFileRole::Logo, &logo_bytes, "image/png"),
        build_release_file(ViewerFileRole::LogoDark, &logo_dark_bytes, "image/png"),
        build_release_file(ViewerFileRole::Favicon, &favicon_bytes, "image/png"),
    ];

    // Generate an ephemeral ML-DSA-65 + Ed25519 hybrid developer signing keypair.
    let signing_key = generate_signing_key().expect("generate hybrid developer signing key");
    let key_id = viewer_key_id(signing_key.verifying_key());

    let release = ViewerReleaseV1 {
        magic: VIEWER_RELEASE_MAGIC,
        app_id: DEFAULT_PRIVATEBASE_APP_ID_BYTES,
        key_id,
        seq: 1,
        created_at_unix_secs: 1_767_052_800,
        kind: ViewerReleaseKind::Theme,
        theme_schema: VIEWER_THEME_SCHEMA_V1,
        files: files.clone(),
    };

    let signed = sign_viewer_release(&signing_key, &release).expect("sign Theme release");
    let total_bytes = signed.body.len()
        + theme_bytes.len()
        + logo_bytes.len()
        + logo_dark_bytes.len()
        + favicon_bytes.len();
    assert!(
        total_bytes <= VIEWER_MAX_RELEASE_BYTES,
        "combined release size {total_bytes} exceeds {VIEWER_MAX_RELEASE_BYTES}"
    );

    // Deterministic BLAKE3 release digest.
    let digest_a = viewer_release_digest(&signed);
    let digest_b = viewer_release_digest(&signed);
    assert_eq!(digest_a, digest_b);
    assert_ne!(digest_a, [0u8; 32]);

    // Positive verification against canonical BasePass app_id and pinned key_id.
    let verified = verify_viewer_release(&signed, &DEFAULT_PRIVATEBASE_APP_ID_BYTES, &key_id)
        .expect("verify ML-DSA-65 + Ed25519 signed release");
    assert_eq!(verified, release);
    assert_eq!(verified.kind, ViewerReleaseKind::Theme);

    // Tamper 1: wrong pinned app_id must fail closed.
    let mut wrong_app_id = DEFAULT_PRIVATEBASE_APP_ID_BYTES;
    wrong_app_id[0] ^= 0xff;
    let wrong_app_err = verify_viewer_release(&signed, &wrong_app_id, &key_id)
        .expect_err("wrong app_id must fail verification");
    assert!(matches!(wrong_app_err, LinkError::ContentInvalid(_)));

    // Tamper 2: wrong pinned key_id must fail closed.
    let mut wrong_key_id = key_id;
    wrong_key_id[0] ^= 0x01;
    let wrong_key_err =
        verify_viewer_release(&signed, &DEFAULT_PRIVATEBASE_APP_ID_BYTES, &wrong_key_id)
            .expect_err("wrong key_id must fail verification");
    assert!(matches!(wrong_key_err, LinkError::ContentInvalid(_)));

    // Tamper 3: flipping a single byte in the signed body must break the composite signature.
    let mut tampered = signed.clone();
    tampered.body[0] ^= 0x01;
    assert!(
        verify_viewer_release(&tampered, &DEFAULT_PRIVATEBASE_APP_ID_BYTES, &key_id).is_err(),
        "mutated release body must fail verification"
    );

    // Tamper 4: mutating a byte of theme.json must fail check_viewer_file SHA-256 digest check.
    let mut mutated_theme = theme_bytes;
    mutated_theme[0] ^= 0x20;
    let file_err = check_viewer_file(&files[0], &mutated_theme)
        .expect_err("mutated theme.json must fail file check");
    assert!(matches!(
        file_err,
        LinkError::Malformed(_) | LinkError::ContentInvalid(_)
    ));

    // Tamper 5: ViewerReleaseKind::Bundle is reserved and refused in v1.
    let bundle_release = ViewerReleaseV1 {
        kind: ViewerReleaseKind::Bundle,
        ..release
    };
    assert!(
        sign_viewer_release(&signing_key, &bundle_release).is_err(),
        "ViewerReleaseKind::Bundle must be refused in v1"
    );
}
