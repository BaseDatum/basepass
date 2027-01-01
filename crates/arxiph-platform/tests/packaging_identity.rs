// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Integration tests verifying that every platform manifest, Info.plist, entitlements file,
//! Gradle config, Linux desktop/AppStream/Flatpak/native-messaging manifest, Windows MSIX
//! manifest, browser extension manifest, and web `.well-known` file agrees with the single
//! source of truth in `packaging/identity.toml` and contains zero legacy BasePass or
//! `com.basedatum` packaging identifiers.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .expect("workspace root")
        .to_path_buf()
}

fn read_text(rel: &str) -> String {
    let path = repo_root().join(rel);
    fs::read_to_string(&path)
        .unwrap_or_else(|err| panic!("failed to read {}: {err}", path.display()))
}

/// Minimal TOML string/bool key-value parser for `packaging/identity.toml` (`[section]` + `key = "val"`).
fn parse_identity_toml() -> BTreeMap<String, String> {
    let raw = read_text("packaging/identity.toml");
    let mut section = String::new();
    let mut map = BTreeMap::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            section = trimmed[1..trimmed.len() - 1].trim().to_owned();
            continue;
        }
        if let Some((k, v)) = trimmed.split_once('=') {
            let key = if section.is_empty() {
                k.trim().to_owned()
            } else {
                format!("{section}.{}", k.trim())
            };
            let val = v.trim().trim_matches('"').to_owned();
            map.insert(key, val);
        }
    }
    map
}

fn assert_no_legacy_ids(rel: &str, content: &str, allow_kotlin_namespace: bool) {
    let lower = content.to_ascii_lowercase();
    assert!(
        !lower.contains("basepass"),
        "{rel} must not contain legacy BasePass branding"
    );
    if !allow_kotlin_namespace {
        assert!(
            !lower.contains("com.basedatum.arxiph"),
            "{rel} must not contain legacy com.basedatum.arxiph identifier"
        );
        assert!(
            !lower.contains("basedatum.arxiph"),
            "{rel} must not contain legacy basedatum.arxiph identifier"
        );
    }
}

#[test]
fn identity_toml_matches_apple_macos_and_ios_packaging() {
    let id = parse_identity_toml();
    let team_id = &id["apple.team_id"];
    let macos_id = &id["apple.macos_bundle_id"];
    let ios_id = &id["apple.ios_bundle_id"];
    let ios_autofill = &id["apple.ios_autofill_bundle_id"];
    let app_group = &id["apple.app_group"];
    let kc_entitlement = &id["apple.keychain_access_group_entitlement"];
    let kc_resolved = &id["apple.keychain_access_group_resolved"];
    let share_domain = &id["product.share_domain"];

    assert_eq!(team_id, "8H548FVL95");
    assert_eq!(macos_id, "com.arxiph.macos");
    assert_eq!(ios_id, "com.arxiph.ios");
    assert_eq!(ios_autofill, "com.arxiph.ios.autofill");
    assert_eq!(app_group, "group.com.arxiph");
    assert_eq!(kc_entitlement, "$(AppIdentifierPrefix)com.arxiph.shared");
    assert_eq!(kc_resolved, "8H548FVL95.com.arxiph.shared");

    // macOS Info.plist & entitlements
    let mac_plist = read_text("platforms/apple/macOS/Info.plist");
    assert_no_legacy_ids("platforms/apple/macOS/Info.plist", &mac_plist, false);
    assert!(mac_plist.contains(&format!("<string>{macos_id}</string>")));
    assert!(mac_plist.contains(&format!("<string>{app_group}</string>")));
    assert!(mac_plist.contains(&format!("<string>{kc_resolved}</string>")));
    assert!(mac_plist.contains("<string>arxiph</string>"));
    assert!(mac_plist.contains("<key>ITSAppUsesNonExemptEncryption</key>"));

    // Developer ID macOS entitlements: restricted entitlements (application identifier,
    // team identifier, app groups, keychain access groups, associated domains) are active
    // again and require an embedded Developer ID provisioning profile; scripts/package-macos.sh
    // derives the signed entitlements from that profile (ARXIPH_MACOS_PROFILE) and signs only
    // what it grants.
    let mac_ent = read_text("platforms/apple/macOS/Arxiph.entitlements");
    assert_no_legacy_ids("platforms/apple/macOS/Arxiph.entitlements", &mac_ent, false);
    assert!(mac_ent.contains("<key>com.apple.security.network.client</key>"));
    assert!(mac_ent.contains("<key>com.apple.security.network.server</key>"));
    // Camera for Scan Device Invite (Hardened Runtime requires it; NSCameraUsageDescription
    // carries the consent text).
    assert!(mac_ent.contains("<key>com.apple.security.device.camera</key>"));
    assert!(mac_plist.contains("<key>NSCameraUsageDescription</key>"));
    assert!(mac_ent.contains("<key>com.apple.security.application-groups</key>"));
    assert!(mac_ent.contains("<key>keychain-access-groups</key>"));
    assert!(mac_ent.contains("<key>com.apple.developer.associated-domains</key>"));
    assert!(mac_ent.contains("<key>com.apple.application-identifier</key>"));
    assert!(mac_ent.contains("<key>com.apple.developer.team-identifier</key>"));
    assert!(mac_ent.contains(&format!("<string>{team_id}.{macos_id}</string>")));
    assert!(mac_ent.contains(&format!("<string>{team_id}</string>")));
    assert!(mac_ent.contains(&format!("<string>{app_group}</string>")));
    assert!(mac_ent.contains(&format!("<string>{kc_resolved}</string>")));
    assert!(mac_ent.contains(&format!("applinks:{share_domain}")));
    assert!(mac_ent.contains("webcredentials:arxiph.com"));
    assert!(mac_ent.contains("provisioning profile"));

    // macOS packaging script: embeds a Developer ID provisioning profile (ARXIPH_MACOS_PROFILE),
    // decodes it with `security cms -D -i`, and derives the signing entitlements from it.
    let pkg_script = read_text("scripts/package-macos.sh");
    assert_no_legacy_ids("scripts/package-macos.sh", &pkg_script, false);
    assert!(pkg_script.contains("ARXIPH_SIGN_IDENTITY"));
    assert!(pkg_script.contains("ARXIPH_MACOS_PROFILE"));
    assert!(pkg_script.contains("embedded.provisionprofile"));
    assert!(pkg_script.contains("security"));
    assert!(pkg_script.contains("cms"));
    assert!(pkg_script.contains("com.apple.application-identifier"));
    assert!(pkg_script.contains("com.apple.developer.team-identifier"));
    assert!(pkg_script.contains("keychain-access-groups"));
    assert!(pkg_script.contains("associated-domains"));
    assert!(pkg_script.contains("application-groups"));
    assert!(pkg_script.contains("\"com.apple.security.device.camera\","));
    assert!(pkg_script.contains("notarytool"));
    assert!(pkg_script.contains("stapler"));
    assert!(
        !pkg_script.contains("security find-identity"),
        "scripts/package-macos.sh must never query the owner's login keychain for signing identities"
    );

    // iOS XcodeGen, Signing.xcconfig, plists, entitlements, PrivacyInfo
    let signing = read_text("platforms/apple/Config/Signing.xcconfig");
    assert_no_legacy_ids("platforms/apple/Config/Signing.xcconfig", &signing, false);
    assert!(signing.contains(&format!("DEVELOPMENT_TEAM = {team_id}")));
    assert!(signing.contains("ARXIPH_BUNDLE_ID_PREFIX = com.arxiph"));
    assert!(signing.contains(&format!("ARXIPH_APP_GROUP = {app_group}")));
    assert!(signing.contains("ARXIPH_KEYCHAIN_ACCESS_GROUP_SUFFIX = com.arxiph.shared"));

    let project_yml = read_text("platforms/apple/project.yml");
    assert_no_legacy_ids("platforms/apple/project.yml", &project_yml, false);
    assert!(project_yml.contains("bundleIdPrefix: com.arxiph"));
    assert!(project_yml.contains(".ios.autofill"));

    for rel in [
        "platforms/apple/ArxiphApp/Info.plist",
        "platforms/apple/ArxiphApp/ArxiphApp.entitlements",
        "platforms/apple/ArxiphCredentialProvider/Info.plist",
        "platforms/apple/ArxiphCredentialProvider/ArxiphCredentialProvider.entitlements",
        "platforms/apple/ArxiphApp/PrivacyInfo.xcprivacy",
        "platforms/apple/ArxiphCredentialProvider/PrivacyInfo.xcprivacy",
        "platforms/apple/ArxiphShared/ArxiphAppGroup.swift",
    ] {
        let body = read_text(rel);
        assert_no_legacy_ids(rel, &body, false);
    }

    let ios_plist = read_text("platforms/apple/ArxiphApp/Info.plist");
    assert!(ios_plist.contains("<key>ITSAppUsesNonExemptEncryption</key>"));
    assert!(ios_plist.contains("com.arxiph.ios.sync"));
    assert!(ios_plist.contains("<string>arxiph</string>"));

    let ios_ent = read_text("platforms/apple/ArxiphApp/ArxiphApp.entitlements");
    assert!(ios_ent.contains(&format!("<string>{app_group}</string>")));
    assert!(ios_ent.contains(&format!("<string>{kc_entitlement}</string>")));
    assert!(ios_ent.contains(&format!("applinks:{share_domain}")));

    // Rust Apple constants match packaging/identity.toml
    assert_eq!(arxiph_platform::keychain::MACOS_APP_GROUP_ID, app_group);
    assert_eq!(
        arxiph_platform::keychain::APPLE_KEYCHAIN_ACCESS_GROUP_SUFFIX,
        id["apple.keychain_access_group_suffix"]
    );
}

#[test]
fn identity_toml_matches_android_linux_windows_extension_and_web() {
    let id = parse_identity_toml();
    let team_id = &id["apple.team_id"];
    let ios_id = &id["apple.ios_bundle_id"];
    let macos_id = &id["apple.macos_bundle_id"];
    let android_id = &id["android.application_id"];
    let linux_id = &id["linux.app_id"];
    let windows_id = &id["windows.msix_identity"];
    let gecko_id = &id["extension.firefox_gecko_id"];
    let native_host_id = &id["extension.native_host_id"];
    let share_domain = &id["product.share_domain"];

    // Android
    let gradle = read_text("platforms/android/app/build.gradle.kts");
    assert_no_legacy_ids("platforms/android/app/build.gradle.kts", &gradle, true);
    assert!(gradle.contains(&format!("applicationId = \"{android_id}\"")));
    assert!(gradle.contains("readWorkspaceCargoVersion"));

    let android_manifest = read_text("platforms/android/app/src/main/AndroidManifest.xml");
    assert_no_legacy_ids(
        "platforms/android/app/src/main/AndroidManifest.xml",
        &android_manifest,
        false,
    );
    assert!(android_manifest.contains(&format!("android:host=\"{share_domain}\"")));
    assert!(android_manifest.contains("android:scheme=\"arxiph\""));
    assert!(android_manifest.contains("ArxiphAutofillService"));

    // Linux
    for rel in [
        "platforms/linux/desktop/com.arxiph.linux.desktop",
        "platforms/linux/desktop/com.arxiph.linux.metainfo.xml",
        "platforms/linux/flatpak/com.arxiph.linux.yml",
        "platforms/linux/native-messaging/chromium/com.arxiph.native_host.json.in",
        "platforms/linux/native-messaging/firefox/com.arxiph.native_host.json.in",
    ] {
        let body = read_text(rel);
        assert_no_legacy_ids(rel, &body, false);
    }
    assert!(
        read_text("platforms/linux/desktop/com.arxiph.linux.desktop")
            .contains(&format!("Icon={linux_id}"))
    );
    assert!(
        read_text("platforms/linux/desktop/com.arxiph.linux.metainfo.xml")
            .contains(&format!("<id>{linux_id}</id>"))
    );
    assert!(
        read_text("platforms/linux/flatpak/com.arxiph.linux.yml")
            .contains(&format!("id: {linux_id}"))
    );
    assert!(
        read_text("platforms/linux/native-messaging/firefox/com.arxiph.native_host.json.in")
            .contains(gecko_id)
    );
    assert!(
        read_text("platforms/linux/native-messaging/chromium/com.arxiph.native_host.json.in")
            .contains(native_host_id)
    );

    // Windows
    let appx = read_text("platforms/windows/AppxManifest.xml");
    assert_no_legacy_ids("platforms/windows/AppxManifest.xml", &appx, false);
    assert!(appx.contains(&format!("Name=\"{windows_id}\"")));

    // Browser extensions
    let ff = read_text("extension/manifests/firefox.manifest.json");
    assert_no_legacy_ids("extension/manifests/firefox.manifest.json", &ff, false);
    assert!(ff.contains(&format!("\"id\": \"{gecko_id}\"")));
    for rel in [
        "extension/manifests/chrome.manifest.json",
        "extension/manifests/edge.manifest.json",
        "extension/manifests/safari.manifest.json",
        "extension/safari/Shared (Extension)/ArxiphSafariExtension.entitlements",
        "extension/safari/ArxiphSafariExtension.xcodeproj/project.pbxproj",
    ] {
        let body = read_text(rel);
        assert_no_legacy_ids(rel, &body, false);
    }

    // Web .well-known
    for rel in [
        "web/well-known/apple-app-site-association",
        "web/well-known/apple-app-site-association.template.json",
    ] {
        let body = read_text(rel);
        assert_no_legacy_ids(rel, &body, false);
        assert!(body.contains(&format!("{team_id}.{ios_id}")));
        assert!(body.contains(&format!("{team_id}.{macos_id}")));
    }
    for rel in [
        "web/well-known/assetlinks.json",
        "web/well-known/assetlinks.json.template",
    ] {
        let body = read_text(rel);
        assert_no_legacy_ids(rel, &body, false);
        assert!(body.contains(&format!("\"package_name\": \"{android_id}\"")));
    }

    // Publishing documentation exists and references identity.toml + all platforms
    let pub_doc = read_text("packaging/PUBLISHING.md");
    assert_no_legacy_ids("packaging/PUBLISHING.md", &pub_doc, false);
    for expected in [
        "identity.toml",
        "8H548FVL95",
        "com.arxiph.macos",
        "com.arxiph.ios",
        "com.arxiph.ios.autofill",
        "com.arxiph.android",
        "com.arxiph.linux",
        "com.arxiph.windows",
        "extension@arxiph.com",
        "link.arxiph.com",
    ] {
        assert!(
            pub_doc.contains(expected),
            "packaging/PUBLISHING.md missing {expected}"
        );
    }
}
