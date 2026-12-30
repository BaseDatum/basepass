// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Fuzz target covering all 12 untrusted vault import parsers in `basepass-import`.
//!
//! Dispatches on `data[0] % 12` across Bitwarden (JSON, encrypted JSON, CSV, ZIP),
//! KeePass KDBX, 1Password 1PUX, Proton Pass ZIP/JSON, Dashlane (JSON, CSV),
//! FIDO CXF JSON, browser CSV (auto-detect), and generic CSV.
//!
//! Inputs are capped at 256 KiB so archive/KDF fuzzing remains responsive and exercises
//! malformed/adversarial parser branches cleanly without panicking or allocating
//! unboundedly.

#![no_main]

use basepass_core::ids::VaultId;
use basepass_import::BrowserFlavor;
use basepass_ipc::SecretString;
use libfuzzer_sys::fuzz_target;

/// Fixed deterministic timestamp for reproducible UUIDv7 derivation during fuzzing.
const FUZZ_NOW_MS: u64 = 1_767_052_800_000;

/// Maximum input body length fed into archive/KDF parsers (256 KiB).
const MAX_FUZZ_IMPORT_BYTES: usize = 256 * 1024;

fuzz_target!(|data: &[u8]| {
    if data.len() < 2 || data.len() > MAX_FUZZ_IMPORT_BYTES + 1 {
        return;
    }

    let selector = data[0] % 12;
    let body = &data[1..];
    let vault_id = VaultId::new_v7(FUZZ_NOW_MS, [0x42; 10]);
    let pw = SecretString::from("fuzz-password");

    let result = match selector {
        0 => basepass_import::bitwarden::parse_bitwarden_json(body, vault_id, FUZZ_NOW_MS),
        1 => basepass_import::bitwarden::parse_bitwarden_encrypted_json(
            body,
            &pw,
            vault_id,
            FUZZ_NOW_MS,
        ),
        2 => basepass_import::bitwarden::parse_bitwarden_csv(body, vault_id, FUZZ_NOW_MS),
        3 => basepass_import::bitwarden::parse_bitwarden_zip(body, Some(&pw), vault_id, FUZZ_NOW_MS),
        4 => basepass_import::keepass::import_kdbx(body, Some(&pw), None, vault_id, FUZZ_NOW_MS),
        5 => basepass_import::onepassword::import_1pux(body, vault_id, FUZZ_NOW_MS),
        6 => basepass_import::proton::import_proton_zip(body, vault_id, FUZZ_NOW_MS),
        7 => basepass_import::dashlane::import_dashlane_json(body, vault_id, FUZZ_NOW_MS),
        8 => basepass_import::dashlane::import_dashlane_csv(body, vault_id, FUZZ_NOW_MS),
        9 => basepass_import::cxf::import_cxf_json(body, vault_id, FUZZ_NOW_MS),
        10 => basepass_import::browser_csv::import_browser_csv(
            body,
            BrowserFlavor::AutoDetect,
            vault_id,
            FUZZ_NOW_MS,
        ),
        _ => basepass_import::csv_generic::parse_generic_csv(body, vault_id, FUZZ_NOW_MS),
    };

    if let Ok(bundle) = result {
        for imported in &bundle.items {
            assert_eq!(imported.item.metadata.vault_id, vault_id);
        }
    }
});
