// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Plain-language error mapping and error-code predicates for handles & contacts (§10.1, §10.2,
//! §11.3.4).
//!
//! Returned messages never include handles, contact ids, fingerprints, security codes, URLs, or
//! user-supplied notes.

use arxiph_core::handles::HandleInputError;

use crate::StoreError;

/// Private Base error code: sign-in required for handle directory operation (`E6211`).
const PB_CODE_HANDLES_AUTH_REQUIRED: u32 = 6211;
/// Private Base error code: handle directory unreachable (`E6212`).
const PB_CODE_HANDLES_DIRECTORY_UNAVAILABLE: u32 = 6212;
/// Private Base error code: contact key change not yet acknowledged (`E6219`).
const PB_CODE_HANDLES_CONTACT_KEY_CHANGED: u32 = 6219;

/// Inclusive range of Private Base hosted-auth error codes (`E8200..=E8226`).
const PB_CODE_AUTH_MIN: u32 = 8200;
const PB_CODE_AUTH_MAX: u32 = 8226;
/// Custom-domain hosted-auth errors (`E8913`, `E8914`).
const PB_CODE_AUTH_CUSTOM_DOMAIN_MISMATCH: u32 = 8913;
const PB_CODE_AUTH_CUSTOM_DOMAIN_SUSPENDED: u32 = 8914;

/// Fallback error string (§10.1, §10.3 `GENERIC_ERROR`).
const GENERIC_ERROR: &str = "Something went wrong. Try again.";

/// Fallback string for Private Base hosted-auth sign-in failures (§10.1, §10.3 `SIGN_IN_FAILED`).
const SIGN_IN_FAILED: &str = "Couldn't sign in. Check your connection and try again.";

/// Map a [`StoreError`] to the exact user-facing message specified in §10.1 / §10.2.
///
/// Maps Private Base error codes first (`E6200`–`E6227`, `E7200` locked, hosted-auth `E8200`–
/// `E8226` / `E8913`–`E8914`), then contact-not-found and client-policy
/// [`StoreError::Validation`] messages verbatim, and falls back to [`GENERIC_ERROR`].
#[must_use]
pub fn user_message(err: &StoreError) -> String {
    if matches!(err, StoreError::Locked) {
        return "Unlock your vault first.".to_owned();
    }

    if let Some(code) = err.privatebase_code() {
        let mapped = match code {
            6200 => "Handles aren't available right now.",
            6201 => {
                "That handle isn't valid. Use 3\u{2013}32 lowercase letters, numbers or single underscores, starting with a letter."
            }
            6202 => "That handle is taken. Try another.",
            6203 => "That handle isn't available. Try another.",
            6204 => "You don't have a handle yet.",
            6205 => {
                "No one has that handle. Check the spelling, or ask them for their contact link."
            }
            6206 => "That took too long. Try claiming the handle again.",
            6207 => "You already have a handle. Change it instead.",
            6208 => "You've changed your handle too often. Try again later.",
            6209 => "Too many tries. Wait a moment and try again.",
            6210 => "You've reached today's limit. Try again tomorrow.",
            6211 => "Sign in to Private Base to use handles.",
            6212 => {
                "Can't reach the handle directory. Your contacts and vault still work. Try again later."
            }
            6213 => "The directory sent an answer Arxiph couldn't verify, so it wasn't used.",
            6214 => {
                "The handle directory gave inconsistent answers. New lookups are paused; your contacts still work."
            }
            6215 => {
                "Your handle was changed from outside your devices. Review it in Settings \u{203a} Account."
            }
            6216 => "That contact no longer exists.",
            6217 => "They haven't accepted your request yet.",
            6218 => "You blocked this contact. Unblock them first.",
            6219 => "This contact's security code changed. Review it before sharing.",
            6220 => "That message or link can't be sent.",
            6221 => "You have too many requests waiting. Wait for answers first.",
            6222 => "That contact link isn't valid. Ask for a new one.",
            6223 => "That contact link was turned off. Ask for a new one.",
            6225 => "Your handle was suspended.",
            6227 => "That link is for a different app.",
            crate::error::PB_CODE_DATABASE_LOCKED => "Unlock your vault first.",
            PB_CODE_AUTH_MIN..=PB_CODE_AUTH_MAX
            | PB_CODE_AUTH_CUSTOM_DOMAIN_MISMATCH
            | PB_CODE_AUTH_CUSTOM_DOMAIN_SUSPENDED => SIGN_IN_FAILED,
            // 6224, 6226, and any other unmapped Private Base code.
            _ => GENERIC_ERROR,
        };
        return mapped.to_owned();
    }

    match err {
        StoreError::Validation(msg) => msg.clone(),
        StoreError::NotFound {
            kind: "contact", ..
        } => "That contact no longer exists.".to_owned(),
        _ => GENERIC_ERROR.to_owned(),
    }
}

/// Returns `true` when `err` is Private Base `E6212` (handle directory unreachable).
#[must_use]
pub fn is_directory_unavailable(err: &StoreError) -> bool {
    err.privatebase_code() == Some(PB_CODE_HANDLES_DIRECTORY_UNAVAILABLE)
}

/// Returns `true` when `err` is Private Base `E6211` (signed-in user required for handles).
#[must_use]
pub fn is_auth_required(err: &StoreError) -> bool {
    err.privatebase_code() == Some(PB_CODE_HANDLES_AUTH_REQUIRED)
}

/// Returns `true` when `err` is Private Base `E6219` (contact security code changed).
#[must_use]
pub fn is_key_changed(err: &StoreError) -> bool {
    err.privatebase_code() == Some(PB_CODE_HANDLES_CONTACT_KEY_CHANGED)
}

/// Convert a client-policy [`HandleInputError`] into [`StoreError::Validation`].
#[must_use]
pub fn validation(err: HandleInputError) -> StoreError {
    StoreError::Validation(err.message().to_owned())
}
