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
/// Hosted-auth `Network` (`E8201`): the only auth failure that really is a connection problem.
const PB_CODE_AUTH_NETWORK: u32 = 8201;
/// Custom-domain hosted-auth errors (`E8913`, `E8914`).
const PB_CODE_AUTH_CUSTOM_DOMAIN_MISMATCH: u32 = 8913;
const PB_CODE_AUTH_CUSTOM_DOMAIN_SUSPENDED: u32 = 8914;

/// Fallback error string (§10.1, §10.3 `GENERIC_ERROR`).
const GENERIC_ERROR: &str = "Something went wrong. Try again.";

/// Handles/contacts still attaching right after an unlock.
const CONTACTS_STARTING: &str = "Handles and contacts are still starting. Try again in a moment.";

/// Fallback string for Private Base hosted-auth sign-in failures (§10.1, §10.3 `SIGN_IN_FAILED`).
const SIGN_IN_FAILED: &str = "Couldn't sign in. Check your connection and try again.";

/// Handle ownership changed since this contact was pinned.
const OWNER_CHANGED: &str = "That handle now belongs to someone else. Verify their security code in Contacts before connecting or sharing.";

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
    if matches!(err, StoreError::ContactsNotAttached) {
        return CONTACTS_STARTING.to_owned();
    }
    if matches!(err, StoreError::ContactOwnerChanged) {
        return OWNER_CHANGED.to_owned();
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
            | PB_CODE_AUTH_CUSTOM_DOMAIN_SUSPENDED => {
                let mapped = sign_in_message(code);
                log_collapsed(err, code, mapped);
                mapped
            }
            // 6224, 6226, and any other unmapped Private Base code (including `E1000` invalid
            // argument: never a sign-in problem).
            _ => {
                log_collapsed(err, code, GENERIC_ERROR);
                GENERIC_ERROR
            }
        };
        return mapped.to_owned();
    }

    match err {
        StoreError::Validation(msg) => msg.clone(),
        StoreError::NotFound {
            kind: "contact", ..
        } => "That contact no longer exists.".to_owned(),
        _ => {
            tracing::warn!(error = %err, "error shown as the generic message");
            GENERIC_ERROR.to_owned()
        }
    }
}

/// Plain message for a Private Base hosted-auth code (`E8200`–`E8226`, `E8913`, `E8914`).
///
/// Only `E8201` (network) says "check your connection"; every other auth failure is local,
/// account, or service state and gets its own message.
fn sign_in_message(code: u32) -> &'static str {
    match code {
        PB_CODE_AUTH_NETWORK => SIGN_IN_FAILED,
        8200 => "Sign-in isn't set up in this build of Arxiph.",
        8203 => "That sign-in method is turned off. Try another way to sign in.",
        8204 => "That code is not correct. Check it and try again, or request a new code.",
        8205 => "That code has expired. Request a new code.",
        8206 => "Too many attempts. Wait a moment and try again.",
        8208..=8211 => "Passkey sign-in isn't available here. Sign in with email instead.",
        8212 | 8213 => "Your sign-in expired. Sign in again.",
        8214 => {
            "Your account data is locked on this device. Unlock your vault, then sign in again."
        }
        8217 => "Your account changed on another device while signing in. Try again.",
        8219 => "This account has been disabled.",
        8220 => "This device was signed out of your account. Sign in again.",
        8222 | 8223 => {
            "This vault is already linked to a different Private Base account. Sign in with the email you used for it."
        }
        8225 => "This needs your Recovery Kit on this device first.",
        8226 => "Save your Recovery Kit or add a passkey before signing out.",
        // 8202 server, 8215/8216/8218 envelope, 8207/8221/8224, custom domains.
        _ => "Couldn't sign in. The sign-in service had a problem; try again later.",
    }
}

/// Keep the underlying cause of a collapsed user message in the log (no secrets: Private Base
/// error texts carry codes and server reasons, never key material).
fn log_collapsed(err: &StoreError, code: u32, shown: &str) {
    tracing::warn!(code, error = %err, shown, "Private Base error mapped to a plain message");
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

/// Returns `true` when `err` is [`StoreError::ContactOwnerChanged`] (handle changed hands).
#[must_use]
pub fn is_owner_changed(err: &StoreError) -> bool {
    matches!(err, StoreError::ContactOwnerChanged)
}

/// Convert a client-policy [`HandleInputError`] into [`StoreError::Validation`].
#[must_use]
pub fn validation(err: HandleInputError) -> StoreError {
    StoreError::Validation(err.message().to_owned())
}
