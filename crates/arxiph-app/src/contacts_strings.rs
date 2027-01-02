// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Canonical UI copy for Handles, Contacts, Inbox, Share-by-Handle, Account Settings,
//! and Onboarding (§10.3 of `docs/contracts/contract-handles.md`).
//!
//! Placeholders `{name}`, `{handle}`, `{agent}`, and `{n}` are replaced by callers
//! via `str::replace`.

pub const NAV_CONTACTS: &str = "Contacts";
pub const NAV_INBOX: &str = "Inbox";
pub const SETTINGS_TAB_ACCOUNT: &str = "Account";

pub const CONTACTS_TITLE: &str = "Contacts";
pub const CONTACTS_ADD: &str = "Add contact";
pub const CONTACTS_ADD_IN_PERSON: &str = "Add in person";
pub const CONTACTS_FILTER_PLACEHOLDER: &str = "Search contacts";

pub const EMPTY_CONTACTS_SIGNED_OUT_TITLE: &str = "No contacts yet";
pub const EMPTY_CONTACTS_SIGNED_OUT_BODY: &str = "Sign in to Private Base to pick a handle and find people by theirs. You can also add someone in person without signing in.";
pub const EMPTY_CONTACTS_NO_HANDLE_BODY: &str =
    "Pick a handle so people can find you, then add people by theirs.";
pub const EMPTY_CONTACTS_BODY: &str =
    "Add people by their handle, or share {handle} with people you trust.";
pub const EMPTY_INBOX_TITLE: &str = "Nothing here yet";
pub const EMPTY_INBOX_BODY: &str =
    "Contact requests and things people share with you show up here.";

pub const BTN_SIGN_IN: &str = "Sign in";
pub const BTN_CHOOSE_HANDLE: &str = "Choose a handle";

pub const STATUS_WAITING: &str = "Waiting for {name} to accept";
pub const STATUS_WANTS_TO_CONNECT: &str = "Wants to connect";
pub const STATUS_CONNECTED: &str = "Connected";
pub const STATUS_DECLINED: &str = "Declined";
pub const STATUS_BLOCKED: &str = "Blocked";

pub const TRUST_UNVERIFIED: &str = "Not verified";
pub const TRUST_VERIFIED: &str = "Verified";
pub const TRUST_KEY_CHANGED: &str = "Key changed";
pub const UNNAMED_CONTACT: &str = "Unnamed contact";

pub const ADD_TITLE: &str = "Add contact";
pub const ADD_FIELD_LABEL: &str = "Handle or contact link";
pub const ADD_FIELD_PLACEHOLDER: &str = "@name";
pub const ADD_FIND: &str = "Find";
pub const ADD_NEW_BODY: &str =
    "Found {handle}. Compare this security code with them before you share secrets.";
pub const ADD_KNOWN_BODY: &str = "{handle} is already your contact.";
pub const ADD_KEY_CHANGED_BODY: &str = "{handle}'s security code changed since you added them.";
pub const ADD_OWNER_CHANGED_BODY: &str =
    "{handle} now belongs to someone else. Your existing contact isn't affected. Verify this 60-digit security code with the new owner before connecting.";
pub const ADD_OWNER_CHANGED_CONFIRM: &str = "I verified this 60-digit security code";
pub const ADD_OWNER_CHANGED_CONFIRMED: &str = "Security code verified — ready to connect";
pub const ADD_AGENT_ADDRESS_NOTE: &str = "{agent} is {handle}'s agent address. You're adding {handle}; things you send to {agent} go to them for approval.";
pub const ADD_NOT_RECOGNISED: &str = "That isn't a handle, contact link or contact QR code.";
pub const ADD_INTRO_LABEL: &str = "Message (optional)";
pub const ADD_SEND_REQUEST: &str = "Send request";
pub const ADD_REQUEST_SENT: &str = "Request sent to {handle}.";
pub const ADD_IN_PERSON_SHOW: &str =
    "Show this code to the other person. They scan it in Arxiph on the same Wi-Fi.";
pub const ADD_IN_PERSON_SCAN: &str = "Scan their code";
pub const ADD_IN_PERSON_DONE: &str = "Added {name}. You're verified because you met in person.";

pub const REQ_ACCEPT: &str = "Accept";
pub const REQ_DECLINE: &str = "Decline";
pub const REQ_BLOCK: &str = "Block";
pub const REQ_CHECKED_HANDLE: &str = "Handle checked";

pub const VERIFY_TITLE: &str = "Verify {name}";
pub const VERIFY_BODY: &str = "Compare these numbers with {name} in person or on a call. If every group matches, mark them as verified.";
pub const VERIFY_SCAN: &str = "Scan their code";
pub const VERIFY_MARK: &str = "Mark as verified";
pub const VERIFY_NOT_NOW: &str = "Not now";
pub const VERIFY_CONFIRM: &str = "Only mark {name} as verified if every number matched.";
pub const VERIFY_MISMATCH: &str =
    "That code doesn't match {name}. Don't share secrets until you find out why.";
pub const VERIFY_DONE: &str = "{name} is verified.";

pub const KEY_CHANGED_TITLE: &str = "{name}'s security code changed";
pub const KEY_CHANGED_BODY: &str = "This happens when they reset Arxiph or remove a device. It can also mean someone is trying to intercept what you share. Verify the new code before you share anything.";
pub const KEY_CHANGED_VERIFY: &str = "Verify now";
pub const KEY_CHANGED_ACCEPT: &str = "Accept new code";

pub const RENAME_LABEL: &str = "Nickname";
pub const REMOVE_CONFIRM: &str = "Remove {name}? They'll be told you removed them. Things you already shared stay where they are.";
pub const BLOCK_CONFIRM: &str =
    "Block {name}? You won't get requests or shares from them, even if they change their handle.";

pub const SHARE_TITLE: &str = "Share with a contact";
pub const SHARE_TO_LABEL: &str = "To";
pub const SHARE_TO_PLACEHOLDER: &str = "@handle or contact name";
pub const SHARE_MESSAGE_LABEL: &str = "Message (optional)";
pub const SHARE_BUTTON: &str = "Share";
/// Look up a typed `@handle` in the directory before sharing with it.
pub const SHARE_LOOK_UP: &str = "Look up";
pub const SHARE_LOOKING_UP: &str = "Looking up…";
/// Shown before sending when a typed handle must be looked up first.
pub const SHARE_LOOK_UP_FIRST: &str = "Look up {handle} to see who you're sending to.";
pub const SHARE_RESOLVED_NEW: &str =
    "{handle} found. Not in your contacts yet: sharing sends them a contact request first.";
pub const SHARE_RESOLVED_OWNER_CHANGED: &str =
    "{handle} now belongs to someone else. Sharing is paused — verify their 60-digit security code in Contacts before connecting or sharing.";
pub const SHARE_RESOLVED_KNOWN: &str = "{handle} is already your contact.";
pub const SHARE_RESOLVED_KEY_CHANGED: &str =
    "{handle}'s security code changed. Check it before sharing.";
pub const SHARE_RESOLVED_UNAVAILABLE: &str = "{handle} isn't available.";
pub const SHARE_RESOLVED_CODE: &str = "Security code starts {code}";
pub const SHARE_ITEM_SUBJECT: &str = "A copy of “{name}”. It expires in 7 days.";
pub const SHARE_VAULT_SUBJECT: &str = "An invitation to the shared vault “{name}”.";
pub const SHARE_REQUEST_SUBJECT: &str = "A request for information: “{name}”.";
pub const SHARE_NO_VD_NOTE: &str = "{name} needs to open Arxiph within about an hour to receive this. Without a Virtual Device nothing is stored for them.";
pub const SHARE_UNVERIFIED_NOTE: &str = "You haven't verified {name} yet.";
pub const SHARE_KEY_CHANGED_NOTE: &str =
    "{name}'s security code changed recently. Verify it before you share.";
pub const SHARE_AGENT_NOTE: &str =
    "This goes to {handle} for approval before any of their agents can use it.";
pub const SHARE_AGENT_VAULT_REFUSED: &str =
    "Agents can't join shared vaults. Share a single item with {agent} instead.";
pub const SHARE_AUTO_INTRO: &str = "I'd like to share something with you in Arxiph.";
pub const SHARE_DONE: &str = "Shared with {name}.";
pub const SHARE_QUEUED: &str =
    "{name} hasn't accepted your request yet. It will be sent when they do.";
pub const SHARE_OFFLINE: &str = "Couldn't send. Check your connection and try again.";
pub const SHARE_ITEM_TYPE_UNSUPPORTED: &str =
    "Only logins, notes and API credentials can be shared with contacts for now.";
pub const SHARE_PICK_ITEM_LABEL: &str = "What to share";
pub const SHARE_PICK_ITEM_PLACEHOLDER: &str = "Search logins, notes and API credentials";
pub const SHARE_NO_SHAREABLE_ITEMS: &str =
    "Add a login, note or API credential to your vault to share it with a contact.";

pub const DELIVERY_SENT_DETAIL: &str = "Sent. If {name} doesn't receive it, send it again.";
pub const DELIVERY_QUEUED_DETAIL: &str = "Waiting for {name} to accept.";
pub const DELIVERY_SEND_AGAIN: &str = "Send again";
pub const DELIVERY_RESEND_UNAVAILABLE: &str =
    "This can't be sent again from here. Share it again instead.";
pub const DELIVERIES_TITLE: &str = "Shared with them";

pub const INBOX_FOR_AGENTS: &str = "For your agents";
pub const INBOX_SAVE: &str = "Save to vault";
pub const INBOX_SAVE_AND_GRANT: &str = "Save and give to an agent…";
pub const INBOX_OPEN_BROWSER: &str = "Open in browser";
pub const INBOX_ANSWER: &str = "Answer";
pub const INBOX_JOIN_VAULT: &str = "Join vault";
pub const INBOX_DISMISS: &str = "Dismiss";
pub const INBOX_PASSWORD_PROMPT: &str =
    "This share is protected with a password. Ask {name} for it.";
pub const INBOX_PASSWORD_WRONG: &str = "That password didn't work. Check it with {name}.";
pub const INBOX_PASSWORD_LABEL: &str = "Share password";
pub const INBOX_PASSWORD_OPEN: &str = "Open";
pub const INBOX_SAVED: &str = "Saved to your vault.";

pub const ACCOUNT_TITLE: &str = "Private Base account";
pub const ACCOUNT_BODY: &str = "Sign in to claim a handle and find people by theirs. Your vault never depends on this account.";
pub const ACCOUNT_SIGN_IN_PASSKEY: &str = "Sign in with passkey";
pub const ACCOUNT_CREATE_PASSKEY: &str = "Create account with passkey";
pub const ACCOUNT_SIGN_IN_EMAIL: &str = "Sign in with email";
pub const ACCOUNT_EMAIL_LABEL: &str = "Email";
pub const ACCOUNT_CODE_LABEL: &str = "Code from your email";
pub const ACCOUNT_CODE_SENT: &str = "We sent a code to {name}.";
pub const ACCOUNT_CODE_WAITING: &str = "Your sign-in code is waiting. Enter it to finish.";
pub const ACCOUNT_CODE_EXPIRED: &str = "That code expired. Send a new code.";
pub const ACCOUNT_VERIFY_CODE: &str = "Verify code";
pub const ACCOUNT_PASTE_CODE: &str = "Paste code";
pub const ACCOUNT_PASTE_NO_CODE: &str = "No code on the clipboard.";
pub const ACCOUNT_SEND_NEW_CODE: &str = "Send a new code";
pub const ACCOUNT_USE_DIFFERENT_EMAIL: &str = "Use a different email";
pub const ACCOUNT_SIGNED_IN: &str = "Signed in on this device";
pub const ACCOUNT_SIGN_OUT: &str = "Sign out on this device";
pub const ACCOUNT_PASSKEY_NOTE: &str = "Creating an account with a passkey also stores a copy of your vault key on Private Base, locked by that passkey. Use email instead if you don't want that.";
/// Row label for the signed-in account identity on the account card.
pub const ACCOUNT_IDENTITY_LABEL: &str = "Account";
/// Identity shown for a signed-in account that has no email (passkey sign-in).
pub const ACCOUNT_IDENTITY_PASSKEY: &str = "Passkey";
/// Shown on a signed-out device whose synced vault already has a handle.
pub const ACCOUNT_DEVICE_NEEDS_SIGN_IN: &str =
    "Sign-in is per device. Sign in here too to look people up and share by handle.";
pub const SIGN_IN_FAILED: &str = "Couldn't sign in. Check your connection and try again.";
pub const VD_SIGNIN_TITLE: &str = "Add an always-on copy";
pub const VD_SIGNIN_BODY: &str = "Sign in to Private Base with your email to keep an encrypted copy on a Virtual Device, so your devices sync even when they are never online at the same time. Your vault never depends on this account.";

pub const HANDLE_TITLE: &str = "Your handle";
pub const HANDLE_FIELD_PLACEHOLDER: &str = "yourname";
pub const HANDLE_CHECK: &str = "Check";
pub const HANDLE_AVAILABLE: &str = "{handle} is available.";
pub const HANDLE_TAKEN: &str = "{handle} is taken.";
pub const HANDLE_UNAVAILABLE: &str = "{handle} isn't available.";
pub const HANDLE_CLAIM: &str = "Claim {handle}";
pub const HANDLE_CHANGE: &str = "Change to {handle}";
pub const HANDLE_CHANGE_CONFIRM: &str = "Change your handle to {handle}? Your contacts keep you. Your old handle is held for you for 30 days.";
pub const HANDLE_RELEASE: &str = "Release handle";
pub const HANDLE_RELEASE_CONFIRM: &str =
    "Release {handle}? People won't find you by it. Only you can reclaim it for the next 30 days.";
pub const HANDLE_PUBLISHING: &str = "Publishing…";
pub const HANDLE_ACTIVE: &str = "Active";

pub const DIRECTORY_TITLE: &str = "Directory & security code";
pub const DIRECTORY_LABEL: &str = "Directory";
pub const DIRECTORY_VERIFIED: &str = "Verified";
pub const DIRECTORY_NOT_CHECKED: &str = "Not checked yet";
pub const DIRECTORY_CHECKING: &str = "Checking…";
pub const DIRECTORY_NEEDS_HANDLE: &str = "Claim a handle to check it in the directory.";
pub const DIRECTORY_NEEDS_SIGN_IN: &str = "Sign in on this device to check the directory.";
pub const DIRECTORY_LOOKUPS_LABEL: &str = "Lookups";
pub const DIRECTORY_LOOKUPS_NOT_LOADED: &str = "Not loaded yet";
pub const DIRECTORY_LOOKUPS_ON_DEMAND: &str = "Fetched on your next lookup";
pub const DIRECTORY_LOOKUPS_READY: &str = "{count} ready on this device";
pub const DIRECTORY_CHECK_NOW: &str = "Check now";

pub const LINK_TITLE: &str = "Contact link";
pub const LINK_BODY: &str =
    "Anyone with this link can send you a contact request. Reset it to stop old copies working.";
pub const LINK_CREATE: &str = "Create contact link";
pub const LINK_COPY: &str = "Copy link";
pub const LINK_RESET: &str = "Reset link";
pub const LINK_DELETE: &str = "Turn off link";

pub const IDENTITY_RESET: &str = "Reset my security code";
pub const IDENTITY_RESET_CONFIRM: &str = "Reset your security code? Every contact will be asked to verify you again. Do this if you think one of your devices was compromised.";

pub const DIRECTORY_UNAVAILABLE_BANNER: &str =
    "Can't reach the handle directory. Contacts and sharing still work.";
pub const DIRECTORY_ALARM_UNEXPECTED: &str = "Your handle was changed from outside your devices. If you didn't do this, reset your security code and contact Arxiph support.";
pub const DIRECTORY_ALARM_INCONSISTENT: &str =
    "The handle directory gave inconsistent answers. New lookups are paused.";
pub const DIRECTORY_ALARM_MODERATED: &str = "Arxiph changed your handle for a policy reason.";
pub const DIRECTORY_ALARM_SUSPENDED: &str = "Your handle was suspended.";
pub const DIRECTORY_CLEAR_ALARM: &str = "I've reviewed this";

pub const AGENT_ADDRESS_TITLE: &str = "Agent address";
pub const AGENT_ADDRESS_BODY: &str = "Contacts can send secrets for your agents to {agent}. They come to your Inbox first, and you choose which agent gets them.";
pub const AGENT_ADDRESS_NEEDS_HANDLE: &str = "Claim a handle to get an agent address.";

pub const ONBOARDING_HANDLE_TITLE: &str = "Choose a handle";
pub const ONBOARDING_HANDLE_BODY: &str = "A handle like @sky lets people you trust find you and share secrets with you. You can do this later in Settings.";
pub const ONBOARDING_SKIP: &str = "Skip for now";
pub const ONBOARDING_CONTINUE: &str = "Continue";

pub const NOTICE_REQUEST_RECEIVED: &str = "New contact request.";
pub const NOTICE_REQUEST_ACCEPTED: &str = "{name} accepted your request.";
pub const NOTICE_KEY_ROTATED: &str = "{name} has a new security code. Verify it when you can.";
pub const NOTICE_KEY_CHANGED: &str = "{name}'s security code changed. Check it before sharing.";
pub const NOTICE_REMOVED: &str = "{name} removed you as a contact.";
pub const NOTICE_DELIVERY: &str = "{name} shared something with you.";
pub const NOTICE_REQUEST_EXPIRED: &str = "Your request to {name} expired.";

pub const GENERIC_ERROR: &str = "Something went wrong. Try again.";
