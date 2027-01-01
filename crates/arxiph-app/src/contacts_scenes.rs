// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Deterministic headless scenes for Handles, Contacts, Inbox, Share-by-Handle, Account settings,
//! and the Onboarding handle step (Contract §13, 17 scenes).

use arxiph_core::ids::ItemId;
use arxiph_core::qr::{ErrorCorrection, QrMatrix};
use arxiph_crypto::secret::SecretString;
use arxiph_store::contacts::{
    AccountStatus, ConnectRequestSummary, ContactLinkInfo, ContactStatus, ContactSummary,
    DeliveryRecord, DeliveryRecordKind, DeliveryState, HandleDirectoryStatus, InboxEntry,
    InboxEntryKind, LookupStatus, LookupView, MyHandleSummary, SignInMethods, TrustState,
};
use arxiph_store::shared::VaultRole;
use privatebase::{PlatformKeyState, RecoveryLevel, RecoveryNextStep, RecoveryStatus};
use rune::TextEdit;
use uuid::Uuid;

use crate::contacts_state::{HandleCheckView, ShareModalState, ShareSubjectView};
use crate::onboarding_state::{
    OnboardingStage, OnboardingStep, apply_dark_onboarding_theme, scene_onboarding_base,
};
use crate::responsive_state::{MobilePane, MobileTab, ResponsiveState};
use crate::state::{
    AppState, NavSection, SCENE_UNIX_MS, SCENE_UNIX_SECS, SettingsSection, ThemeOverride,
    VaultSession, ZeroizingVaultState, demo_vault_state,
};

const CID_ALICE: &str = "51515151515151515151515151515101";
const CID_BOB: &str = "51515151515151515151515151515102";
const CID_CAROL: &str = "51515151515151515151515151515103";
const CID_DANA: &str = "51515151515151515151515151515104";
const CID_ERIN: &str = "51515151515151515151515151515105";

const DEMO_SECURITY_CODE: &str =
    "12345 67890 12345 67890 12345 67890 12345 67890 12345 67890 12345 67890";
const DEMO_CONTACT_LINK: &str =
    "https://link.arxiph.com/c/#AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA";
const DEMO_LAN_OFFER: &str =
    "privatebase-lan-pair://v1/AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA";
const DEMO_VERIFY_QR: &str =
    "privatebase-contact-verify:v1:AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA";

fn apply_dark_scene_theme(state: &mut AppState) {
    state.set_theme_override(Some(ThemeOverride {
        dark: true,
        increased_contrast: false,
    }));
}

fn signed_in_account() -> AccountStatus {
    AccountStatus {
        configured: true,
        signed_in: true,
        methods: SignInMethods {
            passkey: true,
            email_code: true,
        },
        passkey_authenticator: true,
        email: Some("sky@example.com".to_owned()),
    }
}

fn signed_out_account() -> AccountStatus {
    AccountStatus {
        configured: true,
        signed_in: false,
        methods: SignInMethods {
            passkey: true,
            email_code: true,
        },
        passkey_authenticator: true,
        email: None,
    }
}

fn my_sky_handle() -> MyHandleSummary {
    MyHandleSummary {
        handle: "sky".to_owned(),
        published: true,
        claimed_at_unix_secs: SCENE_UNIX_SECS.saturating_sub(14 * 86_400),
    }
}

fn demo_directory_ok() -> HandleDirectoryStatus {
    HandleDirectoryStatus {
        last_check_unix_secs: Some(SCENE_UNIX_SECS.saturating_sub(3_600)),
        alarm: None,
        lookups_left: 196,
    }
}

fn demo_contact_link() -> (ContactLinkInfo, Option<QrMatrix>) {
    let info = ContactLinkInfo {
        url: SecretString::from(DEMO_CONTACT_LINK),
        created_at_unix_secs: SCENE_UNIX_SECS.saturating_sub(7 * 86_400),
    };
    let qr = QrMatrix::encode(DEMO_CONTACT_LINK.as_bytes(), ErrorCorrection::Medium).ok();
    (info, qr)
}

fn demo_contacts() -> Vec<ContactSummary> {
    vec![
        ContactSummary {
            contact_id: CID_ALICE.to_owned(),
            handle: Some("alice".to_owned()),
            handle_checked: true,
            nickname: Some("Alice Mercer".to_owned()),
            status: ContactStatus::Connected,
            trust: TrustState::Verified,
            provenance: "handle".to_owned(),
            created_at_unix_secs: SCENE_UNIX_SECS.saturating_sub(10 * 86_400),
        },
        ContactSummary {
            contact_id: CID_BOB.to_owned(),
            handle: Some("bob".to_owned()),
            handle_checked: true,
            nickname: None,
            status: ContactStatus::Connected,
            trust: TrustState::Unverified,
            provenance: "handle".to_owned(),
            created_at_unix_secs: SCENE_UNIX_SECS.saturating_sub(8 * 86_400),
        },
        ContactSummary {
            contact_id: CID_CAROL.to_owned(),
            handle: Some("carol".to_owned()),
            handle_checked: true,
            nickname: Some("Carol Lin".to_owned()),
            status: ContactStatus::Connected,
            trust: TrustState::KeyChanged,
            provenance: "link".to_owned(),
            created_at_unix_secs: SCENE_UNIX_SECS.saturating_sub(6 * 86_400),
        },
        ContactSummary {
            contact_id: CID_DANA.to_owned(),
            handle: Some("dana".to_owned()),
            handle_checked: true,
            nickname: None,
            status: ContactStatus::WaitingForThem,
            trust: TrustState::Unverified,
            provenance: "handle".to_owned(),
            created_at_unix_secs: SCENE_UNIX_SECS.saturating_sub(2 * 3_600),
        },
        ContactSummary {
            contact_id: CID_ERIN.to_owned(),
            handle: Some("erin".to_owned()),
            handle_checked: true,
            nickname: None,
            status: ContactStatus::WantsToConnect,
            trust: TrustState::Unverified,
            provenance: "request".to_owned(),
            created_at_unix_secs: SCENE_UNIX_SECS.saturating_sub(900),
        },
    ]
}

fn demo_requests(contacts: &[ContactSummary]) -> Vec<ConnectRequestSummary> {
    vec![ConnectRequestSummary {
        contact: contacts[4].clone(),
        intro: Some("Hi Sky, met you at the security summit.".to_owned()),
        security_code: DEMO_SECURITY_CODE.to_owned(),
        received_at_unix_secs: SCENE_UNIX_SECS.saturating_sub(900),
    }]
}

fn demo_deliveries() -> Vec<DeliveryRecord> {
    vec![
        DeliveryRecord {
            id: Uuid::from_bytes([
                0x01, 0x9b, 0x10, 0x00, 0x00, 0x00, 0x70, 0x01, 0x80, 0x01, 0x00, 0x00, 0x00, 0x00,
                0x00, 0x01,
            ]),
            contact_id: CID_ALICE.to_owned(),
            kind: DeliveryRecordKind::Item,
            for_agent: false,
            title: "GitHub Enterprise".to_owned(),
            state: DeliveryState::Sent,
            send_id: Some(Uuid::from_bytes([0x52; 16])),
            request_id: None,
            share_id: None,
            created_at_ms: SCENE_UNIX_MS.saturating_sub(3_600_000),
            updated_at_ms: SCENE_UNIX_MS.saturating_sub(3_600_000),
        },
        DeliveryRecord {
            id: Uuid::from_bytes([
                0x01, 0x9b, 0x10, 0x00, 0x00, 0x00, 0x70, 0x02, 0x80, 0x02, 0x00, 0x00, 0x00, 0x00,
                0x00, 0x02,
            ]),
            contact_id: CID_DANA.to_owned(),
            kind: DeliveryRecordKind::Send,
            for_agent: true,
            title: "Staging API Token".to_owned(),
            state: DeliveryState::QueuedUntilAccepted,
            send_id: Some(Uuid::from_bytes([0x53; 16])),
            request_id: None,
            share_id: None,
            created_at_ms: SCENE_UNIX_MS.saturating_sub(1_800_000),
            updated_at_ms: SCENE_UNIX_MS.saturating_sub(1_800_000),
        },
    ]
}

fn demo_inbox(contacts: &[ContactSummary]) -> Vec<InboxEntry> {
    vec![
        InboxEntry {
            id: CID_ERIN.to_owned(),
            kind: InboxEntryKind::ConnectRequest,
            from: contacts[4].clone(),
            for_agent: false,
            title: None,
            message: Some("Hi Sky, met you at the security summit.".to_owned()),
            received_at_unix_secs: SCENE_UNIX_SECS.saturating_sub(900),
        },
        InboxEntry {
            id: "env-item-01".to_owned(),
            kind: InboxEntryKind::Item,
            from: contacts[0].clone(),
            for_agent: false,
            title: Some("GitHub Enterprise".to_owned()),
            message: Some("Backup admin login for the release.".to_owned()),
            received_at_unix_secs: SCENE_UNIX_SECS.saturating_sub(1_800),
        },
        InboxEntry {
            id: "env-agent-02".to_owned(),
            kind: InboxEntryKind::Send,
            from: contacts[1].clone(),
            for_agent: true,
            title: Some("CI Deploy Token".to_owned()),
            message: Some("Use-only token for your release agent.".to_owned()),
            received_at_unix_secs: SCENE_UNIX_SECS.saturating_sub(3_600),
        },
        InboxEntry {
            id: "offer-vault-03".to_owned(),
            kind: InboxEntryKind::SharedVaultInvite,
            from: contacts[0].clone(),
            for_agent: false,
            title: Some("Engineering Ops".to_owned()),
            message: None,
            received_at_unix_secs: SCENE_UNIX_SECS.saturating_sub(5_400),
        },
        InboxEntry {
            id: "env-req-04".to_owned(),
            kind: InboxEntryKind::Request,
            from: contacts[2].clone(),
            for_agent: false,
            title: Some("Vendor SSH Public Key".to_owned()),
            message: Some("Please share your deploy key.".to_owned()),
            received_at_unix_secs: SCENE_UNIX_SECS.saturating_sub(7_200),
        },
    ]
}

fn populated_contacts_vault() -> ZeroizingVaultState {
    let mut unlocked = demo_vault_state("Personal Vault");
    let contacts = demo_contacts();
    let requests = demo_requests(&contacts);
    let inbox = demo_inbox(&contacts);
    let deliveries = demo_deliveries();
    let (link, link_qr) = demo_contact_link();

    unlocked.contacts.loaded = true;
    unlocked.contacts.account = signed_in_account();
    unlocked.contacts.my_handle = Some(my_sky_handle());
    unlocked.contacts.contact_link = Some(link);
    unlocked.contacts.link_matrix = link_qr;
    unlocked.contacts.directory = demo_directory_ok();
    unlocked.contacts.contacts = contacts;
    unlocked.contacts.requests = requests;
    unlocked.contacts.inbox = inbox;
    unlocked.contacts.deliveries = deliveries;
    unlocked.contacts.selected_contact_id = Some(CID_ALICE.to_owned());
    unlocked.contacts.selected_inbox_id = Some(CID_ERIN.to_owned());
    unlocked
}

/// Scene 1 (`contacts-empty-signed-out`): Contacts, no contacts, not signed in.
pub fn scene_contacts_empty_signed_out(state: &mut AppState) {
    apply_dark_scene_theme(state);
    let mut unlocked = demo_vault_state("Personal Vault");
    unlocked.nav = NavSection::Contacts;
    unlocked.contacts.loaded = true;
    unlocked.contacts.account = signed_out_account();
    state.session = VaultSession::Unlocked(Box::new(unlocked));
}

/// Scene 2 (`contacts-list`): 5 contacts (Verified, Not verified, Key changed, Waiting, Wants to
/// connect), first selected.
pub fn scene_contacts_list(state: &mut AppState) {
    apply_dark_scene_theme(state);
    let mut unlocked = populated_contacts_vault();
    unlocked.nav = NavSection::Contacts;
    state.session = VaultSession::Unlocked(Box::new(unlocked));
}

/// Scene 3 (`contacts-add-lookup`): Add modal, `New` lookup with 60-digit security code.
pub fn scene_contacts_add_lookup(state: &mut AppState) {
    scene_contacts_list(state);
    if let Some(unlocked) = state.unlocked_mut() {
        unlocked.contacts.add_modal_open = true;
        unlocked
            .contacts
            .add_input_edit
            .replace_text("@frank".to_owned());
        unlocked.contacts.lookup = Some(LookupView {
            lookup_id: 1,
            handle: Some("frank".to_owned()),
            for_agent: false,
            status: LookupStatus::New,
            security_code: DEMO_SECURITY_CODE.to_owned(),
            existing_contact_id: None,
            from_link: false,
        });
    }
}

/// Scene 4 (`contacts-add-in-person`): Add in person LAN QR modal.
pub fn scene_contacts_add_in_person(state: &mut AppState) {
    scene_contacts_list(state);
    if let Some(unlocked) = state.unlocked_mut() {
        unlocked.contacts.lan_offer = Some(SecretString::from(DEMO_LAN_OFFER));
        unlocked.contacts.lan_offer_matrix =
            QrMatrix::encode(DEMO_LAN_OFFER.as_bytes(), ErrorCorrection::Medium).ok();
    }
}

/// Scene 5 (`contacts-verify`): Verify modal with 60-digit security code and QR.
pub fn scene_contacts_verify(state: &mut AppState) {
    scene_contacts_list(state);
    if let Some(unlocked) = state.unlocked_mut() {
        unlocked.contacts.verify_contact_id = Some(CID_BOB.to_owned());
        unlocked.contacts.verify_digits = Some(DEMO_SECURITY_CODE.to_owned());
        unlocked.contacts.verify_qr = Some(SecretString::from(DEMO_VERIFY_QR));
        unlocked.contacts.verify_qr_matrix =
            QrMatrix::encode(DEMO_VERIFY_QR.as_bytes(), ErrorCorrection::Medium).ok();
    }
}

/// Scene 6 (`contacts-key-changed`): Key-changed modal for Carol.
pub fn scene_contacts_key_changed(state: &mut AppState) {
    scene_contacts_list(state);
    if let Some(unlocked) = state.unlocked_mut() {
        unlocked.contacts.selected_contact_id = Some(CID_CAROL.to_owned());
        unlocked.contacts.key_changed_contact_id = Some(CID_CAROL.to_owned());
    }
}

/// Scene 7 (`contacts-inbox`): Inbox with connect request, item, for-agent Send, vault invite,
/// and request.
pub fn scene_contacts_inbox(state: &mut AppState) {
    scene_contacts_list(state);
    if let Some(unlocked) = state.unlocked_mut() {
        unlocked.nav = NavSection::ContactsInbox;
        unlocked.contacts.selected_inbox_id = Some("env-item-01".to_owned());
    }
}

/// Scene 8 (`contacts-inbox-empty`): Empty Inbox.
pub fn scene_contacts_inbox_empty(state: &mut AppState) {
    apply_dark_scene_theme(state);
    let mut unlocked = demo_vault_state("Personal Vault");
    unlocked.nav = NavSection::ContactsInbox;
    unlocked.contacts.loaded = true;
    unlocked.contacts.account = signed_in_account();
    unlocked.contacts.my_handle = Some(my_sky_handle());
    unlocked.contacts.directory = demo_directory_ok();
    state.session = VaultSession::Unlocked(Box::new(unlocked));
}

/// Scene 9 (`contacts-share-item`): Share modal, item subject, typed `@alice`, no-VD note.
pub fn scene_contacts_share_item(state: &mut AppState) {
    scene_contacts_list(state);
    state.client_config.virtual_device = None;
    if let Some(unlocked) = state.unlocked_mut() {
        if let Some(summary) = unlocked.sync_summary.as_mut() {
            summary.virtual_device_endpoint = None;
        }
        let item_id = unlocked.items.first().map_or_else(
            || ItemId::new_v7(SCENE_UNIX_MS + 10, [0x31; 10]),
            |i| i.metadata.id,
        );
        unlocked.contacts.share_modal = Some(ShareModalState {
            subject: ShareSubjectView::Item {
                item_id,
                title: "GitHub Enterprise".to_owned(),
            },
            recipient_edit: TextEdit::new("@alice".to_owned()),
            selected_contact_id: Some(CID_ALICE.to_owned()),
            message_edit: TextEdit::new("Backup admin login for the release.".to_owned()),
            role: VaultRole::Editor,
            busy: false,
            error_message: None,
            done_message: None,
            pending_url: None,
            pending_new_send: None,
            pending_new_request: None,
            item_picker: None,
            resolved: None,
            resolving: false,
        });
    }
}

/// Scene 10 (`settings-account-signed-out`): Settings › Account tab, sign-in card.
pub fn scene_settings_account_signed_out(state: &mut AppState) {
    apply_dark_scene_theme(state);
    state.set_settings_section(SettingsSection::Account);
    let mut unlocked = demo_vault_state("Personal Vault");
    unlocked.nav = NavSection::Settings;
    unlocked.contacts.loaded = true;
    unlocked.contacts.account = signed_out_account();
    state.session = VaultSession::Unlocked(Box::new(unlocked));
}

/// Scene 11 (`settings-account-handle`): Settings › Account signed in with `@sky`, contact link
/// QR, and healthy directory status.
pub fn scene_settings_account_handle(state: &mut AppState) {
    apply_dark_scene_theme(state);
    state.set_settings_section(SettingsSection::Account);
    let mut unlocked = populated_contacts_vault();
    unlocked.nav = NavSection::Settings;
    state.session = VaultSession::Unlocked(Box::new(unlocked));
}

/// Scene 12 (`settings-account-claim`): Settings › Account signed in, no handle, `@sky` checked
/// Available.
pub fn scene_settings_account_claim(state: &mut AppState) {
    apply_dark_scene_theme(state);
    state.set_settings_section(SettingsSection::Account);
    let mut unlocked = demo_vault_state("Personal Vault");
    unlocked.nav = NavSection::Settings;
    unlocked.contacts.loaded = true;
    unlocked.contacts.account = signed_in_account();
    unlocked.contacts.directory = demo_directory_ok();
    unlocked
        .contacts
        .handle_form
        .input_edit
        .replace_text("sky".to_owned());
    unlocked.contacts.handle_form.checked = Some(("sky".to_owned(), HandleCheckView::Available));
    state.session = VaultSession::Unlocked(Box::new(unlocked));
}

/// Scene 13 (`onboarding-handle`): Onboarding optional "Choose a handle" step.
pub fn scene_onboarding_handle(state: &mut AppState) {
    apply_dark_onboarding_theme(state);
    state.onboarding_stage = OnboardingStage::Complete;
    let mut ob = scene_onboarding_base();
    ob.step = OnboardingStep::Handle;
    ob.vault_created = true;
    ob.recovery_kit_confirmed = true;
    ob.handle_step_available = true;
    ob.handle.input_edit.replace_text("sky".to_owned());
    ob.handle.checked = Some(("sky".to_owned(), HandleCheckView::Available));
    let mut pending = ZeroizingVaultState::new("Personal Vault");
    pending.contacts.loaded = true;
    pending.contacts.account = signed_in_account();
    ob.pending_vault = Some(Box::new(pending));
    state.session = VaultSession::Onboarding(Box::new(ob));
}

/// Scene 14 (`responsive-phone-contacts`): Phone (390×844) Contacts list under Sends tab.
pub fn scene_responsive_phone_contacts(state: &mut AppState) {
    scene_contacts_list(state);
    state.responsive = ResponsiveState::default();
    state.responsive.mobile_pane = MobilePane::List;
    state.responsive.mobile_tab = MobileTab::Sends;
    state.responsive.forced_class = None;
}

/// Scene 15 (`responsive-phone-contacts-inbox`): Phone (390×844) Inbox list under Sends tab.
pub fn scene_responsive_phone_contacts_inbox(state: &mut AppState) {
    scene_contacts_inbox(state);
    state.responsive = ResponsiveState::default();
    state.responsive.mobile_pane = MobilePane::List;
    state.responsive.mobile_tab = MobileTab::Sends;
    state.responsive.forced_class = None;
}

/// Scene 16 (`responsive-phone-contacts-verify`): Phone (390×844) Verify sheet (4 rows of 3).
pub fn scene_responsive_phone_contacts_verify(state: &mut AppState) {
    scene_contacts_verify(state);
    state.responsive = ResponsiveState::default();
    state.responsive.mobile_pane = MobilePane::List;
    state.responsive.mobile_tab = MobileTab::Sends;
    state.responsive.forced_class = None;
}

/// Scene 17 (`responsive-phone-settings-account`): Phone (390×844) Settings › Account with handle.
pub fn scene_responsive_phone_settings_account(state: &mut AppState) {
    scene_settings_account_handle(state);
    state.responsive = ResponsiveState::default();
    state.responsive.mobile_pane = MobilePane::List;
    state.responsive.mobile_tab = MobileTab::Settings;
    state.responsive.forced_class = None;
}

/// Scene `settings-account-synced-handle-signed-out`: Settings › Account on a device that is
/// signed out while its synced vault already has `@sky` (claimed on another device): the card
/// says this device needs its own sign-in.
pub fn scene_settings_account_synced_handle_signed_out(state: &mut AppState) {
    apply_dark_scene_theme(state);
    state.set_settings_section(SettingsSection::Account);
    let mut unlocked = demo_vault_state("Personal Vault");
    unlocked.nav = NavSection::Settings;
    unlocked.contacts.loaded = true;
    unlocked.contacts.account = signed_out_account();
    unlocked.contacts.my_handle = Some(my_sky_handle());
    state.session = VaultSession::Unlocked(Box::new(unlocked));
}

/// Scene `settings-account-publishing`: Settings › Account right after claiming `@sky`: the
/// handle is not published yet and the automatic directory check is running.
pub fn scene_settings_account_publishing(state: &mut AppState) {
    apply_dark_scene_theme(state);
    state.set_settings_section(SettingsSection::Account);
    let mut unlocked = demo_vault_state("Personal Vault");
    unlocked.nav = NavSection::Settings;
    unlocked.contacts.loaded = true;
    unlocked.contacts.account = signed_in_account();
    unlocked.contacts.my_handle = Some(MyHandleSummary {
        published: false,
        claimed_at_unix_secs: SCENE_UNIX_SECS,
        ..my_sky_handle()
    });
    unlocked.contacts.directory_checking = true;
    state.session = VaultSession::Unlocked(Box::new(unlocked));
}

/// Recovery status as Private Base reports it for the Recovery Kit card scenes.
#[must_use]
pub fn demo_recovery_status(kit_available_here: bool, kit_saved: bool) -> RecoveryStatus {
    RecoveryStatus {
        level: RecoveryLevel::Recoverable,
        next_step: RecoveryNextStep::AddSecondFactor,
        next_step_text: RecoveryNextStep::AddSecondFactor.text().to_owned(),
        kit_saved,
        kit_available_here,
        full_factor_count: u32::from(kit_saved),
        platform_key: PlatformKeyState::NotEnrolled,
        other_active_devices: 1,
        virtual_device_copy: false,
        last_backup_export_unix_secs: None,
        os_backup_eligible: false,
        pending_removals: Vec::new(),
        rotation_pending: false,
        legacy_account: false,
        previous_account_found: false,
        computed_at_unix_secs: SCENE_UNIX_SECS,
    }
}

fn recovery_kit_scene(state: &mut AppState, dark: bool, available_here: bool, saved: bool) {
    state.set_theme_override(Some(ThemeOverride {
        dark,
        increased_contrast: false,
    }));
    state.set_settings_section(SettingsSection::Security);
    let mut unlocked = demo_vault_state("Personal Vault");
    unlocked.nav = NavSection::Settings;
    unlocked.recovery_status = Some(demo_recovery_status(available_here, saved));
    state.session = VaultSession::Unlocked(Box::new(unlocked));
}

/// Scene `settings-security-kit-elsewhere-dark`: a device that joined the account: the kit is
/// kept on the device that created it, so no view action is offered.
pub fn scene_settings_security_kit_elsewhere_dark(state: &mut AppState) {
    recovery_kit_scene(state, true, false, false);
}

/// Scene `settings-security-kit-elsewhere-light`: light variant of the joined-device kit card.
pub fn scene_settings_security_kit_elsewhere_light(state: &mut AppState) {
    recovery_kit_scene(state, false, false, false);
}

/// Scene `settings-security-kit-here`: the creating device, kit not confirmed yet.
pub fn scene_settings_security_kit_here(state: &mut AppState) {
    recovery_kit_scene(state, true, true, false);
}

/// Scene `settings-security-kit-confirmed`: the creating device, kit confirmed and still here.
pub fn scene_settings_security_kit_confirmed(state: &mut AppState) {
    recovery_kit_scene(state, true, true, true);
}

/// Scene `responsive-phone-sends-share-handle`: phone Sends right after creating a Send, the
/// share sheet addressed to `@frank`, looked up and shown before sending.
pub fn scene_responsive_phone_sends_share_handle(state: &mut AppState) {
    crate::views_state::scene_views_sends_qr(state);
    state.responsive = ResponsiveState::default();
    state.responsive.mobile_pane = MobilePane::List;
    state.responsive.mobile_tab = MobileTab::Sends;
    state.responsive.forced_class = None;
    if let Some(unlocked) = state.unlocked_mut() {
        unlocked.views.sends.qr_modal_open = false;
        unlocked.contacts.loaded = true;
        unlocked.contacts.account = signed_in_account();
        unlocked.contacts.my_handle = Some(my_sky_handle());
        unlocked.contacts.contacts = demo_contacts();
        let (send_id, title, url) = match unlocked.views.sends.last_created.as_ref() {
            Some(c) => (c.record.id, c.record.name.clone(), c.url.clone()),
            None => return,
        };
        unlocked.contacts.share_modal = Some(ShareModalState {
            subject: ShareSubjectView::CreatedSend { send_id, title },
            recipient_edit: TextEdit::new("@frank".to_owned()),
            selected_contact_id: None,
            message_edit: TextEdit::new(String::new()),
            role: VaultRole::Editor,
            busy: false,
            error_message: None,
            done_message: None,
            pending_url: Some(url),
            pending_new_send: None,
            pending_new_request: None,
            item_picker: None,
            resolved: Some((
                "@frank".to_owned(),
                LookupView {
                    lookup_id: 7,
                    handle: Some("frank".to_owned()),
                    for_agent: false,
                    status: LookupStatus::New,
                    security_code: DEMO_SECURITY_CODE.to_owned(),
                    existing_contact_id: None,
                    from_link: false,
                },
            )),
            resolving: false,
        });
    }
}

/// Scene `responsive-phone-sends-created`: phone Sends list right after creating a Send, with
/// "Send to a contact…" on the created card.
pub fn scene_responsive_phone_sends_created(state: &mut AppState) {
    scene_responsive_phone_sends_share_handle(state);
    if let Some(unlocked) = state.unlocked_mut() {
        unlocked.contacts.share_modal = None;
    }
}
