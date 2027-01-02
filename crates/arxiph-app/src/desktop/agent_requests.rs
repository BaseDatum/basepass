// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Pending AI-agent request queue shared by the in-window approval dialog, the menu bar / tray
//! menu, and native notifications.
//!
//! Every agent request against the vault lands here as one [`AgentRequest`]:
//! - [`AgentRequestSource::Proxy`]: host-bound secret injection through the outbound proxy or a
//!   protocol endpoint (`InteractiveApprovalBridge`, `AskEachTime` / `AskOncePerSession`).
//! - [`AgentRequestSource::IpcDisclosure`]: an agent seat asking the desktop app (over
//!   authenticated IPC) to disclose one secret field (`arxiph_request_secret`, seat-bound
//!   `ItemGet` / `TotpCode`).
//! - [`AgentRequestSource::Proposal`]: an open Private Base agent-seat proposal that would save a
//!   new item or change an existing one once merged.
//!
//! Requests carry names only (seat label, secret or item name, host, field names); never a secret
//! value. Every answer, from the dialog, the tray or a notification, goes through
//! [`respond_agent_request`], which removes the request from the queue before dispatching it, so
//! a request resolves exactly once and any later answer is a no-op.

use rune::{LiveRegion, Tx};
use uuid::Uuid;

use crate::desktop_state::{AgentApprovalChoice, DesktopCommand};
use crate::state::AppState;
use crate::worker::WorkerCommand;

/// What an agent wants to do with the vault.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AgentRequestKind {
    /// Use (inject or disclose) an existing secret.
    UseSecret,
    /// Change an existing item.
    SuggestItem,
    /// Save a new item.
    StoreItem,
}

/// One owner answer to an [`AgentRequest`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AgentRequestChoice {
    AllowOnce,
    AllowSession,
    Save,
    /// Open the main window on this request without answering it.
    Review,
    Deny,
}

impl AgentRequestChoice {
    /// Stable menu-id suffix.
    #[must_use]
    pub const fn slug(self) -> &'static str {
        match self {
            Self::AllowOnce => "once",
            Self::AllowSession => "session",
            Self::Save => "save",
            Self::Review => "review",
            Self::Deny => "deny",
        }
    }

    /// Parse a [`Self::slug`].
    #[must_use]
    pub fn from_slug(slug: &str) -> Option<Self> {
        [
            Self::AllowOnce,
            Self::AllowSession,
            Self::Save,
            Self::Review,
            Self::Deny,
        ]
        .into_iter()
        .find(|c| c.slug() == slug)
    }

    /// Menu and button label.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::AllowOnce => "Allow once",
            Self::AllowSession => "Allow for this session",
            Self::Save => "Save",
            Self::Review => "Review in Arxiph…",
            Self::Deny => "Deny",
        }
    }
}

const USE_CHOICES_PROXY: &[AgentRequestChoice] = &[
    AgentRequestChoice::AllowOnce,
    AgentRequestChoice::AllowSession,
    AgentRequestChoice::Deny,
];
const USE_CHOICES_DISCLOSURE: &[AgentRequestChoice] =
    &[AgentRequestChoice::AllowOnce, AgentRequestChoice::Deny];
const PROPOSAL_CHOICES: &[AgentRequestChoice] = &[
    AgentRequestChoice::Save,
    AgentRequestChoice::Review,
    AgentRequestChoice::Deny,
];

/// Where a request came from, which decides how an answer is delivered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AgentRequestSource {
    /// Outbound proxy / protocol endpoint injection awaiting `InteractiveApprovalBridge`.
    Proxy {
        seat_id: String,
        destination_host: String,
        method: String,
        path: String,
        approval_mode_label: String,
    },
    /// Single-field disclosure awaiting the IPC server's `IpcApprovalBridge`.
    IpcDisclosure {
        client_label: String,
        field_label: String,
        reason: String,
        cloud_warning: Option<String>,
    },
    /// Open agent-seat proposal, merged or rejected through the Seats view path.
    Proposal {
        proposal_id_hex: String,
        host: Option<String>,
        field_names: Vec<String>,
    },
}

/// One pending agent request. Holds names only, never secret values.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentRequest {
    pub id: Uuid,
    pub seat_label: String,
    pub kind: AgentRequestKind,
    /// Secret name (use) or item name (save / suggest).
    pub subject: String,
    pub source: AgentRequestSource,
}

/// Maximum characters of a seat label or subject shown in a menu label.
const MAX_LABEL_PART_CHARS: usize = 48;

pub(crate) fn clip(text: &str, fallback: &'static str) -> String {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return fallback.to_owned();
    }
    let mut out = String::with_capacity(trimmed.len().min(MAX_LABEL_PART_CHARS * 4));
    for (i, ch) in trimmed.chars().enumerate() {
        if i == MAX_LABEL_PART_CHARS {
            out.push('…');
            return out;
        }
        // Menu backends treat control characters and `&` (Windows mnemonics) specially.
        out.push(if ch.is_control() { ' ' } else { ch });
    }
    out
}

impl AgentRequest {
    /// Answers valid for this request.
    #[must_use]
    pub const fn choices(&self) -> &'static [AgentRequestChoice] {
        match self.source {
            AgentRequestSource::Proxy { .. } => USE_CHOICES_PROXY,
            AgentRequestSource::IpcDisclosure { .. } => USE_CHOICES_DISCLOSURE,
            AgentRequestSource::Proposal { .. } => PROPOSAL_CHOICES,
        }
    }

    /// One-line summary (`"<seat> wants to use <secret>"`), used for the tray submenu, the
    /// notification body and announcements. Never contains a secret value.
    #[must_use]
    pub fn summary(&self) -> String {
        let seat = clip(&self.seat_label, "An agent");
        match self.kind {
            AgentRequestKind::UseSecret => {
                format!("{seat} wants to use {}", clip(&self.subject, "a secret"))
            }
            AgentRequestKind::StoreItem => {
                format!("{seat} wants to save {}", clip(&self.subject, "an item"))
            }
            AgentRequestKind::SuggestItem => {
                format!("{seat} suggests {}", clip(&self.subject, "a change"))
            }
        }
    }

    /// Kind-only description used while the vault is locked (no names).
    #[must_use]
    pub const fn locked_label(&self) -> &'static str {
        match self.kind {
            AgentRequestKind::UseSecret => "Request to use a secret",
            AgentRequestKind::StoreItem => "Request to save an item",
            AgentRequestKind::SuggestItem => "Suggested item change",
        }
    }

    const fn is_proposal(&self) -> bool {
        matches!(self.source, AgentRequestSource::Proposal { .. })
    }

    /// Drop every name this request holds (kept only as a kind while the vault is locked).
    fn redact(&mut self) {
        self.seat_label.clear();
        self.subject.clear();
        if let AgentRequestSource::Proposal {
            host, field_names, ..
        } = &mut self.source
        {
            *host = None;
            field_names.clear();
        }
    }
}

/// FIFO queue of pending agent requests (deduplicated by id).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AgentRequestQueue {
    entries: Vec<AgentRequest>,
    /// Request the owner chose to review (tray "Review in Arxiph…" or a notification click).
    focused: Option<Uuid>,
}

impl AgentRequestQueue {
    /// Append `request` unless a request with the same id is already pending.
    ///
    /// Returns `true` when the queue changed.
    pub fn push(&mut self, request: AgentRequest) -> bool {
        if self.contains(request.id) {
            return false;
        }
        self.entries.push(request);
        true
    }

    /// Remove and return the request with `id` (the single point of resolution).
    pub fn take(&mut self, id: Uuid) -> Option<AgentRequest> {
        let idx = self.entries.iter().position(|r| r.id == id)?;
        if self.focused == Some(id) {
            self.focused = None;
        }
        Some(self.entries.remove(idx))
    }

    #[must_use]
    pub fn contains(&self, id: Uuid) -> bool {
        self.entries.iter().any(|r| r.id == id)
    }

    #[must_use]
    pub fn get(&self, id: Uuid) -> Option<&AgentRequest> {
        self.entries.iter().find(|r| r.id == id)
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Pending requests in arrival order.
    pub fn iter(&self) -> impl Iterator<Item = &AgentRequest> {
        self.entries.iter()
    }

    /// Mark `id` as the request the in-window dialog shows. Returns `false` if it is not pending.
    pub fn focus(&mut self, id: Uuid) -> bool {
        if self.contains(id) {
            self.focused = Some(id);
            true
        } else {
            false
        }
    }

    /// Stop presenting a focused proposal in the dialog (it stays pending).
    pub fn unfocus(&mut self) {
        self.focused = None;
    }

    /// The request the in-window dialog shows: the focused one, else the oldest secret-use
    /// request. Proposals persist in the vault, so they open in the dialog only on request.
    #[must_use]
    pub fn presented(&self) -> Option<&AgentRequest> {
        self.focused
            .and_then(|id| self.get(id))
            .or_else(|| self.entries.iter().find(|r| !r.is_proposal()))
    }

    /// Replace every proposal-backed request with `open` (the vault's open proposals), keeping
    /// existing arrival order. Returns the ids that are new to the queue.
    pub fn sync_proposals(&mut self, open: Vec<AgentRequest>) -> Vec<Uuid> {
        self.entries
            .retain(|r| !r.is_proposal() || open.iter().any(|o| o.id == r.id));
        let mut added = Vec::new();
        for req in open {
            if let Some(existing) = self.entries.iter_mut().find(|r| r.id == req.id) {
                *existing = req;
            } else {
                added.push(req.id);
                self.entries.push(req);
            }
        }
        if self.focused.is_some_and(|id| !self.contains(id)) {
            self.focused = None;
        }
        added
    }

    /// Vault locked: live proxy / IPC requests were denied by their bridges, so drop them; open
    /// proposals stay pending in the vault and are kept as kind-only entries ("Unlock to
    /// answer") until the next unlock refreshes them.
    pub fn on_vault_locked(&mut self) {
        self.entries.retain(AgentRequest::is_proposal);
        for req in &mut self.entries {
            req.redact();
        }
        if self.focused.is_some_and(|id| !self.contains(id)) {
            self.focused = None;
        }
    }
}

/// A request arrived from the proxy bridge or IPC server.
pub fn handle_request_arrived(state: &mut AppState, request: AgentRequest, tx: &mut Tx) {
    let summary = request.summary();
    let id = request.id;
    if !state.desktop.agent_requests.push(request) {
        return;
    }
    tracing::info!(request_id = %id, "agent request queued");
    tx.announce(format!("Agent request: {summary}"), LiveRegion::Assertive);
    notify_if_backgrounded(state, id);
    super::tray::sync_active_tray_menu_for_state(state);
}

/// A request left its bridge (answered, timed out, or cancelled).
pub fn handle_request_cleared(state: &mut AppState, request_id: Uuid) {
    if state.desktop.agent_requests.take(request_id).is_some() {
        tracing::info!(request_id = %request_id, "agent request timed out or was cancelled");
    }
    remove_notification(request_id);
    super::tray::sync_active_tray_menu_for_state(state);
}

/// Replace proposal-backed requests with the vault's current open proposals.
pub fn sync_proposal_requests(state: &mut AppState, open: Vec<AgentRequest>) {
    let before: Vec<Uuid> = state
        .desktop
        .agent_requests
        .iter()
        .filter(|r| r.is_proposal())
        .map(|r| r.id)
        .collect();
    let added = state.desktop.agent_requests.sync_proposals(open);
    for gone in before
        .into_iter()
        .filter(|id| !state.desktop.agent_requests.contains(*id))
    {
        remove_notification(gone);
    }
    for id in added {
        notify_if_backgrounded(state, id);
    }
    super::tray::sync_active_tray_menu_for_state(state);
}

/// Open the main window on request `id` (tray "Review in Arxiph…", notification click). While
/// the vault is locked the window shows the unlock flow; the request opens once unlocked.
pub fn review_request(state: &mut AppState, id: Uuid, tx: &mut Tx) {
    state.desktop.agent_requests.focus(id);
    super::tray::show_main_window(state, tx);
}

/// Deliver the owner's `choice` for request `id`. The single code path for the in-window dialog,
/// the tray menu and notifications.
///
/// Requires an unlocked vault (otherwise opens the unlock flow). Removes the request from the
/// queue before dispatching, so answering an already-answered, timed-out or unknown request is a
/// no-op. Returns `true` when this call resolved the request.
pub fn respond_agent_request(
    state: &mut AppState,
    id: Uuid,
    choice: AgentRequestChoice,
    tx: &mut Tx,
) -> bool {
    if !state.session.is_unlocked() {
        review_request(state, id, tx);
        return false;
    }
    if choice == AgentRequestChoice::Review {
        review_request(state, id, tx);
        return false;
    }
    if !state
        .desktop
        .agent_requests
        .get(id)
        .is_some_and(|r| r.choices().contains(&choice))
    {
        return false;
    }
    let Some(request) = state.desktop.agent_requests.take(id) else {
        return false;
    };
    tracing::info!(request_id = %id, kind = ?request.kind, choice = ?choice, "agent request answered");

    match &request.source {
        AgentRequestSource::Proxy { .. } => {
            let mapped = match choice {
                AgentRequestChoice::AllowSession => AgentApprovalChoice::ApproveSession,
                AgentRequestChoice::AllowOnce => AgentApprovalChoice::ApproveOnce,
                _ => AgentApprovalChoice::Deny,
            };
            if let Some(worker) = &state.worker {
                let _ = worker.send(WorkerCommand::Desktop(
                    DesktopCommand::RespondAgentApproval {
                        request_id: id,
                        choice: mapped,
                    },
                ));
            }
        }
        AgentRequestSource::IpcDisclosure { .. } => {
            if let Some(worker) = &state.worker {
                let _ = worker.send(WorkerCommand::Desktop(DesktopCommand::RespondIpcApproval {
                    request_id: id,
                    approved: choice == AgentRequestChoice::AllowOnce,
                }));
            }
        }
        AgentRequestSource::Proposal {
            proposal_id_hex, ..
        } => {
            if choice == AgentRequestChoice::Save {
                state.merge_proposal(proposal_id_hex, tx);
            } else {
                state.reject_proposal(proposal_id_hex, tx);
            }
        }
    }
    remove_notification(id);

    let seat = clip(&request.seat_label, "the agent");
    let subject = clip(&request.subject, "the item");
    let msg = match choice {
        AgentRequestChoice::AllowOnce => format!("Allowed {seat} to use {subject} once"),
        AgentRequestChoice::AllowSession => {
            format!("Allowed {seat} to use {subject} for this session")
        }
        AgentRequestChoice::Save => format!("Saving {subject} from {seat}"),
        AgentRequestChoice::Deny | AgentRequestChoice::Review => {
            format!("Denied {seat}: {subject}")
        }
    };
    let now = state.clock;
    if let Some(unlocked) = state.unlocked_mut() {
        unlocked.set_toast(msg.clone(), now, tx);
    }
    tx.announce(msg, LiveRegion::Polite);
    super::tray::sync_active_tray_menu_for_state(state);
    true
}

// ---------------------------------------------------------------------------
// Native notifications
// ---------------------------------------------------------------------------

/// `Click::info` key carrying the request id.
pub const NOTIFICATION_REQUEST_KEY: &str = "arxiph.agent_request";

/// Notification identifier for request `id`.
#[must_use]
pub fn notification_id(id: Uuid) -> String {
    format!("arxiph.agent.{id}")
}

/// Title and body of the notification for `request` (names only).
#[must_use]
pub fn notification_text(request: &AgentRequest) -> (String, String) {
    let title = match request.kind {
        AgentRequestKind::UseSecret => "Agent wants to use a secret",
        AgentRequestKind::StoreItem => "Agent wants to save an item",
        AgentRequestKind::SuggestItem => "Agent suggests an item change",
    };
    (title.to_owned(), request.summary())
}

/// Whether a newly arrived request should post a notification: the setting is on and the main
/// window is hidden, minimized or unfocused.
#[must_use]
pub const fn should_notify(state: &crate::desktop_state::DesktopState) -> bool {
    state.notify_agent_requests
        && (!state.window_visible || state.window_minimized || !state.window_focused)
}

fn notify_if_backgrounded(state: &AppState, id: Uuid) {
    if !should_notify(&state.desktop) {
        return;
    }
    let Some(request) = state.desktop.agent_requests.get(id) else {
        return;
    };
    let (mut title, body) = notification_text(request);
    // One combined pending count (agent requests, contact requests, Inbox), as beside the icon.
    let total = super::tray::tray_pending_model(state).total();
    if total > 1 {
        title.push_str(&format!(" ({total} pending)"));
    }
    post_notification(id, title, body);
}

thread_local! {
    /// Test recorder: when `Some`, notifications are recorded here instead of posted.
    static RECORDED: std::cell::RefCell<Option<Vec<(String, String, String)>>> =
        const { std::cell::RefCell::new(None) };
}

/// Record notifications on this thread instead of posting them (tests).
#[doc(hidden)]
pub fn record_notifications_for_tests() {
    RECORDED.with(|r| *r.borrow_mut() = Some(Vec::new()));
}

/// Take `(id, title, body)` of every notification recorded on this thread.
#[doc(hidden)]
#[must_use]
pub fn take_recorded_notifications() -> Vec<(String, String, String)> {
    RECORDED.with(|r| {
        r.borrow_mut()
            .as_mut()
            .map(std::mem::take)
            .unwrap_or_default()
    })
}

fn post_notification(id: Uuid, title: String, body: String) {
    let nid = notification_id(id);
    let recorded = RECORDED.with(|r| {
        r.borrow_mut()
            .as_mut()
            .map(|v| v.push((nid.clone(), title.clone(), body.clone())))
            .is_some()
    });
    if recorded {
        return;
    }
    #[cfg(any(target_os = "macos", target_os = "windows", target_os = "linux"))]
    {
        if crate::desktop::is_headless_cli_invocation() || rune::is_headless() {
            return;
        }
        let n = rune_notify::Notification::new(nid, title)
            .body(body)
            .info(NOTIFICATION_REQUEST_KEY, id.to_string());
        if !rune_notify::post(&n) {
            tracing::debug!("agent request notification not posted (unavailable or not permitted)");
        }
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
    let _ = (nid, title, body);
}

fn remove_notification(id: Uuid) {
    if RECORDED.with(|r| r.borrow().is_some()) {
        return;
    }
    #[cfg(any(target_os = "macos", target_os = "windows", target_os = "linux"))]
    if !crate::desktop::is_headless_cli_invocation() && !rune::is_headless() {
        let nid = notification_id(id);
        rune_notify::remove(&[nid.as_str()]);
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
    let _ = id;
}

/// Register the app identity for notifications (Windows / Linux) and route notification clicks
/// into `inbox` as [`crate::desktop_state::DesktopEvent::AgentRequestReview`]. Call once on the
/// main thread before `App::run`. Failures are logged at debug and never block the tray.
#[cfg(any(target_os = "macos", target_os = "windows", target_os = "linux"))]
pub fn install_notification_click_handler(inbox: crate::worker::WorkerInbox) {
    #[cfg(any(target_os = "windows", target_os = "linux"))]
    if let Err(err) = rune_notify::register(&rune_notify::Identity::new(
        super::tray::TRAY_APP_ID,
        super::tray::TRAY_TITLE,
    )) {
        tracing::debug!(error = %err, "notification identity registration failed");
    }
    rune_notify::on_click(move |click| {
        let Some(request_id) = click
            .get(NOTIFICATION_REQUEST_KEY)
            .and_then(|raw| Uuid::parse_str(raw).ok())
        else {
            return;
        };
        inbox.push(crate::worker::WorkerEvent::Desktop(
            crate::desktop_state::DesktopEvent::AgentRequestReview { request_id },
        ));
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn use_req(n: u128, seat: &str, secret: &str) -> AgentRequest {
        AgentRequest {
            id: Uuid::from_u128(n),
            seat_label: seat.to_owned(),
            kind: AgentRequestKind::UseSecret,
            subject: secret.to_owned(),
            source: AgentRequestSource::Proxy {
                seat_id: "seat".to_owned(),
                destination_host: "api.github.com".to_owned(),
                method: "GET".to_owned(),
                path: "/user".to_owned(),
                approval_mode_label: "Ask each time".to_owned(),
            },
        }
    }

    fn proposal_req(n: u128, kind: AgentRequestKind, item: &str) -> AgentRequest {
        AgentRequest {
            id: Uuid::from_u128(n),
            seat_label: "Codex".to_owned(),
            kind,
            subject: item.to_owned(),
            source: AgentRequestSource::Proposal {
                proposal_id_hex: format!("{n:032x}"),
                host: Some("stripe.com".to_owned()),
                field_names: vec!["title".to_owned()],
            },
        }
    }

    #[test]
    fn queue_keeps_arrival_order_and_dedups_by_id() {
        let mut q = AgentRequestQueue::default();
        assert!(q.push(use_req(1, "Claude", "GitHub token")));
        assert!(q.push(proposal_req(2, AgentRequestKind::StoreItem, "Stripe")));
        assert!(q.push(use_req(3, "Cursor", "AWS key")));
        assert!(
            !q.push(use_req(1, "Claude", "GitHub token")),
            "duplicate id"
        );
        let ids: Vec<u128> = q.iter().map(|r| r.id.as_u128()).collect();
        assert_eq!(ids, vec![1, 2, 3]);
        assert_eq!(q.len(), 3);
    }

    #[test]
    fn take_resolves_once() {
        let mut q = AgentRequestQueue::default();
        q.push(use_req(1, "Claude", "GitHub token"));
        assert!(q.take(Uuid::from_u128(1)).is_some());
        assert!(q.take(Uuid::from_u128(1)).is_none());
        assert!(q.is_empty());
    }

    #[test]
    fn presented_prefers_focus_then_oldest_use_request() {
        let mut q = AgentRequestQueue::default();
        q.push(proposal_req(1, AgentRequestKind::SuggestItem, "GitHub"));
        assert!(q.presented().is_none(), "proposals open only on review");
        q.push(use_req(2, "Claude", "GitHub token"));
        assert_eq!(q.presented().map(|r| r.id.as_u128()), Some(2));
        assert!(q.focus(Uuid::from_u128(1)));
        assert_eq!(q.presented().map(|r| r.id.as_u128()), Some(1));
        q.take(Uuid::from_u128(1));
        assert_eq!(q.presented().map(|r| r.id.as_u128()), Some(2));
    }

    #[test]
    fn proposal_sync_replaces_only_proposals_and_reports_new_ids() {
        let mut q = AgentRequestQueue::default();
        q.push(proposal_req(1, AgentRequestKind::StoreItem, "Stripe"));
        q.push(use_req(2, "Claude", "GitHub token"));
        let added = q.sync_proposals(vec![
            proposal_req(3, AgentRequestKind::SuggestItem, "AWS"),
            proposal_req(1, AgentRequestKind::StoreItem, "Stripe live"),
        ]);
        assert_eq!(added, vec![Uuid::from_u128(3)]);
        let ids: Vec<u128> = q.iter().map(|r| r.id.as_u128()).collect();
        assert_eq!(ids, vec![1, 2, 3]);
        assert_eq!(q.get(Uuid::from_u128(1)).unwrap().subject, "Stripe live");
        q.sync_proposals(Vec::new());
        assert_eq!(q.len(), 1);
    }

    #[test]
    fn lock_drops_live_requests_and_redacts_proposals() {
        let mut q = AgentRequestQueue::default();
        q.push(use_req(1, "Claude", "GitHub token"));
        q.push(proposal_req(2, AgentRequestKind::StoreItem, "Stripe"));
        q.on_vault_locked();
        assert_eq!(q.len(), 1);
        let kept = q.iter().next().unwrap();
        assert!(kept.seat_label.is_empty() && kept.subject.is_empty());
        assert_eq!(kept.locked_label(), "Request to save an item");
    }

    #[test]
    fn summaries_and_choices_per_kind() {
        let r = use_req(1, "Claude Code", "GitHub token");
        assert_eq!(r.summary(), "Claude Code wants to use GitHub token");
        assert_eq!(r.choices(), USE_CHOICES_PROXY);
        let s = proposal_req(2, AgentRequestKind::StoreItem, "Stripe");
        assert_eq!(s.summary(), "Codex wants to save Stripe");
        let g = proposal_req(3, AgentRequestKind::SuggestItem, "AWS");
        assert_eq!(g.summary(), "Codex suggests AWS");
        assert_eq!(g.choices(), PROPOSAL_CHOICES);
        for c in PROPOSAL_CHOICES.iter().chain(USE_CHOICES_PROXY) {
            assert_eq!(AgentRequestChoice::from_slug(c.slug()), Some(*c));
        }
        let long = use_req(4, &"x".repeat(200), "k");
        assert!(long.summary().chars().count() < 80);
    }
}
