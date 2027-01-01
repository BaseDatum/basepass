// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Camera-scanned device-invite transfer: the desktop shows an animated fountain-coded QR of the
//! *encrypted* Private Base enrolment invite; the phone collects frames in any order, opens a
//! progress back-channel to the desktop over Private Base's own peer transport, both screens
//! show the same 4-word SAS, and only after the owner confirms on the desktop does the desktop
//! release the 32-byte key that decrypts the invite. The phone then joins with the existing
//! [`crate::ArxiphVault::join_with_invite`] API — no new enrolment protocol and no server.
//!
//! Why the invite is encrypted inside the QR stream: an animated invite is on screen for several
//! seconds, so anyone filming the display would otherwise obtain a complete account-enrolment
//! capability. With the key withheld until the SAS is confirmed, a recording alone is useless.
//!
//! Channel security: the desktop's transport peer id (an Ed25519 endpoint key, verified by the
//! QUIC/TLS handshake) travels optically in every frame, so the phone authenticates the desktop.
//! The desktop learns the phone's peer id from the authenticated connection. The SAS binds the
//! session id, the full payload digest, and both peer ids, so a different device connecting to
//! the desktop shows different words than the phone in the owner's hand.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex};

use arxiph_core::invite_qr::{
    DEFAULT_MAX_FRAGMENT_LEN, DecodeProgress, FountainDecoder, FountainEncoder, InviteQrError,
    PairingFrameAssembler, SESSION_ID_LEN, ScannedInvitePayload, classify_scanned_payload,
    foreign_code_message, payload_digest,
};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use bytes::Bytes;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use privatebase::sync_engine::{
    PeerAddr, PeerConnection, PeerId, PeerRecvStream, PeerSendStream, RelayUrl, Transport,
    TransportConfig, bind_lan_transport_with_addr,
};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use zeroize::Zeroizing;

use crate::error::StoreError;

/// ALPN for the dedicated invite-scan back-channel endpoint.
pub const INVITE_SCAN_ALPN: &[u8] = b"arxiph/invite-scan/1";
/// Key length released over the back-channel.
pub const INVITE_KEY_LEN: usize = 32;
/// Desktop animation rate. Ten frames per second sits inside the 8–12 fps window phone cameras
/// decode reliably (each frame stays on screen for at least two 30 fps camera exposures).
pub const ANIMATION_FPS: f64 = 10.0;

const AAD_CONTEXT: &[u8] = b"arxiph.v1.invite-qr.envelope";
const SAS_CONTEXT: &str = "arxiph.v1.invite-scan.sas";
const FLAG_RAW_B64URL: u8 = 0x01;
const FLAG_TEXT: u8 = 0x02;
const NONCE_LEN: usize = 24;
const MAX_WIRE_MSG: usize = 256;
const MAX_RENDEZVOUS_ADDRS: usize = 6;

fn err(msg: impl Into<String>) -> StoreError {
    StoreError::Validation(msg.into())
}

fn qr_err(e: InviteQrError) -> StoreError {
    StoreError::Validation(e.to_string())
}

// ---------------------------------------------------------------------------
// Envelope
// ---------------------------------------------------------------------------

fn aad(session_id: &[u8; SESSION_ID_LEN]) -> Vec<u8> {
    let mut a = AAD_CONTEXT.to_vec();
    a.extend_from_slice(session_id);
    a
}

/// Encrypt `token` under a fresh random key. Returns `(key, nonce || ciphertext)`.
pub fn seal_invite(
    session_id: &[u8; SESSION_ID_LEN],
    token: &str,
) -> Result<(Zeroizing<[u8; INVITE_KEY_LEN]>, Vec<u8>), StoreError> {
    let token = token.trim();
    if token.is_empty() {
        return Err(err("device invite token must not be empty"));
    }
    let mut plaintext = Zeroizing::new(Vec::with_capacity(token.len()));
    match URL_SAFE_NO_PAD.decode(token.as_bytes()) {
        // Raw bytes are ~25% smaller than base64url text; only use them when they round-trip.
        Ok(raw) if URL_SAFE_NO_PAD.encode(&raw) == token => {
            plaintext.push(FLAG_RAW_B64URL);
            plaintext.extend_from_slice(&raw);
            let mut raw = raw;
            zeroize::Zeroize::zeroize(&mut raw);
        }
        _ => {
            plaintext.push(FLAG_TEXT);
            plaintext.extend_from_slice(token.as_bytes());
        }
    }
    let mut key = Zeroizing::new([0u8; INVITE_KEY_LEN]);
    getrandom::fill(key.as_mut()).map_err(|e| err(format!("CSPRNG failure: {e}")))?;
    let mut nonce = [0u8; NONCE_LEN];
    getrandom::fill(&mut nonce).map_err(|e| err(format!("CSPRNG failure: {e}")))?;
    let cipher = XChaCha20Poly1305::new_from_slice(key.as_ref())
        .map_err(|_| err("invalid invite key length"))?;
    let aad = aad(session_id);
    let ct = cipher
        .encrypt(
            &XNonce::try_from(&nonce[..]).map_err(|_| err("invalid nonce length"))?,
            Payload {
                msg: &plaintext,
                aad: &aad,
            },
        )
        .map_err(|_| err("failed to encrypt device invite"))?;
    let mut message = Vec::with_capacity(NONCE_LEN + ct.len());
    message.extend_from_slice(&nonce);
    message.extend_from_slice(&ct);
    Ok((key, message))
}

/// Decrypt a sealed invite produced by [`seal_invite`].
pub fn open_invite(
    key: &[u8; INVITE_KEY_LEN],
    session_id: &[u8; SESSION_ID_LEN],
    message: &[u8],
) -> Result<Zeroizing<String>, StoreError> {
    if message.len() <= NONCE_LEN {
        return Err(err("sealed invite is truncated"));
    }
    let cipher =
        XChaCha20Poly1305::new_from_slice(key).map_err(|_| err("invalid invite key length"))?;
    let aad = aad(session_id);
    let plaintext = Zeroizing::new(
        cipher
            .decrypt(
                &XNonce::try_from(&message[..NONCE_LEN])
                    .map_err(|_| err("invalid nonce length"))?,
                Payload {
                    msg: &message[NONCE_LEN..],
                    aad: &aad,
                },
            )
            .map_err(|_| err("invite key does not match the scanned invite"))?,
    );
    match plaintext.split_first() {
        Some((&FLAG_RAW_B64URL, raw)) => Ok(Zeroizing::new(URL_SAFE_NO_PAD.encode(raw))),
        Some((&FLAG_TEXT, text)) => std::str::from_utf8(text)
            .map(|s| Zeroizing::new(s.to_owned()))
            .map_err(|_| err("sealed invite is not UTF-8")),
        _ => Err(err("unknown sealed invite format")),
    }
}

// ---------------------------------------------------------------------------
// SAS
// ---------------------------------------------------------------------------

/// Four BIP-39 English words binding the session, the payload digest, and both endpoints.
#[must_use]
pub fn invite_sas_words(
    session_id: &[u8; SESSION_ID_LEN],
    digest: &[u8; 32],
    desktop_peer: &[u8; 32],
    phone_peer: &[u8; 32],
) -> [String; 4] {
    let mut input = Vec::with_capacity(SESSION_ID_LEN + 96);
    input.extend_from_slice(session_id);
    input.extend_from_slice(digest);
    input.extend_from_slice(desktop_peer);
    input.extend_from_slice(phone_peer);
    let d = blake3::derive_key(SAS_CONTEXT, &input);
    let bits = (u64::from(d[0]) << 40)
        | (u64::from(d[1]) << 32)
        | (u64::from(d[2]) << 24)
        | (u64::from(d[3]) << 16)
        | (u64::from(d[4]) << 8)
        | u64::from(d[5]);
    let list = bip39::Language::English.word_list();
    let word = |shift: u32| list[((bits >> shift) & 0x7FF) as usize].to_owned();
    [word(37), word(26), word(15), word(4)]
}

/// BLAKE3 derive-key context for [`recovery_request_confirm_words`].
const RECOVERY_REQUEST_CONFIRM_CONTEXT: &str = "arxiph.v1.device-approval.confirm-words";

/// Four BIP-39 English words derived from a device-approval request code
/// (`privatebase-recover://v1/...`): its fresh 16-byte session nonce, the digest of the
/// requester's signed enrolment request, and the requester's peer address.
///
/// The requesting device shows these words next to its QR and the approving device derives the
/// same words from the code it scanned, so the owner confirms both screens refer to the same
/// handshake before approving (a substituted QR yields different words).
pub fn recovery_request_confirm_words(request_code: &str) -> Result<[String; 4], StoreError> {
    let now_unix_secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let code = privatebase::sync_engine::account_recovery::approve::decode_request_code(
        request_code,
        now_unix_secs,
    )
    .map_err(StoreError::from_privatebase)?;
    let mut input = Vec::with_capacity(48 + code.requester_peer_addr.len());
    input.extend_from_slice(&code.nonce);
    input.extend_from_slice(&code.request_digest);
    input.extend_from_slice(code.requester_peer_addr.as_bytes());
    let d = blake3::derive_key(RECOVERY_REQUEST_CONFIRM_CONTEXT, &input);
    let bits = (u64::from(d[0]) << 40)
        | (u64::from(d[1]) << 32)
        | (u64::from(d[2]) << 24)
        | (u64::from(d[3]) << 16)
        | (u64::from(d[4]) << 8)
        | u64::from(d[5]);
    let list = bip39::Language::English.word_list();
    let word = |shift: u32| list[((bits >> shift) & 0x7FF) as usize].to_owned();
    Ok([word(37), word(26), word(15), word(4)])
}

// ---------------------------------------------------------------------------
// Rendezvous block
// ---------------------------------------------------------------------------

fn rank(addr: &SocketAddr) -> u8 {
    match addr.ip() {
        IpAddr::V4(v4) if v4.is_loopback() => 3,
        IpAddr::V4(v4) if v4.is_private() => 0,
        IpAddr::V4(_) => 1,
        IpAddr::V6(v6) if v6.is_loopback() => 4,
        IpAddr::V6(_) => 2,
    }
}

fn is_link_local_v6(v6: &Ipv6Addr) -> bool {
    (v6.segments()[0] & 0xffc0) == 0xfe80
}

/// Compact binary encoding of the desktop's peer id, direct addresses, and optional relay.
#[must_use]
pub fn encode_rendezvous(addr: &PeerAddr) -> Vec<u8> {
    let mut addrs: Vec<SocketAddr> = addr
        .direct_addrs
        .iter()
        .copied()
        .filter(|a| !matches!(a.ip(), IpAddr::V6(v6) if is_link_local_v6(&v6)))
        .filter(|a| !a.ip().is_unspecified())
        .collect();
    addrs.sort_by_key(rank);
    addrs.dedup();
    addrs.truncate(MAX_RENDEZVOUS_ADDRS);
    let mut out = Vec::with_capacity(32 + 1 + addrs.len() * 19 + 1);
    out.extend_from_slice(addr.peer_id.as_bytes());
    out.push(u8::try_from(addrs.len()).unwrap_or(0));
    for a in &addrs {
        match a.ip() {
            IpAddr::V4(v4) => {
                out.push(4);
                out.extend_from_slice(&v4.octets());
            }
            IpAddr::V6(v6) => {
                out.push(6);
                out.extend_from_slice(&v6.octets());
            }
        }
        out.extend_from_slice(&a.port().to_be_bytes());
    }
    let relay = addr
        .relay_url
        .as_ref()
        .map(|r| r.0.as_bytes())
        .filter(|r| r.len() <= 96)
        .unwrap_or_default();
    out.push(u8::try_from(relay.len()).unwrap_or(0));
    out.extend_from_slice(relay);
    out
}

/// Parse a rendezvous block produced by [`encode_rendezvous`].
pub fn decode_rendezvous(bytes: &[u8]) -> Result<PeerAddr, StoreError> {
    let bad = || err("invite QR carries an unreadable desktop address");
    if bytes.len() < 34 {
        return Err(bad());
    }
    let mut peer = [0u8; 32];
    peer.copy_from_slice(&bytes[..32]);
    let n = usize::from(bytes[32]);
    let mut pos = 33;
    let mut direct_addrs = Vec::with_capacity(n);
    for _ in 0..n {
        let tag = *bytes.get(pos).ok_or_else(bad)?;
        pos += 1;
        let ip = match tag {
            4 => {
                let o: [u8; 4] = bytes
                    .get(pos..pos + 4)
                    .ok_or_else(bad)?
                    .try_into()
                    .map_err(|_| bad())?;
                pos += 4;
                IpAddr::V4(Ipv4Addr::from(o))
            }
            6 => {
                let o: [u8; 16] = bytes
                    .get(pos..pos + 16)
                    .ok_or_else(bad)?
                    .try_into()
                    .map_err(|_| bad())?;
                pos += 16;
                IpAddr::V6(Ipv6Addr::from(o))
            }
            _ => return Err(bad()),
        };
        let p = bytes.get(pos..pos + 2).ok_or_else(bad)?;
        pos += 2;
        direct_addrs.push(SocketAddr::new(ip, u16::from_be_bytes([p[0], p[1]])));
    }
    let rl = usize::from(*bytes.get(pos).ok_or_else(bad)?);
    pos += 1;
    let relay = bytes.get(pos..pos + rl).ok_or_else(bad)?;
    if pos + rl != bytes.len() {
        return Err(bad());
    }
    let relay_url = if relay.is_empty() {
        None
    } else {
        Some(RelayUrl(
            std::str::from_utf8(relay).map_err(|_| bad())?.to_owned(),
        ))
    };
    Ok(PeerAddr {
        peer_id: PeerId::from_bytes(peer),
        relay_url,
        direct_addrs,
    })
}

// ---------------------------------------------------------------------------
// Wire messages (u16 length prefix + tag byte)
// ---------------------------------------------------------------------------

#[derive(Clone, PartialEq, Eq)]
enum WireMsg {
    Hello([u8; SESSION_ID_LEN]),
    Progress { recovered: u16, total: u16 },
    Assembled([u8; 32]),
    Cancel,
    Accepted,
    Busy,
    Key(Zeroizing<[u8; INVITE_KEY_LEN]>),
    Reject,
}

impl fmt::Debug for WireMsg {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Key(_) => f.write_str("Key([REDACTED])"),
            Self::Hello(_) => f.write_str("Hello"),
            Self::Progress { recovered, total } => write!(f, "Progress({recovered}/{total})"),
            Self::Assembled(_) => f.write_str("Assembled"),
            Self::Cancel => f.write_str("Cancel"),
            Self::Accepted => f.write_str("Accepted"),
            Self::Busy => f.write_str("Busy"),
            Self::Reject => f.write_str("Reject"),
        }
    }
}

impl WireMsg {
    fn encode(&self) -> Zeroizing<Vec<u8>> {
        let mut body = Zeroizing::new(Vec::with_capacity(48));
        match self {
            Self::Hello(sid) => {
                body.push(0x01);
                body.extend_from_slice(sid);
            }
            Self::Progress { recovered, total } => {
                body.push(0x02);
                body.extend_from_slice(&recovered.to_be_bytes());
                body.extend_from_slice(&total.to_be_bytes());
            }
            Self::Assembled(d) => {
                body.push(0x03);
                body.extend_from_slice(d);
            }
            Self::Cancel => body.push(0x04),
            Self::Accepted => body.push(0x81),
            Self::Busy => body.push(0x82),
            Self::Key(k) => {
                body.push(0x83);
                body.extend_from_slice(k.as_ref());
            }
            Self::Reject => body.push(0x84),
        }
        let mut out = Zeroizing::new(Vec::with_capacity(body.len() + 2));
        out.extend_from_slice(&u16::try_from(body.len()).unwrap_or(0).to_be_bytes());
        out.extend_from_slice(&body);
        out
    }

    fn decode(body: &[u8]) -> Result<Self, StoreError> {
        let bad = || err("malformed invite-scan message");
        let (tag, rest) = body.split_first().ok_or_else(bad)?;
        Ok(match (*tag, rest.len()) {
            (0x01, SESSION_ID_LEN) => {
                let mut sid = [0u8; SESSION_ID_LEN];
                sid.copy_from_slice(rest);
                Self::Hello(sid)
            }
            (0x02, 4) => Self::Progress {
                recovered: u16::from_be_bytes([rest[0], rest[1]]),
                total: u16::from_be_bytes([rest[2], rest[3]]),
            },
            (0x03, 32) => {
                let mut d = [0u8; 32];
                d.copy_from_slice(rest);
                Self::Assembled(d)
            }
            (0x04, 0) => Self::Cancel,
            (0x81, 0) => Self::Accepted,
            (0x82, 0) => Self::Busy,
            (0x83, INVITE_KEY_LEN) => {
                let mut k = Zeroizing::new([0u8; INVITE_KEY_LEN]);
                k.copy_from_slice(rest);
                Self::Key(k)
            }
            (0x84, 0) => Self::Reject,
            _ => return Err(bad()),
        })
    }
}

async fn write_msg(send: &mut Box<dyn PeerSendStream>, msg: &WireMsg) -> Result<(), StoreError> {
    let bytes = msg.encode();
    send.write_chunk(Bytes::copy_from_slice(&bytes))
        .await
        .map_err(|e| err(format!("invite-scan channel write failed: {e}")))
}

/// Buffered framed reader over a [`PeerRecvStream`].
struct MsgReader {
    recv: Box<dyn PeerRecvStream>,
    buf: Zeroizing<Vec<u8>>,
}

impl MsgReader {
    fn new(recv: Box<dyn PeerRecvStream>) -> Self {
        Self {
            recv,
            buf: Zeroizing::new(Vec::new()),
        }
    }

    /// Next message, or `Ok(None)` on clean EOF.
    async fn next(&mut self) -> Result<Option<WireMsg>, StoreError> {
        loop {
            if self.buf.len() >= 2 {
                let len = usize::from(u16::from_be_bytes([self.buf[0], self.buf[1]]));
                if len == 0 || len > MAX_WIRE_MSG {
                    return Err(err("oversized invite-scan message"));
                }
                if self.buf.len() >= 2 + len {
                    let msg = WireMsg::decode(&self.buf[2..2 + len]);
                    self.buf.drain(..2 + len);
                    return msg.map(Some);
                }
            }
            match self
                .recv
                .read_chunk(MAX_WIRE_MSG)
                .await
                .map_err(|e| err(format!("invite-scan channel read failed: {e}")))?
            {
                Some(chunk) => self.buf.extend_from_slice(&chunk),
                None => return Ok(None),
            }
        }
    }
}

async fn bind_endpoint(relay: Option<&str>) -> Result<Arc<dyn Transport>, StoreError> {
    let relay_urls = relay
        .map(str::trim)
        .filter(|r| r.starts_with("https://") || r.starts_with("http://"))
        .map(|r| vec![RelayUrl(r.to_owned())])
        .unwrap_or_default();
    let cfg = TransportConfig {
        alpn: INVITE_SCAN_ALPN.to_vec(),
        relay_urls,
        enable_lan_discovery: false,
        ..TransportConfig::default()
    };
    let boxed = bind_lan_transport_with_addr(cfg, None)
        .await
        .map_err(|e| err(format!("could not open the invite-scan channel: {e}")))?;
    Ok(Arc::from(boxed))
}

// ---------------------------------------------------------------------------
// Desktop side
// ---------------------------------------------------------------------------

/// Live status of a desktop invite broadcast, reported through its event channel.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BroadcastEvent {
    /// A phone reached the back-channel and presented the right session id.
    PhoneConnected,
    /// Phone-reported capture progress.
    Progress {
        /// Fragments recovered on the phone.
        recovered: usize,
        /// Total fragments.
        total: usize,
    },
    /// The phone reassembled and verified the payload; compare these words on both screens.
    SasReady {
        /// Four SAS words computed on the desktop.
        words: [String; 4],
    },
    /// The phone disconnected or cancelled before receiving the key.
    PhoneLeft,
}

struct BroadcastShared {
    key: Option<Zeroizing<[u8; INVITE_KEY_LEN]>>,
    active_phone: Option<PeerId>,
    awaiting_confirm: Option<Arc<tokio::sync::Mutex<Box<dyn PeerSendStream>>>>,
}

/// Desktop-side animated invite broadcast with its back-channel listener.
pub struct InviteBroadcast {
    encoder: Arc<FountainEncoder>,
    transport: Arc<dyn Transport>,
    shared: Arc<Mutex<BroadcastShared>>,
    accept_task: JoinHandle<()>,
}

impl fmt::Debug for InviteBroadcast {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InviteBroadcast")
            .field("encoder", &self.encoder)
            .finish_non_exhaustive()
    }
}

impl InviteBroadcast {
    /// Encrypt `invite_token`, bind a dedicated back-channel endpoint, and start listening.
    /// Must be called inside a Tokio runtime.
    pub async fn start(
        invite_token: &str,
        relay: Option<&str>,
    ) -> Result<(Self, mpsc::UnboundedReceiver<BroadcastEvent>), StoreError> {
        let mut session_id = [0u8; SESSION_ID_LEN];
        getrandom::fill(&mut session_id).map_err(|e| err(format!("CSPRNG failure: {e}")))?;
        let (key, message) = seal_invite(&session_id, invite_token)?;
        let digest = payload_digest(&message);
        let transport = bind_endpoint(relay).await?;
        let local = transport
            .local_addr()
            .await
            .map_err(|e| err(format!("could not resolve the invite-scan address: {e}")))?;
        let encoder = Arc::new(
            FountainEncoder::new(
                session_id,
                &message,
                DEFAULT_MAX_FRAGMENT_LEN,
                encode_rendezvous(&local),
            )
            .map_err(qr_err)?,
        );
        let shared = Arc::new(Mutex::new(BroadcastShared {
            key: Some(key),
            active_phone: None,
            awaiting_confirm: None,
        }));
        let (ev_tx, ev_rx) = mpsc::unbounded_channel();
        let accept_task = tokio::spawn(accept_loop(
            Arc::clone(&transport),
            Arc::clone(&shared),
            session_id,
            digest,
            encoder.fragment_count(),
            ev_tx,
        ));
        Ok((
            Self {
                encoder,
                transport,
                shared,
                accept_task,
            },
            ev_rx,
        ))
    }

    /// Fountain encoder producing the animated frames (holds only ciphertext).
    #[must_use]
    pub fn encoder(&self) -> Arc<FountainEncoder> {
        Arc::clone(&self.encoder)
    }

    /// Release (`approve = true`) or refuse the invite key to the phone awaiting confirmation.
    pub async fn confirm(&self, approve: bool) -> Result<(), StoreError> {
        let (stream, key) = {
            let mut g = self
                .shared
                .lock()
                .map_err(|_| err("invite broadcast state poisoned"))?;
            let stream = g
                .awaiting_confirm
                .take()
                .ok_or_else(|| err("no phone is waiting for confirmation"))?;
            let key = if approve { g.key.take() } else { None };
            (stream, key)
        };
        let mut send = stream.lock().await;
        if approve {
            let key = key.ok_or_else(|| err("this invite was already released"))?;
            write_msg(&mut send, &WireMsg::Key(key)).await?;
        } else {
            write_msg(&mut send, &WireMsg::Reject).await?;
        }
        let _ = send.finish().await;
        Ok(())
    }

    /// Stop listening and close the endpoint.
    pub async fn close(self) {
        self.accept_task.abort();
        if let Ok(mut g) = self.shared.lock() {
            g.key = None;
            g.awaiting_confirm = None;
        }
        let _ = self.transport.close().await;
    }
}

async fn accept_loop(
    transport: Arc<dyn Transport>,
    shared: Arc<Mutex<BroadcastShared>>,
    session_id: [u8; SESSION_ID_LEN],
    digest: [u8; 32],
    total: usize,
    events: mpsc::UnboundedSender<BroadcastEvent>,
) {
    let desktop_peer = *transport.local_peer_id().as_bytes();
    loop {
        let Ok(conn) = transport.accept().await else {
            break;
        };
        let shared = Arc::clone(&shared);
        let events = events.clone();
        tokio::spawn(async move {
            let remote = conn.remote_peer_id();
            let _ = serve_phone(
                conn,
                Arc::clone(&shared),
                session_id,
                digest,
                total,
                desktop_peer,
                events.clone(),
            )
            .await;
            let left = if let Ok(mut g) = shared.lock() {
                if g.active_phone == Some(remote) {
                    g.active_phone = None;
                    g.awaiting_confirm = None;
                    g.key.is_some()
                } else {
                    false
                }
            } else {
                false
            };
            if left {
                let _ = events.send(BroadcastEvent::PhoneLeft);
            }
        });
    }
}

async fn serve_phone(
    conn: Box<dyn PeerConnection>,
    shared: Arc<Mutex<BroadcastShared>>,
    session_id: [u8; SESSION_ID_LEN],
    digest: [u8; 32],
    total: usize,
    desktop_peer: [u8; 32],
    events: mpsc::UnboundedSender<BroadcastEvent>,
) -> Result<(), StoreError> {
    let (send, recv) = conn
        .accept_bi()
        .await
        .map_err(|e| err(format!("invite-scan stream failed: {e}")))?;
    let send = Arc::new(tokio::sync::Mutex::new(send));
    let mut reader = MsgReader::new(recv);
    let remote = conn.remote_peer_id();
    match reader.next().await? {
        Some(WireMsg::Hello(sid)) if sid == session_id => {}
        _ => return Err(err("phone presented the wrong invite session")),
    }
    let admitted = shared.lock().is_ok_and(|mut g| {
        if g.key.is_some() && g.active_phone.is_none() {
            g.active_phone = Some(remote);
            true
        } else {
            false
        }
    });
    if !admitted {
        let mut s = send.lock().await;
        let _ = write_msg(&mut s, &WireMsg::Busy).await;
        let _ = s.finish().await;
        return Ok(());
    }
    write_msg(&mut *send.lock().await, &WireMsg::Accepted).await?;
    let _ = events.send(BroadcastEvent::PhoneConnected);
    loop {
        match reader.next().await? {
            Some(WireMsg::Progress {
                recovered,
                total: t,
            }) => {
                let _ = events.send(BroadcastEvent::Progress {
                    recovered: usize::from(recovered).min(total),
                    total: usize::from(t).max(total),
                });
            }
            Some(WireMsg::Assembled(d)) => {
                if d != digest {
                    let mut s = send.lock().await;
                    let _ = write_msg(&mut s, &WireMsg::Reject).await;
                    return Err(err("phone assembled a different invite"));
                }
                let words =
                    invite_sas_words(&session_id, &digest, &desktop_peer, remote.as_bytes());
                if let Ok(mut g) = shared.lock() {
                    g.awaiting_confirm = Some(Arc::clone(&send));
                }
                let _ = events.send(BroadcastEvent::Progress {
                    recovered: total,
                    total,
                });
                let _ = events.send(BroadcastEvent::SasReady { words });
            }
            Some(WireMsg::Cancel) | None => break,
            Some(_) => return Err(err("unexpected invite-scan message")),
        }
    }
    // The phone finished its side (after receiving the key or cancelling); close cleanly.
    let _ = conn.close(0, b"done").await;
    Ok(())
}

// ---------------------------------------------------------------------------
// Phone side
// ---------------------------------------------------------------------------

/// Back-channel state as seen by the phone.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum LinkState {
    /// No animated frame decoded yet (or a legacy/pasted code that needs no channel).
    #[default]
    Idle,
    /// Connecting to the desktop announced in the frames.
    Connecting,
    /// Connected; the desktop shows live progress.
    Connected,
    /// The desktop could not be reached.
    Unavailable(String),
}

/// Phase of a phone-side invite scan.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum ScanPhase {
    /// Collecting frames.
    #[default]
    Scanning,
    /// Payload verified; compare the SAS and confirm on the desktop.
    AwaitingConfirmation {
        /// Four SAS words computed on the phone.
        words: [String; 4],
    },
    /// The invite is decrypted and ready to join with.
    Ready,
    /// The scan ended without a usable invite.
    Failed(String),
}

/// Snapshot returned after every scan update.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ScanStatus {
    /// Fragments recovered (or Private Base pairing frames received).
    pub recovered: usize,
    /// Total fragments (`0` until the first frame).
    pub total: usize,
    /// Back-channel state.
    pub link: LinkState,
    /// Overall phase.
    pub phase: ScanPhase,
}

/// Event emitted by the phone's back-channel task; feed it to [`InviteScanSession::on_link_event`].
pub enum LinkEvent {
    /// Endpoint bound and connected; carries the phone's own peer id.
    Connected([u8; 32]),
    /// The desktop is already serving another phone.
    Busy,
    /// Connection failed or dropped.
    Failed(String),
    /// The desktop released the invite key.
    Key(Zeroizing<[u8; INVITE_KEY_LEN]>),
    /// The desktop owner rejected the SAS.
    Rejected,
}

impl fmt::Debug for LinkEvent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Connected(_) => f.write_str("Connected"),
            Self::Busy => f.write_str("Busy"),
            Self::Failed(m) => write!(f, "Failed({m})"),
            Self::Key(_) => f.write_str("Key([REDACTED])"),
            Self::Rejected => f.write_str("Rejected"),
        }
    }
}

struct LinkHandle {
    out: mpsc::UnboundedSender<WireMsg>,
    task: JoinHandle<()>,
}

/// Phone-side invite scan: frame collection, back-channel, SAS, and decryption.
///
/// Feed every decoded QR payload to [`Self::submit`] (inside a Tokio runtime) and every
/// [`LinkEvent`] from the receiver returned by [`Self::take_link_events`] to
/// [`Self::on_link_event`]. Once [`ScanStatus::phase`] is [`ScanPhase::Ready`], take the invite
/// with [`Self::take_token`] and pass it to [`crate::ArxiphVault::join_with_invite`].
#[derive(Default)]
pub struct InviteScanSession {
    relay: Option<String>,
    decoder: FountainDecoder,
    pairing: PairingFrameAssembler,
    status: ScanStatus,
    link: Option<LinkHandle>,
    link_events: Option<mpsc::UnboundedReceiver<LinkEvent>>,
    local_peer: Option<[u8; 32]>,
    desktop_peer: Option<[u8; 32]>,
    assembled_sent: bool,
    last_reported: usize,
    token: Option<Zeroizing<String>>,
}

impl fmt::Debug for InviteScanSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InviteScanSession")
            .field("status", &self.status)
            .finish_non_exhaustive()
    }
}

impl Drop for LinkHandle {
    fn drop(&mut self) {
        // Tell the desktop we left, then stop the task (the cancel is best-effort).
        let _ = self.out.send(WireMsg::Cancel);
        let task = &self.task;
        if !task.is_finished() {
            let abort = task.abort_handle();
            match tokio::runtime::Handle::try_current() {
                Ok(rt) => {
                    rt.spawn(async move {
                        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
                        abort.abort();
                    });
                }
                Err(_) => abort.abort(),
            }
        }
    }
}

impl InviteScanSession {
    /// New session; `relay` is the project relay URL, if one is configured.
    #[must_use]
    pub fn new(relay: Option<String>) -> Self {
        Self {
            relay,
            ..Self::default()
        }
    }

    /// Current status.
    #[must_use]
    pub fn status(&self) -> &ScanStatus {
        &self.status
    }

    /// Take the receiver for back-channel events (available after the first animated frame).
    pub fn take_link_events(&mut self) -> Option<mpsc::UnboundedReceiver<LinkEvent>> {
        self.link_events.take()
    }

    /// Take the decrypted invite token once the phase is [`ScanPhase::Ready`].
    pub fn take_token(&mut self) -> Option<Zeroizing<String>> {
        self.token.take()
    }

    /// Feed a camera result whose byte form may be either the decoded payload or the raw QR data
    /// codewords (mode indicators and counts included), as Android ML Kit `getRawBytes()` and
    /// ZXing `getRawBytes()` may return. With an unknown `symbol_version`, each version band's
    /// header layout is tried and the first parse that yields an invite payload wins.
    pub fn submit_camera_bytes(
        &mut self,
        bytes: &[u8],
        symbol_version: Option<u8>,
    ) -> Result<ScanStatus, StoreError> {
        let looks_decoded = arxiph_core::invite_qr::is_invite_frame(bytes)
            || std::str::from_utf8(bytes).is_ok_and(|t| !t.trim().is_empty());
        if symbol_version.is_none() && looks_decoded {
            return self.submit(bytes);
        }
        let versions: &[u8] = match symbol_version {
            Some(v) => &[v][..],
            None => &[5, 20, 30],
        };
        for &v in versions {
            let Ok(decoded) = arxiph_core::invite_qr::decode_qr_data_codewords(bytes, v) else {
                continue;
            };
            if decoded.is_empty()
                || (classify_scanned_payload(&decoded).is_err()
                    && foreign_code_message(&decoded).is_none())
            {
                continue;
            }
            return self.submit(&decoded);
        }
        if symbol_version.is_some() {
            return Err(qr_err(InviteQrError::NotAnInvite));
        }
        // Not a codeword stream: a raw-byte QR of the decoded token (legacy single-QR form).
        self.submit(bytes)
    }

    /// Feed one decoded QR payload (raw bytes as read by the camera, or pasted text).
    ///
    /// Another kind of Arxiph / Private Base code (LAN pairing QR, contact code, approval
    /// request, …) seen before any invite frame ends the scan with a one-line message naming
    /// it; once an invite is being collected, stray codes are ignored like any other.
    pub fn submit(&mut self, payload: &[u8]) -> Result<ScanStatus, StoreError> {
        if matches!(self.status.phase, ScanPhase::Ready | ScanPhase::Failed(_)) {
            return Ok(self.status.clone());
        }
        let classified = match classify_scanned_payload(payload) {
            Ok(classified) => classified,
            Err(e) => {
                if self.status.total == 0
                    && let Some(message) = foreign_code_message(payload)
                {
                    self.status.phase = ScanPhase::Failed(message.to_owned());
                    return Ok(self.status.clone());
                }
                return Err(qr_err(e));
            }
        };
        match classified {
            ScannedInvitePayload::Token(token) => {
                if self.decoder.session_id().is_some() {
                    return Err(err("finish scanning the animated invite first"));
                }
                self.token = Some(token);
                self.status.recovered = 1;
                self.status.total = 1;
                self.status.phase = ScanPhase::Ready;
            }
            ScannedInvitePayload::PairingFrame(frame) => {
                if self.decoder.session_id().is_some() {
                    return Err(err("finish scanning the animated invite first"));
                }
                let (received, total) = self.pairing.add(frame).map_err(qr_err)?;
                self.status.recovered = received;
                self.status.total = total;
                if let Some(token) = self.pairing.complete().map_err(qr_err)? {
                    self.token = Some(token);
                    self.status.phase = ScanPhase::Ready;
                }
            }
            ScannedInvitePayload::AnimatedFrame(frame) => {
                let first = self.decoder.session_id().is_none();
                let progress = match self.decoder.receive(&frame) {
                    Ok(p) => p,
                    Err(InviteQrError::ChecksumMismatch) => {
                        self.status.phase = ScanPhase::Failed(
                            "The scanned invite was corrupted. Scan it again.".into(),
                        );
                        return Ok(self.status.clone());
                    }
                    Err(e) => return Err(qr_err(e)),
                };
                if first {
                    self.spawn_link(&frame.rendezvous, frame.session_id)?;
                }
                self.apply_progress(progress);
            }
        }
        Ok(self.status.clone())
    }

    fn spawn_link(
        &mut self,
        rendezvous: &[u8],
        session_id: [u8; SESSION_ID_LEN],
    ) -> Result<(), StoreError> {
        let addr = decode_rendezvous(rendezvous)?;
        self.desktop_peer = Some(*addr.peer_id.as_bytes());
        let (out_tx, out_rx) = mpsc::unbounded_channel();
        let (ev_tx, ev_rx) = mpsc::unbounded_channel();
        let relay = self.relay.clone();
        let task = tokio::spawn(async move {
            if let Err(e) = run_link(addr, session_id, relay, out_rx, ev_tx.clone()).await {
                let _ = ev_tx.send(LinkEvent::Failed(e.to_string()));
            }
        });
        self.link = Some(LinkHandle { out: out_tx, task });
        self.link_events = Some(ev_rx);
        self.status.link = LinkState::Connecting;
        Ok(())
    }

    fn send(&self, msg: WireMsg) {
        if let Some(link) = &self.link {
            let _ = link.out.send(msg);
        }
    }

    fn apply_progress(&mut self, p: DecodeProgress) {
        self.status.recovered = p.recovered;
        self.status.total = p.total;
        if p.recovered != self.last_reported && self.status.link == LinkState::Connected {
            self.last_reported = p.recovered;
            self.send(WireMsg::Progress {
                recovered: u16::try_from(p.recovered).unwrap_or(u16::MAX),
                total: u16::try_from(p.total).unwrap_or(u16::MAX),
            });
        }
        self.maybe_announce_assembled();
    }

    fn maybe_announce_assembled(&mut self) {
        if self.assembled_sent || self.status.link != LinkState::Connected {
            return;
        }
        let (Some(message), Some(sid), Some(desktop), Some(local)) = (
            self.decoder.message(),
            self.decoder.session_id(),
            self.desktop_peer,
            self.local_peer,
        ) else {
            return;
        };
        let digest = payload_digest(message);
        self.send(WireMsg::Assembled(digest));
        self.assembled_sent = true;
        self.status.phase = ScanPhase::AwaitingConfirmation {
            words: invite_sas_words(&sid, &digest, &desktop, &local),
        };
    }

    /// Apply a back-channel event.
    pub fn on_link_event(&mut self, ev: LinkEvent) -> ScanStatus {
        match ev {
            LinkEvent::Connected(local) => {
                self.local_peer = Some(local);
                self.status.link = LinkState::Connected;
                let p = self.decoder.progress();
                self.last_reported = usize::MAX;
                self.apply_progress(p);
            }
            LinkEvent::Busy => {
                self.status.link =
                    LinkState::Unavailable("Your Mac is already linking another phone.".into());
            }
            LinkEvent::Failed(msg) => {
                if !matches!(self.status.phase, ScanPhase::Ready) {
                    self.status.link = LinkState::Unavailable(msg);
                }
            }
            LinkEvent::Rejected => {
                self.status.phase =
                    ScanPhase::Failed("The words were rejected on your other device.".into());
            }
            LinkEvent::Key(key) => match (self.decoder.message(), self.decoder.session_id()) {
                (Some(message), Some(sid)) if self.assembled_sent => {
                    match open_invite(&key, &sid, message) {
                        Ok(token) => {
                            self.token = Some(token);
                            self.status.phase = ScanPhase::Ready;
                        }
                        Err(e) => self.status.phase = ScanPhase::Failed(e.to_string()),
                    }
                }
                _ => {
                    self.status.phase =
                        ScanPhase::Failed("Received a key before the invite was verified.".into());
                }
            },
        }
        self.status.clone()
    }
}

async fn run_link(
    addr: PeerAddr,
    session_id: [u8; SESSION_ID_LEN],
    relay: Option<String>,
    mut out: mpsc::UnboundedReceiver<WireMsg>,
    events: mpsc::UnboundedSender<LinkEvent>,
) -> Result<(), StoreError> {
    let transport = bind_endpoint(relay.as_deref()).await?;
    let local = *transport.local_peer_id().as_bytes();
    let conn = tokio::time::timeout(std::time::Duration::from_secs(20), transport.connect(&addr))
        .await
        .map_err(|_| {
            err("Can't reach your other device. Put both devices on the same Wi-Fi network.")
        })?
        .map_err(|e| err(format!("Can't reach your other device: {e}")))?;
    let (mut send, recv) = conn
        .open_bi()
        .await
        .map_err(|e| err(format!("invite-scan stream failed: {e}")))?;
    write_msg(&mut send, &WireMsg::Hello(session_id)).await?;
    let mut reader = MsgReader::new(recv);
    match reader.next().await? {
        Some(WireMsg::Accepted) => {
            let _ = events.send(LinkEvent::Connected(local));
        }
        Some(WireMsg::Busy) => {
            let _ = events.send(LinkEvent::Busy);
            return Ok(());
        }
        _ => return Err(err("unexpected reply from your other device")),
    }
    loop {
        tokio::select! {
            msg = out.recv() => match msg {
                Some(m) => {
                    let cancel = m == WireMsg::Cancel;
                    write_msg(&mut send, &m).await?;
                    if cancel {
                        let _ = send.finish().await;
                        break;
                    }
                }
                None => break,
            },
            incoming = reader.next() => match incoming? {
                Some(WireMsg::Key(k)) => {
                    let _ = events.send(LinkEvent::Key(k));
                    let _ = send.finish().await;
                    break;
                }
                Some(WireMsg::Reject) => {
                    let _ = events.send(LinkEvent::Rejected);
                    break;
                }
                None => return Err(err("your other device closed the connection")),
                Some(_) => return Err(err("unexpected message from your other device")),
            },
        }
    }
    let _ = conn.close(0, b"done").await;
    let _ = transport.close().await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn token() -> String {
        URL_SAFE_NO_PAD.encode((0..5_000u32).map(|i| (i % 251) as u8).collect::<Vec<_>>())
    }

    #[test]
    fn envelope_round_trips_and_rejects_wrong_key_or_session() {
        let sid = [3u8; SESSION_ID_LEN];
        let tok = token();
        let (key, msg) = seal_invite(&sid, &tok).unwrap();
        // Raw-byte packing keeps the envelope ~25% smaller than the text token.
        assert!(
            msg.len() < tok.len() * 4 / 5,
            "{} vs {}",
            msg.len(),
            tok.len()
        );
        assert_eq!(open_invite(&key, &sid, &msg).unwrap().as_str(), tok);
        assert!(open_invite(&[0u8; 32], &sid, &msg).is_err());
        assert!(open_invite(&key, &[4u8; SESSION_ID_LEN], &msg).is_err());
        let (k2, m2) = seal_invite(&sid, "not+base64 text with spaces").unwrap();
        assert_eq!(
            open_invite(&k2, &sid, &m2).unwrap().as_str(),
            "not+base64 text with spaces"
        );
    }

    #[test]
    fn sas_binds_every_input() {
        let base = invite_sas_words(&[1; 16], &[2; 32], &[3; 32], &[4; 32]);
        assert_eq!(
            base,
            invite_sas_words(&[1; 16], &[2; 32], &[3; 32], &[4; 32])
        );
        assert_ne!(
            base,
            invite_sas_words(&[1; 16], &[2; 32], &[3; 32], &[5; 32])
        );
        assert_ne!(
            base,
            invite_sas_words(&[1; 16], &[9; 32], &[3; 32], &[4; 32])
        );
        assert!(base.iter().all(|w| !w.is_empty()));
    }

    #[test]
    fn rendezvous_round_trips_and_drops_link_local() {
        let addr = PeerAddr {
            peer_id: PeerId::from_bytes([7; 32]),
            relay_url: Some(RelayUrl("https://relay.example".into())),
            direct_addrs: vec![
                "[fe80::1]:5000".parse().unwrap(),
                "127.0.0.1:5000".parse().unwrap(),
                "192.168.1.20:5000".parse().unwrap(),
                "[2001:db8::2]:5000".parse().unwrap(),
            ],
        };
        let back = decode_rendezvous(&encode_rendezvous(&addr)).unwrap();
        assert_eq!(back.peer_id, addr.peer_id);
        assert_eq!(back.relay_url, addr.relay_url);
        assert_eq!(
            back.direct_addrs,
            vec![
                "192.168.1.20:5000".parse::<SocketAddr>().unwrap(),
                "[2001:db8::2]:5000".parse().unwrap(),
                "127.0.0.1:5000".parse().unwrap(),
            ]
        );
        assert!(decode_rendezvous(&[0u8; 10]).is_err());
    }

    #[test]
    fn other_arxiph_codes_end_the_scan_with_their_name_before_any_frame() {
        let mut session = InviteScanSession::default();
        let status = session
            .submit(b"privatebase-lan-pair://v1/AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA")
            .unwrap();
        assert_eq!(
            status.phase,
            ScanPhase::Failed("This is a Wi-Fi pairing code, not a device invite.".into())
        );
        assert!(session.take_token().is_none());

        // Unrelated codes stay errors the camera path ignores.
        let mut other = InviteScanSession::default();
        assert!(other.submit(b"https://example.com").is_err());
        assert_eq!(other.status().phase, ScanPhase::Scanning);
    }

    #[test]
    fn wire_messages_round_trip() {
        for m in [
            WireMsg::Hello([5; 16]),
            WireMsg::Progress {
                recovered: 12,
                total: 54,
            },
            WireMsg::Assembled([9; 32]),
            WireMsg::Cancel,
            WireMsg::Accepted,
            WireMsg::Busy,
            WireMsg::Key(Zeroizing::new([1; 32])),
            WireMsg::Reject,
        ] {
            let enc = m.encode();
            assert_eq!(WireMsg::decode(&enc[2..]).unwrap(), m);
        }
    }
}
