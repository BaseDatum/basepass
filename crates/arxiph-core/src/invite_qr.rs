// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Animated multi-frame device-invite QR codec and scanned-payload classification.
//!
//! A hybrid post-quantum Private Base device invite (~52 KB of base64url text, ~39 KB raw)
//! cannot fit in one QR symbol (Version 40 / Low ECC holds 2,953 bytes). The desktop therefore
//! shows an endless animated stream of binary QR frames produced by a rateless fountain code
//! (LT-style, the same construction as BC-UR animated QRs):
//!
//! - The stream repeats cycles of `K + K/2` frames. The first `K` positions of each cycle are
//!   *systematic* (fragment `p` verbatim), so a perfect capture finishes after `K` frames.
//! - The remaining `K/2` positions are *repair* frames: the XOR of a pseudo-random fragment
//!   subset (seeded by payload checksum and sequence number) whose size follows BC-UR's `1/d`
//!   distribution. Missed systematic frames are recovered from these without waiting for the
//!   next cycle. Measured with a peeling-decoder simulation for `K = 54` and random start points:
//!   10% frame loss needs 71 reads on average (worst 111) versus 114 (worst 270) for a plain
//!   repeating index sequence; 33% loss needs 120 versus 223.
//!
//! Every frame repeats the full header (version, 16-byte session id, sequence number, fragment
//! count, message length, 8-byte payload checksum) and the desktop's rendezvous endpoint, so the
//! phone can start in the middle of the stream, accept frames in any order, ignore duplicates,
//! open the progress back-channel from the very first frame it decodes, and verify the
//! reassembled payload before using it.
//!
//! [`classify_scanned_payload`] also accepts every older form a desktop or clipboard may produce
//! (plain invite token text, `privatebase-pair://v1/<token>`, Private Base
//! `privatebase-pair://v1/f/<digest>/<part>/<total>/<chunk>` frames, and raw-byte QR payloads of
//! the base64url-decoded token), plus raw ISO/IEC 18004 data codewords from camera APIs that only
//! expose the error-corrected bitstream ([`decode_qr_data_codewords`]).

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fmt;
use std::io::Read as _;

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE, URL_SAFE_NO_PAD};
use zeroize::{Zeroize, Zeroizing};

/// Leading magic bytes of an animated invite frame (`"AX"`).
pub const FRAME_MAGIC: [u8; 2] = *b"AX";
/// Current animated invite frame format version.
pub const FRAME_VERSION: u8 = 1;
/// Length of the per-display random session identifier.
pub const SESSION_ID_LEN: usize = 16;
/// Length of the truncated whole-payload checksum carried in every frame header.
pub const CHECKSUM_LEN: usize = 8;
/// Fixed header length before the variable rendezvous block.
pub const FIXED_HEADER_LEN: usize = 2 + 1 + 1 + SESSION_ID_LEN + 4 + 2 + 4 + CHECKSUM_LEN;
/// Default maximum fragment length. With the 38-byte header and a ~50-byte rendezvous block each
/// frame fits a Version 20 Low-ECC symbol (97×97 modules, 858 bytes): ~54 frames for a real
/// 39 KB post-quantum invite, sparse enough for phone cameras at the drawn size and 10 fps.
pub const DEFAULT_MAX_FRAGMENT_LEN: usize = 720;
/// Upper bound on fragments per message.
pub const MAX_FRAGMENTS: usize = 1024;
/// Upper bound on the reassembled message length.
pub const MAX_MESSAGE_LEN: usize = 1 << 20;

/// Single-frame Private Base pairing URI prefix.
pub const PAIRING_SINGLE_PREFIX: &str = "privatebase-pair://v1/";
/// Multi-frame Private Base pairing URI prefix.
pub const PAIRING_FRAME_PREFIX: &str = "privatebase-pair://v1/f/";
/// BLAKE3 derive-key context Private Base uses for `privatebase-pair://v1/f/` digests.
const PAIRING_FRAME_DIGEST_CONTEXT: &str = "privatebase.v1.qr-pairing-frame-digest";
/// Maximum Private Base pairing frames accepted (mirrors `MAX_QR_FRAMES`).
const PAIRING_MAX_FRAMES: usize = 256;

const CHECKSUM_CONTEXT: &str = "arxiph.v1.invite-qr.payload-checksum";
const FOUNTAIN_CONTEXT: &str = "arxiph.v1.invite-qr.fountain-seed";

/// Errors raised while encoding, parsing, or reassembling invite QR payloads.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum InviteQrError {
    /// The payload is empty.
    #[error("invite payload is empty")]
    Empty,
    /// The message or fragment parameters are out of range.
    #[error("invalid invite QR parameters: {0}")]
    InvalidParameters(&'static str),
    /// The frame is malformed or truncated.
    #[error("malformed invite QR frame: {0}")]
    MalformedFrame(&'static str),
    /// The frame uses an unknown format version.
    #[error("unsupported invite QR frame version {0}")]
    UnsupportedVersion(u8),
    /// A frame belongs to another invite display than the frames collected so far.
    #[error("QR frame belongs to a different invite; restart the scan")]
    SessionMismatch,
    /// The reassembled payload failed its checksum.
    #[error("reassembled invite failed its checksum (corrupted or tampered frame)")]
    ChecksumMismatch,
    /// The scanned code is not an Arxiph or Private Base device invite.
    #[error("this QR code is not an Arxiph device invite")]
    NotAnInvite,
    /// The QR bitstream could not be parsed.
    #[error("unreadable QR data: {0}")]
    Bitstream(&'static str),
}

// ---------------------------------------------------------------------------
// Checksum + deterministic fountain PRNG
// ---------------------------------------------------------------------------

/// Full 32-byte BLAKE3 digest of a reassembled message (bound into the SAS).
#[must_use]
pub fn payload_digest(message: &[u8]) -> [u8; 32] {
    blake3::derive_key(CHECKSUM_CONTEXT, message)
}

/// Truncated payload checksum carried in every frame header.
#[must_use]
pub fn payload_checksum(message: &[u8]) -> [u8; CHECKSUM_LEN] {
    let digest = payload_digest(message);
    let mut out = [0u8; CHECKSUM_LEN];
    out.copy_from_slice(&digest[..CHECKSUM_LEN]);
    out
}

/// Deterministic pseudo-random stream keyed by `(checksum, seq)` (BLAKE3 XOF).
struct SeqRng(blake3::OutputReader);

impl SeqRng {
    fn new(checksum: &[u8; CHECKSUM_LEN], seq: u32) -> Self {
        let mut hasher = blake3::Hasher::new_derive_key(FOUNTAIN_CONTEXT);
        hasher.update(checksum);
        hasher.update(&seq.to_be_bytes());
        Self(hasher.finalize_xof())
    }

    fn next_u64(&mut self) -> u64 {
        let mut buf = [0u8; 8];
        // `OutputReader` is infinite; `read_exact` on it never fails.
        let _ = self.0.read_exact(&mut buf);
        u64::from_be_bytes(buf)
    }

    /// Uniform `f64` in `[0, 1)`.
    fn next_unit(&mut self) -> f64 {
        // 53 random mantissa bits; the cast is exact.
        #[allow(clippy::cast_precision_loss)]
        let v = (self.next_u64() >> 11) as f64;
        v / 9_007_199_254_740_992.0
    }

    /// Uniform integer in `0..bound` (`bound > 0`) without modulo bias worth caring about for
    /// `bound <= MAX_FRAGMENTS`.
    fn below(&mut self, bound: usize) -> usize {
        let b = bound as u64;
        usize::try_from(self.next_u64() % b).unwrap_or(0)
    }
}

/// Fragment indexes combined into frame `seq` (1-based) of a `k`-fragment message.
#[must_use]
pub fn fragment_indexes(seq: u32, k: usize, checksum: &[u8; CHECKSUM_LEN]) -> Vec<usize> {
    if k == 0 {
        return Vec::new();
    }
    let cycle = k + (k / 2).max(1);
    let pos = (seq.max(1) as usize - 1) % cycle;
    if pos < k {
        return vec![pos];
    }
    let mut rng = SeqRng::new(checksum, seq);
    // Degree d in 1..=k with probability proportional to 1/d (BC-UR's choice).
    let harmonic: f64 = (1..=k).map(|d| 1.0 / d as f64).sum();
    let target = rng.next_unit() * harmonic;
    let mut acc = 0.0;
    let mut degree = k;
    for d in 1..=k {
        acc += 1.0 / d as f64;
        if target < acc {
            degree = d;
            break;
        }
    }
    // Partial Fisher–Yates: the first `degree` slots form a uniform random subset.
    let mut pool: Vec<usize> = (0..k).collect();
    for i in 0..degree {
        let j = i + rng.below(k - i);
        pool.swap(i, j);
    }
    let mut chosen = pool[..degree].to_vec();
    chosen.sort_unstable();
    chosen
}

// ---------------------------------------------------------------------------
// Frame format
// ---------------------------------------------------------------------------

/// Parsed animated invite frame.
#[derive(Clone, PartialEq, Eq)]
pub struct InviteFrame {
    /// Random per-display session identifier.
    pub session_id: [u8; SESSION_ID_LEN],
    /// 1-based frame sequence number.
    pub seq: u32,
    /// Number of fragments (`K`) the message is split into.
    pub fragment_count: u16,
    /// Exact reassembled message length.
    pub message_len: u32,
    /// Truncated whole-payload checksum.
    pub checksum: [u8; CHECKSUM_LEN],
    /// Opaque desktop rendezvous endpoint (parsed by the transport layer).
    pub rendezvous: Vec<u8>,
    /// XOR-combined fragment bytes.
    pub data: Vec<u8>,
}

impl fmt::Debug for InviteFrame {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InviteFrame")
            .field("seq", &self.seq)
            .field("fragment_count", &self.fragment_count)
            .field("message_len", &self.message_len)
            .field("data_len", &self.data.len())
            .finish_non_exhaustive()
    }
}

impl InviteFrame {
    /// Fragment length implied by the header.
    #[must_use]
    pub fn fragment_len(&self) -> usize {
        fragment_len_for(self.message_len as usize, usize::from(self.fragment_count))
    }
}

fn fragment_len_for(message_len: usize, k: usize) -> usize {
    if k == 0 { 0 } else { message_len.div_ceil(k) }
}

/// Returns `true` when `bytes` starts with the animated invite frame magic.
#[must_use]
pub fn is_invite_frame(bytes: &[u8]) -> bool {
    bytes.len() >= 3 && bytes[..2] == FRAME_MAGIC
}

/// Parse and validate one animated invite frame.
pub fn parse_frame(bytes: &[u8]) -> Result<InviteFrame, InviteQrError> {
    if !is_invite_frame(bytes) {
        return Err(InviteQrError::MalformedFrame("missing frame magic"));
    }
    if bytes[2] != FRAME_VERSION {
        return Err(InviteQrError::UnsupportedVersion(bytes[2]));
    }
    if bytes.len() < FIXED_HEADER_LEN {
        return Err(InviteQrError::MalformedFrame("truncated header"));
    }
    let rendezvous_len = usize::from(bytes[3]);
    let mut session_id = [0u8; SESSION_ID_LEN];
    session_id.copy_from_slice(&bytes[4..20]);
    let seq = u32::from_be_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
    let fragment_count = u16::from_be_bytes([bytes[24], bytes[25]]);
    let message_len = u32::from_be_bytes([bytes[26], bytes[27], bytes[28], bytes[29]]);
    let mut checksum = [0u8; CHECKSUM_LEN];
    checksum.copy_from_slice(&bytes[30..38]);

    if seq == 0 {
        return Err(InviteQrError::MalformedFrame("sequence number 0"));
    }
    let k = usize::from(fragment_count);
    if k == 0 || k > MAX_FRAGMENTS {
        return Err(InviteQrError::MalformedFrame("fragment count out of range"));
    }
    let msg_len = message_len as usize;
    if msg_len == 0 || msg_len > MAX_MESSAGE_LEN || msg_len < k {
        return Err(InviteQrError::MalformedFrame("message length out of range"));
    }
    let frag_len = fragment_len_for(msg_len, k);
    let body = &bytes[FIXED_HEADER_LEN..];
    if body.len() != rendezvous_len + frag_len {
        return Err(InviteQrError::MalformedFrame(
            "frame length disagrees with header",
        ));
    }
    Ok(InviteFrame {
        session_id,
        seq,
        fragment_count,
        message_len,
        checksum,
        rendezvous: body[..rendezvous_len].to_vec(),
        data: body[rendezvous_len..].to_vec(),
    })
}

// ---------------------------------------------------------------------------
// Encoder
// ---------------------------------------------------------------------------

/// Rateless fountain encoder producing an endless sequence of animated invite frames.
///
/// Holds only the (already encrypted) message; never the invite key.
#[derive(Clone)]
pub struct FountainEncoder {
    session_id: [u8; SESSION_ID_LEN],
    checksum: [u8; CHECKSUM_LEN],
    message_len: u32,
    fragment_len: usize,
    fragments: Vec<Vec<u8>>,
    rendezvous: Vec<u8>,
}

impl fmt::Debug for FountainEncoder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FountainEncoder")
            .field("fragment_count", &self.fragments.len())
            .field("fragment_len", &self.fragment_len)
            .field("message_len", &self.message_len)
            .finish_non_exhaustive()
    }
}

impl FountainEncoder {
    /// Split `message` into `ceil(len / max_fragment_len)` equal fragments (zero-padded).
    pub fn new(
        session_id: [u8; SESSION_ID_LEN],
        message: &[u8],
        max_fragment_len: usize,
        rendezvous: Vec<u8>,
    ) -> Result<Self, InviteQrError> {
        if message.is_empty() {
            return Err(InviteQrError::Empty);
        }
        if message.len() > MAX_MESSAGE_LEN {
            return Err(InviteQrError::InvalidParameters("message too long"));
        }
        if max_fragment_len == 0 {
            return Err(InviteQrError::InvalidParameters(
                "fragment length must be positive",
            ));
        }
        if rendezvous.len() > usize::from(u8::MAX) {
            return Err(InviteQrError::InvalidParameters(
                "rendezvous block too long",
            ));
        }
        let k = message.len().div_ceil(max_fragment_len);
        if k > MAX_FRAGMENTS {
            return Err(InviteQrError::InvalidParameters("too many fragments"));
        }
        let fragment_len = message.len().div_ceil(k);
        let mut fragments = Vec::with_capacity(k);
        for chunk in message.chunks(fragment_len) {
            let mut frag = chunk.to_vec();
            frag.resize(fragment_len, 0);
            fragments.push(frag);
        }
        Ok(Self {
            session_id,
            checksum: payload_checksum(message),
            message_len: u32::try_from(message.len())
                .map_err(|_| InviteQrError::InvalidParameters("message too long"))?,
            fragment_len,
            fragments,
            rendezvous,
        })
    }

    /// Number of systematic fragments (`K`).
    #[must_use]
    pub fn fragment_count(&self) -> usize {
        self.fragments.len()
    }

    /// Per-display session identifier.
    #[must_use]
    pub fn session_id(&self) -> [u8; SESSION_ID_LEN] {
        self.session_id
    }

    /// Truncated payload checksum.
    #[must_use]
    pub fn checksum(&self) -> [u8; CHECKSUM_LEN] {
        self.checksum
    }

    /// Encoded frame for 1-based sequence number `seq`.
    #[must_use]
    pub fn frame(&self, seq: u32) -> Vec<u8> {
        let seq = seq.max(1);
        let k = self.fragments.len();
        let indexes = fragment_indexes(seq, k, &self.checksum);
        let mut data = vec![0u8; self.fragment_len];
        for idx in indexes {
            xor_into(&mut data, &self.fragments[idx]);
        }
        let mut out =
            Vec::with_capacity(FIXED_HEADER_LEN + self.rendezvous.len() + self.fragment_len);
        out.extend_from_slice(&FRAME_MAGIC);
        out.push(FRAME_VERSION);
        out.push(u8::try_from(self.rendezvous.len()).unwrap_or(u8::MAX));
        out.extend_from_slice(&self.session_id);
        out.extend_from_slice(&seq.to_be_bytes());
        out.extend_from_slice(&u16::try_from(k).unwrap_or(u16::MAX).to_be_bytes());
        out.extend_from_slice(&self.message_len.to_be_bytes());
        out.extend_from_slice(&self.checksum);
        out.extend_from_slice(&self.rendezvous);
        out.extend_from_slice(&data);
        out
    }
}

fn xor_into(dst: &mut [u8], src: &[u8]) {
    for (d, s) in dst.iter_mut().zip(src) {
        *d ^= *s;
    }
}

// ---------------------------------------------------------------------------
// Decoder
// ---------------------------------------------------------------------------

/// Progress of an animated invite capture.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct DecodeProgress {
    /// Distinct source fragments recovered so far.
    pub recovered: usize,
    /// Total source fragments (`K`); `0` before the first frame.
    pub total: usize,
    /// Distinct frames accepted (including XOR-mixed ones).
    pub frames_seen: usize,
    /// `true` once every fragment is recovered and the checksum verified.
    pub complete: bool,
}

/// Peeling decoder collecting animated invite frames in any order.
#[derive(Default)]
pub struct FountainDecoder {
    session_id: Option<[u8; SESSION_ID_LEN]>,
    checksum: [u8; CHECKSUM_LEN],
    fragment_count: usize,
    message_len: usize,
    fragment_len: usize,
    rendezvous: Vec<u8>,
    seen: HashSet<u32>,
    simple: BTreeMap<usize, Vec<u8>>,
    mixed: Vec<(BTreeSet<usize>, Vec<u8>)>,
    message: Option<Zeroizing<Vec<u8>>>,
}

impl fmt::Debug for FountainDecoder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FountainDecoder")
            .field("progress", &self.progress())
            .finish_non_exhaustive()
    }
}

impl Drop for FountainDecoder {
    fn drop(&mut self) {
        for frag in self.simple.values_mut() {
            frag.zeroize();
        }
        for (_, frag) in &mut self.mixed {
            frag.zeroize();
        }
    }
}

impl FountainDecoder {
    /// Create an empty decoder.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Current capture progress.
    #[must_use]
    pub fn progress(&self) -> DecodeProgress {
        DecodeProgress {
            recovered: self.simple.len(),
            total: self.fragment_count,
            frames_seen: self.seen.len(),
            complete: self.message.is_some(),
        }
    }

    /// Session id of the invite being captured, once known.
    #[must_use]
    pub fn session_id(&self) -> Option<[u8; SESSION_ID_LEN]> {
        self.session_id
    }

    /// Rendezvous block announced by the frames, once known.
    #[must_use]
    pub fn rendezvous(&self) -> Option<&[u8]> {
        self.session_id.map(|_| self.rendezvous.as_slice())
    }

    /// Reassembled, checksum-verified message (available once complete).
    #[must_use]
    pub fn message(&self) -> Option<&[u8]> {
        self.message.as_ref().map(|m| m.as_slice())
    }

    /// Feed one parsed frame. Duplicates are ignored; frames from another display are refused.
    pub fn receive(&mut self, frame: &InviteFrame) -> Result<DecodeProgress, InviteQrError> {
        match self.session_id {
            None => {
                let k = usize::from(frame.fragment_count);
                self.session_id = Some(frame.session_id);
                self.checksum = frame.checksum;
                self.fragment_count = k;
                self.message_len = frame.message_len as usize;
                self.fragment_len = frame.fragment_len();
                self.rendezvous = frame.rendezvous.clone();
            }
            Some(sid) => {
                if sid != frame.session_id
                    || self.checksum != frame.checksum
                    || self.fragment_count != usize::from(frame.fragment_count)
                    || self.message_len != frame.message_len as usize
                {
                    return Err(InviteQrError::SessionMismatch);
                }
            }
        }
        if self.message.is_some() || self.seen.contains(&frame.seq) {
            return Ok(self.progress());
        }
        if frame.data.len() != self.fragment_len {
            return Err(InviteQrError::MalformedFrame("fragment length mismatch"));
        }
        let max_seen = self.fragment_count.saturating_mul(8);
        if self.seen.len() >= max_seen {
            return Err(InviteQrError::InvalidParameters(
                "too many distinct fountain frames received",
            ));
        }
        self.seen.insert(frame.seq);
        let indexes: BTreeSet<usize> =
            fragment_indexes(frame.seq, self.fragment_count, &self.checksum)
                .into_iter()
                .collect();
        self.absorb(indexes, frame.data.clone());
        if self.simple.len() == self.fragment_count {
            self.finish()?;
        }
        Ok(self.progress())
    }

    fn absorb(&mut self, indexes: BTreeSet<usize>, data: Vec<u8>) {
        let max_mixed = self.fragment_count.saturating_mul(2);
        let mut queue = vec![(indexes, data)];
        while let Some((mut idx, mut data)) = queue.pop() {
            // Reduce by every fragment already known.
            let known: Vec<usize> = idx
                .iter()
                .copied()
                .filter(|i| self.simple.contains_key(i))
                .collect();
            for i in known {
                if let Some(frag) = self.simple.get(&i) {
                    xor_into(&mut data, frag);
                }
                idx.remove(&i);
            }
            match idx.len() {
                0 => {
                    data.zeroize();
                }
                1 => {
                    let Some(&single) = idx.iter().next() else {
                        data.zeroize();
                        continue;
                    };
                    self.simple.insert(single, data);
                    // Peel every mixed part containing the newly recovered fragment.
                    let mut i = 0;
                    while i < self.mixed.len() {
                        if self.mixed[i].0.contains(&single) {
                            let (set, part) = self.mixed.swap_remove(i);
                            queue.push((set, part));
                        } else {
                            i += 1;
                        }
                    }
                }
                _ => {
                    if self.mixed.len() < max_mixed && !self.mixed.iter().any(|(s, _)| *s == idx) {
                        self.mixed.push((idx, data));
                    } else {
                        data.zeroize();
                    }
                }
            }
        }
    }

    fn finish(&mut self) -> Result<(), InviteQrError> {
        let mut message =
            Zeroizing::new(Vec::with_capacity(self.fragment_len * self.fragment_count));
        for i in 0..self.fragment_count {
            match self.simple.get(&i) {
                Some(frag) => message.extend_from_slice(frag),
                None => return Ok(()),
            }
        }
        message.truncate(self.message_len);
        if payload_checksum(&message) != self.checksum {
            // Drop everything so a corrupted capture cannot be mistaken for success.
            for frag in self.simple.values_mut() {
                frag.zeroize();
            }
            for (_, frag) in &mut self.mixed {
                frag.zeroize();
            }
            self.simple.clear();
            self.mixed.clear();
            self.seen.clear();
            return Err(InviteQrError::ChecksumMismatch);
        }
        self.message = Some(message);
        for (_, frag) in &mut self.mixed {
            frag.zeroize();
        }
        self.mixed.clear();
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Legacy Private Base pairing frames
// ---------------------------------------------------------------------------

/// One `privatebase-pair://v1/f/<digest>/<part>/<total>/<chunk>` frame.
#[derive(Clone, PartialEq, Eq)]
pub struct PairingFrame {
    /// 16-hex-char BLAKE3 framing digest.
    pub digest_hex: String,
    /// 1-based part index.
    pub part: usize,
    /// Total parts.
    pub total: usize,
    /// Token chunk.
    pub chunk: String,
}

impl fmt::Debug for PairingFrame {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PairingFrame")
            .field("part", &self.part)
            .field("total", &self.total)
            .finish_non_exhaustive()
    }
}

fn parse_pairing_frame(text: &str) -> Result<PairingFrame, InviteQrError> {
    let rest = text
        .strip_prefix(PAIRING_FRAME_PREFIX)
        .ok_or(InviteQrError::NotAnInvite)?;
    let mut seg = rest.splitn(4, '/');
    let digest = seg.next().unwrap_or_default();
    let part = seg.next().and_then(|s| s.parse::<usize>().ok());
    let total = seg.next().and_then(|s| s.parse::<usize>().ok());
    let chunk = seg.next().unwrap_or_default();
    let (Some(part), Some(total)) = (part, total) else {
        return Err(InviteQrError::MalformedFrame("pairing frame index"));
    };
    if digest.len() != 16 || !digest.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(InviteQrError::MalformedFrame("pairing frame digest"));
    }
    if total == 0 || total > PAIRING_MAX_FRAMES || part == 0 || part > total || chunk.is_empty() {
        return Err(InviteQrError::MalformedFrame("pairing frame range"));
    }
    Ok(PairingFrame {
        digest_hex: digest.to_ascii_lowercase(),
        part,
        total,
        chunk: chunk.to_owned(),
    })
}

/// Collector for Private Base `privatebase-pair://v1/f/` frames (any order, duplicates ignored).
#[derive(Default)]
pub struct PairingFrameAssembler {
    digest_hex: Option<String>,
    total: usize,
    parts: BTreeMap<usize, String>,
}

impl fmt::Debug for PairingFrameAssembler {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PairingFrameAssembler")
            .field("received", &self.parts.len())
            .field("total", &self.total)
            .finish()
    }
}

impl Drop for PairingFrameAssembler {
    fn drop(&mut self) {
        for p in self.parts.values_mut() {
            p.zeroize();
        }
    }
}

impl PairingFrameAssembler {
    /// Feed a frame; returns `(received, total)`.
    pub fn add(&mut self, frame: PairingFrame) -> Result<(usize, usize), InviteQrError> {
        match &self.digest_hex {
            None => {
                self.digest_hex = Some(frame.digest_hex.clone());
                self.total = frame.total;
            }
            Some(d) if *d != frame.digest_hex || self.total != frame.total => {
                return Err(InviteQrError::SessionMismatch);
            }
            Some(_) => {}
        }
        self.parts.entry(frame.part).or_insert(frame.chunk);
        Ok((self.parts.len(), self.total))
    }

    /// Reassemble and verify the Private Base framing digest once complete.
    pub fn complete(&self) -> Result<Option<Zeroizing<String>>, InviteQrError> {
        if self.total == 0 || self.parts.len() != self.total {
            return Ok(None);
        }
        let mut token = Zeroizing::new(String::new());
        for i in 1..=self.total {
            let Some(chunk) = self.parts.get(&i) else {
                return Ok(None);
            };
            token.push_str(chunk);
        }
        let digest = blake3::derive_key(PAIRING_FRAME_DIGEST_CONTEXT, token.as_bytes());
        let hex: String = digest[..8].iter().map(|b| format!("{b:02x}")).collect();
        if Some(hex) != self.digest_hex {
            return Err(InviteQrError::ChecksumMismatch);
        }
        Ok(Some(token))
    }
}

// ---------------------------------------------------------------------------
// Scanned payload classification
// ---------------------------------------------------------------------------

/// What a single scanned QR code (or pasted text) contains.
pub enum ScannedInvitePayload {
    /// One frame of the animated Arxiph invite stream.
    AnimatedFrame(InviteFrame),
    /// One Private Base `privatebase-pair://v1/f/` frame.
    PairingFrame(PairingFrame),
    /// A complete invite token (plain text, `privatebase-pair://v1/<token>`, or raw bytes).
    Token(Zeroizing<String>),
}

impl fmt::Debug for ScannedInvitePayload {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::AnimatedFrame(fr) => f.debug_tuple("AnimatedFrame").field(fr).finish(),
            Self::PairingFrame(fr) => f.debug_tuple("PairingFrame").field(fr).finish(),
            Self::Token(_) => f.write_str("Token([REDACTED])"),
        }
    }
}

fn is_token_alphabet(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'+' | b'/' | b'='))
}

/// Minimum length of a plausible Private Base enrolment invite token.
const MIN_TOKEN_LEN: usize = 64;

/// Classify a scanned QR payload or pasted text into an invite form.
///
/// Accepts every form the desktop has ever encoded: animated binary frames, Private Base
/// pairing frames and single URIs, plain base64/base64url tokens, and raw-byte QR payloads of
/// the decoded token. Whitespace and line breaks inside pasted text are ignored.
pub fn classify_scanned_payload(bytes: &[u8]) -> Result<ScannedInvitePayload, InviteQrError> {
    if bytes.is_empty() {
        return Err(InviteQrError::Empty);
    }
    if is_invite_frame(bytes) {
        return parse_frame(bytes).map(ScannedInvitePayload::AnimatedFrame);
    }
    if let Ok(text) = std::str::from_utf8(bytes) {
        let compact: Zeroizing<String> =
            Zeroizing::new(text.chars().filter(|c| !c.is_whitespace()).collect());
        if compact.is_empty() {
            return Err(InviteQrError::Empty);
        }
        if compact.starts_with(PAIRING_FRAME_PREFIX) {
            return parse_pairing_frame(&compact).map(ScannedInvitePayload::PairingFrame);
        }
        if let Some(tok) = compact.strip_prefix(PAIRING_SINGLE_PREFIX) {
            return if is_token_alphabet(tok) {
                Ok(ScannedInvitePayload::Token(Zeroizing::new(tok.to_owned())))
            } else {
                Err(InviteQrError::NotAnInvite)
            };
        }
        if is_token_alphabet(&compact) {
            if compact.len() < MIN_TOKEN_LEN {
                return Err(InviteQrError::NotAnInvite);
            }
            let decodes = [&URL_SAFE_NO_PAD, &URL_SAFE, &STANDARD]
                .iter()
                .any(|engine| {
                    if let Ok(mut decoded) = engine.decode(compact.as_bytes()) {
                        decoded.zeroize();
                        true
                    } else {
                        false
                    }
                });
            return if decodes {
                Ok(ScannedInvitePayload::Token(compact))
            } else {
                Err(InviteQrError::NotAnInvite)
            };
        }
        if compact.contains("://") {
            // URLs (including link.arxiph.com short links, which this desktop build never
            // issues for device invites) and other schemes are not invites.
            return Err(InviteQrError::NotAnInvite);
        }
    }
    // Raw-byte QR: the base64url-decoded invite token.
    if bytes.len() < MIN_TOKEN_LEN {
        return Err(InviteQrError::NotAnInvite);
    }
    Ok(ScannedInvitePayload::Token(Zeroizing::new(
        URL_SAFE_NO_PAD.encode(bytes),
    )))
}

/// One plain sentence naming a non-invite Arxiph / Private Base code a device-invite scanner
/// was pointed at (a LAN pairing QR, contact code, approval request, Recovery Kit, TOTP setup),
/// or `None` for anything else (random or unrelated codes stay silently ignored by the camera).
#[must_use]
pub fn foreign_code_message(bytes: &[u8]) -> Option<&'static str> {
    const KINDS: &[(&str, &str)] = &[
        (
            crate::contact_qr::LAN_PAIR_PREFIX,
            "This is a Wi-Fi pairing code, not a device invite.",
        ),
        (
            crate::contact_qr::VERIFY_QR_PREFIX,
            "This is a contact security code, not a device invite.",
        ),
        (
            crate::handles::CONTACT_LINK_HTTPS_PREFIX,
            "This is a contact link, not a device invite.",
        ),
        (
            crate::handles::CONTACT_LINK_APP_URI_PREFIX,
            "This is a contact link, not a device invite.",
        ),
        (
            "privatebase-recover://",
            "This is a device approval code, not a device invite.",
        ),
        (
            "privatebase-kit:",
            "This is a Recovery Kit code, not a device invite.",
        ),
        (
            "otpauth://",
            "This is a two-factor (TOTP) setup code, not a device invite.",
        ),
    ];
    let text = std::str::from_utf8(bytes).ok()?.trim_start();
    KINDS.iter().find_map(|(prefix, message)| {
        text.get(..prefix.len())
            .is_some_and(|head| head.eq_ignore_ascii_case(prefix))
            .then_some(*message)
    })
}

// ---------------------------------------------------------------------------
// ISO/IEC 18004 data-codeword bitstream parsing
// ---------------------------------------------------------------------------

struct BitReader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl BitReader<'_> {
    fn remaining(&self) -> usize {
        self.data.len() * 8 - self.pos
    }

    fn read(&mut self, n: usize) -> Result<u32, InviteQrError> {
        if n > 32 || n > self.remaining() {
            return Err(InviteQrError::Bitstream("unexpected end of data"));
        }
        let mut v = 0u32;
        for _ in 0..n {
            let byte = self.data[self.pos / 8];
            let bit = (byte >> (7 - (self.pos % 8))) & 1;
            v = (v << 1) | u32::from(bit);
            self.pos += 1;
        }
        Ok(v)
    }
}

fn count_bits(mode: u32, version: u8) -> Result<usize, InviteQrError> {
    let band = match version {
        1..=9 => 0,
        10..=26 => 1,
        27..=40 => 2,
        _ => return Err(InviteQrError::Bitstream("invalid symbol version")),
    };
    Ok(match mode {
        0b0001 => [10, 12, 14][band],
        0b0010 => [9, 11, 13][band],
        0b0100 => [8, 16, 16][band],
        0b1000 => [8, 10, 12][band],
        _ => return Err(InviteQrError::Bitstream("unsupported segment mode")),
    })
}

const ALNUM: &[u8; 45] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ $%*+-./:";

/// Decode the payload bytes of a QR symbol from its error-corrected data codewords
/// (`CIQRCodeDescriptor.errorCorrectedPayload` on Apple platforms).
///
/// Supports numeric, alphanumeric, byte, and ECI segments (the modes any encoder uses for invite
/// payloads); stops at the terminator or when fewer than four bits remain.
pub fn decode_qr_data_codewords(codewords: &[u8], version: u8) -> Result<Vec<u8>, InviteQrError> {
    let mut r = BitReader {
        data: codewords,
        pos: 0,
    };
    let mut out = Vec::new();
    while r.remaining() >= 4 {
        let mode = r.read(4)?;
        match mode {
            0b0000 => break,
            0b0111 => {
                // ECI designator: 1, 2, or 3 bytes; payload bytes are passed through verbatim.
                let first = r.read(8)?;
                if first & 0x80 != 0 {
                    let extra = if first & 0x40 == 0 { 8 } else { 16 };
                    let _ = r.read(extra)?;
                }
            }
            0b0100 => {
                let n = r.read(count_bits(mode, version)?)? as usize;
                for _ in 0..n {
                    out.push(u8::try_from(r.read(8)?).unwrap_or(0));
                }
            }
            0b0010 => {
                let mut n = r.read(count_bits(mode, version)?)? as usize;
                while n >= 2 {
                    let v = r.read(11)? as usize;
                    let (a, b) = (v / 45, v % 45);
                    if a >= 45 {
                        return Err(InviteQrError::Bitstream("alphanumeric value out of range"));
                    }
                    out.push(ALNUM[a]);
                    out.push(ALNUM[b]);
                    n -= 2;
                }
                if n == 1 {
                    let v = r.read(6)? as usize;
                    out.push(
                        *ALNUM
                            .get(v)
                            .ok_or(InviteQrError::Bitstream("alphanumeric value"))?,
                    );
                }
            }
            0b0001 => {
                let mut n = r.read(count_bits(mode, version)?)? as usize;
                while n > 0 {
                    let (bits, digits) = match n {
                        1 => (4, 1),
                        2 => (7, 2),
                        _ => (10, 3),
                    };
                    let v = r.read(bits)?;
                    let s = format!("{v:0digits$}");
                    out.extend_from_slice(s.as_bytes());
                    n -= digits;
                }
            }
            _ => return Err(InviteQrError::Bitstream("unsupported segment mode")),
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn message(len: usize) -> Vec<u8> {
        (0..len).map(|i| (i * 31 % 251) as u8).collect()
    }

    fn encoder(len: usize, frag: usize) -> FountainEncoder {
        FountainEncoder::new([7u8; SESSION_ID_LEN], &message(len), frag, b"rv".to_vec())
            .expect("encoder")
    }

    fn feed(dec: &mut FountainDecoder, enc: &FountainEncoder, seqs: impl IntoIterator<Item = u32>) {
        for seq in seqs {
            let frame = parse_frame(&enc.frame(seq)).expect("parse");
            let _ = dec.receive(&frame).expect("receive");
            if dec.progress().complete {
                return;
            }
        }
    }

    #[test]
    fn perfect_systematic_capture_completes_after_k_frames() {
        let enc = encoder(38_842, DEFAULT_MAX_FRAGMENT_LEN);
        let k = enc.fragment_count();
        assert_eq!(k, 54);
        let mut dec = FountainDecoder::new();
        feed(&mut dec, &enc, 1..=u32::try_from(k).unwrap());
        assert!(dec.progress().complete);
        assert_eq!(dec.message().unwrap(), message(38_842).as_slice());
        assert_eq!(dec.rendezvous().unwrap(), b"rv");
    }

    #[test]
    fn dropped_shuffled_and_duplicated_frames_still_decode() {
        let enc = encoder(38_842, DEFAULT_MAX_FRAGMENT_LEN);
        let k = enc.fragment_count() as u32;
        let cycle = k + k / 2;
        // Lose every third systematic frame, read the rest backwards with duplicates, then keep
        // reading the live stream from where the desktop is now.
        let mut order: Vec<u32> = (1..=k).filter(|s| s % 3 != 0).rev().collect();
        order.extend([5, 5, 7, 1, 1]);
        order.extend(k + 1..k + 3 * cycle);
        let mut dec = FountainDecoder::new();
        feed(&mut dec, &enc, order.iter().copied());
        let p = dec.progress();
        assert!(
            p.complete,
            "fountain decode must recover dropped frames: {p:?}"
        );
        assert_eq!(dec.message().unwrap(), message(38_842).as_slice());
        // Recovered within the first repair block + next cycle, not after waiting for a third.
        assert!(p.frames_seen < 2 * cycle as usize, "{p:?}");
    }

    #[test]
    fn shuffled_window_with_random_loss_decodes() {
        let enc = encoder(38_842, DEFAULT_MAX_FRAGMENT_LEN);
        let k = enc.fragment_count() as u32;
        let mut window: Vec<u32> = (40..40 + 3 * (k + k / 2)).collect();
        window.sort_by_key(|s| s.wrapping_mul(2_654_435_761) % 1_009);
        let kept = window
            .into_iter()
            .filter(|s| s.wrapping_mul(40_503) % 10 >= 3);
        let mut dec = FountainDecoder::new();
        feed(&mut dec, &enc, kept);
        assert!(dec.progress().complete, "{:?}", dec.progress());
        assert_eq!(dec.message().unwrap(), message(38_842).as_slice());
    }

    #[test]
    fn late_start_with_heavy_loss_decodes_within_two_cycles() {
        let enc = encoder(38_842, DEFAULT_MAX_FRAGMENT_LEN);
        let k = enc.fragment_count() as u32;
        let cycle = k + k / 2;
        // The phone opens its camera 7.3 cycles into the stream and loses every other frame.
        let start = 7 * cycle + 23;
        let mut dec = FountainDecoder::new();
        feed(&mut dec, &enc, (start..start + 4 * cycle).step_by(2));
        let p = dec.progress();
        assert!(p.complete, "{p:?}");
        assert_eq!(dec.message().unwrap(), message(38_842).as_slice());
    }

    #[test]
    fn repair_frames_recover_a_fragment_missed_in_every_cycle() {
        let enc = encoder(38_842, DEFAULT_MAX_FRAGMENT_LEN);
        let k = enc.fragment_count() as u32;
        let cycle = k + k / 2;
        // Fragment 10 is never seen directly (e.g. a reflection always hits it); only the
        // repair frames can supply it.
        let seqs = (1..6 * cycle).filter(|s| (s - 1) % cycle != 10);
        let mut dec = FountainDecoder::new();
        feed(&mut dec, &enc, seqs);
        assert!(dec.progress().complete, "{:?}", dec.progress());
    }

    #[test]
    fn duplicates_do_not_advance_progress() {
        let enc = encoder(2_000, 500);
        let mut dec = FountainDecoder::new();
        let f = parse_frame(&enc.frame(2)).unwrap();
        assert_eq!(dec.receive(&f).unwrap().recovered, 1);
        assert_eq!(dec.receive(&f).unwrap().recovered, 1);
        assert_eq!(dec.receive(&f).unwrap().frames_seen, 1);
    }

    #[test]
    fn frames_from_another_display_are_refused() {
        let a = encoder(2_000, 500);
        let b =
            FountainEncoder::new([9u8; SESSION_ID_LEN], &message(2_000), 500, Vec::new()).unwrap();
        let mut dec = FountainDecoder::new();
        dec.receive(&parse_frame(&a.frame(1)).unwrap()).unwrap();
        assert_eq!(
            dec.receive(&parse_frame(&b.frame(2)).unwrap()),
            Err(InviteQrError::SessionMismatch)
        );
    }

    #[test]
    fn corrupted_fragment_fails_checksum() {
        let enc = encoder(2_000, 500);
        let mut dec = FountainDecoder::new();
        for seq in 1..=4u32 {
            let mut f = parse_frame(&enc.frame(seq)).unwrap();
            if seq == 3 {
                f.data[10] ^= 0x01;
            }
            let res = dec.receive(&f);
            if seq == 4 {
                assert_eq!(res, Err(InviteQrError::ChecksumMismatch));
            }
        }
        assert!(!dec.progress().complete);
    }

    #[test]
    fn truncated_or_inconsistent_frames_are_rejected() {
        let enc = encoder(2_000, 500);
        let mut bytes = enc.frame(1);
        bytes.pop();
        assert!(matches!(
            parse_frame(&bytes),
            Err(InviteQrError::MalformedFrame(_))
        ));
        let mut v2 = enc.frame(1);
        v2[2] = 2;
        assert_eq!(parse_frame(&v2), Err(InviteQrError::UnsupportedVersion(2)));
    }

    #[test]
    fn fountain_decoder_caps_mixed_and_seen_growth() {
        let enc = encoder(6_000, 500);
        let k = enc.fragment_count();
        assert_eq!(k, 12);
        let cycle = (k + k / 2) as u32;
        let mut dec = FountainDecoder::new();

        // Feed only repair frames that never cover fragment 0, so peeling can never complete;
        // `mixed` must stay bounded at `<= 2 * k` and `seen` must fail closed at `8 * k`.
        let mut rejected = false;
        for cycle_idx in 0..400u32 {
            for offset in (k as u32 + 1)..=cycle {
                let seq = cycle_idx * cycle + offset;
                let frame = parse_frame(&enc.frame(seq)).expect("parse repair frame");
                if fragment_indexes(seq, k, &frame.checksum).contains(&0) {
                    continue;
                }
                match dec.receive(&frame) {
                    Ok(_) => {
                        assert!(
                            dec.mixed.len() <= 2 * k,
                            "mixed length {} exceeded 2*k ({})",
                            dec.mixed.len(),
                            2 * k
                        );
                        assert!(dec.seen.len() <= 8 * k);
                    }
                    Err(InviteQrError::InvalidParameters(_)) => {
                        assert_eq!(dec.seen.len(), 8 * k);
                        rejected = true;
                        break;
                    }
                    Err(other) => panic!("unexpected error: {other:?}"),
                }
            }
            if rejected {
                break;
            }
        }
        assert!(
            rejected,
            "FountainDecoder must fail closed once seen reaches 8 * k"
        );
    }

    fn sample_token() -> String {
        URL_SAFE_NO_PAD.encode(message(900))
    }

    #[test]
    fn classifies_plain_token_and_pairing_single_uri() {
        let tok = sample_token();
        for input in [
            tok.clone(),
            format!("  {tok}\n"),
            format!("{PAIRING_SINGLE_PREFIX}{tok}"),
            // Pasted with soft line breaks.
            format!("{}\n{}", &tok[..40], &tok[40..]),
        ] {
            match classify_scanned_payload(input.as_bytes()).unwrap() {
                ScannedInvitePayload::Token(t) => assert_eq!(t.as_str(), tok),
                other => panic!("unexpected {other:?}"),
            }
        }
    }

    #[test]
    fn classifies_raw_byte_qr_as_decoded_token() {
        let raw = message(900);
        match classify_scanned_payload(&raw).unwrap() {
            ScannedInvitePayload::Token(t) => assert_eq!(t.as_str(), sample_token()),
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn classifies_animated_frames() {
        let enc = encoder(2_000, 500);
        assert!(matches!(
            classify_scanned_payload(&enc.frame(3)).unwrap(),
            ScannedInvitePayload::AnimatedFrame(f) if f.seq == 3
        ));
    }

    #[test]
    fn names_other_arxiph_codes_but_not_invites_or_random_text() {
        assert_eq!(
            foreign_code_message(b"privatebase-lan-pair://v1/AQIDBAUGBwgJ"),
            Some("This is a Wi-Fi pairing code, not a device invite.")
        );
        assert!(
            foreign_code_message(b"  OTPAUTH://totp/x?secret=ABC")
                .is_some_and(|m| m.contains("two-factor"))
        );
        assert!(
            foreign_code_message(b"privatebase-recover://v1/AAEC")
                .is_some_and(|m| m.contains("approval"))
        );
        for other in [
            format!("{PAIRING_SINGLE_PREFIX}{}", sample_token()),
            sample_token(),
            "https://example.com".to_owned(),
            "hello".to_owned(),
        ] {
            assert_eq!(foreign_code_message(other.as_bytes()), None, "{other}");
        }
        assert_eq!(foreign_code_message(&[0xff, 0xfe, 0x00]), None);
    }

    #[test]
    fn rejects_non_invite_codes() {
        for input in [
            "https://link.arxiph.com/s/abc#k=1",
            "otpauth://totp/x?secret=ABC",
            "WIFI:S:home;P:pw;;",
            "hello",
        ] {
            assert!(
                matches!(
                    classify_scanned_payload(input.as_bytes()),
                    Err(InviteQrError::NotAnInvite)
                ),
                "{input}"
            );
        }
        assert_eq!(
            classify_scanned_payload(b"").unwrap_err(),
            InviteQrError::Empty
        );
    }

    fn pairing_frames(token: &str, chunk: usize) -> Vec<String> {
        let digest = blake3::derive_key(PAIRING_FRAME_DIGEST_CONTEXT, token.as_bytes());
        let hex: String = digest[..8].iter().map(|b| format!("{b:02x}")).collect();
        let parts: Vec<&[u8]> = token.as_bytes().chunks(chunk).collect();
        parts
            .iter()
            .enumerate()
            .map(|(i, c)| {
                format!(
                    "{PAIRING_FRAME_PREFIX}{hex}/{}/{}/{}",
                    i + 1,
                    parts.len(),
                    std::str::from_utf8(c).unwrap()
                )
            })
            .collect()
    }

    #[test]
    fn reassembles_private_base_pairing_frames_in_any_order() {
        let tok = sample_token();
        let frames = pairing_frames(&tok, 200);
        let mut asm = PairingFrameAssembler::default();
        for f in frames.iter().rev().chain(frames.iter().take(2)) {
            let ScannedInvitePayload::PairingFrame(pf) =
                classify_scanned_payload(f.as_bytes()).unwrap()
            else {
                panic!("expected pairing frame");
            };
            asm.add(pf).unwrap();
        }
        assert_eq!(asm.complete().unwrap().unwrap().as_str(), tok);
    }

    #[test]
    fn tampered_pairing_frame_fails_digest() {
        let tok = sample_token();
        let mut frames = pairing_frames(&tok, 200);
        let last = frames[1].pop().unwrap();
        frames[1].push(if last == 'A' { 'B' } else { 'A' });
        let mut asm = PairingFrameAssembler::default();
        for f in &frames {
            if let Ok(ScannedInvitePayload::PairingFrame(pf)) =
                classify_scanned_payload(f.as_bytes())
            {
                asm.add(pf).unwrap();
            }
        }
        assert_eq!(asm.complete(), Err(InviteQrError::ChecksumMismatch));
    }

    struct BitWriter {
        out: Vec<u8>,
        nbits: usize,
    }

    impl BitWriter {
        fn put(&mut self, v: u32, n: usize) {
            for i in (0..n).rev() {
                if self.nbits % 8 == 0 {
                    self.out.push(0);
                }
                let bit = ((v >> i) & 1) as u8;
                let last = self.out.len() - 1;
                self.out[last] |= bit << (7 - (self.nbits % 8));
                self.nbits += 1;
            }
        }
    }

    #[test]
    fn decodes_byte_mode_codewords_with_padding_for_each_version_band() {
        let payload = message(300);
        for (version, cc) in [(9u8, 8usize), (20, 16), (40, 16)] {
            let data: &[u8] = if version == 9 {
                &payload[..200]
            } else {
                &payload
            };
            let mut w = BitWriter {
                out: Vec::new(),
                nbits: 0,
            };
            w.put(0b0100, 4);
            w.put(data.len() as u32, cc);
            for b in data {
                w.put(u32::from(*b), 8);
            }
            w.put(0, 4);
            w.out.extend([0xEC, 0x11, 0xEC]);
            assert_eq!(decode_qr_data_codewords(&w.out, version).unwrap(), data);
        }
    }

    #[test]
    fn decodes_mixed_eci_alnum_numeric_segments() {
        let mut w = BitWriter {
            out: Vec::new(),
            nbits: 0,
        };
        w.put(0b0111, 4);
        w.put(26, 8); // ECI 26 = UTF-8
        w.put(0b0010, 4);
        w.put(3, 9);
        w.put(10 * 45 + 11, 11); // "AB"
        w.put(12, 6); // "C"
        w.put(0b0001, 4);
        w.put(5, 10);
        w.put(123, 10);
        w.put(45, 7);
        w.put(0, 4);
        assert_eq!(decode_qr_data_codewords(&w.out, 1).unwrap(), b"ABC12345");
    }
}
