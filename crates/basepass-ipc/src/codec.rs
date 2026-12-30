// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Sans-I/O 4-byte big-endian length-prefixed JSON framing codec.
//!
//! Works identically on native targets and `wasm32`: no OS I/O, no clock access,
//! and strict enforcement of [`MAX_FRAME_BYTES`] (1 MiB) before allocating payloads.

use serde::{Serialize, de::DeserializeOwned};

use crate::error::IpcError;
use crate::messages::WireFrame;
use crate::{MAX_FRAME_BYTES, PROTOCOL_VERSION};

/// Size in bytes of the big-endian length prefix preceding every wire frame.
pub const LENGTH_PREFIX_BYTES: usize = 4;

/// Encode any JSON-serializable message into a 4-byte big-endian length-prefixed byte vector.
///
/// Rejects payloads that exceed [`MAX_FRAME_BYTES`] (1 MiB).
pub fn encode_json_frame<T: Serialize>(value: &T) -> Result<Vec<u8>, IpcError> {
    let payload = serde_json::to_vec(value)?;
    encode_raw_payload(&payload)
}

/// Encode a [`WireFrame`] into a 4-byte big-endian length-prefixed byte vector after
/// validating its protocol version.
pub fn encode_frame(frame: &WireFrame) -> Result<Vec<u8>, IpcError> {
    if frame.v != PROTOCOL_VERSION {
        return Err(IpcError::UnsupportedVersion(frame.v));
    }
    encode_json_frame(frame)
}

/// Frame an already-serialized JSON byte slice with a 4-byte big-endian length prefix.
pub fn encode_raw_payload(payload: &[u8]) -> Result<Vec<u8>, IpcError> {
    if payload.is_empty() {
        return Err(IpcError::EmptyFrame);
    }
    if payload.len() > MAX_FRAME_BYTES {
        return Err(IpcError::FrameTooLarge {
            actual: payload.len(),
            max: MAX_FRAME_BYTES,
        });
    }
    let len_u32 = u32::try_from(payload.len()).map_err(|_| IpcError::FrameTooLarge {
        actual: payload.len(),
        max: MAX_FRAME_BYTES,
    })?;
    let mut out = Vec::with_capacity(LENGTH_PREFIX_BYTES + payload.len());
    out.extend_from_slice(&len_u32.to_be_bytes());
    out.extend_from_slice(payload);
    Ok(out)
}

/// Parse and validate a 4-byte big-endian length prefix before reading or allocating the body.
pub fn parse_length_prefix(header: [u8; LENGTH_PREFIX_BYTES]) -> Result<usize, IpcError> {
    let len = u32::from_be_bytes(header) as usize;
    if len == 0 {
        return Err(IpcError::EmptyFrame);
    }
    if len > MAX_FRAME_BYTES {
        return Err(IpcError::FrameTooLarge {
            actual: len,
            max: MAX_FRAME_BYTES,
        });
    }
    Ok(len)
}

/// Decode a single [`WireFrame`] from an already-unframed JSON byte slice, validating `"v": 1`.
pub fn decode_payload(payload: &[u8]) -> Result<WireFrame, IpcError> {
    if payload.is_empty() {
        return Err(IpcError::EmptyFrame);
    }
    if payload.len() > MAX_FRAME_BYTES {
        return Err(IpcError::FrameTooLarge {
            actual: payload.len(),
            max: MAX_FRAME_BYTES,
        });
    }
    let frame: WireFrame = serde_json::from_slice(payload)?;
    if frame.v != PROTOCOL_VERSION {
        return Err(IpcError::UnsupportedVersion(frame.v));
    }
    Ok(frame)
}

/// Decode a single complete length-prefixed [`WireFrame`] from `bytes` with no trailing data.
pub fn decode_frame(bytes: &[u8]) -> Result<WireFrame, IpcError> {
    if bytes.len() < LENGTH_PREFIX_BYTES {
        return Err(IpcError::IncompleteFrame {
            expected: LENGTH_PREFIX_BYTES,
            actual: bytes.len(),
        });
    }
    let header: [u8; LENGTH_PREFIX_BYTES] = [bytes[0], bytes[1], bytes[2], bytes[3]];
    let payload_len = parse_length_prefix(header)?;
    let total_len = LENGTH_PREFIX_BYTES + payload_len;
    if bytes.len() < total_len {
        return Err(IpcError::IncompleteFrame {
            expected: total_len,
            actual: bytes.len(),
        });
    }
    if bytes.len() > total_len {
        return Err(IpcError::TrailingBytes(bytes.len() - total_len));
    }
    decode_payload(&bytes[LENGTH_PREFIX_BYTES..total_len])
}

/// Decode an arbitrary JSON payload type from a single complete length-prefixed byte slice.
pub fn decode_json_frame<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, IpcError> {
    if bytes.len() < LENGTH_PREFIX_BYTES {
        return Err(IpcError::IncompleteFrame {
            expected: LENGTH_PREFIX_BYTES,
            actual: bytes.len(),
        });
    }
    let header: [u8; LENGTH_PREFIX_BYTES] = [bytes[0], bytes[1], bytes[2], bytes[3]];
    let payload_len = parse_length_prefix(header)?;
    let total_len = LENGTH_PREFIX_BYTES + payload_len;
    if bytes.len() < total_len {
        return Err(IpcError::IncompleteFrame {
            expected: total_len,
            actual: bytes.len(),
        });
    }
    if bytes.len() > total_len {
        return Err(IpcError::TrailingBytes(bytes.len() - total_len));
    }
    Ok(serde_json::from_slice(
        &bytes[LENGTH_PREFIX_BYTES..total_len],
    )?)
}

/// Incremental sans-I/O stream decoder for 4-byte big-endian length-prefixed [`WireFrame`]s.
///
/// Suitable for arbitrary byte chunk boundaries on native sockets, named pipes, or WASM
/// streams. Enforces a hard upper bound on buffered bytes to prevent memory exhaustion.
#[derive(Debug, Default)]
pub struct FrameDecoder {
    buf: Vec<u8>,
    max_frame_bytes: usize,
}

impl FrameDecoder {
    /// Create a decoder enforcing [`MAX_FRAME_BYTES`] (1 MiB).
    #[must_use]
    pub const fn new() -> Self {
        Self {
            buf: Vec::new(),
            max_frame_bytes: MAX_FRAME_BYTES,
        }
    }

    /// Create a decoder with a custom maximum frame size (clamped to [`MAX_FRAME_BYTES`]).
    #[must_use]
    pub fn with_max_frame_bytes(max_frame_bytes: usize) -> Self {
        let clamped = max_frame_bytes.clamp(1, MAX_FRAME_BYTES);
        Self {
            buf: Vec::new(),
            max_frame_bytes: clamped,
        }
    }

    /// Number of unprocessed bytes currently buffered.
    #[must_use]
    pub fn buffered_len(&self) -> usize {
        self.buf.len()
    }

    /// Clear all buffered bytes.
    pub fn clear(&mut self) {
        self.buf.clear();
    }

    /// Push incoming bytes from a transport stream into the decoder buffer.
    ///
    /// Rejects pushes that would exceed `LENGTH_PREFIX_BYTES + max_frame_bytes * 2`
    /// without draining completed frames.
    pub fn push(&mut self, chunk: &[u8]) -> Result<(), IpcError> {
        let cap_limit = LENGTH_PREFIX_BYTES.saturating_add(self.max_frame_bytes.saturating_mul(2));
        let new_len = self.buf.len().saturating_add(chunk.len());
        if new_len > cap_limit {
            return Err(IpcError::FrameTooLarge {
                actual: new_len,
                max: cap_limit,
            });
        }
        self.buf.extend_from_slice(chunk);
        Ok(())
    }

    /// Attempt to decode the next complete [`WireFrame`] from the buffer.
    ///
    /// Returns `Ok(None)` when more bytes are needed. On a protocol framing error
    /// (zero length, oversized frame, invalid JSON, or wrong protocol version), the
    /// malformed bytes are discarded or the buffer is cleared so callers can close the
    /// connection safely.
    pub fn try_decode_next(&mut self) -> Result<Option<WireFrame>, IpcError> {
        if self.buf.len() < LENGTH_PREFIX_BYTES {
            return Ok(None);
        }
        let header: [u8; LENGTH_PREFIX_BYTES] =
            [self.buf[0], self.buf[1], self.buf[2], self.buf[3]];
        let len = u32::from_be_bytes(header) as usize;
        if len == 0 {
            self.buf.clear();
            return Err(IpcError::EmptyFrame);
        }
        if len > self.max_frame_bytes {
            self.buf.clear();
            return Err(IpcError::FrameTooLarge {
                actual: len,
                max: self.max_frame_bytes,
            });
        }
        let total = LENGTH_PREFIX_BYTES + len;
        if self.buf.len() < total {
            return Ok(None);
        }
        let result = decode_payload(&self.buf[LENGTH_PREFIX_BYTES..total]);
        self.buf.drain(..total);
        result.map(Some)
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;
    use uuid::Uuid;

    use super::*;
    use crate::error::IpcErrorCode;
    use crate::messages::{IpcRequest, IpcResponse, WirePayload};
    use crate::{AEAD_ALG_XCHACHA20_POLY1305_V1, KEM_ALG_XWING_V1};

    #[test]
    fn encode_decode_wire_frame_roundtrip() {
        let frame = WireFrame::new(WirePayload::Encrypted {
            aead_id: AEAD_ALG_XCHACHA20_POLY1305_V1,
            seq: 42,
            ct: vec![1, 2, 3, 4, 5, 6],
        });
        let encoded = encode_frame(&frame).unwrap();
        let len = u32::from_be_bytes([encoded[0], encoded[1], encoded[2], encoded[3]]) as usize;
        assert_eq!(len + 4, encoded.len());

        let decoded = decode_frame(&encoded).unwrap();
        assert_eq!(decoded, frame);
    }

    #[test]
    fn rejects_empty_and_oversized_frames() {
        assert!(matches!(
            parse_length_prefix(0u32.to_be_bytes()),
            Err(IpcError::EmptyFrame)
        ));
        assert!(matches!(
            parse_length_prefix(((MAX_FRAME_BYTES + 1) as u32).to_be_bytes()),
            Err(IpcError::FrameTooLarge { .. })
        ));
        let huge = vec![b'a'; MAX_FRAME_BYTES + 1];
        assert!(matches!(
            encode_raw_payload(&huge),
            Err(IpcError::FrameTooLarge { .. })
        ));
    }

    #[test]
    fn rejects_unsupported_protocol_version() {
        let raw = br#"{"v":2,"op":"error","code":"internal","message":"nope"}"#;
        let framed = encode_raw_payload(raw).unwrap();
        assert!(matches!(
            decode_frame(&framed),
            Err(IpcError::UnsupportedVersion(2))
        ));
    }

    #[test]
    fn rejects_trailing_bytes() {
        let frame = WireFrame::error(IpcErrorCode::NotPaired, "unpaired");
        let mut encoded = encode_frame(&frame).unwrap();
        encoded.push(0x00);
        assert!(matches!(
            decode_frame(&encoded),
            Err(IpcError::TrailingBytes(1))
        ));
    }

    #[test]
    fn request_and_response_use_op_tag() {
        let req_json = serde_json::to_string(&IpcRequest::Ping).unwrap();
        assert_eq!(req_json, r#"{"op":"ping"}"#);

        let resp_json = serde_json::to_string(&IpcResponse::Pong {
            protocol_version: PROTOCOL_VERSION,
        })
        .unwrap();
        assert_eq!(resp_json, r#"{"op":"pong","protocol_version":1}"#);
    }

    #[test]
    fn incremental_decoder_handles_byte_by_byte_and_multiple_frames() {
        let f1 = WireFrame::error(IpcErrorCode::VaultLocked, "locked");
        let f2 = WireFrame::new(WirePayload::PairComplete {
            client_id: Uuid::nil(),
            server_ek_fingerprint: [0xAB; 32],
        });
        let f3 = WireFrame::new(WirePayload::ClientHello {
            alg_id: KEM_ALG_XWING_V1,
            client_id: Uuid::nil(),
            client_nonce: [0x11; 32],
            client_eph_ek: vec![0x22; 64],
            hello_mac: [0x33; 32],
        });

        let mut stream = Vec::new();
        stream.extend_from_slice(&encode_frame(&f1).unwrap());
        stream.extend_from_slice(&encode_frame(&f2).unwrap());
        stream.extend_from_slice(&encode_frame(&f3).unwrap());

        let mut decoder = FrameDecoder::new();
        let mut decoded = Vec::new();
        for b in stream {
            decoder.push(&[b]).unwrap();
            while let Some(frame) = decoder.try_decode_next().unwrap() {
                decoded.push(frame);
            }
        }
        assert_eq!(decoded, vec![f1, f2, f3]);
        assert_eq!(decoder.buffered_len(), 0);
    }

    proptest! {
        #![proptest_config(ProptestConfig {
            failure_persistence: None,
            ..ProptestConfig::default()
        })]

        #[test]
        fn prop_encrypted_frame_roundtrip_arbitrary_chunking(
            seq in any::<u64>(),
            ct in proptest::collection::vec(any::<u8>(), 0..4096),
            chunk_sizes in proptest::collection::vec(1usize..64, 1..64),
        ) {
            let frame = WireFrame::new(WirePayload::Encrypted {
                aead_id: AEAD_ALG_XCHACHA20_POLY1305_V1,
                seq,
                ct,
            });
            let wire = encode_frame(&frame).unwrap();
            let mut decoder = FrameDecoder::new();
            let mut offset = 0usize;
            let mut out = Vec::new();
            let mut ci = 0usize;
            while offset < wire.len() {
                let step = chunk_sizes[ci % chunk_sizes.len()];
                let end = (offset + step).min(wire.len());
                decoder.push(&wire[offset..end]).unwrap();
                while let Some(f) = decoder.try_decode_next().unwrap() {
                    out.push(f);
                }
                offset = end;
                ci += 1;
            }
            prop_assert_eq!(out, vec![frame]);
            prop_assert_eq!(decoder.buffered_len(), 0);
        }

        #[test]
        fn prop_decoder_never_panics_on_arbitrary_bytes(
            garbage in proptest::collection::vec(any::<u8>(), 0..2048),
        ) {
            let _ = decode_frame(&garbage);
            let mut decoder = FrameDecoder::new();
            if decoder.push(&garbage).is_ok() {
                let _ = decoder.try_decode_next();
            }
        }
    }
}
