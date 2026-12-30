// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Fuzz target covering both BasePass wire framing codecs:
//! 1. `basepass-ipc`: 4-byte big-endian length-prefixed JSON wire frames (`parse_length_prefix`,
//!    `decode_payload`, `decode_frame`, and incremental streaming `FrameDecoder`).
//! 2. `basepass-native-host`: 4-byte native-endian WebExtension stdio frames (`read_native_frame`,
//!    `write_native_frame`).
//!
//! Asserts zero panics, strict buffer-cap enforcement on rejection, and deterministic
//! round-trip stability on every accepted frame.

#![no_main]

use std::io::Cursor;

use basepass_ipc::MAX_FRAME_BYTES;
use basepass_ipc::codec::{
    FrameDecoder, LENGTH_PREFIX_BYTES, decode_frame, decode_payload, encode_frame,
    parse_length_prefix,
};
use basepass_native_host::MAX_NATIVE_FRAME_BYTES;
use basepass_native_host::framing::{read_native_frame, write_native_frame};
use libfuzzer_sys::fuzz_target;

/// Upper bound on fuzz inputs (slightly above 1 MiB to hit oversized-frame rejections cleanly).
const MAX_FUZZ_WIRE_BYTES: usize = MAX_FRAME_BYTES + 4096;

/// Small decoder cap exercised alongside the default 1 MiB decoder to hit cap-rejection paths
/// even on tiny fuzz inputs.
const SMALL_DECODER_MAX_FRAME_BYTES: usize = 256;

fuzz_target!(|data: &[u8]| {
    if data.is_empty() || data.len() > MAX_FUZZ_WIRE_BYTES {
        return;
    }

    // 1. Direct length-prefix parsing invariant.
    if data.len() >= LENGTH_PREFIX_BYTES {
        let header = [data[0], data[1], data[2], data[3]];
        if let Ok(len) = parse_length_prefix(header) {
            assert!(len > 0 && len <= MAX_FRAME_BYTES);
        }
    }

    // 2. One-shot JSON payload decode + round-trip stability.
    if let Ok(frame) = decode_payload(data) {
        let encoded = encode_frame(&frame).expect("decoded WireFrame must re-encode");
        let roundtrip = decode_frame(&encoded).expect("re-encoded WireFrame must decode");
        assert_eq!(roundtrip, frame);
    }

    // 3. One-shot framed decode + round-trip stability.
    if let Ok(frame) = decode_frame(data) {
        let encoded = encode_frame(&frame).expect("decoded framed WireFrame must re-encode");
        let roundtrip = decode_frame(&encoded).expect("re-encoded framed WireFrame must decode");
        assert_eq!(roundtrip, frame);
    }

    // 4. Incremental streaming FrameDecoder under arbitrary chunk boundaries (default 1 MiB cap).
    let chunk_step = usize::from(data[0] & 0x3F) + 1;
    let default_cap_limit = LENGTH_PREFIX_BYTES + MAX_FRAME_BYTES * 2;
    let mut decoder = FrameDecoder::new();
    for chunk in data.chunks(chunk_step) {
        if decoder.push(chunk).is_err() {
            assert!(decoder.buffered_len() <= default_cap_limit);
            break;
        }
        assert!(decoder.buffered_len() <= default_cap_limit);
        loop {
            match decoder.try_decode_next() {
                Ok(Some(frame)) => {
                    let encoded = encode_frame(&frame).expect("streamed WireFrame must re-encode");
                    let roundtrip =
                        decode_frame(&encoded).expect("re-encoded streamed WireFrame must decode");
                    assert_eq!(roundtrip, frame);
                }
                Ok(None) => break,
                Err(_) => {
                    assert!(decoder.buffered_len() <= default_cap_limit);
                    break;
                }
            }
        }
    }

    // 5. Incremental streaming FrameDecoder with tight 256-byte cap to stress rejection bounds.
    let small_cap_limit = LENGTH_PREFIX_BYTES + SMALL_DECODER_MAX_FRAME_BYTES * 2;
    let mut small_decoder = FrameDecoder::with_max_frame_bytes(SMALL_DECODER_MAX_FRAME_BYTES);
    for chunk in data.chunks(chunk_step.min(17)) {
        if small_decoder.push(chunk).is_err() {
            assert!(small_decoder.buffered_len() <= small_cap_limit);
            break;
        }
        assert!(small_decoder.buffered_len() <= small_cap_limit);
        while let Ok(Some(_)) = small_decoder.try_decode_next() {}
        assert!(small_decoder.buffered_len() <= small_cap_limit);
    }

    // 6. WebExtension 4-byte native-endian stdio framing (`basepass-native-host`).
    let mut cursor = Cursor::new(data);
    let mut frames_read = 0usize;
    while frames_read < 64 {
        match read_native_frame(&mut cursor) {
            Ok(Some(payload)) => {
                assert!(payload.len() <= MAX_NATIVE_FRAME_BYTES);
                let mut wire = Vec::with_capacity(payload.len() + 4);
                write_native_frame(&mut wire, &payload)
                    .expect("valid native payload must re-encode");
                let mut roundtrip_cursor = Cursor::new(wire);
                let roundtrip = read_native_frame(&mut roundtrip_cursor)
                    .expect("re-encoded native frame must decode");
                assert_eq!(roundtrip, Some(payload));
                frames_read += 1;
            }
            Ok(None) | Err(_) => break,
        }
    }
});
