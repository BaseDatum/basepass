// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Standard Chrome/Firefox/Edge WebExtension Native Messaging wire framing.
//!
//! Each message is framed as a 4-byte **native-endian** unsigned 32-bit length prefix
//! (`u32::to_ne_bytes` / `u32::from_ne_bytes`) followed immediately by that many UTF-8
//! JSON payload bytes, strictly bounded at [`MAX_NATIVE_FRAME_BYTES`] (1 MiB).

use std::io::{self, Read, Write};

use crate::MAX_NATIVE_FRAME_BYTES;

/// Byte width of the WebExtension native messaging length prefix.
pub const NATIVE_LENGTH_PREFIX_BYTES: usize = 4;

/// Initial upper bound for pre-allocating a frame buffer before bytes arrive from the stream.
///
/// Prevents a malicious or corrupted stream advertising a 1 MiB header followed by immediate
/// EOF from triggering a full 1 MiB allocation up front.
const INITIAL_READ_CAPACITY_CAP: usize = 64 * 1024;

/// Read one 4-byte native-endian length-prefixed frame from `reader`.
///
/// - Returns `Ok(None)` strictly on a clean EOF at a frame boundary (0 bytes read).
/// - Returns `Err(ErrorKind::UnexpectedEof)` if EOF occurs mid-header (1..=3 bytes) or
///   mid-payload (fewer bytes than declared by the prefix).
/// - Returns `Err(ErrorKind::InvalidData)` if the declared length exceeds
///   [`MAX_NATIVE_FRAME_BYTES`] (1 MiB), without allocating the payload buffer.
pub fn read_native_frame<R: Read>(reader: &mut R) -> io::Result<Option<Vec<u8>>> {
    let mut len_buf = [0u8; NATIVE_LENGTH_PREFIX_BYTES];
    let mut read_so_far = 0usize;

    while read_so_far < NATIVE_LENGTH_PREFIX_BYTES {
        match reader.read(&mut len_buf[read_so_far..]) {
            Ok(0) => {
                if read_so_far == 0 {
                    return Ok(None);
                }
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    format!(
                        "truncated native messaging length prefix: got {read_so_far} of {NATIVE_LENGTH_PREFIX_BYTES} bytes"
                    ),
                ));
            }
            Ok(n) => read_so_far += n,
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(err),
        }
    }

    let len = u32::from_ne_bytes(len_buf) as usize;
    if len > MAX_NATIVE_FRAME_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "native messaging frame length {len} exceeds {MAX_NATIVE_FRAME_BYTES} byte limit"
            ),
        ));
    }

    if len == 0 {
        return Ok(Some(Vec::new()));
    }

    let mut payload = Vec::with_capacity(len.min(INITIAL_READ_CAPACITY_CAP));
    reader.by_ref().take(len as u64).read_to_end(&mut payload)?;

    if payload.len() != len {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            format!(
                "truncated native messaging frame payload: expected {len} bytes, got {}",
                payload.len()
            ),
        ));
    }

    Ok(Some(payload))
}

/// Write one 4-byte native-endian length-prefixed frame to `writer` and flush it.
///
/// Rejects payloads larger than [`MAX_NATIVE_FRAME_BYTES`] (1 MiB) with
/// `ErrorKind::InvalidData` before writing any bytes.
pub fn write_native_frame<W: Write>(writer: &mut W, payload: &[u8]) -> io::Result<()> {
    if payload.len() > MAX_NATIVE_FRAME_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "native messaging frame length {} exceeds {MAX_NATIVE_FRAME_BYTES} byte limit",
                payload.len()
            ),
        ));
    }

    let len = u32::try_from(payload.len()).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "native messaging frame length exceeds u32::MAX",
        )
    })?;

    writer.write_all(&len.to_ne_bytes())?;
    if !payload.is_empty() {
        writer.write_all(payload)?;
    }
    writer.flush()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use proptest::prelude::*;

    use super::*;

    struct ChunkedInterruptReader<'a> {
        data: &'a [u8],
        pos: usize,
        chunk_size: usize,
        interrupt_every: usize,
        calls: usize,
    }

    impl<'a> ChunkedInterruptReader<'a> {
        fn new(data: &'a [u8], chunk_size: usize, interrupt_every: usize) -> Self {
            Self {
                data,
                pos: 0,
                chunk_size: chunk_size.max(1),
                interrupt_every,
                calls: 0,
            }
        }
    }

    impl Read for ChunkedInterruptReader<'_> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.calls += 1;
            if self.interrupt_every > 0 && self.calls.is_multiple_of(self.interrupt_every) {
                return Err(io::Error::new(
                    io::ErrorKind::Interrupted,
                    "simulated eintr",
                ));
            }
            if self.pos >= self.data.len() {
                return Ok(0);
            }
            let remaining = &self.data[self.pos..];
            let to_copy = remaining.len().min(buf.len()).min(self.chunk_size);
            buf[..to_copy].copy_from_slice(&remaining[..to_copy]);
            self.pos += to_copy;
            Ok(to_copy)
        }
    }

    #[test]
    fn roundtrip_single_and_multiple_frames_with_clean_eof() {
        let mut wire = Vec::new();
        let m1 = br#"{"op":"ping"}"#;
        let m2 = br#"{"id":2,"op":"status"}"#;
        write_native_frame(&mut wire, m1).unwrap();
        write_native_frame(&mut wire, m2).unwrap();

        let mut cursor = Cursor::new(wire);
        assert_eq!(read_native_frame(&mut cursor).unwrap(), Some(m1.to_vec()));
        assert_eq!(read_native_frame(&mut cursor).unwrap(), Some(m2.to_vec()));
        assert_eq!(read_native_frame(&mut cursor).unwrap(), None);
    }

    #[test]
    fn uses_native_endian_u32_length_prefix() {
        let payload = br#"{"op":"host_info"}"#;
        let mut wire = Vec::new();
        write_native_frame(&mut wire, payload).unwrap();

        let expected_prefix = (payload.len() as u32).to_ne_bytes();
        assert_eq!(&wire[..4], &expected_prefix);
        assert_eq!(&wire[4..], payload);
    }

    #[test]
    fn clean_eof_on_empty_stream_returns_none() {
        let mut cursor = Cursor::new(Vec::<u8>::new());
        assert_eq!(read_native_frame(&mut cursor).unwrap(), None);
    }

    #[test]
    fn truncated_header_returns_unexpected_eof() {
        for partial_len in 1..NATIVE_LENGTH_PREFIX_BYTES {
            let mut cursor = Cursor::new(vec![0x05u8; partial_len]);
            let err = read_native_frame(&mut cursor).unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);
        }
    }

    #[test]
    fn truncated_payload_returns_unexpected_eof() {
        let mut wire = (100u32).to_ne_bytes().to_vec();
        wire.extend_from_slice(b"short");
        let mut cursor = Cursor::new(wire);
        let err = read_native_frame(&mut cursor).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);

        // Max-size header followed by tiny payload also fails cleanly without over-allocating.
        let mut max_trunc = (MAX_NATIVE_FRAME_BYTES as u32).to_ne_bytes().to_vec();
        max_trunc.extend_from_slice(b"partial");
        let mut cursor2 = Cursor::new(max_trunc);
        let err2 = read_native_frame(&mut cursor2).unwrap_err();
        assert_eq!(err2.kind(), io::ErrorKind::UnexpectedEof);
    }

    #[test]
    fn exact_max_frame_size_roundtrips_cleanly() {
        let payload = vec![b'x'; MAX_NATIVE_FRAME_BYTES];
        let mut wire = Vec::with_capacity(MAX_NATIVE_FRAME_BYTES + NATIVE_LENGTH_PREFIX_BYTES);
        write_native_frame(&mut wire, &payload).unwrap();

        let mut cursor = Cursor::new(wire);
        let decoded = read_native_frame(&mut cursor).unwrap().unwrap();
        assert_eq!(decoded.len(), MAX_NATIVE_FRAME_BYTES);
        assert_eq!(decoded, payload);
        assert_eq!(read_native_frame(&mut cursor).unwrap(), None);
    }

    #[test]
    fn oversized_frame_rejected_on_read_and_write() {
        let oversized = vec![b'a'; MAX_NATIVE_FRAME_BYTES + 1];
        let mut out = Vec::new();
        let write_err = write_native_frame(&mut out, &oversized).unwrap_err();
        assert_eq!(write_err.kind(), io::ErrorKind::InvalidData);
        assert!(out.is_empty());

        let header = ((MAX_NATIVE_FRAME_BYTES + 1) as u32).to_ne_bytes();
        let mut cursor = Cursor::new(header.as_slice());
        let read_err = read_native_frame(&mut cursor).unwrap_err();
        assert_eq!(read_err.kind(), io::ErrorKind::InvalidData);

        let u32_max_header = u32::MAX.to_ne_bytes();
        let mut cursor_max = Cursor::new(u32_max_header.as_slice());
        let max_err = read_native_frame(&mut cursor_max).unwrap_err();
        assert_eq!(max_err.kind(), io::ErrorKind::InvalidData);
    }

    #[test]
    fn handles_byte_by_byte_reads_and_interrupted_errors() {
        let payload = br#"{"id":99,"op":"item_query","filter":{"uri":"https://example.com"}}"#;
        let mut wire = Vec::new();
        write_native_frame(&mut wire, payload).unwrap();

        let mut reader = ChunkedInterruptReader::new(&wire, 1, 3);
        let decoded = read_native_frame(&mut reader).unwrap().unwrap();
        assert_eq!(decoded, payload);
        assert_eq!(read_native_frame(&mut reader).unwrap(), None);
    }

    proptest! {
        #![proptest_config(ProptestConfig {
            failure_persistence: None,
            ..ProptestConfig::default()
        })]

        #[test]
        fn prop_roundtrip_arbitrary_payloads_with_chunked_reads(
            frames in proptest::collection::vec(
                proptest::collection::vec(any::<u8>(), 0..=4096),
                0..=8
            ),
            chunk_size in 1usize..=64,
        ) {
            let mut wire = Vec::new();
            for frame in &frames {
                write_native_frame(&mut wire, frame).unwrap();
            }

            let mut reader = ChunkedInterruptReader::new(&wire, chunk_size, 5);
            let mut decoded = Vec::new();
            while let Some(frame) = read_native_frame(&mut reader).unwrap() {
                decoded.push(frame);
            }
            prop_assert_eq!(decoded, frames);
        }

        #[test]
        fn prop_read_native_frame_never_panics_on_arbitrary_bytes(
            garbage in proptest::collection::vec(any::<u8>(), 0..=2048),
        ) {
            let mut cursor = Cursor::new(garbage);
            let _ = read_native_frame(&mut cursor);
        }
    }
}
