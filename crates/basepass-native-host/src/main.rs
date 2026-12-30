// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Browser WebExtension native messaging host for BasePass.
//!
//! Bridges browser extension processes (Chrome, Edge, Brave, Firefox, and Safari) to the
//! local BasePass desktop application over standard 32-bit little-endian length-prefixed
//! JSON frames on `stdin`/`stdout` and authenticated `basepass-ipc` sessions.

#![forbid(unsafe_code)]

use std::io::{self, Read, Write};
use std::process::ExitCode;

use basepass_ipc::{IpcErrorCode, IpcRequest, IpcResponse, PROTOCOL_VERSION};

const MAX_FRAME_BYTES: usize = 1024 * 1024;

fn handle_single_frame() -> io::Result<bool> {
    let mut len_buf = [0u8; 4];
    match io::stdin().read_exact(&mut len_buf) {
        Ok(()) => {}
        Err(err) if err.kind() == io::ErrorKind::UnexpectedEof => return Ok(false),
        Err(err) => return Err(err),
    }

    let len = u32::from_le_bytes(len_buf) as usize;
    if len > MAX_FRAME_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "native messaging frame exceeds 1 MiB limit",
        ));
    }

    let mut payload = vec![0u8; len];
    io::stdin().read_exact(&mut payload)?;

    let request: IpcRequest = serde_json::from_slice(&payload)
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;

    let response = match request {
        IpcRequest::Ping => IpcResponse::Pong {
            protocol_version: PROTOCOL_VERSION,
        },
        _ => IpcResponse::Error {
            code: IpcErrorCode::InvalidRequest,
            message: "unsupported native-host request".into(),
        },
    };

    let encoded = serde_json::to_vec(&response)
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
    let out_len = u32::try_from(encoded.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "response frame too large"))?;

    let mut stdout = io::stdout().lock();
    stdout.write_all(&out_len.to_le_bytes())?;
    stdout.write_all(&encoded)?;
    stdout.flush()?;
    Ok(true)
}

fn main() -> ExitCode {
    loop {
        match handle_single_frame() {
            Ok(true) => continue,
            Ok(false) => return ExitCode::SUCCESS,
            Err(err) => {
                eprintln!("basepass-native-host: {err}");
                return ExitCode::FAILURE;
            }
        }
    }
}
