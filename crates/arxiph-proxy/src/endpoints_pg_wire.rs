// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Postgres pgwire framing helpers and RFC 5802 `SCRAM-SHA-256` handshake implementation.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use hmac::{Hmac, Mac as _};
use pbkdf2::pbkdf2_hmac;
use sha2::{Digest as _, Sha256};
use subtle::ConstantTimeEq as _;
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};
use tokio::net::TcpStream;
use zeroize::Zeroizing;

type HmacSha256 = Hmac<Sha256>;

const PG_PROTOCOL_V3: u32 = 196_608;
const PG_SSL_REQUEST_CODE: u32 = 80_877_103;
const MAX_PG_PASSWORD_LEN: usize = 4096;

pub(crate) async fn read_pg_startup(client: &mut TcpStream) -> Result<Vec<u8>, String> {
    let mut ssl_attempts = 0u8;
    loop {
        let mut len_buf = [0u8; 4];
        client
            .read_exact(&mut len_buf)
            .await
            .map_err(|e| format!("Postgres client startup length read: {e}"))?;
        let len = u32::from_be_bytes(len_buf) as usize;
        if !(8..=65_536).contains(&len) {
            return Err(format!("invalid Postgres startup packet length {len}"));
        }
        let mut body = vec![0u8; len - 4];
        client
            .read_exact(&mut body)
            .await
            .map_err(|e| format!("Postgres client startup body read: {e}"))?;
        let code = u32::from_be_bytes([body[0], body[1], body[2], body[3]]);
        if code == PG_SSL_REQUEST_CODE {
            ssl_attempts += 1;
            if ssl_attempts > 2 {
                return Err("too many Postgres SSLRequest packets".to_owned());
            }
            client
                .write_all(b"N")
                .await
                .map_err(|e| format!("Postgres SSL decline write error: {e}"))?;
            continue;
        }
        if code != PG_PROTOCOL_V3 {
            return Err(format!("unsupported Postgres protocol code {code}"));
        }
        let mut full = Vec::with_capacity(len);
        full.extend_from_slice(&len_buf);
        full.extend_from_slice(&body);
        return Ok(full);
    }
}

pub(crate) async fn read_pg_frontend_password<R: AsyncRead + Unpin>(
    reader: &mut R,
) -> Result<Zeroizing<String>, String> {
    let mut header = [0u8; 5];
    reader
        .read_exact(&mut header)
        .await
        .map_err(|e| format!("Postgres client password header read: {e}"))?;
    if header[0] != b'p' {
        return Err(format!(
            "expected Postgres PasswordMessage ('p'), got 0x{:02x}",
            header[0]
        ));
    }
    let len = u32::from_be_bytes([header[1], header[2], header[3], header[4]]) as usize;
    if !(5..=MAX_PG_PASSWORD_LEN + 5).contains(&len) {
        return Err(format!("invalid Postgres PasswordMessage length {len}"));
    }
    let mut payload = Zeroizing::new(vec![0u8; len - 4]);
    reader
        .read_exact(&mut payload)
        .await
        .map_err(|e| format!("Postgres client password body read: {e}"))?;
    if payload.last() != Some(&0) {
        return Err("Postgres PasswordMessage missing NUL terminator".to_owned());
    }
    payload.pop();
    let pw = String::from_utf8(payload.to_vec())
        .map_err(|_| "Postgres PasswordMessage is not valid UTF-8".to_owned())?;
    Ok(Zeroizing::new(pw))
}

pub(crate) async fn postgres_authenticate_upstream<C, U>(
    client: &mut C,
    upstream: &mut U,
    startup_packet: &[u8],
    password: &str,
) -> Result<(), String>
where
    C: AsyncWrite + Unpin,
    U: AsyncRead + AsyncWrite + Unpin,
{
    upstream
        .write_all(startup_packet)
        .await
        .map_err(|e| format!("Postgres upstream startup write error: {e}"))?;
    upstream
        .flush()
        .await
        .map_err(|e| format!("Postgres upstream startup flush error: {e}"))?;

    let mut client_nonce = String::new();
    let mut client_first_bare = String::new();
    let mut expected_server_sig: Option<Zeroizing<Vec<u8>>> = None;

    loop {
        let (msg_type, payload) = read_pg_backend_message(upstream).await?;
        match msg_type {
            b'R' => {
                if payload.len() < 4 {
                    return Err("truncated Postgres Authentication message".to_owned());
                }
                let auth_code =
                    u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]]);
                match auth_code {
                    0 => {
                        write_pg_message(client, b'R', &payload).await?;
                        return Ok(());
                    }
                    3 => {
                        let mut pw_payload = Zeroizing::new(password.as_bytes().to_vec());
                        pw_payload.push(0);
                        write_pg_message(upstream, b'p', &pw_payload).await?;
                    }
                    10 => {
                        let mechs = std::str::from_utf8(&payload[4..]).unwrap_or("");
                        if !mechs.split('\0').any(|m| m == "SCRAM-SHA-256") {
                            return Err(format!(
                                "Postgres upstream does not offer SCRAM-SHA-256 (offered: {mechs})"
                            ));
                        }
                        let mut nonce_bytes = [0u8; 18];
                        getrandom::fill(&mut nonce_bytes)
                            .map_err(|e| format!("RNG error for SCRAM nonce: {e}"))?;
                        client_nonce = STANDARD.encode(nonce_bytes);
                        client_first_bare = format!("n=,r={client_nonce}");
                        let client_first = format!("n,,{client_first_bare}");
                        let mut sasl_init = Vec::new();
                        sasl_init.extend_from_slice(b"SCRAM-SHA-256\0");
                        sasl_init.extend_from_slice(&(client_first.len() as i32).to_be_bytes());
                        sasl_init.extend_from_slice(client_first.as_bytes());
                        write_pg_message(upstream, b'p', &sasl_init).await?;
                    }
                    11 => {
                        let server_first = std::str::from_utf8(&payload[4..])
                            .map_err(|_| "invalid UTF-8 in SCRAM server-first".to_owned())?;
                        let (client_final, server_sig) = scram_sha256_step(
                            password,
                            &client_nonce,
                            &client_first_bare,
                            server_first,
                        )?;
                        expected_server_sig = Some(server_sig);
                        write_pg_message(upstream, b'p', client_final.as_bytes()).await?;
                    }
                    12 => {
                        let server_final = std::str::from_utf8(&payload[4..])
                            .map_err(|_| "invalid UTF-8 in SCRAM server-final".to_owned())?;
                        let v_b64 = server_final
                            .split(',')
                            .find_map(|part| part.strip_prefix("v="))
                            .ok_or_else(|| "SCRAM server-final missing verifier v=".to_owned())?;
                        let got_sig = STANDARD
                            .decode(v_b64.trim())
                            .map_err(|_| "invalid base64 in SCRAM server verifier".to_owned())?;
                        let exp_sig = expected_server_sig
                            .as_ref()
                            .ok_or_else(|| "unexpected SCRAM server-final".to_owned())?;
                        if got_sig.len() != exp_sig.len()
                            || !bool::from(got_sig.as_slice().ct_eq(exp_sig.as_slice()))
                        {
                            return Err("SCRAM-SHA-256 server signature mismatch".to_owned());
                        }
                    }
                    other => {
                        return Err(format!(
                            "unsupported Postgres upstream auth method code {other}"
                        ));
                    }
                }
            }
            b'E' => {
                write_pg_message(client, b'E', &payload).await?;
                return Err("Postgres upstream rejected authentication".to_owned());
            }
            other => {
                write_pg_message(client, other, &payload).await?;
            }
        }
    }
}

/// Compute RFC 5802 SCRAM-SHA-256 `client-final-message` and expected `ServerSignature`.
pub fn scram_sha256_step(
    password: &str,
    client_nonce: &str,
    client_first_bare: &str,
    server_first: &str,
) -> Result<(String, Zeroizing<Vec<u8>>), String> {
    let mut full_nonce = None;
    let mut salt_b64 = None;
    let mut iterations = None;
    for part in server_first.split(',') {
        if let Some(v) = part.strip_prefix("r=") {
            full_nonce = Some(v);
        } else if let Some(v) = part.strip_prefix("s=") {
            salt_b64 = Some(v);
        } else if let Some(v) = part.strip_prefix("i=") {
            iterations = v.parse::<u32>().ok();
        }
    }
    let full_nonce = full_nonce.ok_or_else(|| "SCRAM server-first missing nonce".to_owned())?;
    if !full_nonce.starts_with(client_nonce) || full_nonce.len() <= client_nonce.len() {
        return Err("SCRAM server nonce does not extend client nonce".to_owned());
    }
    let salt_b64 = salt_b64.ok_or_else(|| "SCRAM server-first missing salt".to_owned())?;
    let salt = STANDARD
        .decode(salt_b64)
        .map_err(|_| "SCRAM invalid salt base64".to_owned())?;
    let iter = iterations.ok_or_else(|| "SCRAM server-first missing iterations".to_owned())?;
    if iter == 0 {
        return Err("SCRAM iteration count must be positive".to_owned());
    }

    let mut salted_password = Zeroizing::new([0u8; 32]);
    pbkdf2_hmac::<pbkdf2::sha2::Sha256>(password.as_bytes(), &salt, iter, &mut *salted_password);

    let client_key = hmac_sha256(&*salted_password, b"Client Key");
    let stored_key = Sha256::digest(*client_key);

    let client_final_without_proof = format!("c=biws,r={full_nonce}");
    let auth_message = format!("{client_first_bare},{server_first},{client_final_without_proof}");

    let client_sig = hmac_sha256(&stored_key, auth_message.as_bytes());
    let mut client_proof = Zeroizing::new([0u8; 32]);
    for i in 0..32 {
        client_proof[i] = client_key[i] ^ client_sig[i];
    }

    let server_key = hmac_sha256(&*salted_password, b"Server Key");
    let server_sig = hmac_sha256(&*server_key, auth_message.as_bytes());

    let proof_b64 = STANDARD.encode(*client_proof);
    let client_final = format!("{client_final_without_proof},p={proof_b64}");
    Ok((client_final, Zeroizing::new(server_sig.to_vec())))
}

fn hmac_sha256(key: &[u8], msg: &[u8]) -> Zeroizing<[u8; 32]> {
    let mut mac = <HmacSha256 as MacExt>::from_key(key);
    mac.update(msg);
    let out = mac.finalize().into_bytes();
    let mut arr = Zeroizing::new([0u8; 32]);
    arr.copy_from_slice(&out);
    arr
}

trait MacExt: Sized {
    fn from_key(key: &[u8]) -> Self;
}

impl MacExt for HmacSha256 {
    fn from_key(key: &[u8]) -> Self {
        HmacSha256::new_from_slice(key).expect("HMAC accepts keys of any size")
    }
}

async fn read_pg_backend_message<R: AsyncRead + Unpin>(
    reader: &mut R,
) -> Result<(u8, Vec<u8>), String> {
    let mut header = [0u8; 5];
    reader
        .read_exact(&mut header)
        .await
        .map_err(|e| format!("Postgres backend message header read: {e}"))?;
    let msg_type = header[0];
    let len = u32::from_be_bytes([header[1], header[2], header[3], header[4]]) as usize;
    if !(4..=4 * 1024 * 1024).contains(&len) {
        return Err(format!("invalid Postgres backend message length {len}"));
    }
    let mut payload = vec![0u8; len - 4];
    reader
        .read_exact(&mut payload)
        .await
        .map_err(|e| format!("Postgres backend message body read: {e}"))?;
    Ok((msg_type, payload))
}

pub(crate) async fn write_pg_message<W: AsyncWrite + Unpin>(
    writer: &mut W,
    msg_type: u8,
    payload: &[u8],
) -> Result<(), String> {
    let len = (payload.len() + 4) as u32;
    let mut buf = Vec::with_capacity(5 + payload.len());
    buf.push(msg_type);
    buf.extend_from_slice(&len.to_be_bytes());
    buf.extend_from_slice(payload);
    writer
        .write_all(&buf)
        .await
        .map_err(|e| format!("Postgres message write error: {e}"))?;
    writer
        .flush()
        .await
        .map_err(|e| format!("Postgres message flush error: {e}"))
}

pub(crate) fn build_pg_error_response(severity: &str, sqlstate: &str, message: &str) -> Vec<u8> {
    let mut payload = Vec::new();
    payload.push(b'S');
    payload.extend_from_slice(severity.as_bytes());
    payload.push(0);
    payload.push(b'C');
    payload.extend_from_slice(sqlstate.as_bytes());
    payload.push(0);
    payload.push(b'M');
    payload.extend_from_slice(message.as_bytes());
    payload.push(0);
    payload.push(0);

    let len = (payload.len() + 4) as u32;
    let mut out = Vec::with_capacity(5 + payload.len());
    out.push(b'E');
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(&payload);
    out
}

pub(crate) fn rewrite_pg_startup_user(packet: &[u8], forced_user: Option<&str>) -> Vec<u8> {
    let Some(user) = forced_user.filter(|u| !u.is_empty()) else {
        return packet.to_vec();
    };
    if packet.len() < 8 {
        return packet.to_vec();
    }
    let proto = &packet[4..8];
    let params_slice = &packet[8..];
    let mut parts: Vec<&[u8]> = params_slice.split(|&b| b == 0).collect();
    while parts.last().is_some_and(|p| p.is_empty()) {
        parts.pop();
    }
    let mut kvs: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
    let mut replaced = false;
    let mut i = 0;
    while i + 1 < parts.len() {
        let k = parts[i];
        let v = parts[i + 1];
        if k == b"user" {
            kvs.push((b"user".to_vec(), user.as_bytes().to_vec()));
            replaced = true;
        } else {
            kvs.push((k.to_vec(), v.to_vec()));
        }
        i += 2;
    }
    if !replaced {
        kvs.push((b"user".to_vec(), user.as_bytes().to_vec()));
    }
    let mut body = Vec::new();
    body.extend_from_slice(proto);
    for (k, v) in kvs {
        body.extend_from_slice(&k);
        body.push(0);
        body.extend_from_slice(&v);
        body.push(0);
    }
    body.push(0);
    let len = (body.len() + 4) as u32;
    let mut out = Vec::with_capacity(4 + body.len());
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(&body);
    out
}
