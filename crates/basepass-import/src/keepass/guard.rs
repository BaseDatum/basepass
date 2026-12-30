// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Pre-parse KDB1 / KDBX3 / KDBX4 outer-header validator and bounded GZip pre-check
//! (remediates FUZZ-02).
//!
//! `keepass 0.18.14` executes unbounded AES-KDF loops, passes unchecked Argon2 parameters,
//! and calls unbounded `GzDecoder::read_to_end` before returning control to callers.
//! This module validates outer headers, KDF ceilings, and (when `CompressionFlags == 1`)
//! streams the decrypted outer GZip payload through a bounded `Read::take(max + 1)` scratch
//! buffer BEFORE `keepass::Database::parse` is ever invoked.
//!
//! # Approved Classical Exception
//! KeePass KDB/KDBX3/KDBX4 outer ciphers (`AES-256-CBC`, `Twofish-CBC`, `ChaCha20`),
//! KDFs (`AES-KDF`, `Argon2d`, `Argon2id`), and integrity tags (`HMAC-SHA256`, `SHA-256`,
//! `SHA-512`) are mandated by the external KeePass file format specification. All primitives
//! come exclusively from audited RustCrypto crates already locked in `Cargo.lock`, and every
//! derived key and temporary plaintext buffer is wrapped in [`Zeroizing`].

use std::collections::HashMap;
use std::io::{Cursor, Read as _};

use aes::Aes256;
use aes::cipher::{
    BlockCipherEncrypt as _, BlockModeDecrypt as _, KeyInit as _, KeyIvInit as _,
    block_padding::{NoPadding, Padding as _, Pkcs7},
};
use argon2::{
    Algorithm as Argon2Algorithm, Argon2, Params as Argon2Params, Version as Argon2Version,
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use basepass_crypto::{ExposeSecret as _, SecretBytes, SecretString};
use chacha20::ChaCha20;
use chacha20::cipher::StreamCipher as _;
use flate2::read::GzDecoder;
use hmac::{Hmac, Mac as _};
use sha2::{Digest as _, Sha256, Sha512};
use subtle::ConstantTimeEq as _;
use twofish::Twofish;
use zeroize::{Zeroize as _, Zeroizing};

use crate::error::ImportError;
use crate::limits::{ImportLimits, MAX_KDBX_HEADER_FIELD_BYTES, MAX_KDBX_HEADER_TOTAL_BYTES};
use crate::model::ImportFormat;

type Aes256CbcDec = cbc::Decryptor<Aes256>;
type TwofishCbcDec = cbc::Decryptor<Twofish>;
type HmacSha256 = Hmac<Sha256>;

const KDBX_PRIMARY_MAGIC: [u8; 4] = [0x03, 0xd9, 0xa2, 0x9a];
const KEEPASS_1_SIG: u32 = 0xb54b_fb65;
const KEEPASS_2_SIG: u32 = 0xb54b_fb66;
const KEEPASS_LATEST_SIG: u32 = 0xb54b_fb67;
const KDB1_HEADER_SIZE: usize = 124;

const CIPHER_AES256: [u8; 16] = [
    0x31, 0xc1, 0xf2, 0xe6, 0xbf, 0x71, 0x43, 0x50, 0xbe, 0x58, 0x05, 0x21, 0x6a, 0xfc, 0x5a, 0xff,
];
const CIPHER_TWOFISH: [u8; 16] = [
    0xad, 0x68, 0xf2, 0x9f, 0x57, 0x6f, 0x4b, 0xb9, 0xa3, 0x6a, 0xd4, 0x7a, 0xf9, 0x65, 0x34, 0x6c,
];
const CIPHER_CHACHA20: [u8; 16] = [
    0xd6, 0x03, 0x8a, 0x2b, 0x8b, 0x6f, 0x4c, 0xb5, 0xa5, 0x24, 0x33, 0x9a, 0x31, 0xdb, 0xb5, 0x9a,
];

const KDF_AES_KDBX3: [u8; 16] = [
    0xc9, 0xd9, 0xf3, 0x9a, 0x62, 0x8a, 0x44, 0x60, 0xbf, 0x74, 0x0d, 0x08, 0xc1, 0x8a, 0x4f, 0xea,
];
const KDF_AES_KDBX4: [u8; 16] = [
    0x7c, 0x02, 0xbb, 0x82, 0x79, 0xa7, 0x4a, 0xc0, 0x92, 0x7d, 0x11, 0x4a, 0x00, 0x64, 0x82, 0x38,
];
const KDF_ARGON2D: [u8; 16] = [
    0xef, 0x63, 0x6d, 0xdf, 0x8c, 0x29, 0x44, 0x4b, 0x91, 0xf7, 0xa9, 0xa4, 0x03, 0xe3, 0x0a, 0x0c,
];
const KDF_ARGON2ID: [u8; 16] = [
    0x9e, 0x29, 0x8b, 0x19, 0x56, 0xdb, 0x47, 0x73, 0xb2, 0x3d, 0xfc, 0x3e, 0xc6, 0xf0, 0xa1, 0xe6,
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OuterCipher {
    Aes256,
    Twofish,
    ChaCha20,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CompressionKind {
    None,
    GZip,
}

enum KdfSpec {
    Aes {
        seed: Vec<u8>,
        rounds: u64,
    },
    Argon2 {
        algorithm: Argon2Algorithm,
        version: Argon2Version,
        salt: Vec<u8>,
        memory_bytes: u64,
        iterations: u64,
        parallelism: u32,
    },
}

enum VarDictValue {
    U32(u32),
    U64(u64),
    Bytes(Vec<u8>),
    Other,
}

/// Pre-validate KeePass KDB1 / KDBX3 / KDBX4 outer headers, KDF ceilings, and bounded GZip
/// decompression size strictly before handing `bytes` to `keepass::Database::parse`.
pub(crate) fn prevalidate_keepass(
    bytes: &[u8],
    password: Option<&SecretString>,
    keyfile: Option<&SecretBytes>,
    limits: &ImportLimits,
) -> Result<(), ImportError> {
    limits.check_input_len(bytes.len(), ImportFormat::KeePassKdbx)?;

    if bytes.len() < 12 {
        return Err(malformed("truncated KeePass header (fewer than 12 bytes)"));
    }
    if bytes[0..4] != KDBX_PRIMARY_MAGIC {
        return Err(malformed("invalid KeePass signature magic bytes"));
    }

    let sig2 = read_u32_le(bytes, 4)?;
    let _minor = read_u16_le(bytes, 8)?;
    let major = read_u16_le(bytes, 10)?;

    match sig2 {
        KEEPASS_1_SIG => prevalidate_kdb1(bytes, limits),
        KEEPASS_2_SIG => Err(ImportError::UnsupportedCipher(
            "unsupported KeePass database version (KDBX 2 pre-release)".to_owned(),
        )),
        KEEPASS_LATEST_SIG if major == 3 => prevalidate_kdbx3(bytes, password, keyfile, limits),
        KEEPASS_LATEST_SIG if major == 4 => prevalidate_kdbx4(bytes, password, keyfile, limits),
        _ => Err(ImportError::UnsupportedCipher(
            "unsupported KeePass database version".to_owned(),
        )),
    }
}

fn prevalidate_kdb1(bytes: &[u8], limits: &ImportLimits) -> Result<(), ImportError> {
    if bytes.len() < KDB1_HEADER_SIZE {
        return Err(malformed("truncated KDB1 header (fewer than 124 bytes)"));
    }
    let num_groups = read_u32_le(bytes, 48)? as usize;
    let num_entries = read_u32_le(bytes, 52)? as usize;
    let transform_rounds = u64::from(read_u32_le(bytes, 120)?);

    limits.check_group_count(num_groups, ImportFormat::KeePassKdbx)?;
    limits.check_entry_count(num_entries, ImportFormat::KeePassKdbx)?;
    check_aes_rounds(transform_rounds, limits)?;
    Ok(())
}

fn prevalidate_kdbx3(
    bytes: &[u8],
    password: Option<&SecretString>,
    keyfile: Option<&SecretBytes>,
    limits: &ImportLimits,
) -> Result<(), ImportError> {
    let mut pos: usize = 12;
    let mut outer_cipher: Option<OuterCipher> = None;
    let mut compression: Option<CompressionKind> = None;
    let mut master_seed: Option<&[u8]> = None;
    let mut transform_seed: Option<&[u8]> = None;
    let mut transform_rounds: Option<u64> = None;
    let mut outer_iv: Option<&[u8]> = None;
    let mut stream_start: Option<&[u8]> = None;

    loop {
        let entry_type = *bytes
            .get(pos)
            .ok_or_else(|| malformed("unexpected EOF while reading KDBX3 outer header"))?;
        let entry_len = usize::from(read_u16_le(bytes, pos + 1)?);
        if entry_len > MAX_KDBX_HEADER_FIELD_BYTES {
            return Err(limit_exceeded(format!(
                "KDBX3 header field {entry_type} size {entry_len} exceeds limit of {MAX_KDBX_HEADER_FIELD_BYTES} bytes"
            )));
        }
        let next_pos = pos
            .checked_add(3)
            .and_then(|p| p.checked_add(entry_len))
            .ok_or_else(|| limit_exceeded("KDBX3 outer header offset overflowed".to_owned()))?;
        if next_pos > MAX_KDBX_HEADER_TOTAL_BYTES {
            return Err(limit_exceeded(format!(
                "KDBX3 outer header size {next_pos} exceeds limit of {MAX_KDBX_HEADER_TOTAL_BYTES} bytes"
            )));
        }
        let val = bytes
            .get((pos + 3)..next_pos)
            .ok_or_else(|| malformed("unexpected EOF inside KDBX3 outer header field"))?;
        pos = next_pos;

        match entry_type {
            0 => break,
            1 => {}
            2 => outer_cipher = Some(parse_outer_cipher(val)?),
            3 => compression = Some(parse_compression(val)?),
            4 => master_seed = Some(val),
            5 => transform_seed = Some(val),
            6 => {
                if val.len() != 8 {
                    return Err(malformed("KDBX3 TransformRounds field must be 8 bytes"));
                }
                let rounds = read_u64_le(val, 0)?;
                check_aes_rounds(rounds, limits)?;
                transform_rounds = Some(rounds);
            }
            7 => outer_iv = Some(val),
            8 => {}
            9 => stream_start = Some(val),
            10 => {
                if val.len() != 4 {
                    return Err(malformed("KDBX3 InnerRandomStreamID field must be 4 bytes"));
                }
            }
            other => {
                return Err(malformed(format!(
                    "invalid KDBX3 outer header entry type {other}"
                )));
            }
        }
    }

    let outer_cipher = outer_cipher.ok_or_else(|| malformed("KDBX3 missing CipherID"))?;
    let compression = compression.ok_or_else(|| malformed("KDBX3 missing CompressionFlags"))?;
    let master_seed = master_seed.ok_or_else(|| malformed("KDBX3 missing MasterSeed"))?;
    let transform_seed = transform_seed.ok_or_else(|| malformed("KDBX3 missing TransformSeed"))?;
    let transform_rounds =
        transform_rounds.ok_or_else(|| malformed("KDBX3 missing TransformRounds"))?;
    let outer_iv = outer_iv.ok_or_else(|| malformed("KDBX3 missing EncryptionIV"))?;
    let stream_start = stream_start.ok_or_else(|| malformed("KDBX3 missing StreamStartBytes"))?;

    if transform_seed.len() != 32 {
        return Err(malformed("KDBX3 TransformSeed must be 32 bytes"));
    }

    if compression != CompressionKind::GZip {
        return Ok(());
    }

    let payload_encrypted = bytes
        .get(pos..)
        .ok_or_else(|| malformed("KDBX3 missing encrypted payload"))?;
    let composite_key = derive_kdbx_composite_key(password, keyfile)?;
    let transformed_key = derive_aes_kdf(transform_seed, transform_rounds, &composite_key)?;
    let master_key = derive_master_key(master_seed, &transformed_key);

    let mut payload =
        decrypt_outer_keep_padding(outer_cipher, &master_key, outer_iv, payload_encrypted)?;
    if payload.len() < stream_start.len()
        || !bool::from(payload[..stream_start.len()].ct_eq(stream_start))
    {
        return Err(ImportError::InvalidCredentials {
            format: ImportFormat::KeePassKdbx,
        });
    }
    if matches!(outer_cipher, OuterCipher::Aes256 | OuterCipher::Twofish) {
        remove_pkcs7_padding(&mut payload)?;
    }

    let mut compressed = Zeroizing::new(Vec::new());
    let mut bpos = stream_start.len();
    loop {
        if bpos + 40 > payload.len() {
            return Err(malformed("unexpected EOF while reading KDBX3 hashed block"));
        }
        let block_hash = &payload[(bpos + 4)..(bpos + 36)];
        let block_size = read_u32_le(&payload, bpos + 36)? as usize;
        if block_size == 0 {
            break;
        }
        let data_start = bpos + 40;
        let data_end = data_start
            .checked_add(block_size)
            .ok_or_else(|| malformed("KDBX3 hashed block size overflowed"))?;
        let block_data = payload
            .get(data_start..data_end)
            .ok_or_else(|| malformed("truncated KDBX3 hashed block data"))?;
        let actual_hash = Sha256::digest(block_data);
        if !bool::from(actual_hash.as_slice().ct_eq(block_hash)) {
            return Err(malformed("KDBX3 hashed block SHA-256 mismatch"));
        }
        let next_len = compressed
            .len()
            .checked_add(block_data.len())
            .ok_or_else(|| limit_exceeded("KDBX3 compressed stream size overflowed".to_owned()))?;
        limits.check_input_len(next_len, ImportFormat::KeePassKdbx)?;
        compressed.extend_from_slice(block_data);
        bpos = data_end;
    }

    verify_bounded_gzip(&compressed, limits.max_kdbx_decompressed_bytes)
}

fn prevalidate_kdbx4(
    bytes: &[u8],
    password: Option<&SecretString>,
    keyfile: Option<&SecretBytes>,
    limits: &ImportLimits,
) -> Result<(), ImportError> {
    let mut pos: usize = 12;
    let mut outer_cipher: Option<OuterCipher> = None;
    let mut compression: Option<CompressionKind> = None;
    let mut master_seed: Option<&[u8]> = None;
    let mut outer_iv: Option<&[u8]> = None;
    let mut kdf_spec: Option<KdfSpec> = None;

    loop {
        let entry_type = *bytes
            .get(pos)
            .ok_or_else(|| malformed("unexpected EOF while reading KDBX4 outer header"))?;
        let entry_len_u32 = read_u32_le(bytes, pos + 1)?;
        let entry_len = usize::try_from(entry_len_u32).map_err(|_| {
            limit_exceeded(format!(
                "KDBX4 header field {entry_type} length {entry_len_u32} exceeds platform usize"
            ))
        })?;
        if entry_len > MAX_KDBX_HEADER_FIELD_BYTES {
            return Err(limit_exceeded(format!(
                "KDBX4 header field {entry_type} size {entry_len} exceeds limit of {MAX_KDBX_HEADER_FIELD_BYTES} bytes"
            )));
        }
        let next_pos = pos
            .checked_add(5)
            .and_then(|p| p.checked_add(entry_len))
            .ok_or_else(|| limit_exceeded("KDBX4 outer header offset overflowed".to_owned()))?;
        if next_pos > MAX_KDBX_HEADER_TOTAL_BYTES {
            return Err(limit_exceeded(format!(
                "KDBX4 outer header size {next_pos} exceeds limit of {MAX_KDBX_HEADER_TOTAL_BYTES} bytes"
            )));
        }
        let val = bytes
            .get((pos + 5)..next_pos)
            .ok_or_else(|| malformed("unexpected EOF inside KDBX4 outer header field"))?;
        pos = next_pos;

        match entry_type {
            0 => break,
            1 | 12 => {}
            2 => outer_cipher = Some(parse_outer_cipher(val)?),
            3 => compression = Some(parse_compression(val)?),
            4 => master_seed = Some(val),
            7 => outer_iv = Some(val),
            11 => kdf_spec = Some(parse_kdbx4_kdf(val, limits)?),
            other => {
                return Err(malformed(format!(
                    "invalid KDBX4 outer header entry type {other}"
                )));
            }
        }
    }

    let outer_cipher = outer_cipher.ok_or_else(|| malformed("KDBX4 missing CipherID"))?;
    let compression = compression.ok_or_else(|| malformed("KDBX4 missing CompressionFlags"))?;
    let master_seed = master_seed.ok_or_else(|| malformed("KDBX4 missing MasterSeed"))?;
    let outer_iv = outer_iv.ok_or_else(|| malformed("KDBX4 missing EncryptionIV"))?;
    let kdf_spec = kdf_spec.ok_or_else(|| malformed("KDBX4 missing KdfParameters"))?;

    let header_data = &bytes[..pos];
    let header_sha256 = bytes
        .get(pos..(pos + 32))
        .ok_or_else(|| malformed("truncated KDBX4 header SHA-256"))?;
    let header_hmac = bytes
        .get((pos + 32)..(pos + 64))
        .ok_or_else(|| malformed("truncated KDBX4 header HMAC-SHA256"))?;
    let hmac_stream = bytes
        .get((pos + 64)..)
        .ok_or_else(|| malformed("truncated KDBX4 HMAC block stream"))?;

    let actual_header_sha = Sha256::digest(header_data);
    if !bool::from(actual_header_sha.as_slice().ct_eq(header_sha256)) {
        return Err(malformed("KDBX4 outer header SHA-256 mismatch"));
    }

    if compression != CompressionKind::GZip {
        return Ok(());
    }

    let composite_key = derive_kdbx_composite_key(password, keyfile)?;
    let transformed_key = match &kdf_spec {
        KdfSpec::Aes { seed, rounds } => derive_aes_kdf(seed, *rounds, &composite_key)?,
        KdfSpec::Argon2 {
            algorithm,
            version,
            salt,
            memory_bytes,
            iterations,
            parallelism,
        } => derive_argon2_kdf(
            *algorithm,
            *version,
            salt,
            *memory_bytes,
            *iterations,
            *parallelism,
            &composite_key,
        )?,
    };

    let master_key = derive_master_key(master_seed, &transformed_key);

    // KDBX4 HMAC key = SHA-512(master_seed || transformed_key || 0x01)
    let mut hmac_key_hasher = Sha512::new();
    hmac_key_hasher.update(master_seed);
    hmac_key_hasher.update(transformed_key.as_slice());
    hmac_key_hasher.update([0x01u8]);
    let mut hmac_key = Zeroizing::new([0u8; 64]);
    hmac_key.copy_from_slice(&hmac_key_hasher.finalize());

    let header_hmac_key = kdbx4_hmac_block_key(u64::MAX, &hmac_key);
    let mut mac = HmacSha256::new_from_slice(header_hmac_key.as_slice()).map_err(|_| {
        ImportError::InvalidCredentials {
            format: ImportFormat::KeePassKdbx,
        }
    })?;
    mac.update(header_data);
    mac.verify_slice(header_hmac)
        .map_err(|_| ImportError::InvalidCredentials {
            format: ImportFormat::KeePassKdbx,
        })?;

    // Authenticate and reassemble the encrypted payload from the KDBX4 HMAC block stream.
    let mut payload_encrypted = Zeroizing::new(Vec::new());
    let mut spos: usize = 0;
    let mut block_index: u64 = 0;
    while spos < hmac_stream.len() {
        let block_hmac = hmac_stream
            .get(spos..(spos + 32))
            .ok_or_else(|| malformed("truncated KDBX4 HMAC block tag"))?;
        let size_bytes = hmac_stream
            .get((spos + 32)..(spos + 36))
            .ok_or_else(|| malformed("truncated KDBX4 HMAC block size"))?;
        let block_size = read_u32_le(size_bytes, 0)? as usize;
        let data_start = spos + 36;
        let data_end = data_start
            .checked_add(block_size)
            .ok_or_else(|| malformed("KDBX4 HMAC block size overflowed"))?;
        let block_data = hmac_stream
            .get(data_start..data_end)
            .ok_or_else(|| malformed("truncated KDBX4 HMAC block payload"))?;

        let block_key = kdbx4_hmac_block_key(block_index, &hmac_key);
        let mut block_mac = HmacSha256::new_from_slice(block_key.as_slice())
            .map_err(|_| malformed("failed to initialize KDBX4 block HMAC"))?;
        block_mac.update(&block_index.to_le_bytes());
        block_mac.update(size_bytes);
        block_mac.update(block_data);
        block_mac
            .verify_slice(block_hmac)
            .map_err(|_| malformed(format!("KDBX4 block {block_index} HMAC mismatch")))?;

        spos = data_end;
        block_index = block_index
            .checked_add(1)
            .ok_or_else(|| malformed("KDBX4 block index overflowed"))?;

        if block_size == 0 {
            break;
        }
        let next_len = payload_encrypted
            .len()
            .checked_add(block_data.len())
            .ok_or_else(|| limit_exceeded("KDBX4 encrypted payload size overflowed".to_owned()))?;
        limits.check_input_len(next_len, ImportFormat::KeePassKdbx)?;
        payload_encrypted.extend_from_slice(block_data);
    }

    let mut compressed =
        decrypt_outer_keep_padding(outer_cipher, &master_key, outer_iv, &payload_encrypted)?;
    if matches!(outer_cipher, OuterCipher::Aes256 | OuterCipher::Twofish) {
        remove_pkcs7_padding(&mut compressed)?;
    }

    verify_bounded_gzip(&compressed, limits.max_kdbx_decompressed_bytes)
}

fn parse_outer_cipher(uuid: &[u8]) -> Result<OuterCipher, ImportError> {
    if uuid == CIPHER_AES256 {
        Ok(OuterCipher::Aes256)
    } else if uuid == CIPHER_TWOFISH {
        Ok(OuterCipher::Twofish)
    } else if uuid == CIPHER_CHACHA20 {
        Ok(OuterCipher::ChaCha20)
    } else {
        Err(ImportError::UnsupportedCipher(
            "unsupported KeePass outer cipher UUID".to_owned(),
        ))
    }
}

fn parse_compression(val: &[u8]) -> Result<CompressionKind, ImportError> {
    if val.len() != 4 {
        return Err(malformed("KeePass CompressionFlags field must be 4 bytes"));
    }
    match read_u32_le(val, 0)? {
        0 => Ok(CompressionKind::None),
        1 => Ok(CompressionKind::GZip),
        other => Err(ImportError::UnsupportedCipher(format!(
            "unsupported KeePass compression algorithm ID {other}"
        ))),
    }
}

fn check_aes_rounds(rounds: u64, limits: &ImportLimits) -> Result<(), ImportError> {
    if rounds == 0 {
        return Err(malformed("KeePass AES-KDF rounds must be >= 1"));
    }
    if rounds > limits.max_kdbx_aes_rounds {
        return Err(limit_exceeded(format!(
            "KeePass AES-KDF rounds {rounds} exceeds limit of {}",
            limits.max_kdbx_aes_rounds
        )));
    }
    Ok(())
}

fn parse_kdbx4_kdf(buf: &[u8], limits: &ImportLimits) -> Result<KdfSpec, ImportError> {
    let dict = parse_variant_dictionary(buf)?;
    let uuid = match dict.get("$UUID") {
        Some(VarDictValue::Bytes(b)) => b.as_slice(),
        _ => return Err(malformed("KDBX4 KdfParameters missing '$UUID' bytes")),
    };

    if uuid == KDF_AES_KDBX3 || uuid == KDF_AES_KDBX4 {
        let rounds = match dict.get("R") {
            Some(VarDictValue::U64(r)) => *r,
            _ => return Err(malformed("KDBX4 AES-KDF missing 'R' u64 rounds")),
        };
        check_aes_rounds(rounds, limits)?;
        let seed = match dict.get("S") {
            Some(VarDictValue::Bytes(s)) if s.len() == 32 => s.clone(),
            _ => return Err(malformed("KDBX4 AES-KDF missing 32-byte 'S' seed")),
        };
        return Ok(KdfSpec::Aes { seed, rounds });
    }

    if uuid == KDF_ARGON2D || uuid == KDF_ARGON2ID {
        let algorithm = if uuid == KDF_ARGON2ID {
            Argon2Algorithm::Argon2id
        } else {
            Argon2Algorithm::Argon2d
        };
        let memory_bytes = match dict.get("M") {
            Some(VarDictValue::U64(m)) => *m,
            _ => return Err(malformed("KDBX4 Argon2 KDF missing 'M' u64 memory")),
        };
        let iterations = match dict.get("I") {
            Some(VarDictValue::U64(i)) => *i,
            _ => return Err(malformed("KDBX4 Argon2 KDF missing 'I' u64 iterations")),
        };
        let parallelism = match dict.get("P") {
            Some(VarDictValue::U32(p)) => *p,
            _ => return Err(malformed("KDBX4 Argon2 KDF missing 'P' u32 parallelism")),
        };
        let version_raw = match dict.get("V") {
            Some(VarDictValue::U32(v)) => *v,
            _ => return Err(malformed("KDBX4 Argon2 KDF missing 'V' u32 version")),
        };
        let salt = match dict.get("S") {
            Some(VarDictValue::Bytes(s)) if !s.is_empty() => s.clone(),
            _ => return Err(malformed("KDBX4 Argon2 KDF missing non-empty 'S' salt")),
        };

        if parallelism == 0 {
            return Err(malformed("KDBX4 Argon2 parallelism must be >= 1"));
        }
        if parallelism > limits.max_kdbx_argon2_parallelism {
            return Err(limit_exceeded(format!(
                "KDBX4 Argon2 parallelism {parallelism} exceeds limit of {}",
                limits.max_kdbx_argon2_parallelism
            )));
        }
        if iterations == 0 {
            return Err(malformed("KDBX4 Argon2 iterations must be >= 1"));
        }
        if iterations > limits.max_kdbx_argon2_iterations {
            return Err(limit_exceeded(format!(
                "KDBX4 Argon2 iterations {iterations} exceeds limit of {}",
                limits.max_kdbx_argon2_iterations
            )));
        }
        if memory_bytes > limits.max_kdbx_argon2_memory_bytes {
            return Err(limit_exceeded(format!(
                "KDBX4 Argon2 memory {memory_bytes} bytes exceeds limit of {} bytes",
                limits.max_kdbx_argon2_memory_bytes
            )));
        }
        let min_memory = 8u64
            .saturating_mul(1024)
            .saturating_mul(u64::from(parallelism));
        if memory_bytes < min_memory || !memory_bytes.is_multiple_of(1024) {
            return Err(malformed(format!(
                "KDBX4 Argon2 memory {memory_bytes} bytes is invalid for parallelism {parallelism}"
            )));
        }
        let version = match version_raw {
            0x10 => Argon2Version::V0x10,
            0x13 => Argon2Version::V0x13,
            other => {
                return Err(ImportError::UnsupportedCipher(format!(
                    "unsupported KDBX4 Argon2 version 0x{other:x}"
                )));
            }
        };

        return Ok(KdfSpec::Argon2 {
            algorithm,
            version,
            salt,
            memory_bytes,
            iterations,
            parallelism,
        });
    }

    Err(ImportError::UnsupportedCipher(
        "unsupported KeePass KDBX4 KDF UUID".to_owned(),
    ))
}

fn parse_variant_dictionary(buf: &[u8]) -> Result<HashMap<String, VarDictValue>, ImportError> {
    if buf.len() < 3 {
        return Err(malformed("truncated KDBX4 VariantDictionary"));
    }
    let version = read_u16_le(buf, 0)?;
    if version & 0xFF00 != 0x0100 {
        return Err(malformed(format!(
            "unsupported KDBX4 VariantDictionary version 0x{version:04x}"
        )));
    }

    let mut pos = 2usize;
    let mut map = HashMap::new();
    let mut terminated = false;

    while pos < buf.len() {
        let value_type = buf[pos];
        pos += 1;
        if value_type == 0 {
            terminated = true;
            break;
        }

        let key_len = read_u32_le(buf, pos)? as usize;
        pos = pos
            .checked_add(4)
            .ok_or_else(|| malformed("VariantDictionary key length offset overflow"))?;
        let key_end = pos
            .checked_add(key_len)
            .ok_or_else(|| malformed("VariantDictionary key end overflow"))?;
        let key_bytes = buf
            .get(pos..key_end)
            .ok_or_else(|| malformed("truncated VariantDictionary key"))?;
        let key = String::from_utf8_lossy(key_bytes).into_owned();
        pos = key_end;

        let val_len = read_u32_le(buf, pos)? as usize;
        pos = pos
            .checked_add(4)
            .ok_or_else(|| malformed("VariantDictionary value length offset overflow"))?;
        let val_end = pos
            .checked_add(val_len)
            .ok_or_else(|| malformed("VariantDictionary value end overflow"))?;
        let val_bytes = buf
            .get(pos..val_end)
            .ok_or_else(|| malformed("truncated VariantDictionary value"))?;
        pos = val_end;

        let value = match value_type {
            0x04 => {
                if val_bytes.len() != 4 {
                    return Err(malformed("VariantDictionary UInt32 must be 4 bytes"));
                }
                VarDictValue::U32(read_u32_le(val_bytes, 0)?)
            }
            0x05 => {
                if val_bytes.len() != 8 {
                    return Err(malformed("VariantDictionary UInt64 must be 8 bytes"));
                }
                VarDictValue::U64(read_u64_le(val_bytes, 0)?)
            }
            0x08 => {
                if val_bytes.len() != 1 {
                    return Err(malformed("VariantDictionary Bool must be 1 byte"));
                }
                VarDictValue::Other
            }
            0x0c => {
                if val_bytes.len() != 4 {
                    return Err(malformed("VariantDictionary Int32 must be 4 bytes"));
                }
                VarDictValue::Other
            }
            0x0d => {
                if val_bytes.len() != 8 {
                    return Err(malformed("VariantDictionary Int64 must be 8 bytes"));
                }
                VarDictValue::Other
            }
            0x18 => VarDictValue::Other,
            0x42 => VarDictValue::Bytes(val_bytes.to_vec()),
            other => {
                return Err(malformed(format!(
                    "invalid KDBX4 VariantDictionary value type 0x{other:02x}"
                )));
            }
        };

        map.insert(key, value);
    }

    if !terminated {
        return Err(malformed(
            "KDBX4 VariantDictionary missing terminating 0x00 entry",
        ));
    }
    Ok(map)
}

fn derive_kdbx_composite_key(
    password: Option<&SecretString>,
    keyfile: Option<&SecretBytes>,
) -> Result<Zeroizing<[u8; 32]>, ImportError> {
    let mut hasher = Sha256::new();
    let mut has_any = false;

    if let Some(pw) = password {
        let mut pw_hash = Zeroizing::new([0u8; 32]);
        pw_hash.copy_from_slice(&Sha256::digest(pw.expose_secret().as_bytes()));
        hasher.update(pw_hash.as_slice());
        has_any = true;
    }

    if let Some(kf) = keyfile {
        let kf_elem = parse_keepass_keyfile(kf.expose_secret());
        hasher.update(kf_elem.as_slice());
        has_any = true;
    }

    if !has_any {
        return Err(ImportError::PasswordRequired {
            format: ImportFormat::KeePassKdbx,
        });
    }

    let mut composite = Zeroizing::new([0u8; 32]);
    composite.copy_from_slice(&hasher.finalize());
    Ok(composite)
}

/// Mirror `keepass 0.18.14` keyfile decoding (`XML v1/v2` -> 32-byte raw -> 64-byte hex -> SHA-256).
fn parse_keepass_keyfile(buf: &[u8]) -> Zeroizing<Vec<u8>> {
    if let Some(xml_key) = parse_xml_keyfile(buf) {
        return xml_key;
    }
    if buf.len() == 32 {
        return Zeroizing::new(buf.to_vec());
    }
    if buf.len() == 64
        && let Some(decoded) = decode_hex_bytes(buf)
    {
        return Zeroizing::new(decoded);
    }
    Zeroizing::new(Sha256::digest(buf).to_vec())
}

fn parse_xml_keyfile(buf: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
    let text = std::str::from_utf8(buf).ok()?;
    if !text.contains("<KeyFile") {
        return None;
    }
    let data_text = extract_xml_tag_text(text, "Data")?;
    let version_text = extract_xml_tag_text(text, "Version");

    if version_text.as_deref().map(str::trim) == Some("2.0") {
        let compact = Zeroizing::new(
            data_text
                .chars()
                .filter(|c| !matches!(c, ' ' | '\n' | '\r' | '\t'))
                .collect::<String>(),
        );
        if let Some(decoded) = decode_hex_bytes(compact.as_bytes()) {
            return Some(Zeroizing::new(decoded));
        }
        return Some(Zeroizing::new(data_text.as_bytes().to_vec()));
    }

    if let Ok(decoded) = STANDARD.decode(data_text.as_bytes()) {
        Some(Zeroizing::new(decoded))
    } else {
        Some(Zeroizing::new(data_text.as_bytes().to_vec()))
    }
}

fn extract_xml_tag_text(xml: &str, tag: &str) -> Option<String> {
    let open_prefix = format!("<{tag}");
    let close_tag = format!("</{tag}>");
    let mut search_from = 0usize;
    while let Some(rel_start) = xml[search_from..].find(&open_prefix) {
        let start = search_from + rel_start;
        let after_name = start + open_prefix.len();
        let next_byte = xml.as_bytes().get(after_name).copied()?;
        if next_byte == b'>' || next_byte.is_ascii_whitespace() {
            let gt_rel = xml[after_name..].find('>')?;
            let content_start = after_name + gt_rel + 1;
            let close_rel = xml[content_start..].find(&close_tag)?;
            return Some(xml[content_start..(content_start + close_rel)].to_owned());
        }
        search_from = after_name;
    }
    None
}

fn decode_hex_bytes(bytes: &[u8]) -> Option<Vec<u8>> {
    let (pairs, rem) = bytes.as_chunks::<2>();
    if !rem.is_empty() {
        return None;
    }
    let mut out = Vec::with_capacity(pairs.len());
    for &[hi_b, lo_b] in pairs {
        let hi = hex_nibble(hi_b)?;
        let lo = hex_nibble(lo_b)?;
        out.push((hi << 4) | lo);
    }
    Some(out)
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn derive_aes_kdf(
    seed: &[u8],
    rounds: u64,
    composite_key: &[u8; 32],
) -> Result<Zeroizing<[u8; 32]>, ImportError> {
    let cipher = Aes256::new_from_slice(seed)
        .map_err(|_| malformed("invalid KeePass AES-KDF seed length (expected 32 bytes)"))?;
    let mut b1_arr = Zeroizing::new([0u8; 16]);
    let mut b2_arr = Zeroizing::new([0u8; 16]);
    b1_arr.copy_from_slice(&composite_key[..16]);
    b2_arr.copy_from_slice(&composite_key[16..]);
    let mut b1 = aes::Block::from(*b1_arr);
    let mut b2 = aes::Block::from(*b2_arr);

    for _ in 0..rounds {
        cipher.encrypt_block(&mut b1);
        cipher.encrypt_block(&mut b2);
    }

    let mut hasher = Sha256::new();
    hasher.update(b1.as_slice());
    hasher.update(b2.as_slice());
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(&hasher.finalize());
    b1.as_mut_slice().zeroize();
    b2.as_mut_slice().zeroize();
    Ok(out)
}

fn derive_argon2_kdf(
    algorithm: Argon2Algorithm,
    version: Argon2Version,
    salt: &[u8],
    memory_bytes: u64,
    iterations: u64,
    parallelism: u32,
    composite_key: &[u8; 32],
) -> Result<Zeroizing<[u8; 32]>, ImportError> {
    let m_cost_kib = u32::try_from(memory_bytes / 1024)
        .map_err(|_| malformed("KDBX4 Argon2 memory KiB overflow"))?;
    let t_cost =
        u32::try_from(iterations).map_err(|_| malformed("KDBX4 Argon2 iterations u32 overflow"))?;
    let params = Argon2Params::new(m_cost_kib, t_cost, parallelism, Some(32))
        .map_err(|err| malformed(format!("invalid KDBX4 Argon2 parameters: {err}")))?;
    let argon2 = Argon2::new(algorithm, version, params);
    let mut out = Zeroizing::new([0u8; 32]);
    argon2
        .hash_password_into(composite_key.as_slice(), salt, out.as_mut())
        .map_err(|err| malformed(format!("KDBX4 Argon2 key derivation failed: {err}")))?;
    Ok(out)
}

fn derive_master_key(master_seed: &[u8], transformed_key: &[u8; 32]) -> Zeroizing<[u8; 32]> {
    let mut hasher = Sha256::new();
    hasher.update(master_seed);
    hasher.update(transformed_key);
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(&hasher.finalize());
    out
}

fn kdbx4_hmac_block_key(block_index: u64, hmac_key: &[u8; 64]) -> Zeroizing<[u8; 64]> {
    let mut hasher = Sha512::new();
    hasher.update(block_index.to_le_bytes());
    hasher.update(hmac_key);
    let mut out = Zeroizing::new([0u8; 64]);
    out.copy_from_slice(&hasher.finalize());
    out
}

fn decrypt_outer_keep_padding(
    cipher: OuterCipher,
    master_key: &[u8; 32],
    iv: &[u8],
    ciphertext: &[u8],
) -> Result<Zeroizing<Vec<u8>>, ImportError> {
    let mut buf = Zeroizing::new(ciphertext.to_vec());
    match cipher {
        OuterCipher::Aes256 => {
            if buf.is_empty() || !buf.len().is_multiple_of(16) {
                return Err(malformed("KDBX AES-256-CBC ciphertext not block-aligned"));
            }
            let dec = Aes256CbcDec::new_from_slices(master_key, iv)
                .map_err(|_| malformed("invalid KDBX AES-256-CBC key or IV length"))?;
            let len = dec
                .decrypt_padded::<NoPadding>(buf.as_mut_slice())
                .map_err(|_| malformed("KDBX AES-256-CBC decryption failed"))?
                .len();
            buf.truncate(len);
        }
        OuterCipher::Twofish => {
            if buf.is_empty() || !buf.len().is_multiple_of(16) {
                return Err(malformed("KDBX Twofish-CBC ciphertext not block-aligned"));
            }
            let dec = TwofishCbcDec::new_from_slices(master_key, iv)
                .map_err(|_| malformed("invalid KDBX Twofish-CBC key or IV length"))?;
            let len = dec
                .decrypt_padded::<NoPadding>(buf.as_mut_slice())
                .map_err(|_| malformed("KDBX Twofish-CBC decryption failed"))?
                .len();
            buf.truncate(len);
        }
        OuterCipher::ChaCha20 => {
            let mut stream = ChaCha20::new_from_slices(master_key, iv)
                .map_err(|_| malformed("invalid KDBX ChaCha20 key or IV length"))?;
            stream.apply_keystream(buf.as_mut_slice());
        }
    }
    Ok(buf)
}

fn remove_pkcs7_padding(buf: &mut Vec<u8>) -> Result<(), ImportError> {
    if buf.len() < 16 || !buf.len().is_multiple_of(16) {
        return Err(malformed("invalid KDBX PKCS#7 padded buffer length"));
    }
    let last_block_start = buf.len() - 16;
    let unpadded_last_len = Pkcs7::raw_unpad(&buf[last_block_start..])
        .map_err(|_| malformed("invalid KDBX PKCS#7 padding"))?
        .len();
    buf.truncate(last_block_start + unpadded_last_len);
    Ok(())
}

fn verify_bounded_gzip(
    compressed: &[u8],
    max_decompressed_bytes: usize,
) -> Result<(), ImportError> {
    let cap_plus_one = (max_decompressed_bytes as u64).saturating_add(1);
    let mut decoder = GzDecoder::new(Cursor::new(compressed)).take(cap_plus_one);
    let mut scratch = Zeroizing::new([0u8; 8192]);
    let mut total: u64 = 0;

    loop {
        match decoder.read(scratch.as_mut()) {
            Ok(0) => break,
            Ok(n) => {
                total = total.saturating_add(n as u64);
                if total > max_decompressed_bytes as u64 {
                    return Err(limit_exceeded(format!(
                        "KeePass GZip inner payload exceeded decompressed limit of {max_decompressed_bytes} bytes"
                    )));
                }
            }
            Err(err) => {
                return Err(malformed(format!("corrupted KeePass GZip stream: {err}")));
            }
        }
    }

    Ok(())
}

fn read_u16_le(bytes: &[u8], offset: usize) -> Result<u16, ImportError> {
    let slice = bytes
        .get(offset..(offset + 2))
        .ok_or_else(|| malformed("unexpected EOF reading u16 in KeePass header"))?;
    let arr: [u8; 2] = slice
        .try_into()
        .map_err(|_| malformed("invalid u16 slice in KeePass header"))?;
    Ok(u16::from_le_bytes(arr))
}

fn read_u32_le(bytes: &[u8], offset: usize) -> Result<u32, ImportError> {
    let slice = bytes
        .get(offset..(offset + 4))
        .ok_or_else(|| malformed("unexpected EOF reading u32 in KeePass header"))?;
    let arr: [u8; 4] = slice
        .try_into()
        .map_err(|_| malformed("invalid u32 slice in KeePass header"))?;
    Ok(u32::from_le_bytes(arr))
}

fn read_u64_le(bytes: &[u8], offset: usize) -> Result<u64, ImportError> {
    let slice = bytes
        .get(offset..(offset + 8))
        .ok_or_else(|| malformed("unexpected EOF reading u64 in KeePass header"))?;
    let arr: [u8; 8] = slice
        .try_into()
        .map_err(|_| malformed("invalid u64 slice in KeePass header"))?;
    Ok(u64::from_le_bytes(arr))
}

fn malformed(detail: impl Into<String>) -> ImportError {
    ImportError::MalformedInput {
        format: ImportFormat::KeePassKdbx,
        detail: detail.into(),
    }
}

fn limit_exceeded(detail: String) -> ImportError {
    ImportError::ResourceLimitExceeded {
        format: ImportFormat::KeePassKdbx,
        detail,
    }
}
