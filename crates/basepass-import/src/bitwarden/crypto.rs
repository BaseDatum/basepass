// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Bitwarden password-protected encrypted JSON cryptography.
//!
//! # Approved Classical Exception (Contract Section 3.2)
//! Bitwarden's external password-protected encrypted JSON format mandates:
//! - KDF: `PBKDF2-HMAC-SHA256` (`kdfType = 0`) or `Argon2id` (`kdfType = 1`, `v0x13`,
//!   with `SHA-256(salt)` as the 32-byte Argon2id salt and `kdfMemory` in MiB)
//! - Key stretching: RFC 5869 `HKDF-Expand` (SHA-256) with info `"enc"` (32 B) and `"mac"` (32 B)
//! - Ciphertext (`EncString` type 2): `2.<iv_b64>|<ct_b64>|<mac_b64>` using `AES-256-CBC`
//!   (PKCS#7 padding) + `HMAC-SHA256(mac_key, iv || ct)` verified in constant time before
//!   decryption.
//!
//! Built exclusively on audited RustCrypto crates (`aes`, `cbc`, `hmac`, `hkdf`, `sha2`,
//! `pbkdf2`, `argon2`). All derived keys and decrypted plaintexts live in `Zeroizing` /
//! `SecretBytes` buffers and are wiped on drop.

use aes::Aes256;
use aes::cipher::{BlockModeDecrypt, KeyIvInit, block_padding::Pkcs7};
use argon2::{Algorithm, Argon2, Params, Version};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use hkdf::Hkdf;
use hmac::{Hmac, KeyInit as _, Mac as _};
use pbkdf2::pbkdf2_hmac;
use sha2::{Digest as _, Sha256};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use basepass_crypto::secret::{ExposeSecret, SecretBytes, SecretString, secret_bytes};

use crate::error::ImportError;
use crate::model::ImportFormat;

type Aes256CbcDec = cbc::Decryptor<Aes256>;
type HmacSha256 = Hmac<Sha256>;

/// Bitwarden `kdfType` numeric code for PBKDF2-HMAC-SHA256.
pub(crate) const BITWARDEN_KDF_PBKDF2: u32 = 0;

/// Bitwarden `kdfType` numeric code for Argon2id.
pub(crate) const BITWARDEN_KDF_ARGON2ID: u32 = 1;

/// Bitwarden `EncString` type code for `AesCbc256_HmacSha256_B64`.
const ENC_STRING_TYPE_AES256_CBC_HMAC_SHA256: &str = "2";

/// Upper bound on PBKDF2 iterations accepted from untrusted export files to prevent CPU DoS.
pub const MAX_PBKDF2_ITERATIONS: u32 = 2_000_000;

/// Upper bound on Argon2id memory in MiB (256 MiB) accepted from untrusted export files.
pub const MAX_ARGON2_MEMORY_MIB: u32 = 256;

/// Upper bound on Argon2id iterations accepted from untrusted export files.
pub const MAX_ARGON2_ITERATIONS: u32 = 16;

/// Upper bound on Argon2id parallelism accepted from untrusted export files.
pub const MAX_ARGON2_PARALLELISM: u32 = 16;

/// KDF parameters extracted from a Bitwarden password-protected encrypted JSON export.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum BitwardenKdfConfig {
    Pbkdf2Sha256 {
        iterations: u32,
    },
    Argon2id {
        iterations: u32,
        memory_mib: u32,
        parallelism: u32,
    },
}

/// Stretched 512-bit Bitwarden symmetric key (`enc_key || mac_key`), zeroized on drop.
#[derive(Zeroize, ZeroizeOnDrop)]
pub(crate) struct BitwardenStretchedKey {
    enc_key: [u8; 32],
    mac_key: [u8; 32],
}

impl BitwardenKdfConfig {
    /// Parse and validate KDF parameters from raw Bitwarden encrypted JSON header fields.
    pub(crate) fn from_header(
        kdf_type: u32,
        iterations: Option<u32>,
        memory_mib: Option<u32>,
        parallelism: Option<u32>,
    ) -> Result<Self, ImportError> {
        match kdf_type {
            BITWARDEN_KDF_PBKDF2 => {
                let iters = iterations.ok_or_else(|| ImportError::MalformedInput {
                    format: ImportFormat::BitwardenEncryptedJson,
                    detail: "missing kdfIterations for PBKDF2-SHA256 export".to_owned(),
                })?;
                if iters == 0 {
                    return Err(ImportError::UnsupportedCipher(format!(
                        "Bitwarden PBKDF2 iteration count {iters} outside supported range 1..={MAX_PBKDF2_ITERATIONS}"
                    )));
                }
                if iters > MAX_PBKDF2_ITERATIONS {
                    return Err(ImportError::ResourceLimitExceeded {
                        format: ImportFormat::BitwardenEncryptedJson,
                        detail: format!(
                            "Bitwarden PBKDF2 iteration count {iters} exceeds limit of {MAX_PBKDF2_ITERATIONS}"
                        ),
                    });
                }
                Ok(Self::Pbkdf2Sha256 { iterations: iters })
            }
            BITWARDEN_KDF_ARGON2ID => {
                let iters = iterations.ok_or_else(|| ImportError::MalformedInput {
                    format: ImportFormat::BitwardenEncryptedJson,
                    detail: "missing kdfIterations for Argon2id export".to_owned(),
                })?;
                let mem = memory_mib.ok_or_else(|| ImportError::MalformedInput {
                    format: ImportFormat::BitwardenEncryptedJson,
                    detail: "missing kdfMemory for Argon2id export".to_owned(),
                })?;
                let par = parallelism.ok_or_else(|| ImportError::MalformedInput {
                    format: ImportFormat::BitwardenEncryptedJson,
                    detail: "missing kdfParallelism for Argon2id export".to_owned(),
                })?;

                if iters == 0 {
                    return Err(ImportError::UnsupportedCipher(format!(
                        "Bitwarden Argon2id iterations {iters} outside supported range 1..={MAX_ARGON2_ITERATIONS}"
                    )));
                }
                if iters > MAX_ARGON2_ITERATIONS {
                    return Err(ImportError::ResourceLimitExceeded {
                        format: ImportFormat::BitwardenEncryptedJson,
                        detail: format!(
                            "Bitwarden Argon2id iterations {iters} exceeds limit of {MAX_ARGON2_ITERATIONS}"
                        ),
                    });
                }
                if mem == 0 {
                    return Err(ImportError::UnsupportedCipher(format!(
                        "Bitwarden Argon2id memory {mem} MiB outside supported range 1..={MAX_ARGON2_MEMORY_MIB} MiB"
                    )));
                }
                if mem > MAX_ARGON2_MEMORY_MIB {
                    return Err(ImportError::ResourceLimitExceeded {
                        format: ImportFormat::BitwardenEncryptedJson,
                        detail: format!(
                            "Bitwarden Argon2id memory {mem} MiB exceeds limit of {MAX_ARGON2_MEMORY_MIB} MiB"
                        ),
                    });
                }
                if par == 0 {
                    return Err(ImportError::UnsupportedCipher(format!(
                        "Bitwarden Argon2id parallelism {par} outside supported range 1..={MAX_ARGON2_PARALLELISM}"
                    )));
                }
                if par > MAX_ARGON2_PARALLELISM {
                    return Err(ImportError::ResourceLimitExceeded {
                        format: ImportFormat::BitwardenEncryptedJson,
                        detail: format!(
                            "Bitwarden Argon2id parallelism {par} exceeds limit of {MAX_ARGON2_PARALLELISM}"
                        ),
                    });
                }

                Ok(Self::Argon2id {
                    iterations: iters,
                    memory_mib: mem,
                    parallelism: par,
                })
            }
            other => Err(ImportError::UnsupportedCipher(format!(
                "unsupported Bitwarden kdfType {other} (expected 0=PBKDF2-SHA256 or 1=Argon2id)"
            ))),
        }
    }
}

/// Derive a 256-bit Bitwarden master key from `password` and UTF-8 `salt`, then stretch it
/// via HKDF-Expand (SHA-256) into separate 256-bit encryption and MAC keys.
pub(crate) fn derive_and_stretch_key(
    password: &SecretString,
    salt: &str,
    kdf: BitwardenKdfConfig,
) -> Result<BitwardenStretchedKey, ImportError> {
    if salt.is_empty() {
        return Err(ImportError::MalformedInput {
            format: ImportFormat::BitwardenEncryptedJson,
            detail: "missing or empty salt in Bitwarden encrypted export".to_owned(),
        });
    }

    let mut master_key = Zeroizing::new([0u8; 32]);
    let password_bytes = password.expose_secret().as_bytes();
    let salt_bytes = salt.as_bytes();

    match kdf {
        BitwardenKdfConfig::Pbkdf2Sha256 { iterations } => {
            pbkdf2_hmac::<Sha256>(password_bytes, salt_bytes, iterations, master_key.as_mut());
        }
        BitwardenKdfConfig::Argon2id {
            iterations,
            memory_mib,
            parallelism,
        } => {
            let m_cost_kib = memory_mib.checked_mul(1024).ok_or_else(|| {
                ImportError::UnsupportedCipher("Bitwarden Argon2id kdfMemory overflow".to_owned())
            })?;
            let params =
                Params::new(m_cost_kib, iterations, parallelism, Some(32)).map_err(|err| {
                    ImportError::UnsupportedCipher(format!(
                        "invalid Bitwarden Argon2id parameters: {err}"
                    ))
                })?;
            // Bitwarden hashes the UTF-8 salt string with SHA-256 before passing the 32-byte
            // digest to Argon2id v0x13.
            let salt_hash = Sha256::digest(salt_bytes);
            let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
            argon2
                .hash_password_into(password_bytes, &salt_hash, master_key.as_mut())
                .map_err(|err| {
                    ImportError::UnsupportedCipher(format!("Bitwarden Argon2id KDF failed: {err}"))
                })?;
        }
    }

    stretch_key(&master_key)
}

/// Bitwarden `stretchKey`: RFC 5869 HKDF-Expand (SHA-256) with PRK = 32-byte master key,
/// deriving `enc_key = HKDF-Expand(PRK, "enc", 32)` and `mac_key = HKDF-Expand(PRK, "mac", 32)`.
pub(crate) fn stretch_key(master_key: &[u8; 32]) -> Result<BitwardenStretchedKey, ImportError> {
    let hkdf = Hkdf::<Sha256>::from_prk(master_key).map_err(|_| {
        ImportError::UnsupportedCipher(
            "failed to initialize HKDF-SHA256 from master key".to_owned(),
        )
    })?;

    let mut enc_key = [0u8; 32];
    let mut mac_key = [0u8; 32];
    hkdf.expand(b"enc", &mut enc_key).map_err(|_| {
        ImportError::UnsupportedCipher("failed to derive Bitwarden enc key via HKDF".to_owned())
    })?;
    hkdf.expand(b"mac", &mut mac_key).map_err(|_| {
        enc_key.zeroize();
        ImportError::UnsupportedCipher("failed to derive Bitwarden mac key via HKDF".to_owned())
    })?;

    Ok(BitwardenStretchedKey { enc_key, mac_key })
}

/// Authenticate and decrypt a Bitwarden `EncString` (`2.<iv_b64>|<ct_b64>|<mac_b64>`).
///
/// Verifies `HMAC-SHA256(mac_key, iv || ct)` in constant time **before** decrypting with
/// `AES-256-CBC` (PKCS#7 unpadding). Returns plaintext moved into [`SecretBytes`].
pub(crate) fn decrypt_enc_string(
    enc_string: &str,
    key: &BitwardenStretchedKey,
    format: ImportFormat,
) -> Result<SecretBytes, ImportError> {
    let (enc_type, rest) =
        enc_string
            .split_once('.')
            .ok_or_else(|| ImportError::MalformedInput {
                format,
                detail: "invalid Bitwarden EncString (missing encryption type prefix)".to_owned(),
            })?;

    if enc_type != ENC_STRING_TYPE_AES256_CBC_HMAC_SHA256 {
        return Err(ImportError::UnsupportedCipher(format!(
            "unsupported Bitwarden EncString type '{enc_type}' (expected type 2: AES-256-CBC + HMAC-SHA256)"
        )));
    }

    let mut parts = rest.split('|');
    let iv_b64 = parts.next().ok_or_else(|| ImportError::MalformedInput {
        format,
        detail: "invalid Bitwarden EncString (missing IV)".to_owned(),
    })?;
    let ct_b64 = parts.next().ok_or_else(|| ImportError::MalformedInput {
        format,
        detail: "invalid Bitwarden EncString (missing ciphertext)".to_owned(),
    })?;
    let mac_b64 = parts.next().ok_or_else(|| ImportError::MalformedInput {
        format,
        detail: "invalid Bitwarden EncString (missing HMAC tag)".to_owned(),
    })?;
    if parts.next().is_some() {
        return Err(ImportError::MalformedInput {
            format,
            detail: "invalid Bitwarden EncString (unexpected extra '|' segment)".to_owned(),
        });
    }

    let iv = STANDARD
        .decode(iv_b64)
        .map_err(|_| ImportError::MalformedInput {
            format,
            detail: "invalid base64 IV in Bitwarden EncString".to_owned(),
        })?;
    let ciphertext = STANDARD
        .decode(ct_b64)
        .map_err(|_| ImportError::MalformedInput {
            format,
            detail: "invalid base64 ciphertext in Bitwarden EncString".to_owned(),
        })?;
    let expected_mac = STANDARD
        .decode(mac_b64)
        .map_err(|_| ImportError::MalformedInput {
            format,
            detail: "invalid base64 HMAC in Bitwarden EncString".to_owned(),
        })?;

    if iv.len() != 16 {
        return Err(ImportError::MalformedInput {
            format,
            detail: format!(
                "invalid Bitwarden EncString IV length {} (expected 16)",
                iv.len()
            ),
        });
    }
    if expected_mac.len() != 32 {
        return Err(ImportError::MalformedInput {
            format,
            detail: format!(
                "invalid Bitwarden EncString HMAC length {} (expected 32)",
                expected_mac.len()
            ),
        });
    }
    if ciphertext.is_empty() || !ciphertext.len().is_multiple_of(16) {
        return Err(ImportError::MalformedInput {
            format,
            detail: "invalid Bitwarden EncString ciphertext block alignment".to_owned(),
        });
    }

    // Encrypt-then-MAC: verify HMAC-SHA256(mac_key, iv || ciphertext) in constant time first.
    let mut mac = HmacSha256::new_from_slice(&key.mac_key)
        .map_err(|_| ImportError::InvalidCredentials { format })?;
    mac.update(&iv);
    mac.update(&ciphertext);
    mac.verify_slice(&expected_mac)
        .map_err(|_| ImportError::InvalidCredentials { format })?;

    // Decrypt in-place inside a zeroizing buffer so plaintext never leaks in unzeroized heap.
    let mut plaintext = Zeroizing::new(ciphertext);
    let decryptor = Aes256CbcDec::new_from_slices(&key.enc_key, &iv)
        .map_err(|_| ImportError::InvalidCredentials { format })?;
    let unpadded_len = decryptor
        .decrypt_padded::<Pkcs7>(plaintext.as_mut_slice())
        .map_err(|_| ImportError::InvalidCredentials { format })?
        .len();
    plaintext.truncate(unpadded_len);

    Ok(secret_bytes(std::mem::take(&mut *plaintext)))
}

#[cfg(test)]
mod tests {
    use aes::Aes256;
    use aes::cipher::{BlockModeEncrypt, KeyIvInit, block_padding::Pkcs7};
    use base64::{Engine as _, engine::general_purpose::STANDARD};
    use basepass_crypto::secret::{ExposeSecret, SecretString};
    use hmac::{Hmac, KeyInit as _, Mac as _};
    use sha2::Sha256;

    use super::{
        BITWARDEN_KDF_ARGON2ID, BITWARDEN_KDF_PBKDF2, BitwardenKdfConfig, BitwardenStretchedKey,
        decrypt_enc_string, derive_and_stretch_key,
    };
    use crate::error::ImportError;
    use crate::model::ImportFormat;

    type Aes256CbcEnc = cbc::Encryptor<Aes256>;
    type HmacSha256 = Hmac<Sha256>;

    fn encrypt_enc_string_v2(
        plaintext: &[u8],
        iv: [u8; 16],
        key: &BitwardenStretchedKey,
    ) -> String {
        let ct = Aes256CbcEnc::new_from_slices(&key.enc_key, &iv)
            .expect("valid key and iv")
            .encrypt_padded_vec::<Pkcs7>(plaintext);
        let mut mac = HmacSha256::new_from_slice(&key.mac_key).expect("valid mac key");
        mac.update(&iv);
        mac.update(&ct);
        let tag = mac.finalize().into_bytes();
        format!(
            "2.{}|{}|{}",
            STANDARD.encode(iv),
            STANDARD.encode(&ct),
            STANDARD.encode(tag)
        )
    }

    #[test]
    fn pbkdf2_and_encstring_v2_roundtrip_and_tamper_detection() {
        let pw = SecretString::from("export-passphrase-123");
        let salt = "MDEyMzQ1Njc4OWFiY2RlZg==";
        let kdf = BitwardenKdfConfig::from_header(BITWARDEN_KDF_PBKDF2, Some(1000), None, None)
            .expect("valid PBKDF2 config");
        let key = derive_and_stretch_key(&pw, salt, kdf).expect("derived key");

        let iv = [0x42u8; 16];
        let pt = b"{\"encrypted\":false,\"items\":[]}";
        let enc = encrypt_enc_string_v2(pt, iv, &key);

        let opened = decrypt_enc_string(&enc, &key, ImportFormat::BitwardenEncryptedJson)
            .expect("decrypt succeeds");
        assert_eq!(opened.expose_secret(), pt);

        // Wrong password fails with InvalidCredentials
        let wrong_key =
            derive_and_stretch_key(&SecretString::from("wrong"), salt, kdf).expect("wrong key");
        let err =
            decrypt_enc_string(&enc, &wrong_key, ImportFormat::BitwardenEncryptedJson).unwrap_err();
        assert!(matches!(
            err,
            ImportError::InvalidCredentials {
                format: ImportFormat::BitwardenEncryptedJson
            }
        ));

        // Flipping a bit in MAC rejects before decryption
        let (prefix, mac_b64) = enc.rsplit_once('|').unwrap();
        let mut mac_bytes = STANDARD.decode(mac_b64).unwrap();
        mac_bytes[0] ^= 0x01;
        let tampered = format!("{prefix}|{}", STANDARD.encode(mac_bytes));
        let err =
            decrypt_enc_string(&tampered, &key, ImportFormat::BitwardenEncryptedJson).unwrap_err();
        assert!(matches!(err, ImportError::InvalidCredentials { .. }));
    }

    #[test]
    fn argon2id_kdf_roundtrip() {
        let pw = SecretString::from("argon2-export-password");
        let salt = "c2FsdC1mb3ItYXJnb24yaWQ=";
        let kdf = BitwardenKdfConfig::from_header(
            BITWARDEN_KDF_ARGON2ID,
            Some(1),
            Some(1), // 1 MiB = 1024 KiB for fast unit test
            Some(1),
        )
        .expect("valid Argon2id config");
        let key = derive_and_stretch_key(&pw, salt, kdf).expect("derived key");

        let enc = encrypt_enc_string_v2(b"canary-validation-uuid", [0x11u8; 16], &key);
        let opened = decrypt_enc_string(&enc, &key, ImportFormat::BitwardenEncryptedJson)
            .expect("decrypt succeeds");
        assert_eq!(opened.expose_secret(), b"canary-validation-uuid");
    }

    #[test]
    fn rejects_unsupported_kdf_and_encstring_types() {
        assert!(matches!(
            BitwardenKdfConfig::from_header(99, Some(1000), None, None),
            Err(ImportError::UnsupportedCipher(_))
        ));
        assert!(matches!(
            BitwardenKdfConfig::from_header(BITWARDEN_KDF_PBKDF2, Some(0), None, None),
            Err(ImportError::UnsupportedCipher(_))
        ));

        let key = BitwardenStretchedKey {
            enc_key: [1u8; 32],
            mac_key: [2u8; 32],
        };
        assert!(matches!(
            decrypt_enc_string("0.AAAA|BBBB", &key, ImportFormat::BitwardenEncryptedJson),
            Err(ImportError::UnsupportedCipher(_))
        ));
    }
}
