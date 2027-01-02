// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

/**
 * Passphrase-authenticated Key Encryption Key (KEK) wrapping for Browser Standalone Mode
 * (`extension/src/background/standalone_kdf.ts`).
 *
 * Security invariants:
 *   - Uses standard WebCrypto PBKDF2-HMAC-SHA-256 (>= 600,000 iterations, 128-bit random salt)
 *     + AES-256-GCM (96-bit random IV, AAD bound to `vaultId`) to wrap the 256-bit `VaultItemKey`.
 *   - The derived KEK is non-extractable, ephemeral, and NEVER stored in JS memory, IndexedDB,
 *     or browser storage.
 *   - Fails closed if `crypto.subtle` is unavailable, passphrase is missing/short, iterations
 *     are downgraded below the floor, or AEAD tag / AAD verification fails.
 */

export const STANDALONE_KEY_ENVELOPE_VERSION = 1 as const;
export const STANDALONE_PBKDF2_ITERATIONS = 600_000 as const;
export const MIN_STANDALONE_PASSPHRASE_LENGTH = 8 as const;

const SALT_BYTES = 16;
const IV_BYTES = 12;
const KEY_BYTES = 32;
const GCM_TAG_BYTES = 16;
const AAD_PREFIX = "arxiph.standalone.vik.v1:";

export interface StandaloneWrappedKeyEnvelope {
  readonly v: typeof STANDALONE_KEY_ENVELOPE_VERSION;
  readonly kdf: "pbkdf2-sha256";
  readonly iterations: number;
  readonly saltB64: string;
  readonly ivB64: string;
  readonly ctB64: string;
}

function requireSubtleCrypto(): SubtleCrypto {
  const subtle = globalThis.crypto?.subtle;
  if (subtle === undefined) {
    throw new Error("WebCrypto SubtleCrypto is required to protect Standalone Mode keys.");
  }
  return subtle;
}

interface OwnedBytes {
  readonly view: Uint8Array;
  readonly buffer: ArrayBuffer;
}

function utf8ToOwnedBytes(text: string): OwnedBytes {
  const encoded = new TextEncoder().encode(text);
  const buffer = new ArrayBuffer(encoded.byteLength);
  const view = new Uint8Array(buffer);
  view.set(encoded);
  encoded.fill(0);
  return { view, buffer };
}

function randomOwnedBytes(length: number): OwnedBytes {
  const buffer = new ArrayBuffer(length);
  const view = new Uint8Array(buffer);
  globalThis.crypto.getRandomValues(view);
  return { view, buffer };
}

function bytesToBase64(bytes: Uint8Array): string {
  let binary = "";
  for (let i = 0; i < bytes.byteLength; i += 1) {
    binary += String.fromCharCode(bytes[i] ?? 0);
  }
  return btoa(binary);
}

function base64ToOwnedBytes(b64: string): OwnedBytes | null {
  if (typeof b64 !== "string" || b64.length === 0) {
    return null;
  }
  try {
    const binary = atob(b64);
    const buffer = new ArrayBuffer(binary.length);
    const view = new Uint8Array(buffer);
    for (let i = 0; i < binary.length; i += 1) {
      view[i] = binary.charCodeAt(i);
    }
    return { view, buffer };
  } catch {
    return null;
  }
}

function hexToOwnedKeyBytes(hex: string): OwnedBytes {
  const trimmed = hex.trim();
  if (!/^[0-9a-fA-F]{64}$/.test(trimmed)) {
    throw new Error("Standalone VaultItemKey must be a 32-byte (64-char) hex string.");
  }
  const buffer = new ArrayBuffer(KEY_BYTES);
  const view = new Uint8Array(buffer);
  for (let i = 0; i < KEY_BYTES; i += 1) {
    view[i] = Number.parseInt(trimmed.slice(i * 2, i * 2 + 2), 16);
  }
  return { view, buffer };
}

function bytesToHex(bytes: Uint8Array): string {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

/** Validate a newly chosen Standalone Mode passphrase before wrapping a vault key. */
export function validateNewStandalonePassphrase(passphrase: string): void {
  if (typeof passphrase !== "string" || passphrase.trim().length === 0) {
    throw new Error("A Standalone Mode passphrase is required.");
  }
  if (passphrase.length < MIN_STANDALONE_PASSPHRASE_LENGTH) {
    throw new Error(
      `Standalone Mode passphrase must be at least ${MIN_STANDALONE_PASSPHRASE_LENGTH} characters.`,
    );
  }
}

async function deriveStandaloneKek(
  subtle: SubtleCrypto,
  passphrase: string,
  salt: OwnedBytes,
  iterations: number,
  usage: "encrypt" | "decrypt",
): Promise<CryptoKey> {
  const passphraseBytes = utf8ToOwnedBytes(passphrase);
  try {
    const baseKey = await subtle.importKey("raw", passphraseBytes.buffer, "PBKDF2", false, [
      "deriveKey",
    ]);
    return await subtle.deriveKey(
      {
        name: "PBKDF2",
        salt: salt.buffer,
        iterations,
        hash: "SHA-256",
      },
      baseKey,
      { name: "AES-GCM", length: 256 },
      false,
      [usage],
    );
  } finally {
    passphraseBytes.view.fill(0);
  }
}

/**
 * Wrap a 32-byte hex `VaultItemKey` under a user-supplied passphrase using PBKDF2-HMAC-SHA-256
 * (600,000 iterations) + AES-256-GCM bound to `vaultId` via AAD.
 */
export async function wrapVaultItemKeyWithPassphrase(
  vaultId: string,
  keyHex: string,
  passphrase: string,
): Promise<string> {
  const cleanVaultId = vaultId.trim();
  if (cleanVaultId.length === 0) {
    throw new Error("Standalone vaultId must not be empty.");
  }
  validateNewStandalonePassphrase(passphrase);

  const subtle = requireSubtleCrypto();
  const rawKey = hexToOwnedKeyBytes(keyHex);
  const aad = utf8ToOwnedBytes(`${AAD_PREFIX}${cleanVaultId}`);
  const salt = randomOwnedBytes(SALT_BYTES);
  const iv = randomOwnedBytes(IV_BYTES);

  try {
    const kek = await deriveStandaloneKek(
      subtle,
      passphrase,
      salt,
      STANDALONE_PBKDF2_ITERATIONS,
      "encrypt",
    );
    const encrypted = await subtle.encrypt(
      {
        name: "AES-GCM",
        iv: iv.buffer,
        additionalData: aad.buffer,
      },
      kek,
      rawKey.buffer,
    );
    const envelope: StandaloneWrappedKeyEnvelope = {
      v: STANDALONE_KEY_ENVELOPE_VERSION,
      kdf: "pbkdf2-sha256",
      iterations: STANDALONE_PBKDF2_ITERATIONS,
      saltB64: bytesToBase64(salt.view),
      ivB64: bytesToBase64(iv.view),
      ctB64: bytesToBase64(new Uint8Array(encrypted)),
    };
    return JSON.stringify(envelope);
  } finally {
    rawKey.view.fill(0);
    aad.view.fill(0);
  }
}

/**
 * Authenticate `passphrase` and unwrap a persisted `StandaloneWrappedKeyEnvelope` back to
 * the 32-byte lowercase hex `VaultItemKey`. Fails closed on any wrong passphrase, AAD mismatch,
 * KDF downgrade, or malformed envelope.
 */
export async function unwrapVaultItemKeyWithPassphrase(
  vaultId: string,
  envelopeJson: string,
  passphrase: string,
): Promise<string> {
  const cleanVaultId = vaultId.trim();
  if (cleanVaultId.length === 0) {
    throw new Error("Standalone vaultId must not be empty.");
  }
  if (typeof passphrase !== "string" || passphrase.length === 0) {
    throw new Error("Standalone Mode passphrase is required to unlock.");
  }
  const subtle = requireSubtleCrypto();

  let parsed: Partial<StandaloneWrappedKeyEnvelope>;
  try {
    parsed = JSON.parse(envelopeJson) as Partial<StandaloneWrappedKeyEnvelope>;
  } catch {
    throw new Error("Standalone Mode vault key envelope is invalid or unauthenticated.");
  }

  if (
    typeof parsed !== "object" ||
    parsed === null ||
    parsed.v !== STANDALONE_KEY_ENVELOPE_VERSION ||
    parsed.kdf !== "pbkdf2-sha256" ||
    typeof parsed.iterations !== "number" ||
    !Number.isInteger(parsed.iterations) ||
    parsed.iterations < STANDALONE_PBKDF2_ITERATIONS ||
    typeof parsed.saltB64 !== "string" ||
    typeof parsed.ivB64 !== "string" ||
    typeof parsed.ctB64 !== "string"
  ) {
    throw new Error("Standalone Mode vault key envelope failed schema or KDF policy validation.");
  }

  const salt = base64ToOwnedBytes(parsed.saltB64);
  const iv = base64ToOwnedBytes(parsed.ivB64);
  const ct = base64ToOwnedBytes(parsed.ctB64);
  if (
    salt === null ||
    salt.view.byteLength !== SALT_BYTES ||
    iv === null ||
    iv.view.byteLength !== IV_BYTES ||
    ct === null ||
    ct.view.byteLength !== KEY_BYTES + GCM_TAG_BYTES
  ) {
    throw new Error("Standalone Mode vault key envelope has invalid cryptographic parameters.");
  }

  const aad = utf8ToOwnedBytes(`${AAD_PREFIX}${cleanVaultId}`);
  try {
    const kek = await deriveStandaloneKek(subtle, passphrase, salt, parsed.iterations, "decrypt");
    let decryptedBuf: ArrayBuffer;
    try {
      decryptedBuf = await subtle.decrypt(
        {
          name: "AES-GCM",
          iv: iv.buffer,
          additionalData: aad.buffer,
        },
        kek,
        ct.buffer,
      );
    } catch {
      throw new Error("Incorrect Standalone Mode passphrase or tampered vault key.");
    }

    const plainKey = new Uint8Array(decryptedBuf);
    try {
      if (plainKey.byteLength !== KEY_BYTES) {
        throw new Error("Unwrapped Standalone VaultItemKey has unexpected length.");
      }
      return bytesToHex(plainKey);
    } finally {
      plainKey.fill(0);
    }
  } finally {
    aad.view.fill(0);
  }
}
