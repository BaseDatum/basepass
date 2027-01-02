// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

/**
 * MAIN-world WebAuthn `navigator.credentials` bridge (`extension/src/content/passkey_hook.ts`).
 *
 * Security invariants:
 *   - Runs in the page's MAIN world strictly to intercept `publicKey` calls on
 *     `navigator.credentials.create` / `navigator.credentials.get` and forward non-secret
 *     WebAuthn ceremony parameters to Arxiph's isolated content script via `window.postMessage`.
 *   - Holds ZERO secrets, ZERO keys, and ZERO vault metadata.
 *   - Preserves every Relying Party `pubKeyCredParams` COSE algorithm (including post-quantum
 *     `ML-DSA-65 (-49)` and `ML-DSA-44 (-48)`) so Arxiph Desktop selects PQ passkeys
 *     whenever the site supports them.
 *   - Falls back cleanly to the browser's native `navigator.credentials` when Arxiph is
 *     unpaired, locked, declined, or has no matching passkey.
 */

export const PASSKEY_BRIDGE_CHANNEL = "com.basedatum.arxiph.webauthn.bridge.v1" as const;

interface BridgeRequestEnvelope {
  readonly channel: typeof PASSKEY_BRIDGE_CHANNEL;
  readonly direction: "page_to_extension";
  readonly requestId: string;
  readonly action: "create" | "get";
  readonly options: Record<string, unknown>;
}

interface BridgeResponseEnvelope {
  readonly channel: typeof PASSKEY_BRIDGE_CHANNEL;
  readonly direction: "extension_to_page";
  readonly requestId: string;
  readonly ok: boolean;
  readonly fallbackToBrowser?: boolean;
  readonly error?: string;
  readonly payload?: Record<string, unknown>;
}

export interface PrfEvalValuesInput {
  readonly first?: BufferSource;
  readonly second?: BufferSource;
}

export interface PrfExtensionInput {
  readonly eval?: PrfEvalValuesInput;
}

export interface ExtensionsWithPrf {
  readonly prf?: PrfExtensionInput;
}

function isBufferSource(value: unknown): value is BufferSource {
  return value instanceof ArrayBuffer || ArrayBuffer.isView(value);
}

/**
 * Extract optional WebAuthn PRF `extensions.prf.eval.{first,second}` inputs into base64url
 * no-pad strings for forwarding over the passkey bridge.
 */
export function extractPrfEvalInputs(extensions: unknown): {
  readonly prfEvalFirstB64?: string;
  readonly prfEvalSecondB64?: string;
} {
  if (typeof extensions !== "object" || extensions === null) {
    return {};
  }
  const prfEval = (extensions as ExtensionsWithPrf).prf?.eval;
  if (typeof prfEval !== "object" || prfEval === null) {
    return {};
  }
  const out: { prfEvalFirstB64?: string; prfEvalSecondB64?: string } = {};
  if (isBufferSource(prfEval.first)) {
    out.prfEvalFirstB64 = bufferSourceToBase64Url(prfEval.first);
  }
  if (isBufferSource(prfEval.second)) {
    out.prfEvalSecondB64 = bufferSourceToBase64Url(prfEval.second);
  }
  return out;
}

const MAX_CBOR_DEPTH = 32;
const CBOR_KEY_AUTH_DATA = [0x61, 0x75, 0x74, 0x68, 0x44, 0x61, 0x74, 0x61] as const;

function readCborUintArg(
  bytes: Uint8Array,
  offset: number,
  ai: number,
): { readonly value: number; readonly next: number } | null {
  if (ai < 24) {
    return { value: ai, next: offset };
  }
  if (ai === 24) {
    if (offset + 1 > bytes.length) return null;
    return { value: bytes[offset] ?? 0, next: offset + 1 };
  }
  if (ai === 25) {
    if (offset + 2 > bytes.length) return null;
    const value = ((bytes[offset] ?? 0) << 8) | (bytes[offset + 1] ?? 0);
    return { value, next: offset + 2 };
  }
  if (ai === 26) {
    if (offset + 4 > bytes.length) return null;
    const value =
      (((bytes[offset] ?? 0) << 24) >>> 0) +
      ((bytes[offset + 1] ?? 0) << 16) +
      ((bytes[offset + 2] ?? 0) << 8) +
      (bytes[offset + 3] ?? 0);
    return { value, next: offset + 4 };
  }
  if (ai === 27) {
    if (offset + 8 > bytes.length) return null;
    const hi =
      (((bytes[offset] ?? 0) << 24) >>> 0) +
      ((bytes[offset + 1] ?? 0) << 16) +
      ((bytes[offset + 2] ?? 0) << 8) +
      (bytes[offset + 3] ?? 0);
    const lo =
      (((bytes[offset + 4] ?? 0) << 24) >>> 0) +
      ((bytes[offset + 5] ?? 0) << 16) +
      ((bytes[offset + 6] ?? 0) << 8) +
      (bytes[offset + 7] ?? 0);
    // Reject values beyond IEEE-754 safe integer range.
    if (hi > 0x001f_ffff) return null;
    return { value: hi * 0x1_0000_0000 + lo, next: offset + 8 };
  }
  return null;
}

function skipCborItem(bytes: Uint8Array, offset: number, depth: number): number | null {
  if (depth > MAX_CBOR_DEPTH || offset >= bytes.length) {
    return null;
  }
  const initial = bytes[offset];
  if (initial === undefined) {
    return null;
  }
  const major = initial >> 5;
  const ai = initial & 0x1f;
  const cursor = offset + 1;

  if (major === 0 || major === 1) {
    const arg = readCborUintArg(bytes, cursor, ai);
    return arg === null ? null : arg.next;
  }

  if (major === 2 || major === 3) {
    if (ai === 31) {
      let pos = cursor;
      while (pos < bytes.length) {
        const b = bytes[pos];
        if (b === 0xff) return pos + 1;
        if (b === undefined || (b >> 5) !== major || (b & 0x1f) === 31) return null;
        const nextPos = skipCborItem(bytes, pos, depth + 1);
        if (nextPos === null) return null;
        pos = nextPos;
      }
      return null;
    }
    const arg = readCborUintArg(bytes, cursor, ai);
    if (arg === null || arg.next + arg.value > bytes.length) {
      return null;
    }
    return arg.next + arg.value;
  }

  if (major === 4) {
    if (ai === 31) {
      let pos = cursor;
      while (pos < bytes.length) {
        if (bytes[pos] === 0xff) return pos + 1;
        const nextPos = skipCborItem(bytes, pos, depth + 1);
        if (nextPos === null) return null;
        pos = nextPos;
      }
      return null;
    }
    const arg = readCborUintArg(bytes, cursor, ai);
    if (arg === null || arg.value > bytes.length - arg.next) {
      return null;
    }
    let pos = arg.next;
    for (let i = 0; i < arg.value; i += 1) {
      const nextPos = skipCborItem(bytes, pos, depth + 1);
      if (nextPos === null) return null;
      pos = nextPos;
    }
    return pos;
  }

  if (major === 5) {
    if (ai === 31) {
      let pos = cursor;
      while (pos < bytes.length) {
        if (bytes[pos] === 0xff) return pos + 1;
        const afterKey = skipCborItem(bytes, pos, depth + 1);
        if (afterKey === null) return null;
        const afterVal = skipCborItem(bytes, afterKey, depth + 1);
        if (afterVal === null) return null;
        pos = afterVal;
      }
      return null;
    }
    const arg = readCborUintArg(bytes, cursor, ai);
    if (arg === null || arg.value * 2 > bytes.length - arg.next) {
      return null;
    }
    let pos = arg.next;
    for (let i = 0; i < arg.value; i += 1) {
      const afterKey = skipCborItem(bytes, pos, depth + 1);
      if (afterKey === null) return null;
      const afterVal = skipCborItem(bytes, afterKey, depth + 1);
      if (afterVal === null) return null;
      pos = afterVal;
    }
    return pos;
  }

  if (major === 6) {
    const arg = readCborUintArg(bytes, cursor, ai);
    if (arg === null) return null;
    return skipCborItem(bytes, arg.next, depth + 1);
  }

  // Major 7: simple values and IEEE-754 floats.
  if (ai < 24) return cursor;
  if (ai === 24) return cursor + 1 <= bytes.length ? cursor + 1 : null;
  if (ai === 25) return cursor + 2 <= bytes.length ? cursor + 2 : null;
  if (ai === 26) return cursor + 4 <= bytes.length ? cursor + 4 : null;
  if (ai === 27) return cursor + 8 <= bytes.length ? cursor + 8 : null;
  return null;
}

function isAuthDataKey(bytes: Uint8Array, start: number, len: number): boolean {
  if (len !== CBOR_KEY_AUTH_DATA.length || start + len > bytes.length) {
    return false;
  }
  for (let i = 0; i < CBOR_KEY_AUTH_DATA.length; i += 1) {
    if (bytes[start + i] !== CBOR_KEY_AUTH_DATA[i]) {
      return false;
    }
  }
  return true;
}

/**
 * Minimal pure-TS CBOR map lookup extracting the `"authData"` byte string from a WebAuthn
 * `attestationObject`. Fails safely to an empty `ArrayBuffer` on malformed or missing input.
 */
export function extractAuthDataFromAttestationObject(
  attestationObject: ArrayBuffer | Uint8Array,
): ArrayBuffer {
  const bytes =
    attestationObject instanceof Uint8Array
      ? attestationObject
      : new Uint8Array(attestationObject);
  if (bytes.length === 0) {
    return new ArrayBuffer(0);
  }

  const header = bytes[0];
  if (header === undefined || (header >> 5) !== 5) {
    return new ArrayBuffer(0);
  }
  const ai = header & 0x1f;
  const indefinite = ai === 31;
  let count = 0;
  let pos = 1;

  if (!indefinite) {
    const arg = readCborUintArg(bytes, 1, ai);
    if (arg === null || arg.value * 2 > bytes.length - arg.next) {
      return new ArrayBuffer(0);
    }
    count = arg.value;
    pos = arg.next;
  }

  let processed = 0;
  while (pos < bytes.length) {
    if (indefinite) {
      if (bytes[pos] === 0xff) {
        break;
      }
    } else if (processed >= count) {
      break;
    }

    const keyByte = bytes[pos];
    if (keyByte === undefined) {
      return new ArrayBuffer(0);
    }
    const keyMajor = keyByte >> 5;
    const keyAi = keyByte & 0x1f;

    let matchedKey = false;
    let valOffset: number;

    if (keyMajor === 3 && keyAi !== 31) {
      const keyArg = readCborUintArg(bytes, pos + 1, keyAi);
      if (keyArg === null || keyArg.next + keyArg.value > bytes.length) {
        return new ArrayBuffer(0);
      }
      matchedKey = isAuthDataKey(bytes, keyArg.next, keyArg.value);
      valOffset = keyArg.next + keyArg.value;
    } else {
      const skippedKey = skipCborItem(bytes, pos, 1);
      if (skippedKey === null) {
        return new ArrayBuffer(0);
      }
      valOffset = skippedKey;
    }

    if (matchedKey) {
      if (valOffset >= bytes.length) {
        return new ArrayBuffer(0);
      }
      const valByte = bytes[valOffset];
      if (valByte === undefined || (valByte >> 5) !== 2) {
        return new ArrayBuffer(0);
      }
      const valAi = valByte & 0x1f;
      if (valAi === 31) {
        return new ArrayBuffer(0);
      }
      const valArg = readCborUintArg(bytes, valOffset + 1, valAi);
      if (valArg === null || valArg.next + valArg.value > bytes.length) {
        return new ArrayBuffer(0);
      }
      const out = new Uint8Array(valArg.value);
      out.set(bytes.subarray(valArg.next, valArg.next + valArg.value));
      return out.buffer;
    }

    const afterVal = skipCborItem(bytes, valOffset, 1);
    if (afterVal === null) {
      return new ArrayBuffer(0);
    }
    pos = afterVal;
    processed += 1;
  }

  return new ArrayBuffer(0);
}

function bufferSourceToBase64Url(source: BufferSource): string {
  const bytes =
    source instanceof ArrayBuffer
      ? new Uint8Array(source)
      : new Uint8Array(source.buffer, source.byteOffset, source.byteLength);
  let binary = "";
  for (let i = 0; i < bytes.byteLength; i += 1) {
    binary += String.fromCharCode(bytes[i] ?? 0);
  }
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

function base64UrlToArrayBuffer(b64url: string): ArrayBuffer {
  const padded = b64url.replace(/-/g, "+").replace(/_/g, "/");
  const mod = padded.length % 4;
  const normalized = mod === 0 ? padded : `${padded}${"=".repeat(4 - mod)}`;
  const binary = atob(normalized);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) {
    out[i] = binary.charCodeAt(i);
  }
  return out.buffer;
}

function randomRequestId(): string {
  const bytes = new Uint8Array(16);
  globalThis.crypto.getRandomValues(bytes);
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

function sendBridgeRequest(
  action: "create" | "get",
  options: Record<string, unknown>,
  timeoutMs = 95_000,
): Promise<BridgeResponseEnvelope> {
  return new Promise<BridgeResponseEnvelope>((resolve) => {
    const requestId = randomRequestId();
    const timer = setTimeout(() => {
      window.removeEventListener("message", onMessage);
      resolve({
        channel: PASSKEY_BRIDGE_CHANNEL,
        direction: "extension_to_page",
        requestId,
        ok: false,
        fallbackToBrowser: true,
        error: "Timed out waiting for Arxiph passkey bridge.",
      });
    }, timeoutMs);

    const onMessage = (event: MessageEvent): void => {
      if (event.source !== window || event.origin !== window.location.origin) {
        return;
      }
      const data = event.data as Partial<BridgeResponseEnvelope> | null;
      if (
        data === null ||
        typeof data !== "object" ||
        data.channel !== PASSKEY_BRIDGE_CHANNEL ||
        data.direction !== "extension_to_page" ||
        data.requestId !== requestId
      ) {
        return;
      }
      clearTimeout(timer);
      window.removeEventListener("message", onMessage);
      resolve(data as BridgeResponseEnvelope);
    };

    window.addEventListener("message", onMessage);
    const envelope: BridgeRequestEnvelope = {
      channel: PASSKEY_BRIDGE_CHANNEL,
      direction: "page_to_extension",
      requestId,
      action,
      options,
    };
    window.postMessage(envelope, window.location.origin);
  });
}

export function buildPublicKeyCredentialFromCreate(payload: Record<string, unknown>): Credential {
  const id = String(payload["credentialIdB64"] ?? "");
  const rawId = base64UrlToArrayBuffer(id);
  const attestationObject = base64UrlToArrayBuffer(String(payload["attestationObjectB64"] ?? ""));
  const clientDataJSON = base64UrlToArrayBuffer(String(payload["clientDataJsonB64"] ?? ""));
  const publicKeyBuf = base64UrlToArrayBuffer(String(payload["publicKeyB64"] ?? ""));
  const algorithm = Number(payload["algorithm"] ?? -7);
  const transports = Array.isArray(payload["transports"])
    ? (payload["transports"] as string[])
    : ["internal", "hybrid"];

  const authenticatorData =
    typeof payload["authenticatorDataB64"] === "string" &&
    payload["authenticatorDataB64"].length > 0
      ? base64UrlToArrayBuffer(payload["authenticatorDataB64"])
      : extractAuthDataFromAttestationObject(attestationObject);

  const prfEnabled = Boolean(payload["prfEnabled"]);
  const prfFirstB64 = typeof payload["prfFirstB64"] === "string" ? payload["prfFirstB64"] : undefined;

  const response = {
    clientDataJSON,
    attestationObject,
    getTransports: () => [...transports],
    getPublicKey: () => publicKeyBuf,
    getPublicKeyAlgorithm: () => algorithm,
    getAuthenticatorData: () => authenticatorData.slice(0),
  };

  const clientExtensionResults: Record<string, unknown> = {};
  if (prfEnabled) {
    clientExtensionResults["prf"] =
      prfFirstB64 !== undefined
        ? { enabled: true, results: { first: base64UrlToArrayBuffer(prfFirstB64) } }
        : { enabled: true };
  }

  return {
    id,
    rawId,
    type: "public-key",
    authenticatorAttachment: "platform",
    response,
    getClientExtensionResults: () => clientExtensionResults,
  } as unknown as Credential;
}

export function buildPublicKeyCredentialFromGet(payload: Record<string, unknown>): Credential {
  const id = String(payload["credentialIdB64"] ?? "");
  const rawId = base64UrlToArrayBuffer(id);
  const authenticatorData = base64UrlToArrayBuffer(String(payload["authenticatorDataB64"] ?? ""));
  const clientDataJSON = base64UrlToArrayBuffer(String(payload["clientDataJsonB64"] ?? ""));
  const signature = base64UrlToArrayBuffer(String(payload["signatureB64"] ?? ""));
  const userHandleB64 =
    typeof payload["userHandleB64"] === "string" ? payload["userHandleB64"] : undefined;
  const userHandle = userHandleB64 !== undefined ? base64UrlToArrayBuffer(userHandleB64) : null;

  const prfFirstB64 = typeof payload["prfFirstB64"] === "string" ? payload["prfFirstB64"] : undefined;
  const prfSecondB64 =
    typeof payload["prfSecondB64"] === "string" ? payload["prfSecondB64"] : undefined;

  const clientExtensionResults: Record<string, unknown> = {};
  if (prfFirstB64 !== undefined) {
    const results: Record<string, ArrayBuffer> = {
      first: base64UrlToArrayBuffer(prfFirstB64),
    };
    if (prfSecondB64 !== undefined) {
      results["second"] = base64UrlToArrayBuffer(prfSecondB64);
    }
    clientExtensionResults["prf"] = { results };
  }

  return {
    id,
    rawId,
    type: "public-key",
    authenticatorAttachment: "platform",
    response: {
      authenticatorData,
      clientDataJSON,
      signature,
      userHandle,
    },
    getClientExtensionResults: () => clientExtensionResults,
  } as unknown as Credential;
}

export function serializePasskeyCreateOptions(
  pk: PublicKeyCredentialCreationOptions,
  fallbackHostname: string,
): Record<string, unknown> {
  const rpId = pk.rp.id ?? fallbackHostname;
  const prfInputs = extractPrfEvalInputs(pk.extensions);
  const serialized: Record<string, unknown> = {
    rpId,
    rpName: pk.rp.name,
    userIdB64: bufferSourceToBase64Url(pk.user.id),
    userName: pk.user.name,
    userDisplayName: pk.user.displayName,
    challengeB64: bufferSourceToBase64Url(pk.challenge),
    pubKeyCredParams: pk.pubKeyCredParams.map((p) => p.alg),
    excludeCredentialIdsB64: (pk.excludeCredentials ?? []).map((c) =>
      bufferSourceToBase64Url(c.id),
    ),
    userVerification: pk.authenticatorSelection?.userVerification ?? "preferred",
    discoverable: pk.authenticatorSelection?.residentKey !== "discouraged",
  };
  if (prfInputs.prfEvalFirstB64 !== undefined) {
    serialized["prfEvalFirstB64"] = prfInputs.prfEvalFirstB64;
  }
  if (prfInputs.prfEvalSecondB64 !== undefined) {
    serialized["prfEvalSecondB64"] = prfInputs.prfEvalSecondB64;
  }
  return serialized;
}

export function serializePasskeyGetOptions(
  pk: PublicKeyCredentialRequestOptions,
  fallbackHostname: string,
): Record<string, unknown> {
  const rpId = pk.rpId ?? fallbackHostname;
  const prfInputs = extractPrfEvalInputs(pk.extensions);
  const serialized: Record<string, unknown> = {
    rpId,
    challengeB64: bufferSourceToBase64Url(pk.challenge),
    allowCredentialIdsB64: (pk.allowCredentials ?? []).map((c) => bufferSourceToBase64Url(c.id)),
    userVerification: pk.userVerification ?? "preferred",
  };
  if (prfInputs.prfEvalFirstB64 !== undefined) {
    serialized["prfEvalFirstB64"] = prfInputs.prfEvalFirstB64;
  }
  if (prfInputs.prfEvalSecondB64 !== undefined) {
    serialized["prfEvalSecondB64"] = prfInputs.prfEvalSecondB64;
  }
  return serialized;
}

/**
 * Return true when a WebAuthn `navigator.credentials.get` request must bypass the extension
 * interceptor and delegate directly to the browser's native implementation (e.g. page-load
 * `mediation: "conditional"` autofill UI, which runs without a user gesture and must never
 * throw `NotAllowedError`).
 */
export function shouldBypassPasskeyGet(options?: CredentialRequestOptions): boolean {
  return options?.mediation === "conditional";
}

function installPasskeyHook(): void {
  if (typeof navigator === "undefined" || !navigator.credentials) {
    return;
  }
  try {
    if (typeof window === "undefined" || window.top !== window) {
      return;
    }
  } catch {
    return;
  }
  const container = navigator.credentials as CredentialsContainer & {
    __arxiphHooked?: boolean;
  };
  if (container.__arxiphHooked) {
    return;
  }
  container.__arxiphHooked = true;

  const nativeCreate = container.create.bind(container);
  const nativeGet = container.get.bind(container);

  container.create = async (options?: CredentialCreationOptions): Promise<Credential | null> => {
    const pk = options?.publicKey;
    if (!pk) {
      return await nativeCreate(options);
    }

    const serialized = serializePasskeyCreateOptions(pk, window.location.hostname);

    const reply = await sendBridgeRequest("create", serialized);
    if (reply.ok && reply.payload !== undefined) {
      return buildPublicKeyCredentialFromCreate(reply.payload);
    }
    if (reply.fallbackToBrowser) {
      return await nativeCreate(options);
    }
    throw new DOMException(reply.error ?? "Arxiph passkey creation rejected", "NotAllowedError");
  };

  container.get = async (options?: CredentialRequestOptions): Promise<Credential | null> => {
    const pk = options?.publicKey;
    if (!pk || shouldBypassPasskeyGet(options)) {
      return await nativeGet(options);
    }

    const serialized = serializePasskeyGetOptions(pk, window.location.hostname);

    const reply = await sendBridgeRequest("get", serialized);
    if (reply.ok && reply.payload !== undefined) {
      return buildPublicKeyCredentialFromGet(reply.payload);
    }
    if (reply.fallbackToBrowser) {
      return await nativeGet(options);
    }
    throw new DOMException(reply.error ?? "Arxiph passkey assertion rejected", "NotAllowedError");
  };
}

installPasskeyHook();
