// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

/**
 * MAIN-world WebAuthn `navigator.credentials` bridge (`extension/src/content/passkey_hook.ts`).
 *
 * Security invariants:
 *   - Runs in the page's MAIN world strictly to intercept `publicKey` calls on
 *     `navigator.credentials.create` / `navigator.credentials.get` and forward non-secret
 *     WebAuthn ceremony parameters to BasePass's isolated content script via `window.postMessage`.
 *   - Holds ZERO secrets, ZERO keys, and ZERO vault metadata.
 *   - Preserves every Relying Party `pubKeyCredParams` COSE algorithm (including post-quantum
 *     `ML-DSA-65 (-49)` and `ML-DSA-44 (-48)`) so BasePass Desktop selects PQ passkeys
 *     whenever the site supports them.
 *   - Falls back cleanly to the browser's native `navigator.credentials` when BasePass is
 *     unpaired, locked, declined, or has no matching passkey.
 */

export const PASSKEY_BRIDGE_CHANNEL = "io.basepass.webauthn.bridge.v1" as const;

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
        error: "Timed out waiting for BasePass passkey bridge.",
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

function buildPublicKeyCredentialFromCreate(payload: Record<string, unknown>): Credential {
  const id = String(payload["credentialIdB64"] ?? "");
  const rawId = base64UrlToArrayBuffer(id);
  const attestationObject = base64UrlToArrayBuffer(String(payload["attestationObjectB64"] ?? ""));
  const clientDataJSON = base64UrlToArrayBuffer(String(payload["clientDataJsonB64"] ?? ""));
  const publicKeyBuf = base64UrlToArrayBuffer(String(payload["publicKeyB64"] ?? ""));
  const algorithm = Number(payload["algorithm"] ?? -7);
  const transports = Array.isArray(payload["transports"])
    ? (payload["transports"] as string[])
    : ["internal", "hybrid"];

  const prfEnabled = Boolean(payload["prfEnabled"]);
  const prfFirstB64 = typeof payload["prfFirstB64"] === "string" ? payload["prfFirstB64"] : undefined;

  const response = {
    clientDataJSON,
    attestationObject,
    getTransports: () => [...transports],
    getPublicKey: () => publicKeyBuf,
    getPublicKeyAlgorithm: () => algorithm,
    getAuthenticatorData: () => new ArrayBuffer(0),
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

function buildPublicKeyCredentialFromGet(payload: Record<string, unknown>): Credential {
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

function installPasskeyHook(): void {
  if (typeof navigator === "undefined" || !navigator.credentials) {
    return;
  }
  const container = navigator.credentials as CredentialsContainer & {
    __basepassHooked?: boolean;
  };
  if (container.__basepassHooked) {
    return;
  }
  container.__basepassHooked = true;

  const nativeCreate = container.create.bind(container);
  const nativeGet = container.get.bind(container);

  container.create = async (options?: CredentialCreationOptions): Promise<Credential | null> => {
    const pk = options?.publicKey;
    if (!pk) {
      return await nativeCreate(options);
    }

    const rpId = pk.rp.id ?? window.location.hostname;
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

    const reply = await sendBridgeRequest("create", serialized);
    if (reply.ok && reply.payload !== undefined) {
      return buildPublicKeyCredentialFromCreate(reply.payload);
    }
    if (reply.fallbackToBrowser) {
      return await nativeCreate(options);
    }
    throw new DOMException(reply.error ?? "BasePass passkey creation rejected", "NotAllowedError");
  };

  container.get = async (options?: CredentialRequestOptions): Promise<Credential | null> => {
    const pk = options?.publicKey;
    if (!pk) {
      return await nativeGet(options);
    }

    const rpId = pk.rpId ?? window.location.hostname;
    const serialized: Record<string, unknown> = {
      rpId,
      challengeB64: bufferSourceToBase64Url(pk.challenge),
      allowCredentialIdsB64: (pk.allowCredentials ?? []).map((c) => bufferSourceToBase64Url(c.id)),
      userVerification: pk.userVerification ?? "preferred",
    };

    const reply = await sendBridgeRequest("get", serialized);
    if (reply.ok && reply.payload !== undefined) {
      return buildPublicKeyCredentialFromGet(reply.payload);
    }
    if (reply.fallbackToBrowser) {
      return await nativeGet(options);
    }
    throw new DOMException(reply.error ?? "BasePass passkey assertion rejected", "NotAllowedError");
  };
}

installPasskeyHook();
