// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

/**
 * Browser-verified `runtime.MessageSender` policy (`extension/src/background/sender_policy.ts`).
 *
 * Security invariants:
 *   - Whenever a WebExtension `MessageSenderLike` is supplied (always true in production
 *     `runtime.onMessage`), NEVER trust `pageUrl`, `frameUrl`, `isTopFrame`, or `origin`
 *     claimed inside the content-script payload.
 *   - Derive the authoritative frame URL, origin, top-frame status (`frameId === 0`), and
 *     top-level tab URL strictly from browser-supplied `sender.origin`, `sender.url`,
 *     `sender.frameId`, and `sender.tab?.url`.
 *   - Fail closed on missing/opaque origins, missing/negative `frameId`, or origin mismatches
 *     between `sender.origin`, `sender.url`, and (for `frameId === 0`) `sender.tab?.url`.
 *   - Refuse `POPUP_*` commands sent from any tab-hosted content script (`sender.tab !== undefined`).
 */

import type { MessageSenderLike } from "../shared/browser_api.ts";

const EXTENSION_PAGE_PROTOCOLS = new Set<string>([
  "chrome-extension:",
  "moz-extension:",
  "safari-web-extension:",
  "extension:",
]);

export interface ClaimedFrameInfo {
  readonly pageUrl: string;
  readonly frameUrl: string;
  readonly isTopFrame: boolean;
}

export type FrameContextResolution =
  | {
      readonly ok: true;
      readonly pageUrl: string | null;
      readonly frameUrl: string;
      readonly frameOrigin: string | null;
      readonly isTopFrame: boolean;
      readonly frameId: number | null;
      readonly verifiedByBrowser: boolean;
    }
  | {
      readonly ok: false;
      readonly error: string;
    };

export type PasskeyOriginResolution =
  | {
      readonly ok: true;
      readonly origin: string;
    }
  | {
      readonly ok: false;
      readonly error: string;
    };

function tryParseUrl(raw: string | undefined): URL | null {
  if (raw === undefined || raw.length === 0) {
    return null;
  }
  try {
    return new URL(raw);
  } catch {
    return null;
  }
}

function parseNonOpaqueOrigin(raw: string | undefined): URL | null {
  if (raw === undefined || raw.length === 0 || raw === "null") {
    return null;
  }
  const parsed = tryParseUrl(raw);
  if (parsed === null || parsed.origin === "null" || parsed.origin !== raw) {
    return null;
  }
  return parsed;
}

/**
 * Return `true` iff a `POPUP_*` message sender is authorized (either an extension page
 * without `sender.tab`, or an internal/test call where `sender === undefined`).
 * Rejects any content script running inside a web tab (`sender.tab !== undefined`).
 */
export function isPopupSenderAuthorized(sender?: MessageSenderLike): boolean {
  if (sender === undefined) {
    return true;
  }
  if (sender.tab !== undefined) {
    return false;
  }
  if (sender.url !== undefined && sender.url.length > 0) {
    const parsed = tryParseUrl(sender.url);
    if (parsed === null || !EXTENSION_PAGE_PROTOCOLS.has(parsed.protocol.toLowerCase())) {
      return false;
    }
  }
  return true;
}

/**
 * Resolve the authoritative `(pageUrl, frameUrl, isTopFrame)` tuple for a content-script
 * message. Ignores content-reported URLs whenever `sender` is present, and fails closed
 * when `requireVerifiedSender` is `true` and `sender` is absent or incomplete.
 */
export function resolveVerifiedFrameContext(
  sender: MessageSenderLike | undefined,
  claimed: ClaimedFrameInfo,
  requireVerifiedSender: boolean,
): FrameContextResolution {
  if (sender === undefined) {
    if (requireVerifiedSender) {
      return { ok: false, error: "Missing verified browser message sender." };
    }
    const parsedClaimedFrame = tryParseUrl(claimed.frameUrl);
    const claimedOrigin =
      parsedClaimedFrame !== null && parsedClaimedFrame.origin !== "null"
        ? parsedClaimedFrame.origin
        : null;
    return {
      ok: true,
      pageUrl: claimed.pageUrl.length > 0 ? claimed.pageUrl : null,
      frameUrl: claimed.frameUrl,
      frameOrigin: claimedOrigin,
      isTopFrame: claimed.isTopFrame,
      frameId: null,
      verifiedByBrowser: false,
    };
  }

  if (
    typeof sender.frameId !== "number" ||
    !Number.isInteger(sender.frameId) ||
    sender.frameId < 0
  ) {
    return { ok: false, error: "Unverified frame identifier on content script message." };
  }

  const hasUrl = sender.url !== undefined && sender.url.length > 0;
  const hasOrigin = sender.origin !== undefined && sender.origin.length > 0;
  const parsedUrl = hasUrl ? tryParseUrl(sender.url) : null;
  const parsedOrigin = hasOrigin ? parseNonOpaqueOrigin(sender.origin) : null;

  if (hasUrl && parsedUrl === null) {
    return { ok: false, error: "Invalid browser-reported sender URL." };
  }
  if (hasOrigin && parsedOrigin === null) {
    return { ok: false, error: "Opaque or invalid browser-reported sender origin." };
  }
  if (parsedUrl === null && parsedOrigin === null) {
    return { ok: false, error: "Missing browser-verified sender URL or origin." };
  }
  if (parsedUrl !== null && parsedOrigin !== null && parsedUrl.origin !== parsedOrigin.origin) {
    return { ok: false, error: "Sender URL origin does not match sender.origin." };
  }

  const effectiveUrl = (parsedUrl ?? parsedOrigin) as URL;
  const frameUrl = parsedUrl !== null ? parsedUrl.href : (sender.origin as string);
  const frameOrigin = effectiveUrl.origin === "null" ? null : effectiveUrl.origin;
  const isTopFrame = sender.frameId === 0;

  if (isTopFrame) {
    if (sender.tab?.url !== undefined && sender.tab.url.length > 0) {
      const parsedTab = tryParseUrl(sender.tab.url);
      if (parsedTab === null || (frameOrigin !== null && parsedTab.origin !== frameOrigin)) {
        return { ok: false, error: "Top-frame sender origin does not match tab URL." };
      }
    }
    return {
      ok: true,
      pageUrl: frameUrl,
      frameUrl,
      frameOrigin,
      isTopFrame: true,
      frameId: 0,
      verifiedByBrowser: true,
    };
  }

  const tabUrl =
    sender.tab?.url !== undefined && sender.tab.url.length > 0 ? sender.tab.url : null;
  return {
    ok: true,
    pageUrl: tabUrl,
    frameUrl,
    frameOrigin,
    isTopFrame: false,
    frameId: sender.frameId,
    verifiedByBrowser: true,
  };
}

/**
 * Resolve the authoritative top-frame WebAuthn origin for `PASSKEY_CREATE_REQUEST` and
 * `PASSKEY_GET_REQUEST`. Enforces `sender.frameId === 0` whenever `sender` is present
 * (or required), and derives the origin exclusively from `sender.origin` / `sender.url`.
 */
export function resolveVerifiedPasskeyOrigin(
  sender: MessageSenderLike | undefined,
  claimedOrigin: string,
  requireVerifiedSender: boolean,
): PasskeyOriginResolution {
  if (sender === undefined) {
    if (requireVerifiedSender) {
      return { ok: false, error: "Missing verified browser message sender for passkey request." };
    }
    return { ok: true, origin: claimedOrigin };
  }

  const resolved = resolveVerifiedFrameContext(
    sender,
    { pageUrl: claimedOrigin, frameUrl: claimedOrigin, isTopFrame: false },
    true,
  );
  if (!resolved.ok) {
    return { ok: false, error: resolved.error };
  }
  if (!resolved.isTopFrame || resolved.frameId !== 0) {
    return {
      ok: false,
      error: "WebAuthn passkey requests are only permitted from the top-level frame.",
    };
  }
  if (resolved.frameOrigin === null) {
    return { ok: false, error: "Opaque origin is not permitted for WebAuthn passkeys." };
  }
  return { ok: true, origin: resolved.frameOrigin };
}
