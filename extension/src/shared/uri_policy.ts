// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

/**
 * Page and iframe security classification for autofill gating (Wave 4 Contract §6.7.2).
 *
 * Enforces:
 *   - Disallowed schemes (`javascript:`, `data:`, `about:`, `file:`, `chrome:`, `moz-extension:`)
 *     are never eligible for credential autofill.
 *   - Unencrypted `http://` pages (except loopback `localhost` / `127.0.0.1` / `[::1]`)
 *     require an explicit warning + user acknowledgement before filling.
 *   - Cross-origin iframes (`frameOrigin !== topOrigin`) are flagged so autofill requires
 *     an explicit user click inside that frame and never triggers automatically.
 */

export interface PageSecurityClassification {
  readonly eligible: boolean;
  readonly secure: boolean;
  readonly isLocalhost: boolean;
  readonly isInsecureHttp: boolean;
  readonly isCrossOriginFrame: boolean;
  readonly origin: string | null;
  readonly frameOrigin: string | null;
  readonly warning: string | null;
}

function isLoopbackHost(hostname: string): boolean {
  const lower = hostname.toLowerCase();
  return lower === "localhost" || lower === "127.0.0.1" || lower === "[::1]" || lower === "::1";
}

function tryParseUrl(raw: string): URL | null {
  try {
    return new URL(raw);
  } catch {
    return null;
  }
}

/**
 * Classify whether a top-level page + active frame may receive credentials and what
 * explicit security warnings must be shown to the user before autofill.
 *
 * When `pageUrl` is `null` or empty (e.g. unreadable cross-origin `window.top`), fails closed
 * and marks any non-top frame as `isCrossOriginFrame: true`.
 */
export function classifyPageSecurity(
  pageUrl: string | null,
  frameUrl: string,
  isTopFrame: boolean,
): PageSecurityClassification {
  const parsedPage = pageUrl !== null && pageUrl.length > 0 ? tryParseUrl(pageUrl) : null;
  const parsedFrame = tryParseUrl(frameUrl);

  if (parsedPage === null || parsedFrame === null) {
    const frameOrigin =
      parsedFrame !== null &&
      (parsedFrame.protocol.toLowerCase() === "https:" ||
        parsedFrame.protocol.toLowerCase() === "http:") &&
      parsedFrame.origin !== "null"
        ? parsedFrame.origin
        : null;
    return {
      eligible: false,
      secure: false,
      isLocalhost: false,
      isInsecureHttp: false,
      isCrossOriginFrame: !isTopFrame,
      origin: null,
      frameOrigin,
      warning: !isTopFrame
        ? "Unable to verify top-level page origin for embedded cross-origin frame."
        : "Unsupported or invalid page URL.",
    };
  }

  const pageProtocol = parsedPage.protocol.toLowerCase();
  const frameProtocol = parsedFrame.protocol.toLowerCase();

  const allowedScheme =
    (pageProtocol === "https:" || pageProtocol === "http:") &&
    (frameProtocol === "https:" || frameProtocol === "http:");

  if (!allowedScheme || parsedPage.origin === "null" || parsedFrame.origin === "null") {
    return {
      eligible: false,
      secure: false,
      isLocalhost: false,
      isInsecureHttp: false,
      isCrossOriginFrame: !isTopFrame,
      origin: null,
      frameOrigin: null,
      warning: "Autofill is disabled on non-HTTP(S) or opaque-origin pages.",
    };
  }

  const isLocalhost =
    isLoopbackHost(parsedPage.hostname) && isLoopbackHost(parsedFrame.hostname);
  const isInsecureHttp =
    (pageProtocol === "http:" || frameProtocol === "http:") && !isLocalhost;
  const isCrossOriginFrame = !isTopFrame && parsedPage.origin !== parsedFrame.origin;
  const secure = !isInsecureHttp && !isCrossOriginFrame;

  let warning: string | null = null;
  if (isInsecureHttp && isCrossOriginFrame) {
    warning =
      "Warning: Insecure HTTP connection inside an embedded cross-origin frame. Verify this site before filling.";
  } else if (isInsecureHttp) {
    warning =
      "Warning: This page uses unencrypted HTTP. Your credentials may be exposed on the network.";
  } else if (isCrossOriginFrame) {
    warning = `Embedded sign-in frame (${parsedFrame.origin}) differs from page origin (${parsedPage.origin}). Click explicitly to fill.`;
  }

  return {
    eligible: true,
    secure,
    isLocalhost,
    isInsecureHttp,
    isCrossOriginFrame,
    origin: parsedPage.origin,
    frameOrigin: parsedFrame.origin,
    warning,
  };
}
