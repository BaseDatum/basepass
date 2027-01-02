// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

/**
 * Pure frame-context, top-origin, popup-fill, and passkey-bridge security helpers
 * (`extension/src/content/frame_security.ts`).
 *
 * Security invariants:
 *   - NEVER falls back to `document.referrer` or `window.location.href` when reading
 *     `window.top.location.href` fails with a cross-origin `SecurityError`.
 *   - Unconditionally refuses `APPLY_FILL_FROM_POPUP` inside any non-top frame.
 *   - Derives `userGesture` strictly from live `navigator.userActivation?.isActive`.
 *   - Zero references to vault payloads, browser storage, or WASM clients.
 */

import type {
  PasskeyCreateReply,
  PasskeyGetReply,
  SerializedPasskeyCreateOptions,
  SerializedPasskeyGetOptions,
} from "../shared/messages.ts";
import { classifyPageSecurity } from "../shared/uri_policy.ts";

export const PASSKEY_BRIDGE_CHANNEL = "com.basedatum.arxiph.webauthn.bridge.v1" as const;

export interface NavigatorActivationLike {
  readonly userActivation?: {
    readonly isActive?: boolean;
  };
}

export interface PasskeyRelayRuntime {
  sendMessage<TResponse = unknown>(message: unknown): Promise<TResponse>;
}

export interface PasskeyBridgeInboundMessage {
  readonly channel?: string;
  readonly direction?: string;
  readonly requestId?: string;
  readonly action?: string;
  readonly options?: unknown;
}

export interface FrameWindowLike {
  readonly top: FrameWindowLike | null;
  readonly location: { readonly href: string };
}

/**
 * Read the browser's live `navigator.userActivation?.isActive` flag for passkey relay gating.
 * Fails closed (`false`) when `navigator` or `userActivation` is unavailable.
 */
export function hasActiveUserGesture(nav?: NavigatorActivationLike | null): boolean {
  const target =
    nav !== undefined
      ? nav
      : typeof navigator !== "undefined"
        ? (navigator as Navigator & NavigatorActivationLike)
        : null;
  return Boolean(target?.userActivation?.isActive ?? false);
}

/**
 * Return `true` strictly when executing inside the top-level browsing context (`window.top === window`).
 * Fails closed (`false`) on cross-origin `SecurityError` or missing `window`.
 */
export function isTopFrameContext(win?: FrameWindowLike | null): boolean {
  const target =
    win !== undefined
      ? win
      : typeof window !== "undefined"
        ? (window as unknown as FrameWindowLike)
        : null;
  if (target === null) {
    return false;
  }
  try {
    return target.top === target;
  } catch {
    return false;
  }
}

/**
 * Read the top-level page URL when readable (same-origin top frame or top frame itself).
 *
 * Returns `null` whenever `window.top` is cross-origin or unreadable — NEVER falls back
 * to `document.referrer` (attacker-controlled via `Referrer-Policy: no-referrer` or
 * self-navigation) or `window.location.href`.
 */
export function getTopPageUrl(win?: FrameWindowLike | null): string | null {
  const target =
    win !== undefined
      ? win
      : typeof window !== "undefined"
        ? (window as unknown as FrameWindowLike)
        : null;
  if (target === null) {
    return null;
  }
  try {
    if (target.top === null) {
      return null;
    }
    if (target.top === target) {
      return target.location.href;
    }
    return target.top.location.href;
  } catch {
    return null;
  }
}

/**
 * Evaluate whether a frame is permitted to accept a popup/shortcut `APPLY_FILL_FROM_POPUP`
 * instruction. Unconditionally refuses non-top frames (`!isTopFrame`), unreadable top URLs,
 * non-HTTP(S) pages, and unconfirmed insecure HTTP pages so top-frame credentials are never
 * pushed into any embedded iframe.
 */
export function evaluatePopupFillFrameSecurity(
  pageUrl: string | null,
  frameUrl: string,
  isTopFrame: boolean,
  allowInsecureHttp: boolean,
): { readonly allowed: boolean; readonly error?: string } {
  if (!isTopFrame) {
    return {
      allowed: false,
      error: "Refusing to push top-frame credentials into a cross-origin or embedded iframe.",
    };
  }
  if (pageUrl === null || pageUrl.length === 0) {
    return {
      allowed: false,
      error: "Unable to verify top-frame origin for autofill.",
    };
  }
  const sec = classifyPageSecurity(pageUrl, frameUrl, isTopFrame);
  if (!sec.eligible) {
    return { allowed: false, error: sec.warning ?? "Page not eligible for autofill." };
  }
  if (sec.isCrossOriginFrame) {
    return {
      allowed: false,
      error: sec.warning ?? "Refusing to push top-frame credentials into a cross-origin iframe.",
    };
  }
  if (sec.isInsecureHttp && !allowInsecureHttp) {
    return {
      allowed: false,
      error: sec.warning ?? "Page uses unencrypted HTTP and requires explicit confirmation.",
    };
  }
  return { allowed: true };
}

/**
 * Relay a single validated MAIN-world passkey bridge message to the background worker using
 * live `navigator.userActivation?.isActive` (never hardcoding `userGesture: true`).
 *
 * Refuses any non-top-frame context (`isTopFrame === false` or browser subframe) so iframes
 * cannot bypass WebAuthn `Permissions-Policy` or forge `crossOrigin: false` assertions.
 */
export async function relayPasskeyBridgeMessage(
  data: PasskeyBridgeInboundMessage | null | undefined,
  origin: string,
  runtime: PasskeyRelayRuntime,
  postResponse: (envelope: Record<string, unknown>, targetOrigin: string) => void,
  nav?: NavigatorActivationLike | null,
  isTopFrame?: boolean,
): Promise<boolean> {
  const effectiveIsTopFrame =
    isTopFrame !== undefined
      ? isTopFrame
      : typeof window !== "undefined"
        ? isTopFrameContext()
        : true;
  if (!effectiveIsTopFrame) {
    return false;
  }

  if (
    data === null ||
    data === undefined ||
    typeof data !== "object" ||
    data.channel !== PASSKEY_BRIDGE_CHANNEL ||
    data.direction !== "page_to_extension" ||
    typeof data.requestId !== "string"
  ) {
    return false;
  }

  const requestId = data.requestId;
  const userGesture = hasActiveUserGesture(nav);

  if (data.action === "create") {
    try {
      const reply = await runtime.sendMessage<PasskeyCreateReply>({
        type: "PASSKEY_CREATE_REQUEST",
        origin,
        options: data.options as SerializedPasskeyCreateOptions,
        userGesture,
      });
      postResponse(
        {
          channel: PASSKEY_BRIDGE_CHANNEL,
          direction: "extension_to_page",
          requestId,
          ok: reply.ok,
          fallbackToBrowser: reply.fallbackToBrowser,
          error: reply.error,
          payload: reply.ok ? reply : undefined,
        },
        origin,
      );
    } catch (err) {
      postResponse(
        {
          channel: PASSKEY_BRIDGE_CHANNEL,
          direction: "extension_to_page",
          requestId,
          ok: false,
          fallbackToBrowser: true,
          error: err instanceof Error ? err.message : "Passkey bridge relay failed.",
        },
        origin,
      );
    }
    return true;
  }

  if (data.action === "get") {
    try {
      const reply = await runtime.sendMessage<PasskeyGetReply>({
        type: "PASSKEY_GET_REQUEST",
        origin,
        options: data.options as SerializedPasskeyGetOptions,
        userGesture,
      });
      postResponse(
        {
          channel: PASSKEY_BRIDGE_CHANNEL,
          direction: "extension_to_page",
          requestId,
          ok: reply.ok,
          fallbackToBrowser: reply.fallbackToBrowser,
          error: reply.error,
          payload: reply.ok ? reply : undefined,
        },
        origin,
      );
    } catch (err) {
      postResponse(
        {
          channel: PASSKEY_BRIDGE_CHANNEL,
          direction: "extension_to_page",
          requestId,
          ok: false,
          fallbackToBrowser: true,
          error: err instanceof Error ? err.message : "Passkey bridge relay failed.",
        },
        origin,
      );
    }
    return true;
  }

  return false;
}
