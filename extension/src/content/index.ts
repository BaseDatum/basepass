// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

/**
 * Isolated-world MV3 content script entrypoint (`extension/src/content/index.ts`).
 *
 * Security invariants (Wave 4 Contract §6.7.2):
 *   - NEVER stores, caches, or logs passwords, TOTP codes, notes, or pairing keys.
 *   - Queries ONLY non-secret metadata from the background worker (`QUERY_MATCHES`).
 *   - Displays matching items inside an isolated Closed Shadow DOM overlay.
 *   - Requests single-use fill instructions strictly on explicit user click (`userGesture: true`),
 *     writes them immediately into the eligible native `<input>` elements, and discards references.
 *   - Relays non-secret WebAuthn passkey requests between `passkey_hook.ts` and the background worker.
 */

import { getWebExtensionApi } from "../shared/browser_api.ts";
import type {
  ContentApplyFillMessage,
  PasskeyCreateReply,
  PasskeyGetReply,
  QueryMatchesReply,
  RequestFillReply,
  SerializedPasskeyCreateOptions,
  SerializedPasskeyGetOptions,
} from "../shared/messages.ts";
import { classifyPageSecurity } from "../shared/uri_policy.ts";
import { detectCredentialGroups } from "./detector.ts";
import type { DetectedCredentialGroup, InputElementLike } from "./detector.ts";
import { applySingleUseFill } from "./fill.ts";
import { InlineAutofillOverlay } from "./overlay.ts";

const PASSKEY_BRIDGE_CHANNEL = "com.basedatum.cipharx.webauthn.bridge.v1" as const;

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
 * Evaluate whether a frame is permitted to accept a popup/shortcut `APPLY_FILL_FROM_POPUP`
 * instruction. Refuses non-HTTP(S) pages, unconfirmed insecure HTTP pages, and cross-origin
 * iframes (so top-frame credentials are never silently pushed into embedded third-party frames).
 */
export function evaluatePopupFillFrameSecurity(
  pageUrl: string,
  frameUrl: string,
  isTopFrame: boolean,
  allowInsecureHttp: boolean,
): { readonly allowed: boolean; readonly error?: string } {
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
 */
export async function relayPasskeyBridgeMessage(
  data: PasskeyBridgeInboundMessage | null | undefined,
  origin: string,
  runtime: PasskeyRelayRuntime,
  postResponse: (envelope: Record<string, unknown>, targetOrigin: string) => void,
  nav?: NavigatorActivationLike | null,
): Promise<boolean> {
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

function getTopPageUrl(): string {
  try {
    if (window.top !== null && window.top !== window) {
      return window.top.location.href;
    }
  } catch {
    // Cross-origin top frame: fall back to document.referrer or active frame URL.
    if (document.referrer.length > 0) {
      return document.referrer;
    }
  }
  return window.location.href;
}

function isTopFrameContext(): boolean {
  try {
    return window.top === window;
  } catch {
    return false;
  }
}

function collectPageInputs(): InputElementLike[] {
  return Array.from(document.querySelectorAll("input")) as unknown as InputElementLike[];
}

function findGroupForInput(
  groups: readonly DetectedCredentialGroup[],
  target: EventTarget | null,
): DetectedCredentialGroup | null {
  for (const group of groups) {
    if (
      group.usernameInput === target ||
      group.passwordInput === target ||
      group.otpInput === target
    ) {
      return group;
    }
  }
  return null;
}

function bootstrapContentScript(): void {
  const ext = getWebExtensionApi();
  if (ext === null || typeof document === "undefined" || typeof window === "undefined") {
    return;
  }

  let activeGroup: DetectedCredentialGroup | null = null;
  const tokensCssUrl = ext.runtime.getURL("tokens/cipharx.css");

  const overlay = new InlineAutofillOverlay({
    tokensCssUrl,
    onSelectFill: ({ vaultId, itemId, allowInsecureHttp }) => {
      const targetGroup = activeGroup;
      if (targetGroup === null) {
        overlay.hide();
        return;
      }

      const pageUrl = getTopPageUrl();
      const frameUrl = window.location.href;
      const isTopFrame = isTopFrameContext();

      void ext.runtime
        .sendMessage<RequestFillReply>({
          type: "REQUEST_FILL",
          vaultId,
          itemId,
          pageUrl,
          frameUrl,
          isTopFrame,
          userGesture: true,
          allowInsecureHttp,
          targetKind:
            targetGroup.passwordInput === null && targetGroup.otpInput !== null ? "totp" : "login",
        })
        .then((reply) => {
          if (reply.ok && reply.instruction !== undefined) {
            applySingleUseFill(targetGroup, reply.instruction);
          }
          overlay.hide();
        })
        .catch(() => {
          overlay.hide();
        });
    },
  });

  const handleFieldFocus = (event: FocusEvent): void => {
    const groups = detectCredentialGroups(collectPageInputs());
    const matchedGroup = findGroupForInput(groups, event.target);
    if (matchedGroup === null) {
      return;
    }
    activeGroup = matchedGroup;

    const anchor = event.target as unknown as InputElementLike;
    const rect = anchor.getBoundingClientRect();
    const pageUrl = getTopPageUrl();
    const frameUrl = window.location.href;
    const isTopFrame = isTopFrameContext();

    void ext.runtime
      .sendMessage<QueryMatchesReply>({
        type: "QUERY_MATCHES",
        pageUrl,
        frameUrl,
        isTopFrame,
      })
      .then((reply) => {
        const renderState: {
          paired: boolean;
          locked: boolean;
          hostAvailable: boolean;
          security: QueryMatchesReply["security"];
          matches: QueryMatchesReply["matches"];
          error?: string;
        } = {
          paired: reply.paired,
          locked: reply.locked,
          hostAvailable: reply.hostAvailable,
          security: reply.security,
          matches: reply.matches,
        };
        if (reply.error !== undefined) {
          renderState.error = reply.error;
        }
        overlay.show(
          {
            left: rect.left ?? 0,
            bottom: rect.bottom ?? rect.height,
          },
          renderState,
        );
      })
      .catch(() => {
        overlay.hide();
      });
  };

  document.addEventListener("focusin", handleFieldFocus, true);

  // Detect login form submission on secure top-frame pages and offer a Closed Shadow DOM
  // save prompt requiring explicit trusted user confirmation (zero browser storage).
  document.addEventListener(
    "submit",
    (ev: SubmitEvent) => {
      const pageUrl = getTopPageUrl();
      const frameUrl = window.location.href;
      const isTopFrame = isTopFrameContext();
      const sec = classifyPageSecurity(pageUrl, frameUrl, isTopFrame);
      if (!sec.eligible || !sec.secure || sec.isCrossOriginFrame) {
        return;
      }

      const formEl = ev.target instanceof HTMLFormElement ? ev.target : null;
      const scopedInputs =
        formEl !== null
          ? (Array.from(formEl.querySelectorAll("input")) as unknown as InputElementLike[])
          : collectPageInputs();
      const groups = detectCredentialGroups(scopedInputs);
      const loginGroup = groups.find(
        (group) =>
          group.passwordInput !== null && group.passwordInput.value.trim().length > 0,
      );
      if (loginGroup === undefined || loginGroup.passwordInput === null) {
        return;
      }

      const capturedUsername = loginGroup.usernameInput?.value.trim() ?? "";
      const capturedPassword = loginGroup.passwordInput.value;
      const siteTitle =
        (document.title || "").trim() ||
        (() => {
          try {
            return new URL(pageUrl).hostname;
          } catch {
            return "Website Login";
          }
        })();

      void ext.runtime.sendMessage({
        type: "AUTOSAVE_LOGIN_CANDIDATE",
        pageUrl,
        frameUrl,
        isTopFrame,
        title: siteTitle,
        username: capturedUsername,
        password: capturedPassword,
      });

      overlay.showSavePrompt({
        title: siteTitle,
        username: capturedUsername,
        onConfirmSave: () => {
          void ext.runtime.sendMessage({
            type: "AUTOSAVE_CONFIRM_SAVE",
            pageUrl,
            title: siteTitle,
            username: capturedUsername,
            password: capturedPassword,
            userGesture: true,
          });
        },
        onDismiss: () => {
          void ext.runtime.sendMessage({ type: "POPUP_DISMISS_PENDING_AUTOSAVE" });
        },
      });
    },
    true,
  );

  document.addEventListener("keydown", (ev) => {
    if (ev.key === "Escape") {
      overlay.hide();
    }
  });
  document.addEventListener("click", (ev) => {
    const target = ev.target as Node | null;
    if (target instanceof HTMLElement && target.hasAttribute("data-cipharx-overlay")) {
      return;
    }
    if (target instanceof HTMLInputElement) {
      return;
    }
    overlay.hide();
  });

  // Handle single-use fill instructions initiated explicitly from the toolbar popup.
  ext.runtime.onMessage.addListener((rawMessage, _sender, sendResponse) => {
    if (
      typeof rawMessage !== "object" ||
      rawMessage === null ||
      (rawMessage as Partial<ContentApplyFillMessage>).type !== "APPLY_FILL_FROM_POPUP"
    ) {
      return false;
    }

    const msg = rawMessage as ContentApplyFillMessage;
    const frameCheck = evaluatePopupFillFrameSecurity(
      getTopPageUrl(),
      window.location.href,
      isTopFrameContext(),
      msg.allowInsecureHttp,
    );
    if (!frameCheck.allowed) {
      sendResponse({ ok: false, error: frameCheck.error ?? "Page not eligible for autofill." });
      return false;
    }

    const groups = detectCredentialGroups(collectPageInputs());
    const targetGroup = activeGroup ?? groups[0] ?? null;
    if (targetGroup === null) {
      sendResponse({ ok: false, error: "No eligible login form found on this page." });
      return false;
    }

    const outcome = applySingleUseFill(targetGroup, msg.instruction);
    overlay.hide();
    sendResponse({ ok: outcome.filledUsername || outcome.filledSecret || outcome.filledTotp });
    return false;
  });

  // Relay non-secret WebAuthn passkey requests from MAIN-world `passkey_hook.ts` to background.
  window.addEventListener("message", (event: MessageEvent) => {
    if (event.source !== window || event.origin !== window.location.origin) {
      return;
    }
    void relayPasskeyBridgeMessage(
      event.data as PasskeyBridgeInboundMessage | null,
      window.location.origin,
      ext.runtime,
      (envelope, targetOrigin) => {
        window.postMessage(envelope, targetOrigin);
      },
    );
  });
}

bootstrapContentScript();
