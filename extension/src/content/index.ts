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
  QueryMatchesReply,
  RequestFillReply,
} from "../shared/messages.ts";
import { classifyPageSecurity } from "../shared/uri_policy.ts";
import { detectCredentialGroups } from "./detector.ts";
import type { DetectedCredentialGroup, InputElementLike } from "./detector.ts";
import { applySingleUseFill } from "./fill.ts";
import {
  evaluatePopupFillFrameSecurity,
  getTopPageUrl,
  hasActiveUserGesture,
  isTopFrameContext,
  relayPasskeyBridgeMessage,
} from "./frame_security.ts";
import type {
  FrameWindowLike,
  NavigatorActivationLike,
  PasskeyBridgeInboundMessage,
  PasskeyRelayRuntime,
} from "./frame_security.ts";
import { InlineAutofillOverlay } from "./overlay.ts";

export {
  evaluatePopupFillFrameSecurity,
  getTopPageUrl,
  hasActiveUserGesture,
  isTopFrameContext,
  relayPasskeyBridgeMessage,
};
export type {
  FrameWindowLike,
  NavigatorActivationLike,
  PasskeyBridgeInboundMessage,
  PasskeyRelayRuntime,
};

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
  const tokensCssUrl = ext.runtime.getURL("tokens/arxiph.css");

  const overlay = new InlineAutofillOverlay({
    tokensCssUrl,
    onSelectFill: ({ vaultId, itemId, allowInsecureHttp }) => {
      const targetGroup = activeGroup;
      if (targetGroup === null) {
        overlay.hide();
        return;
      }

      const pageUrl = getTopPageUrl() ?? "";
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
    const pageUrl = getTopPageUrl() ?? "";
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
      const isTopFrame = isTopFrameContext();
      const pageUrl = getTopPageUrl();
      const frameUrl = window.location.href;
      if (!isTopFrame || pageUrl === null) {
        return;
      }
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
    if (target instanceof HTMLElement && target.hasAttribute("data-arxiph-overlay")) {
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

  // Relay non-secret WebAuthn passkey requests from MAIN-world `passkey_hook.ts` to background
  // strictly in the top-level frame (matching `passkey_hook.js`'s `"all_frames": false` so
  // iframes cannot bypass WebAuthn Permissions-Policy or forge `crossOrigin: false`).
  if (isTopFrameContext()) {
    window.addEventListener("message", (event: MessageEvent) => {
      if (
        !isTopFrameContext() ||
        event.source !== window ||
        event.origin !== window.location.origin
      ) {
        return;
      }
      void relayPasskeyBridgeMessage(
        event.data as PasskeyBridgeInboundMessage | null,
        window.location.origin,
        ext.runtime,
        (envelope, targetOrigin) => {
          window.postMessage(envelope, targetOrigin);
        },
        undefined,
        true,
      );
    });
  }
}

bootstrapContentScript();
