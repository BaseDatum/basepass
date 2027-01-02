// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

/**
 * Strictly typed message contracts between content scripts, popup UI, and the
 * background service worker.
 *
 * Security invariants (Wave 4 Contract Section 6.7.2):
 *   - `QUERY_MATCHES` returns strictly metadata-only `MatchCandidate` records
 *     (zero passwords, TOTP codes, notes, or custom field secrets).
 *   - `REQUEST_FILL` requires `userGesture === true` and returns a single-use
 *     fill instruction immediately consumed into the native `<input>` element
 *     and discarded by the content script.
 *   - Zero references to `ItemPayload` or `WasmIpcClient` appear in this file,
 *     so content scripts remain cleanly decoupled from vault payload internals.
 */

import type { PageSecurityClassification } from "./uri_policy.ts";

/** Non-secret item candidate surfaced to the Closed Shadow DOM autofill menu and popup. */
export interface MatchCandidate {
  readonly vaultId: string;
  readonly itemId: string;
  readonly itemType: string;
  readonly title: string;
  readonly subtitle: string | null;
  readonly hasTotp: boolean;
  readonly hasPasskey: boolean;
}

/** Single-use fill instruction returned strictly in response to an explicit user click. */
export interface SingleUseFillInstruction {
  readonly username: string | null;
  readonly secret: string | null;
  readonly totpCode: string | null;
}

/** Editable login draft exchanged strictly between popup and background worker. */
export interface PopupLoginDraft {
  readonly vaultId?: string;
  readonly itemId?: string;
  readonly title: string;
  readonly username: string;
  readonly password: string;
  readonly uri: string;
  readonly notes?: string;
}

/** Non-secret summary of a login form submission candidate awaiting save confirmation. */
export interface PendingAutosaveSummary {
  readonly title: string;
  readonly username: string;
  readonly uri: string;
}

export interface SerializedPasskeyCreateOptions {
  readonly rpId: string;
  readonly rpName?: string;
  readonly userIdB64: string;
  readonly userName: string;
  readonly userDisplayName?: string;
  readonly challengeB64: string;
  readonly pubKeyCredParams: readonly number[];
  readonly excludeCredentialIdsB64?: readonly string[];
  readonly userVerification?: "required" | "preferred" | "discouraged";
  readonly discoverable?: boolean;
  readonly prfEvalFirstB64?: string;
  readonly prfEvalSecondB64?: string;
}

export interface SerializedPasskeyGetOptions {
  readonly rpId: string;
  readonly challengeB64: string;
  readonly allowCredentialIdsB64?: readonly string[];
  readonly userVerification?: "required" | "preferred" | "discouraged";
  readonly prfEvalFirstB64?: string;
  readonly prfEvalSecondB64?: string;
}

export interface PasskeyCreateReply {
  readonly ok: boolean;
  readonly error?: string;
  readonly fallbackToBrowser?: boolean;
  readonly credentialIdB64?: string;
  readonly authenticatorDataB64?: string;
  readonly attestationObjectB64?: string;
  readonly clientDataJsonB64?: string;
  readonly publicKeyB64?: string;
  readonly algorithm?: number;
  readonly isPostQuantum?: boolean;
  readonly transports?: readonly string[];
  readonly prfEnabled?: boolean;
  readonly prfFirstB64?: string;
}

export interface PasskeyGetReply {
  readonly ok: boolean;
  readonly error?: string;
  readonly fallbackToBrowser?: boolean;
  readonly credentialIdB64?: string;
  readonly authenticatorDataB64?: string;
  readonly clientDataJsonB64?: string;
  readonly signatureB64?: string;
  readonly userHandleB64?: string;
  readonly prfFirstB64?: string;
  readonly prfSecondB64?: string;
}

export type GeneratorConfigInput =
  | {
      readonly kind: "password";
      readonly length?: number;
      readonly uppercase?: boolean;
      readonly lowercase?: boolean;
      readonly digits?: boolean;
      readonly symbols?: boolean;
      readonly exclude_ambiguous?: boolean;
      readonly require_each_enabled?: boolean;
    }
  | {
      readonly kind: "passphrase";
      readonly word_count?: number;
      readonly wordlist?: "eff_large" | "eff_short" | "eff_short_autocomplete";
      readonly separator?: string;
      readonly casing?: "lowercase" | "title_case" | "uppercase";
      readonly include_number?: boolean;
    }
  | {
      readonly kind: "pin";
      readonly length?: number;
    };

export interface GeneratedSecretResult {
  readonly value: string;
  readonly entropy_bits: number;
}

export interface StrengthReportResult {
  readonly score: "very_weak" | "weak" | "fair" | "strong" | "very_strong";
  readonly guesses: number;
  readonly guesses_log10: number;
  readonly entropy_bits: number;
  readonly crack_times: {
    readonly online_throttling_100_per_hour: string;
    readonly online_no_throttling_10_per_second: string;
    readonly offline_slow_hashing_1e4_per_second: string;
    readonly offline_fast_hashing_1e10_per_second: string;
  };
  readonly feedback: {
    readonly warning: string | null;
    readonly suggestions: readonly string[];
  };
}

export interface TotpCodeResult {
  readonly code: string;
  readonly remaining_secs: number;
  readonly period: number;
}

/** Messages sent from content scripts to the background service worker. */
export type ContentToBackgroundMessage =
  | {
      readonly type: "QUERY_MATCHES";
      readonly pageUrl: string;
      readonly frameUrl: string;
      readonly isTopFrame: boolean;
    }
  | {
      readonly type: "REQUEST_FILL";
      readonly vaultId: string;
      readonly itemId: string;
      readonly pageUrl: string;
      readonly frameUrl: string;
      readonly isTopFrame: boolean;
      readonly userGesture: boolean;
      readonly allowInsecureHttp: boolean;
      readonly targetKind: "login" | "totp" | "username_only";
    }
  | {
      readonly type: "PASSKEY_CREATE_REQUEST";
      readonly origin: string;
      readonly options: SerializedPasskeyCreateOptions;
      readonly userGesture: boolean;
    }
  | {
      readonly type: "PASSKEY_GET_REQUEST";
      readonly origin: string;
      readonly options: SerializedPasskeyGetOptions;
      readonly userGesture: boolean;
    }
  | {
      readonly type: "AUTOSAVE_LOGIN_CANDIDATE";
      readonly pageUrl: string;
      readonly frameUrl: string;
      readonly isTopFrame: boolean;
      readonly title: string;
      readonly username: string;
      readonly password: string;
    }
  | {
      readonly type: "AUTOSAVE_CONFIRM_SAVE";
      readonly pageUrl: string;
      readonly title: string;
      readonly username: string;
      readonly password: string;
      readonly userGesture: boolean;
    };

/** Messages sent from the extension popup to the background service worker. */
export type PopupToBackgroundMessage =
  | { readonly type: "POPUP_GET_STATE"; readonly activeTabUrl?: string }
  | { readonly type: "POPUP_PAIR_START"; readonly clientLabel?: string }
  | { readonly type: "POPUP_PAIR_FINISH" }
  | { readonly type: "POPUP_UNPAIR" }
  | {
      readonly type: "POPUP_UNLOCK";
      readonly method: "biometric" | "interactive" | "passphrase";
      readonly passphrase?: string;
    }
  | { readonly type: "POPUP_LOCK" }
  | { readonly type: "POPUP_SEARCH_ITEMS"; readonly query: string; readonly uri?: string }
  | {
      readonly type: "POPUP_FILL_TAB";
      readonly tabId: number;
      readonly vaultId: string;
      readonly itemId: string;
      readonly allowInsecureHttp?: boolean;
    }
  | {
      readonly type: "POPUP_COPY_SECRET";
      readonly vaultId: string;
      readonly itemId: string;
      readonly field: "username" | "password" | "totp";
      readonly clearAfterSecs?: number;
    }
  | {
      readonly type: "POPUP_COPY_GENERATED";
      readonly value: string;
      readonly clearAfterSecs?: number;
    }
  | {
      readonly type: "POPUP_GENERATE_SECRET";
      readonly config: GeneratorConfigInput;
    }
  | {
      readonly type: "POPUP_ESTIMATE_STRENGTH";
      readonly password: string;
      readonly userInputs?: readonly string[];
    }
  | {
      readonly type: "POPUP_GET_TOTP";
      readonly vaultId: string;
      readonly itemId: string;
    }
  | {
      readonly type: "POPUP_GET_ITEM_FOR_EDIT";
      readonly vaultId: string;
      readonly itemId: string;
    }
  | {
      readonly type: "POPUP_SAVE_LOGIN";
      readonly draft: PopupLoginDraft;
    }
  | {
      readonly type: "POPUP_SAVE_PENDING_AUTOSAVE";
    }
  | {
      readonly type: "POPUP_DISMISS_PENDING_AUTOSAVE";
    }
  | {
      readonly type: "POPUP_ENABLE_STANDALONE";
      readonly passphrase: string;
      readonly vaultName?: string;
      readonly relayUrl?: string;
    }
  | {
      readonly type: "POPUP_DISABLE_STANDALONE";
    }
  | {
      readonly type: "POPUP_SYNC_STANDALONE";
      readonly relayUrl?: string;
      readonly peerAccountId?: string;
    };

export type ExtensionMessage = ContentToBackgroundMessage | PopupToBackgroundMessage;

/** Background -> Content single-use fill push (triggered by Popup or keyboard shortcut). */
export interface ContentApplyFillMessage {
  readonly type: "APPLY_FILL_FROM_POPUP";
  readonly instruction: SingleUseFillInstruction;
  readonly allowInsecureHttp: boolean;
}

export interface QueryMatchesReply {
  readonly ok: boolean;
  readonly paired: boolean;
  readonly locked: boolean;
  readonly hostAvailable: boolean;
  readonly security: PageSecurityClassification;
  readonly matches: readonly MatchCandidate[];
  readonly error?: string;
}

export interface RequestFillReply {
  readonly ok: boolean;
  readonly instruction?: SingleUseFillInstruction;
  readonly error?: string;
  readonly warningCode?: "insecure_http" | "cross_origin_frame" | "user_gesture_required";
}

export interface PopupStateReply {
  readonly ok: boolean;
  readonly hostAvailable: boolean;
  readonly paired: boolean;
  readonly locked: boolean;
  readonly clientLabel: string | null;
  readonly appVersion: string | null;
  readonly kemAlgorithm: string;
  readonly aeadAlgorithm: string;
  readonly wasmBackend: "wasm" | "ts_fallback";
  readonly pendingPairingCode: string | null;
  readonly matches: readonly MatchCandidate[];
  readonly mode?: "paired" | "standalone";
  readonly standaloneAvailable?: boolean;
  readonly standaloneSyncStatus?: string;
  readonly pendingAutosave?: PendingAutosaveSummary | null;
  readonly error?: string;
}

export interface PopupActionReply {
  readonly ok: boolean;
  readonly message?: string;
  readonly error?: string;
  readonly code?: string;
  readonly clearAfterSecs?: number;
  readonly desktopUnavailable?: boolean;
  readonly items?: readonly MatchCandidate[];
  readonly generated?: GeneratedSecretResult;
  readonly strength?: StrengthReportResult;
  readonly totp?: TotpCodeResult;
  readonly editDraft?: PopupLoginDraft;
  readonly savedItem?: MatchCandidate;
}

/** Type guard verifying a runtime message carries a non-empty `type` string. */
export function isExtensionMessage(value: unknown): value is ExtensionMessage {
  if (typeof value !== "object" || value === null) {
    return false;
  }
  const rec = value as Record<string, unknown>;
  return typeof rec["type"] === "string" && rec["type"].length > 0;
}
