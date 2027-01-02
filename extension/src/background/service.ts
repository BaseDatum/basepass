// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

/**
 * Core MV3 Background Service Worker controller (`extension/src/background/service.ts`).
 *
 * Security & privacy guarantees:
 *   - Decrypted secrets are NEVER persisted to `chrome.storage` / `browser.storage`.
 *     `storage.local` (if provided) stores strictly non-secret UI preferences only.
 *   - `QUERY_MATCHES` returns strictly metadata-only `MatchCandidate[]`.
 *   - `REQUEST_FILL` requires `userGesture === true`, checks page/frame security policy
 *     (`classifyPageSecurity`), refuses insecure `http://` unless `allowInsecureHttp === true`,
 *     fetches secrets transiently from `arxiph-native-host`, and returns a single-use
 *     fill instruction without retaining secrets in service-worker memory.
 *   - `PASSKEY_CREATE_REQUEST` / `PASSKEY_GET_REQUEST` validate `rpId` against `origin`
 *     via `WasmCryptoBridge.isValidRpId` BEFORE forwarding to desktop IPC and preserve
 *     post-quantum COSE algorithms (`ML-DSA-65 (-49)`, `ML-DSA-44 (-48)`) whenever offered.
 *   - `POPUP_COPY_SECRET` delegates to desktop `clipboard_copy` with `concealed: true`
 *     and auto-clear countdown so plaintext secrets never sit unguarded in browser clipboard.
 */

import type { MessageSenderLike, StorageAreaLike, TabsApiLike } from "../shared/browser_api.ts";
import type {
  ContentApplyFillMessage,
  ExtensionMessage,
  MatchCandidate,
  PasskeyCreateReply,
  PasskeyGetReply,
  PendingAutosaveSummary,
  PopupActionReply,
  PopupLoginDraft,
  PopupStateReply,
  QueryMatchesReply,
  RequestFillReply,
  SingleUseFillInstruction,
} from "../shared/messages.ts";
import {
  AEAD_ALG_XCHACHA20_POLY1305_V1,
  COSE_ALG_ML_DSA_44,
  COSE_ALG_ML_DSA_65,
  KEM_ALG_XWING_V1,
} from "../shared/protocol.ts";
import type { ItemSummary } from "../shared/protocol.ts";
import { classifyPageSecurity } from "../shared/uri_policy.ts";
import type { WasmCryptoBridge } from "../wasm/loader.ts";
import { NativeHostClient, NativeHostError } from "./native_host.ts";
import {
  isPopupSenderAuthorized,
  resolveVerifiedFrameContext,
  resolveVerifiedPasskeyOrigin,
} from "./sender_policy.ts";
import { StandaloneVaultController } from "./standalone.ts";

export interface BackgroundServiceOptions {
  readonly nativeHost: NativeHostClient;
  readonly wasm: WasmCryptoBridge;
  readonly standalone?: StandaloneVaultController;
  readonly tabs?: TabsApiLike;
  readonly storage?: StorageAreaLike;
  readonly defaultClientLabel?: string;
  readonly requireVerifiedSender?: boolean;
}

export interface FillActiveTabResult {
  readonly ok: boolean;
  readonly action:
    | "filled"
    | "opened_popup"
    | "blocked_insecure_url"
    | "no_active_tab"
    | "unavailable"
    | "fill_failed";
  readonly message?: string;
  readonly error?: string;
}

const DEFAULT_CLIENT_LABEL = "Arxiph Browser Extension";
const DEFAULT_CLIPBOARD_CLEAR_SECS = 30;

function toMatchCandidate(summary: ItemSummary): MatchCandidate {
  return {
    vaultId: summary.vault_id,
    itemId: summary.item_id,
    itemType: summary.item_type,
    title: summary.title,
    subtitle: summary.subtitle ?? null,
    hasTotp: summary.has_totp ?? false,
    hasPasskey: summary.has_passkey ?? false,
  };
}

function kemAlgorithmLabel(algId: number): string {
  return algId === KEM_ALG_XWING_V1 ? "X-Wing (X25519 + ML-KEM-768)" : `Unknown KEM (0x${algId.toString(16)})`;
}

function aeadAlgorithmLabel(algId: number): string {
  return algId === AEAD_ALG_XCHACHA20_POLY1305_V1
    ? "XChaCha20-Poly1305"
    : `Unknown AEAD (0x${algId.toString(16)})`;
}

function isPqCoseAlgorithm(alg: number): boolean {
  return alg === COSE_ALG_ML_DSA_65 || alg === COSE_ALG_ML_DSA_44;
}

export class BackgroundService {
  private readonly nativeHost: NativeHostClient;
  private readonly wasm: WasmCryptoBridge;
  private readonly standalone: StandaloneVaultController;
  private readonly tabs: TabsApiLike | null;
  private readonly storage: StorageAreaLike | null;
  private readonly defaultClientLabel: string;
  private readonly requireVerifiedSender: boolean;

  /** Non-secret 6-digit SAS code while an interactive pairing ceremony is awaiting desktop approval. */
  private pendingPairingCode: string | null = null;

  /** Transient RAM-only submitted login candidate awaiting explicit user confirmation (never stored). */
  private pendingAutosaveDraft: PopupLoginDraft | null = null;

  constructor(options: BackgroundServiceOptions) {
    this.nativeHost = options.nativeHost;
    this.wasm = options.wasm;
    this.standalone = options.standalone ?? new StandaloneVaultController(options.wasm);
    this.tabs = options.tabs ?? null;
    this.storage = options.storage ?? null;
    this.defaultClientLabel = options.defaultClientLabel ?? DEFAULT_CLIENT_LABEL;
    this.requireVerifiedSender = options.requireVerifiedSender ?? false;
  }

  /** Dispatch one message from a content script or extension popup. */
  async handleMessage(message: ExtensionMessage, sender?: MessageSenderLike): Promise<unknown> {
    if (message.type.startsWith("POPUP_") && !isPopupSenderAuthorized(sender)) {
      if (message.type === "POPUP_GET_STATE") {
        const deniedState: PopupStateReply = {
          ok: false,
          hostAvailable: false,
          paired: false,
          locked: true,
          clientLabel: null,
          appVersion: null,
          kemAlgorithm: kemAlgorithmLabel(KEM_ALG_XWING_V1),
          aeadAlgorithm: aeadAlgorithmLabel(AEAD_ALG_XCHACHA20_POLY1305_V1),
          wasmBackend: this.wasm.backend,
          pendingPairingCode: null,
          matches: [],
          error: "Popup actions are not permitted from web page frames.",
        };
        return deniedState;
      }
      const deniedAction: PopupActionReply = {
        ok: false,
        error: "Popup actions are not permitted from web page frames.",
      };
      return deniedAction;
    }

    switch (message.type) {
      case "QUERY_MATCHES":
        return await this.handleQueryMatches(
          message.pageUrl,
          message.frameUrl,
          message.isTopFrame,
          sender,
        );
      case "REQUEST_FILL":
        return await this.handleRequestFill(message, sender);
      case "PASSKEY_CREATE_REQUEST":
        return await this.handlePasskeyCreate(message, sender);
      case "PASSKEY_GET_REQUEST":
        return await this.handlePasskeyGet(message, sender);
      case "POPUP_GET_STATE":
        return await this.handlePopupGetState(message.activeTabUrl);
      case "POPUP_PAIR_START":
        return await this.handlePairStart(message.clientLabel);
      case "POPUP_PAIR_FINISH":
        return await this.handlePairFinish();
      case "POPUP_UNPAIR":
        return await this.handleUnpair();
      case "POPUP_UNLOCK":
        return await this.handleUnlock(message.method, message.passphrase);
      case "POPUP_LOCK":
        return await this.handleLock();
      case "POPUP_SEARCH_ITEMS":
        return await this.handleSearchItems(message.query, message.uri);
      case "POPUP_FILL_TAB":
        return await this.handlePopupFillTab(
          message.tabId,
          message.vaultId,
          message.itemId,
          message.allowInsecureHttp ?? false,
        );
      case "POPUP_COPY_SECRET":
        return await this.handlePopupCopySecret(
          message.vaultId,
          message.itemId,
          message.field,
          message.clearAfterSecs,
        );
      case "POPUP_COPY_GENERATED":
        return await this.handlePopupCopyGenerated(message.value, message.clearAfterSecs);
      case "POPUP_GENERATE_SECRET":
        return this.handleGenerateSecret(message.config);
      case "POPUP_ESTIMATE_STRENGTH":
        return this.handleEstimateStrength(message.password, message.userInputs);
      case "POPUP_GET_TOTP":
        return await this.handlePopupGetTotp(message.vaultId, message.itemId);
      case "AUTOSAVE_LOGIN_CANDIDATE":
        return this.handleAutosaveCandidate(message, sender);
      case "AUTOSAVE_CONFIRM_SAVE":
        return await this.handleAutosaveConfirm(message, sender);
      case "POPUP_GET_ITEM_FOR_EDIT":
        return await this.handlePopupGetItemForEdit(message.vaultId, message.itemId);
      case "POPUP_SAVE_LOGIN":
        return await this.handlePopupSaveLogin(message.draft);
      case "POPUP_SAVE_PENDING_AUTOSAVE":
        return await this.handlePopupSavePendingAutosave();
      case "POPUP_DISMISS_PENDING_AUTOSAVE":
        this.pendingAutosaveDraft = null;
        return { ok: true, message: "Dismissed pending login save." };
      case "POPUP_ENABLE_STANDALONE":
        return await this.handleEnableStandalone(
          message.passphrase,
          message.vaultName,
          message.relayUrl,
        );
      case "POPUP_DISABLE_STANDALONE":
        return this.handleDisableStandalone();
      case "POPUP_SYNC_STANDALONE":
        return await this.handleSyncStandalone(message.relayUrl, message.peerAccountId);
    }
  }

  /** Rank and filter desktop item summaries for `targetUrl` using `WasmCryptoBridge.matchUri`. */
  filterMatchingItems(items: readonly ItemSummary[], targetUrl: string): MatchCandidate[] {
    const matched: Array<{ candidate: MatchCandidate; rank: number }> = [];

    for (const item of items) {
      if (item.item_type !== "login" && item.item_type !== "passkey") {
        continue;
      }
      const uris = item.uris ?? [];
      if (uris.length === 0) {
        // Desktop already filtered by `uri`; accept with lower rank when no URIs were returned.
        matched.push({ candidate: toMatchCandidate(item), rank: 3 });
        continue;
      }

      let bestRank = Number.POSITIVE_INFINITY;
      for (const storedUri of uris) {
        try {
          if (this.wasm.matchUri(storedUri, targetUrl, "exact")) {
            bestRank = Math.min(bestRank, 0);
          } else if (this.wasm.matchUri(storedUri, targetUrl, "host")) {
            bestRank = Math.min(bestRank, 1);
          } else if (this.wasm.matchUri(storedUri, targetUrl, "domain")) {
            bestRank = Math.min(bestRank, 2);
          }
        } catch {
          // Invalid stored URI fails closed and does not match.
        }
      }
      if (Number.isFinite(bestRank)) {
        matched.push({ candidate: toMatchCandidate(item), rank: bestRank });
      }
    }

    matched.sort((a, b) => a.rank - b.rank || a.candidate.title.localeCompare(b.candidate.title));
    return matched.map((entry) => entry.candidate);
  }

  /** Return non-secret connection status for keepalive alarms without caching any secrets. */
  async checkConnectionHealth(): Promise<{ hostAvailable: boolean; paired: boolean; locked: boolean }> {
    try {
      const info = await this.nativeHost.hostInfo();
      if (!info.paired) {
        return { hostAvailable: true, paired: false, locked: true };
      }
      const st = await this.nativeHost.status();
      return { hostAvailable: true, paired: true, locked: st.locked };
    } catch {
      return { hostAvailable: false, paired: false, locked: true };
    }
  }

  /**
   * Handle the explicit `arxiph-fill-active` keyboard shortcut (`Ctrl/Cmd+Shift+L`).
   *
   * Queries the active tab, enforces a strict `https://` (or loopback) URL check, and:
   *   - Opens the extension popup when unpaired, locked, zero matches, or multiple matches exist.
   *   - When exactly one login matches on a secure URL, triggers a single-use top-frame fill
   *     with `allowInsecureHttp = false` (cross-origin iframes reject `APPLY_FILL_FROM_POPUP`).
   */
  async handleFillActiveTab(
    openPopup?: () => Promise<void> | void,
  ): Promise<FillActiveTabResult> {
    if (this.tabs === null) {
      return { ok: false, action: "unavailable", error: "Tabs API unavailable." };
    }

    let activeTabUrl: string | undefined;
    let activeTabId: number | undefined;
    try {
      const activeTabs = await this.tabs.query({ active: true, currentWindow: true });
      const activeTab = activeTabs[0];
      activeTabId = activeTab?.id;
      activeTabUrl = activeTab?.url;
    } catch (err) {
      return {
        ok: false,
        action: "no_active_tab",
        error: err instanceof Error ? err.message : "Failed to query active tab.",
      };
    }

    if (activeTabId === undefined || activeTabUrl === undefined || activeTabUrl.length === 0) {
      return {
        ok: false,
        action: "no_active_tab",
        error: "Active tab does not expose a fillable URL.",
      };
    }

    const sec = classifyPageSecurity(activeTabUrl, activeTabUrl, true);
    if (!sec.eligible || sec.isInsecureHttp) {
      return {
        ok: false,
        action: "blocked_insecure_url",
        error:
          sec.warning ??
          "Keyboard autofill is restricted to HTTPS or loopback URLs.",
      };
    }

    const notifyPopup = async (): Promise<void> => {
      if (openPopup !== undefined) {
        try {
          await openPopup();
        } catch {
          // Popup open may be unavailable outside interactive browser shortcut contexts.
        }
      }
    };

    try {
      const info = await this.nativeHost.hostInfo();
      if (!info.paired) {
        await notifyPopup();
        return {
          ok: false,
          action: "opened_popup",
          error: "Extension is not paired with Arxiph Desktop.",
        };
      }

      const status = await this.nativeHost.status();
      if (status.locked) {
        await notifyPopup();
        return {
          ok: false,
          action: "opened_popup",
          error: "Vault is locked.",
        };
      }

      const queried = await this.nativeHost.itemQuery({
        uri: activeTabUrl,
        item_type: "login",
        limit: 25,
      });
      const matches = this.filterMatchingItems(queried.items, activeTabUrl);
      if (matches.length !== 1) {
        await notifyPopup();
        return {
          ok: false,
          action: "opened_popup",
          error:
            matches.length === 0
              ? "No saved logins match the active tab."
              : "Multiple saved logins match; opened Arxiph popup to choose.",
        };
      }

      const match = matches[0];
      if (match === undefined) {
        await notifyPopup();
        return {
          ok: false,
          action: "opened_popup",
          error: "No saved logins match the active tab.",
        };
      }

      const fillReply = await this.handlePopupFillTab(
        activeTabId,
        match.vaultId,
        match.itemId,
        false,
      );
      if (fillReply.ok) {
        const res: { ok: true; action: "filled"; message?: string } = {
          ok: true,
          action: "filled",
        };
        if (fillReply.message !== undefined) {
          res.message = fillReply.message;
        }
        return res;
      }
      return {
        ok: false,
        action: "fill_failed",
        error: fillReply.error ?? "Failed to fill active tab.",
      };
    } catch (err) {
      await notifyPopup();
      return {
        ok: false,
        action: "opened_popup",
        error: err instanceof Error ? err.message : "Unable to reach Arxiph Desktop.",
      };
    }
  }

  // --- Content Script Handlers ---

  private itemMatchesTargetUrl(
    summary: ItemSummary,
    targetUrl: string,
    isCrossOriginFrame: boolean,
  ): boolean {
    const uris = summary.uris ?? [];
    if (uris.length === 0) {
      return !isCrossOriginFrame;
    }
    return this.filterMatchingItems([summary], targetUrl).length > 0;
  }

  private async handleQueryMatches(
    pageUrl: string,
    frameUrl: string,
    isTopFrame: boolean,
    sender?: MessageSenderLike,
  ): Promise<QueryMatchesReply> {
    const resolved = resolveVerifiedFrameContext(
      sender,
      { pageUrl, frameUrl, isTopFrame },
      this.requireVerifiedSender,
    );
    if (!resolved.ok) {
      return {
        ok: true,
        paired: false,
        locked: true,
        hostAvailable: true,
        security: {
          eligible: false,
          secure: false,
          isLocalhost: false,
          isInsecureHttp: false,
          isCrossOriginFrame: true,
          origin: null,
          frameOrigin: null,
          warning: resolved.error,
        },
        matches: [],
      };
    }

    const security = classifyPageSecurity(
      resolved.pageUrl,
      resolved.frameUrl,
      resolved.isTopFrame,
    );
    if (!security.eligible) {
      return {
        ok: true,
        paired: false,
        locked: true,
        hostAvailable: true,
        security,
        matches: [],
      };
    }

    // In cross-origin iframes, match against the active frame's own verified URL so parent
    // credentials are never leaked to a third-party embedded iframe!
    const matchTargetUrl = security.isCrossOriginFrame
      ? resolved.frameUrl
      : (resolved.pageUrl ?? resolved.frameUrl);

    if (this.standalone.isEnabled()) {
      const locked = this.standalone.isLocked();
      return {
        ok: true,
        paired: true,
        locked,
        hostAvailable: true,
        security,
        matches: locked ? [] : this.standalone.queryCandidates(undefined, matchTargetUrl),
      };
    }

    try {
      const info = await this.nativeHost.hostInfo();
      if (!info.paired) {
        return {
          ok: true,
          paired: false,
          locked: true,
          hostAvailable: true,
          security,
          matches: [],
        };
      }

      const status = await this.nativeHost.status();
      if (status.locked) {
        return {
          ok: true,
          paired: true,
          locked: true,
          hostAvailable: true,
          security,
          matches: [],
        };
      }

      const queried = await this.nativeHost.itemQuery({
        uri: matchTargetUrl,
        item_type: "login",
        limit: 25,
      });

      const matches = this.filterMatchingItems(queried.items, matchTargetUrl);
      return {
        ok: true,
        paired: true,
        locked: false,
        hostAvailable: true,
        security,
        matches,
      };
    } catch (err) {
      return this.queryErrorReply(security, err);
    }
  }

  private async handleRequestFill(
    msg: Extract<ExtensionMessage, { readonly type: "REQUEST_FILL" }>,
    sender?: MessageSenderLike,
  ): Promise<RequestFillReply> {
    if (!msg.userGesture) {
      return {
        ok: false,
        warningCode: "user_gesture_required",
        error: "Autofill requires an explicit user click or keyboard gesture.",
      };
    }

    const resolved = resolveVerifiedFrameContext(
      sender,
      { pageUrl: msg.pageUrl, frameUrl: msg.frameUrl, isTopFrame: msg.isTopFrame },
      this.requireVerifiedSender,
    );
    if (!resolved.ok) {
      return {
        ok: false,
        warningCode: "cross_origin_frame",
        error: resolved.error,
      };
    }

    const security = classifyPageSecurity(
      resolved.pageUrl,
      resolved.frameUrl,
      resolved.isTopFrame,
    );
    if (!security.eligible) {
      return {
        ok: false,
        error: security.warning ?? "Page is not eligible for autofill.",
      };
    }

    if (security.isInsecureHttp && !msg.allowInsecureHttp) {
      return {
        ok: false,
        warningCode: "insecure_http",
        error:
          security.warning ??
          "Refusing to fill credentials on an unencrypted HTTP page without explicit confirmation.",
      };
    }

    const matchTargetUrl = security.isCrossOriginFrame
      ? resolved.frameUrl
      : (resolved.pageUrl ?? resolved.frameUrl);

    if (this.standalone.isEnabled()) {
      try {
        const allowedForOrigin = this.standalone
          .queryCandidates(undefined, matchTargetUrl)
          .some((candidate) => candidate.itemId === msg.itemId);
        if (!allowedForOrigin) {
          return {
            ok: false,
            warningCode: "cross_origin_frame",
            error: "Selected credential does not match the active frame origin.",
          };
        }
        const draft = this.standalone.openLoginDraft(msg.itemId);
        return {
          ok: true,
          instruction: {
            username: draft.username || null,
            secret: msg.targetKind === "login" ? (draft.password || null) : null,
            totpCode: null,
          },
        };
      } catch (err) {
        return {
          ok: false,
          error: err instanceof Error ? err.message : "Failed to fetch standalone fill credentials.",
        };
      }
    }

    try {
      if (msg.targetKind === "totp") {
        const meta = await this.nativeHost.itemGet(msg.vaultId, msg.itemId, false);
        if (!this.itemMatchesTargetUrl(meta.item.summary, matchTargetUrl, security.isCrossOriginFrame)) {
          return {
            ok: false,
            warningCode: "cross_origin_frame",
            error: "Selected credential does not match the active frame origin.",
          };
        }
        const totp = await this.nativeHost.totpCode(msg.vaultId, msg.itemId);
        return {
          ok: true,
          instruction: {
            username: null,
            secret: null,
            totpCode: totp.code,
          },
        };
      }

      if (security.isCrossOriginFrame) {
        const meta = await this.nativeHost.itemGet(msg.vaultId, msg.itemId, false);
        if (!this.itemMatchesTargetUrl(meta.item.summary, matchTargetUrl, true)) {
          return {
            ok: false,
            warningCode: "cross_origin_frame",
            error: "Selected credential does not match the active frame origin.",
          };
        }
      }

      const includeSecrets = msg.targetKind === "login";
      const detail = await this.nativeHost.itemGet(msg.vaultId, msg.itemId, includeSecrets);
      if (!this.itemMatchesTargetUrl(detail.item.summary, matchTargetUrl, security.isCrossOriginFrame)) {
        return {
          ok: false,
          warningCode: "cross_origin_frame",
          error: "Selected credential does not match the active frame origin.",
        };
      }
      let totpCode: string | null = null;
      if (msg.targetKind === "login" && detail.item.summary.has_totp) {
        try {
          const totp = await this.nativeHost.totpCode(msg.vaultId, msg.itemId);
          totpCode = totp.code;
        } catch {
          // TOTP is optional during login fill.
        }
      }

      const instruction: SingleUseFillInstruction = {
        username: detail.item.username ?? null,
        secret: includeSecrets ? (detail.item.password ?? null) : null,
        totpCode,
      };
      return { ok: true, instruction };
    } catch (err) {
      return {
        ok: false,
        error: err instanceof Error ? err.message : "Failed to fetch fill credentials.",
      };
    }
  }

  private async handlePasskeyCreate(
    msg: Extract<ExtensionMessage, { readonly type: "PASSKEY_CREATE_REQUEST" }>,
    sender?: MessageSenderLike,
  ): Promise<PasskeyCreateReply> {
    if (!msg.userGesture) {
      return {
        ok: false,
        fallbackToBrowser: false,
        error: "Passkey creation requires an explicit user gesture.",
      };
    }

    const originRes = resolveVerifiedPasskeyOrigin(
      sender,
      msg.origin,
      this.requireVerifiedSender,
    );
    if (!originRes.ok) {
      return {
        ok: false,
        fallbackToBrowser: false,
        error: originRes.error,
      };
    }
    const verifiedOrigin = originRes.origin;

    if (!this.wasm.isValidRpId(msg.options.rpId, verifiedOrigin)) {
      return {
        ok: false,
        fallbackToBrowser: false,
        error: `Invalid WebAuthn RP ID "${msg.options.rpId}" for origin "${verifiedOrigin}".`,
      };
    }

    try {
      const params: {
        origin: string;
        rpId: string;
        rpName?: string;
        userIdB64: string;
        userName: string;
        userDisplayName?: string;
        challengeB64: string;
        pubKeyCredParams: readonly number[];
        excludeCredentialIdsB64?: readonly string[];
        userVerification?: "required" | "preferred" | "discouraged";
        discoverable?: boolean;
        prfEvalFirstB64?: string;
      } = {
        origin: verifiedOrigin,
        rpId: msg.options.rpId,
        userIdB64: msg.options.userIdB64,
        userName: msg.options.userName,
        challengeB64: msg.options.challengeB64,
        pubKeyCredParams: msg.options.pubKeyCredParams,
      };
      if (msg.options.rpName !== undefined) params.rpName = msg.options.rpName;
      if (msg.options.userDisplayName !== undefined) {
        params.userDisplayName = msg.options.userDisplayName;
      }
      if (msg.options.excludeCredentialIdsB64 !== undefined) {
        params.excludeCredentialIdsB64 = msg.options.excludeCredentialIdsB64;
      }
      if (msg.options.userVerification !== undefined) {
        params.userVerification = msg.options.userVerification;
      }
      if (msg.options.discoverable !== undefined) params.discoverable = msg.options.discoverable;
      if (msg.options.prfEvalFirstB64 !== undefined) {
        params.prfEvalFirstB64 = msg.options.prfEvalFirstB64;
      }

      const created = await this.nativeHost.passkeyCreate(params);
      const reply: {
        ok: boolean;
        credentialIdB64: string;
        attestationObjectB64: string;
        clientDataJsonB64: string;
        publicKeyB64: string;
        algorithm: number;
        isPostQuantum: boolean;
        transports?: readonly string[];
        prfEnabled?: boolean;
        prfFirstB64?: string;
      } = {
        ok: true,
        credentialIdB64: created.credential_id_b64,
        attestationObjectB64: created.attestation_object_b64,
        clientDataJsonB64: created.client_data_json_b64,
        publicKeyB64: created.public_key_b64,
        algorithm: created.algorithm,
        isPostQuantum: isPqCoseAlgorithm(created.algorithm),
      };
      if (created.transports !== undefined) reply.transports = created.transports;
      if (created.prf_enabled !== undefined) reply.prfEnabled = created.prf_enabled;
      if (created.prf_first_b64 !== undefined) reply.prfFirstB64 = created.prf_first_b64;
      return reply;
    } catch (err) {
      const shouldFallback =
        err instanceof NativeHostError &&
        (err.code === "host_unavailable" ||
          err.code === "pairing_required" ||
          err.code === "not_paired" ||
          err.code === "vault_locked" ||
          err.code === "user_denied");
      return {
        ok: false,
        fallbackToBrowser: shouldFallback,
        error: err instanceof Error ? err.message : "Passkey creation failed.",
      };
    }
  }

  private async handlePasskeyGet(
    msg: Extract<ExtensionMessage, { readonly type: "PASSKEY_GET_REQUEST" }>,
    sender?: MessageSenderLike,
  ): Promise<PasskeyGetReply> {
    if (!msg.userGesture) {
      return {
        ok: false,
        fallbackToBrowser: false,
        error: "Passkey authentication requires an explicit user gesture.",
      };
    }

    const originRes = resolveVerifiedPasskeyOrigin(
      sender,
      msg.origin,
      this.requireVerifiedSender,
    );
    if (!originRes.ok) {
      return {
        ok: false,
        fallbackToBrowser: false,
        error: originRes.error,
      };
    }
    const verifiedOrigin = originRes.origin;

    if (!this.wasm.isValidRpId(msg.options.rpId, verifiedOrigin)) {
      return {
        ok: false,
        fallbackToBrowser: false,
        error: `Invalid WebAuthn RP ID "${msg.options.rpId}" for origin "${verifiedOrigin}".`,
      };
    }

    try {
      const params: {
        origin: string;
        rpId: string;
        challengeB64: string;
        allowCredentialIdsB64?: readonly string[];
        userVerification?: "required" | "preferred" | "discouraged";
        prfEvalFirstB64?: string;
        prfEvalSecondB64?: string;
      } = {
        origin: verifiedOrigin,
        rpId: msg.options.rpId,
        challengeB64: msg.options.challengeB64,
      };
      if (msg.options.allowCredentialIdsB64 !== undefined) {
        params.allowCredentialIdsB64 = msg.options.allowCredentialIdsB64;
      }
      if (msg.options.userVerification !== undefined) {
        params.userVerification = msg.options.userVerification;
      }
      if (msg.options.prfEvalFirstB64 !== undefined) {
        params.prfEvalFirstB64 = msg.options.prfEvalFirstB64;
      }
      if (msg.options.prfEvalSecondB64 !== undefined) {
        params.prfEvalSecondB64 = msg.options.prfEvalSecondB64;
      }

      const assertion = await this.nativeHost.passkeyGet(params);
      const reply: {
        ok: boolean;
        credentialIdB64: string;
        authenticatorDataB64: string;
        clientDataJsonB64: string;
        signatureB64: string;
        userHandleB64?: string;
        prfFirstB64?: string;
        prfSecondB64?: string;
      } = {
        ok: true,
        credentialIdB64: assertion.credential_id_b64,
        authenticatorDataB64: assertion.authenticator_data_b64,
        clientDataJsonB64: assertion.client_data_json_b64,
        signatureB64: assertion.signature_b64,
      };
      if (assertion.user_handle_b64 !== undefined) {
        reply.userHandleB64 = assertion.user_handle_b64;
      }
      if (assertion.prf_first_b64 !== undefined) reply.prfFirstB64 = assertion.prf_first_b64;
      if (assertion.prf_second_b64 !== undefined) reply.prfSecondB64 = assertion.prf_second_b64;
      return reply;
    } catch (err) {
      const shouldFallback =
        err instanceof NativeHostError &&
        (err.code === "host_unavailable" ||
          err.code === "pairing_required" ||
          err.code === "not_paired" ||
          err.code === "vault_locked" ||
          err.code === "not_found" ||
          err.code === "user_denied");
      return {
        ok: false,
        fallbackToBrowser: shouldFallback,
        error: err instanceof Error ? err.message : "Passkey assertion failed.",
      };
    }
  }

  // --- Popup Handlers ---

  private pendingAutosaveSummary(): PendingAutosaveSummary | null {
    if (this.pendingAutosaveDraft === null) {
      return null;
    }
    return {
      title: this.pendingAutosaveDraft.title,
      username: this.pendingAutosaveDraft.username,
      uri: this.pendingAutosaveDraft.uri,
    };
  }

  private async handlePopupGetState(activeTabUrl?: string): Promise<PopupStateReply> {
    const standaloneStatus = this.standalone.status();
    if (standaloneStatus.enabled) {
      const matches =
        !standaloneStatus.locked && activeTabUrl !== undefined
          ? this.standalone.queryCandidates(undefined, activeTabUrl)
          : !standaloneStatus.locked
            ? this.standalone.queryCandidates()
            : [];
      return {
        ok: true,
        hostAvailable: true,
        paired: true,
        locked: standaloneStatus.locked,
        clientLabel: standaloneStatus.vaultName,
        appVersion: "Standalone OPFS",
        kemAlgorithm: kemAlgorithmLabel(KEM_ALG_XWING_V1),
        aeadAlgorithm: aeadAlgorithmLabel(AEAD_ALG_XCHACHA20_POLY1305_V1),
        wasmBackend: this.wasm.backend,
        pendingPairingCode: null,
        matches,
        mode: "standalone",
        standaloneAvailable: standaloneStatus.available,
        standaloneSyncStatus: standaloneStatus.syncStatus,
        pendingAutosave: this.pendingAutosaveSummary(),
      };
    }

    try {
      const info = await this.nativeHost.hostInfo();
      if (!info.paired) {
        return {
          ok: true,
          hostAvailable: true,
          paired: false,
          locked: true,
          clientLabel: null,
          appVersion: null,
          kemAlgorithm: kemAlgorithmLabel(info.kem_alg_id),
          aeadAlgorithm: aeadAlgorithmLabel(info.aead_alg_id),
          wasmBackend: this.wasm.backend,
          pendingPairingCode: this.pendingPairingCode,
          matches: [],
          mode: "paired",
          standaloneAvailable: standaloneStatus.available,
          standaloneSyncStatus: standaloneStatus.syncStatus,
          pendingAutosave: this.pendingAutosaveSummary(),
        };
      }

      const st = await this.nativeHost.status();
      let matches: MatchCandidate[] = [];
      if (!st.locked && activeTabUrl !== undefined) {
        const sec = classifyPageSecurity(activeTabUrl, activeTabUrl, true);
        if (sec.eligible) {
          const queried = await this.nativeHost.itemQuery({
            uri: activeTabUrl,
            limit: 25,
          });
          matches = this.filterMatchingItems(queried.items, activeTabUrl);
        }
      }

      return {
        ok: true,
        hostAvailable: true,
        paired: true,
        locked: st.locked,
        clientLabel: info.client_label ?? null,
        appVersion: st.app_version,
        kemAlgorithm: kemAlgorithmLabel(info.kem_alg_id),
        aeadAlgorithm: aeadAlgorithmLabel(info.aead_alg_id),
        wasmBackend: this.wasm.backend,
        pendingPairingCode: null,
        matches,
        mode: "paired",
        standaloneAvailable: standaloneStatus.available,
        standaloneSyncStatus: standaloneStatus.syncStatus,
        pendingAutosave: this.pendingAutosaveSummary(),
      };
    } catch (err) {
      return {
        ok: false,
        hostAvailable: false,
        paired: false,
        locked: true,
        clientLabel: null,
        appVersion: null,
        kemAlgorithm: kemAlgorithmLabel(KEM_ALG_XWING_V1),
        aeadAlgorithm: aeadAlgorithmLabel(AEAD_ALG_XCHACHA20_POLY1305_V1),
        wasmBackend: this.wasm.backend,
        pendingPairingCode: this.pendingPairingCode,
        matches: [],
        mode: "paired",
        standaloneAvailable: standaloneStatus.available,
        standaloneSyncStatus: standaloneStatus.syncStatus,
        pendingAutosave: this.pendingAutosaveSummary(),
        error:
          err instanceof Error
            ? err.message
            : "Arxiph desktop or native host is not reachable. Run `arx browser install` and open Arxiph.",
      };
    }
  }

  private async handlePairStart(clientLabel?: string): Promise<PopupActionReply> {
    try {
      const challenge = await this.nativeHost.pairStart(clientLabel ?? this.defaultClientLabel);
      this.pendingPairingCode = challenge.code;
      return {
        ok: true,
        code: challenge.code,
        message: "Confirm the 6-digit code in Arxiph Desktop to finish pairing.",
      };
    } catch (err) {
      this.pendingPairingCode = null;
      return {
        ok: false,
        error: err instanceof Error ? err.message : "Failed to start pairing ceremony.",
      };
    }
  }

  private async handlePairFinish(): Promise<PopupActionReply> {
    try {
      const completed = await this.nativeHost.pairFinish();
      this.pendingPairingCode = null;
      if (this.storage !== null) {
        // Store strictly non-secret UI metadata only (zero keys, zero secrets).
        await this.storage.set({
          arxiph_paired_label: completed.label,
        });
      }
      return {
        ok: true,
        message: `Paired with Arxiph Desktop as "${completed.label}".`,
      };
    } catch (err) {
      this.pendingPairingCode = null;
      return {
        ok: false,
        error: err instanceof Error ? err.message : "Pairing confirmation failed or timed out.",
      };
    }
  }

  private async handleUnpair(): Promise<PopupActionReply> {
    try {
      await this.nativeHost.unpair();
      this.pendingPairingCode = null;
      if (this.storage !== null) {
        await this.storage.remove(["arxiph_paired_label"]);
      }
      return { ok: true, message: "Extension unpaired from Arxiph Desktop." };
    } catch (err) {
      return {
        ok: false,
        error: err instanceof Error ? err.message : "Failed to unpair extension.",
      };
    }
  }

  private async handleUnlock(
    method: "biometric" | "interactive" | "passphrase",
    passphrase?: string,
  ): Promise<PopupActionReply> {
    if (this.standalone.isEnabled()) {
      if (method !== "passphrase" || typeof passphrase !== "string" || passphrase.length === 0) {
        return {
          ok: false,
          error: "Enter your Standalone Mode passphrase to unlock.",
        };
      }
      try {
        await this.standalone.unlock(passphrase);
        return { ok: true, message: "Standalone OPFS vault unlocked." };
      } catch (err) {
        return {
          ok: false,
          error: err instanceof Error ? err.message : "Failed to unlock Standalone vault.",
        };
      }
    }
    try {
      if (method === "passphrase" && (typeof passphrase !== "string" || passphrase.length === 0)) {
        return { ok: false, error: "Passphrase is required to unlock." };
      }
      const unlockMethod =
        method === "biometric"
          ? ({ kind: "biometric", prompt: "Unlock Arxiph for browser autofill" } as const)
          : method === "passphrase"
            ? ({ kind: "passphrase", passphrase: passphrase as string } as const)
            : ({ kind: "interactive" } as const);
      await this.nativeHost.unlock(unlockMethod);
      return { ok: true, message: "Vault unlocked." };
    } catch (err) {
      return {
        ok: false,
        error: err instanceof Error ? err.message : "Unlock failed or canceled.",
      };
    }
  }

  private async handleLock(): Promise<PopupActionReply> {
    this.pendingAutosaveDraft = null;
    if (this.standalone.isEnabled()) {
      this.standalone.lock();
      return { ok: true, message: "Standalone OPFS vault locked." };
    }
    try {
      await this.nativeHost.lock();
      return { ok: true, message: "Vault locked." };
    } catch (err) {
      return {
        ok: false,
        error: err instanceof Error ? err.message : "Failed to lock vault.",
      };
    }
  }

  private async handleSearchItems(query: string, uri?: string): Promise<PopupActionReply> {
    if (this.standalone.isEnabled()) {
      return {
        ok: true,
        items: this.standalone.queryCandidates(query, uri),
      };
    }
    try {
      const filter: { text?: string; uri?: string; limit: number } = { limit: 30 };
      if (query.trim().length > 0) filter.text = query.trim();
      if (uri !== undefined && uri.trim().length > 0) filter.uri = uri.trim();
      const result = await this.nativeHost.itemQuery(filter);
      return {
        ok: true,
        items: result.items.map(toMatchCandidate),
      };
    } catch (err) {
      return {
        ok: false,
        error: err instanceof Error ? err.message : "Search failed.",
      };
    }
  }

  private async handlePopupFillTab(
    tabId: number,
    vaultId: string,
    itemId: string,
    allowInsecureHttp: boolean,
  ): Promise<PopupActionReply> {
    if (this.tabs === null) {
      return { ok: false, error: "Tabs API unavailable." };
    }
    if (this.standalone.isEnabled()) {
      try {
        const draft = this.standalone.openLoginDraft(itemId);
        const payload: ContentApplyFillMessage = {
          type: "APPLY_FILL_FROM_POPUP",
          instruction: {
            username: draft.username || null,
            secret: draft.password || null,
            totpCode: null,
          },
          allowInsecureHttp,
        };
        const fillResp = await this.tabs.sendMessage<
          { readonly ok?: boolean; readonly error?: string } | undefined
        >(tabId, payload, { frameId: 0 });
        if (fillResp !== undefined && fillResp.ok === false) {
          return { ok: false, error: fillResp.error ?? "Active tab refused autofill." };
        }
        return { ok: true, message: `Filled "${draft.title}".` };
      } catch (err) {
        return {
          ok: false,
          error: err instanceof Error ? err.message : "Failed to autofill active tab.",
        };
      }
    }
    try {
      const detail = await this.nativeHost.itemGet(vaultId, itemId, true);
      let totpCode: string | null = null;
      if (detail.item.summary.has_totp) {
        try {
          const totp = await this.nativeHost.totpCode(vaultId, itemId);
          totpCode = totp.code;
        } catch {
          // Optional TOTP
        }
      }
      const payload: ContentApplyFillMessage = {
        type: "APPLY_FILL_FROM_POPUP",
        instruction: {
          username: detail.item.username ?? null,
          secret: detail.item.password ?? null,
          totpCode,
        },
        allowInsecureHttp,
      };
      const fillResp = await this.tabs.sendMessage<
        { readonly ok?: boolean; readonly error?: string } | undefined
      >(tabId, payload, { frameId: 0 });
      if (fillResp !== undefined && fillResp.ok === false) {
        return { ok: false, error: fillResp.error ?? "Active tab refused autofill." };
      }
      return { ok: true, message: `Filled "${detail.item.summary.title}".` };
    } catch (err) {
      return {
        ok: false,
        error: err instanceof Error ? err.message : "Failed to autofill active tab.",
      };
    }
  }

  private async handlePopupCopySecret(
    vaultId: string,
    itemId: string,
    field: "username" | "password" | "totp",
    clearAfterSecs?: number,
  ): Promise<PopupActionReply> {
    try {
      let valueToCopy: string | undefined;
      if (field === "totp") {
        const totp = await this.nativeHost.totpCode(vaultId, itemId);
        valueToCopy = totp.code;
      } else {
        const detail = await this.nativeHost.itemGet(vaultId, itemId, field === "password");
        valueToCopy = field === "password" ? detail.item.password : detail.item.username;
      }

      if (valueToCopy === undefined || valueToCopy.length === 0) {
        return { ok: false, error: `Selected item has no ${field} field.` };
      }

      const copied = await this.nativeHost.clipboardCopy({
        value: valueToCopy,
        concealed: field !== "username",
        clearAfterSecs: clearAfterSecs ?? DEFAULT_CLIPBOARD_CLEAR_SECS,
      });
      return {
        ok: true,
        clearAfterSecs: copied.clear_after_secs ?? DEFAULT_CLIPBOARD_CLEAR_SECS,
        message: `Copied ${field} via Arxiph Desktop (auto-clears in ${copied.clear_after_secs ?? DEFAULT_CLIPBOARD_CLEAR_SECS}s).`,
      };
    } catch (err) {
      return {
        ok: false,
        error: err instanceof Error ? err.message : "Clipboard copy denied or failed.",
      };
    }
  }

  private async handlePopupCopyGenerated(
    value: string,
    clearAfterSecs?: number,
  ): Promise<PopupActionReply> {
    if (value.length === 0) {
      return { ok: false, desktopUnavailable: false, error: "No generated secret to copy." };
    }

    const requestedSecs = clearAfterSecs ?? DEFAULT_CLIPBOARD_CLEAR_SECS;
    try {
      const copied = await this.nativeHost.clipboardCopy({
        value,
        concealed: true,
        clearAfterSecs: requestedSecs,
      });
      const effectiveSecs = copied.clear_after_secs ?? requestedSecs;
      return {
        ok: true,
        clearAfterSecs: effectiveSecs,
        message: `Copied generated secret via Arxiph Desktop (concealed, auto-clears in ${effectiveSecs}s).`,
      };
    } catch (err) {
      const desktopUnavailable =
        !(err instanceof NativeHostError) ||
        err.code === "host_unavailable" ||
        err.code === "pairing_required" ||
        err.code === "not_paired" ||
        err.code === "vault_locked" ||
        err.code === "timeout";
      return {
        ok: false,
        desktopUnavailable,
        error: err instanceof Error ? err.message : "Concealed clipboard copy denied or failed.",
      };
    }
  }

  private handleGenerateSecret(
    config: Extract<ExtensionMessage, { readonly type: "POPUP_GENERATE_SECRET" }>["config"],
  ): PopupActionReply {
    try {
      const generated = this.wasm.generateSecret(config);
      const strength = this.wasm.estimateStrength(generated.value);
      return { ok: true, generated, strength };
    } catch (err) {
      return {
        ok: false,
        error: err instanceof Error ? err.message : "Failed to generate secret.",
      };
    }
  }

  private handleEstimateStrength(
    password: string,
    userInputs?: readonly string[],
  ): PopupActionReply {
    try {
      const strength = this.wasm.estimateStrength(password, userInputs);
      return { ok: true, strength };
    } catch (err) {
      return {
        ok: false,
        error: err instanceof Error ? err.message : "Strength check failed.",
      };
    }
  }

  private async handlePopupGetTotp(vaultId: string, itemId: string): Promise<PopupActionReply> {
    try {
      const totp = await this.nativeHost.totpCode(vaultId, itemId);
      return {
        ok: true,
        totp: {
          code: totp.code,
          remaining_secs: totp.remaining_secs,
          period: totp.period_secs,
        },
      };
    } catch (err) {
      return {
        ok: false,
        error: err instanceof Error ? err.message : "Failed to fetch TOTP code.",
      };
    }
  }

  private handleAutosaveCandidate(
    msg: Extract<ExtensionMessage, { readonly type: "AUTOSAVE_LOGIN_CANDIDATE" }>,
    sender?: MessageSenderLike,
  ): PopupActionReply {
    const resolved = resolveVerifiedFrameContext(
      sender,
      { pageUrl: msg.pageUrl, frameUrl: msg.frameUrl, isTopFrame: msg.isTopFrame },
      this.requireVerifiedSender,
    );
    if (!resolved.ok || !resolved.isTopFrame || resolved.pageUrl === null) {
      return { ok: false, error: "Ignored login candidate from non-top or unverified frame." };
    }
    const sec = classifyPageSecurity(resolved.pageUrl, resolved.frameUrl, resolved.isTopFrame);
    if (!sec.eligible || !sec.secure || sec.isCrossOriginFrame || msg.password.length === 0) {
      return { ok: false, error: "Ignored insecure or empty login candidate." };
    }
    this.pendingAutosaveDraft = {
      title: msg.title.trim() || "Website Login",
      username: msg.username.trim(),
      password: msg.password,
      uri: resolved.pageUrl,
    };
    return { ok: true, message: "Captured login candidate awaiting confirmation." };
  }

  private async handleAutosaveConfirm(
    msg: Extract<ExtensionMessage, { readonly type: "AUTOSAVE_CONFIRM_SAVE" }>,
    sender?: MessageSenderLike,
  ): Promise<PopupActionReply> {
    if (!msg.userGesture) {
      return { ok: false, error: "Saving a login requires an explicit user click." };
    }
    const resolved = resolveVerifiedFrameContext(
      sender,
      { pageUrl: msg.pageUrl, frameUrl: msg.pageUrl, isTopFrame: true },
      this.requireVerifiedSender,
    );
    if (!resolved.ok || !resolved.isTopFrame || resolved.pageUrl === null) {
      return { ok: false, error: "Saving a login is restricted to verified top-level frames." };
    }
    const sec = classifyPageSecurity(resolved.pageUrl, resolved.frameUrl, resolved.isTopFrame);
    if (!sec.eligible || !sec.secure || sec.isCrossOriginFrame) {
      return { ok: false, error: "Refusing to save login from an insecure or cross-origin page." };
    }
    const reply = await this.handlePopupSaveLogin({
      title: msg.title.trim() || "Website Login",
      username: msg.username.trim(),
      password: msg.password,
      uri: resolved.pageUrl,
    });
    if (reply.ok) {
      this.pendingAutosaveDraft = null;
    }
    return reply;
  }

  private async handlePopupSavePendingAutosave(): Promise<PopupActionReply> {
    const draft = this.pendingAutosaveDraft;
    if (draft === null) {
      return { ok: false, error: "No pending login submission to save." };
    }
    const reply = await this.handlePopupSaveLogin(draft);
    if (reply.ok) {
      this.pendingAutosaveDraft = null;
    }
    return reply;
  }

  private async handlePopupGetItemForEdit(
    vaultId: string,
    itemId: string,
  ): Promise<PopupActionReply> {
    if (this.standalone.isEnabled()) {
      try {
        const editDraft = this.standalone.openLoginDraft(itemId);
        return { ok: true, editDraft };
      } catch (err) {
        return {
          ok: false,
          error: err instanceof Error ? err.message : "Failed to open Standalone login.",
        };
      }
    }
    try {
      const detail = await this.nativeHost.itemGet(vaultId, itemId, true);
      const editDraft: PopupLoginDraft = {
        vaultId: detail.item.summary.vault_id,
        itemId: detail.item.summary.item_id,
        title: detail.item.summary.title,
        username: detail.item.username ?? "",
        password: detail.item.password ?? "",
        uri: detail.item.summary.uris?.[0] ?? "",
        ...(detail.item.notes ? { notes: detail.item.notes } : {}),
      };
      return { ok: true, editDraft };
    } catch (err) {
      return {
        ok: false,
        error: err instanceof Error ? err.message : "Failed to load item from Desktop.",
      };
    }
  }

  private async handlePopupSaveLogin(draft: PopupLoginDraft): Promise<PopupActionReply> {
    if (draft.title.trim().length === 0) {
      return { ok: false, error: "Login title must not be empty." };
    }

    if (this.standalone.isEnabled()) {
      try {
        const savedItem = await this.standalone.saveLogin(draft);
        return {
          ok: true,
          savedItem,
          message: `Saved "${savedItem.title}" to Standalone OPFS vault.`,
        };
      } catch (err) {
        return {
          ok: false,
          error: err instanceof Error ? err.message : "Failed to save login to Standalone vault.",
        };
      }
    }

    return {
      ok: false,
      error:
        "Creating or editing logins in Paired Mode requires Arxiph Desktop IPC `item_upsert` (not available yet) — save in Arxiph Desktop or opt into Standalone Mode.",
    };
  }

  private async handleEnableStandalone(
    passphrase: string,
    vaultName?: string,
    relayUrl?: string,
  ): Promise<PopupActionReply> {
    if (typeof passphrase !== "string" || passphrase.length === 0) {
      return {
        ok: false,
        error: "A Standalone Mode passphrase (minimum 8 characters) is required.",
      };
    }
    try {
      await this.standalone.enable({
        passphrase,
        ...(vaultName ? { vaultName } : {}),
        ...(relayUrl ? { relayUrl } : {}),
      });
      return {
        ok: true,
        message: "Browser Standalone Mode enabled over Private Base OPFS.",
      };
    } catch (err) {
      return {
        ok: false,
        error: err instanceof Error ? err.message : "Standalone Mode is unavailable in this build.",
      };
    }
  }

  private handleDisableStandalone(): PopupActionReply {
    this.standalone.disable();
    this.pendingAutosaveDraft = null;
    return { ok: true, message: "Switched back to Paired Desktop Mode." };
  }

  private async handleSyncStandalone(
    relayUrl?: string,
    peerAccountId?: string,
  ): Promise<PopupActionReply> {
    try {
      const status = await this.standalone.syncWithRelay(relayUrl, peerAccountId);
      return { ok: true, message: status };
    } catch (err) {
      return {
        ok: false,
        error: err instanceof Error ? err.message : "Standalone relay sync failed.",
      };
    }
  }

  private queryErrorReply(
    security: ReturnType<typeof classifyPageSecurity>,
    err: unknown,
  ): QueryMatchesReply {
    if (err instanceof NativeHostError) {
      if (err.code === "pairing_required" || err.code === "not_paired") {
        return {
          ok: true,
          paired: false,
          locked: true,
          hostAvailable: true,
          security,
          matches: [],
        };
      }
      if (err.code === "vault_locked") {
        return {
          ok: true,
          paired: true,
          locked: true,
          hostAvailable: true,
          security,
          matches: [],
        };
      }
      return {
        ok: false,
        paired: false,
        locked: true,
        hostAvailable: err.code !== "host_unavailable",
        security,
        matches: [],
        error: err.message,
      };
    }
    return {
      ok: false,
      paired: false,
      locked: true,
      hostAvailable: false,
      security,
      matches: [],
      error: err instanceof Error ? err.message : "Unknown native host error.",
    };
  }
}
