// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

/**
 * WebExtension Native Messaging client speaking the exact `NativeRequestEnvelope` /
 * `NativeResponseEnvelope` JSON schema of `crates/cipharx-native-host/src/bridge.rs`
 * over `"com.basedatum.cipharx.native_host"`.
 *
 * S2 Topology Compliance (Wave 3 Seam Review S2 & Wave 4 Contract §6.7.2):
 *   - `cipharx-native-host` terminates the post-quantum X-Wing (`X25519 + ML-KEM-768`)
 *     + XChaCha20-Poly1305 session with `cipharx-app` over OS-authenticated local IPC.
 *   - This client NEVER double-wraps `WasmIpcClient` inside `NativeHostBridge`.
 *   - For future raw-passthrough tunnels where the extension terminates X-Wing inside
 *     WASM directly, use the separate `DirectTunnelTransport` in `./direct_tunnel.ts`.
 */

import type { NativePortLike, RuntimeApiLike } from "../shared/browser_api.ts";
import {
  NATIVE_HOST_NAME,
  assertWithinNativeFrameLimit,
  isIpcErrorResponse,
  isNativeResponseEnvelope,
} from "../shared/protocol.ts";
import type {
  HostControlResponse,
  IpcErrorCode,
  IpcRequest,
  IpcResponse,
  ItemQueryFilter,
  NativeHostRequest,
  NativeRequestEnvelope,
  NativeResponseEnvelope,
  UnlockMethod,
  UserVerificationRequirement,
} from "../shared/protocol.ts";

export class NativeHostError extends Error {
  readonly code: IpcErrorCode | "host_unavailable" | "timeout" | "protocol_error";

  constructor(
    code: IpcErrorCode | "host_unavailable" | "timeout" | "protocol_error",
    message: string,
  ) {
    super(message);
    this.name = "NativeHostError";
    this.code = code;
  }
}

export interface NativeHostClientOptions {
  readonly hostName?: string;
  readonly timeoutMs?: number;
  readonly connectPort?: (hostName: string) => NativePortLike;
  readonly sendOneShot?: (hostName: string, envelope: NativeRequestEnvelope) => Promise<unknown>;
  readonly getLastError?: () => string | undefined;
}

interface PendingRequest {
  readonly resolve: (value: NativeResponseEnvelope) => void;
  readonly reject: (reason: Error) => void;
  readonly timer: ReturnType<typeof setTimeout>;
}

const DEFAULT_TIMEOUT_MS = 15_000;
/** Interactive pairing or approval ceremonies wait up to 90s for user confirmation on desktop. */
const INTERACTIVE_TIMEOUT_MS = 90_000;

/**
 * Stateful WebExtension Native Messaging client for `com.basedatum.cipharx.native_host`.
 *
 * Supports:
 *   - Persistent `runtime.connectNative("com.basedatum.cipharx.native_host")` ports (Chrome, Edge, Firefox)
 *   - One-shot `runtime.sendNativeMessage("com.basedatum.cipharx.native_host", ...)` fallback (Safari Web Extension)
 */
export class NativeHostClient {
  private readonly hostName: string;
  private readonly defaultTimeoutMs: number;
  private readonly connectPortFn: ((hostName: string) => NativePortLike) | null;
  private readonly sendOneShotFn:
    | ((hostName: string, envelope: NativeRequestEnvelope) => Promise<unknown>)
    | null;
  private readonly getLastErrorFn: (() => string | undefined) | null;

  private port: NativePortLike | null = null;
  private nextRequestId = 1;
  private readonly pending = new Map<number, PendingRequest>();

  private readonly onPortMessageBound: (raw: unknown) => void;
  private readonly onPortDisconnectBound: () => void;

  constructor(options: NativeHostClientOptions = {}) {
    this.hostName = options.hostName ?? NATIVE_HOST_NAME;
    this.defaultTimeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
    this.connectPortFn = options.connectPort ?? null;
    this.sendOneShotFn = options.sendOneShot ?? null;
    this.getLastErrorFn = options.getLastError ?? null;

    this.onPortMessageBound = (raw: unknown) => this.handlePortMessage(raw);
    this.onPortDisconnectBound = () => this.handlePortDisconnect();
  }

  /** Construct a `NativeHostClient` wired to a live WebExtension `runtime` object. */
  static fromRuntime(runtime: RuntimeApiLike, timeoutMs?: number): NativeHostClient {
    const opts: {
      timeoutMs?: number;
      connectPort?: (hostName: string) => NativePortLike;
      sendOneShot?: (hostName: string, envelope: NativeRequestEnvelope) => Promise<unknown>;
      getLastError?: () => string | undefined;
    } = {
      getLastError: () => runtime.lastError?.message,
    };
    if (timeoutMs !== undefined) {
      opts.timeoutMs = timeoutMs;
    }
    if (typeof runtime.connectNative === "function") {
      const connect = runtime.connectNative;
      opts.connectPort = (name) => connect(name);
    }
    if (typeof runtime.sendNativeMessage === "function") {
      const sendNative = runtime.sendNativeMessage;
      opts.sendOneShot = (name, env) => sendNative(name, env);
    }
    return new NativeHostClient(opts);
  }

  /** Disconnect any open native messaging port and reject pending requests cleanly. */
  disconnect(): void {
    const activePort = this.port;
    this.port = null;
    if (activePort !== null) {
      try {
        activePort.onMessage.removeListener(this.onPortMessageBound);
        activePort.onDisconnect.removeListener(this.onPortDisconnectBound);
        activePort.disconnect();
      } catch {
        // Port may already be closed by the browser.
      }
    }
    this.rejectAllPending(
      new NativeHostError("host_unavailable", "CiphArx native messaging host disconnected"),
    );
  }

  /** Send one `NativeRequestEnvelope` and await the correlated `NativeResponseEnvelope`. */
  async send(
    request: NativeHostRequest,
    timeoutMs: number = this.defaultTimeoutMs,
  ): Promise<NativeResponseEnvelope> {
    const id = this.allocateId();
    const envelope: NativeRequestEnvelope = { ...request, id };

    // Validate 1 MiB native messaging limit before crossing the browser IPC boundary.
    const serialized = JSON.stringify(envelope);
    assertWithinNativeFrameLimit(serialized);

    // Prefer persistent native port when available (Chrome, Edge, Firefox).
    if (this.connectPortFn !== null) {
      const port = this.ensurePort();
      return await new Promise<NativeResponseEnvelope>((resolve, reject) => {
        const timer = setTimeout(() => {
          this.pending.delete(id);
          reject(
            new NativeHostError(
              "timeout",
              `Timed out waiting for CiphArx native host response to "${request.op}"`,
            ),
          );
        }, timeoutMs);

        this.pending.set(id, { resolve, reject, timer });
        try {
          port.postMessage(envelope);
        } catch (err) {
          clearTimeout(timer);
          this.pending.delete(id);
          this.disconnect();
          reject(
            new NativeHostError(
              "host_unavailable",
              err instanceof Error ? err.message : "Failed to send native message",
            ),
          );
        }
      });
    }

    // One-shot fallback for Safari Web Extension (`browser.runtime.sendNativeMessage`).
    if (this.sendOneShotFn !== null) {
      const raw = await this.sendOneShotFn(this.hostName, envelope);
      if (!isNativeResponseEnvelope(raw)) {
        throw new NativeHostError(
          "protocol_error",
          "Malformed response envelope from CiphArx native host",
        );
      }
      if (raw.id !== undefined && raw.id !== id) {
        throw new NativeHostError(
          "protocol_error",
          `Mismatched native response correlation id: expected ${id}, got ${raw.id}`,
        );
      }
      return raw;
    }

    throw new NativeHostError(
      "host_unavailable",
      "Browser runtime does not expose nativeMessaging API",
    );
  }

  // --- Host Control Ops (`HostControlRequest`) ---

  async hostInfo(): Promise<Extract<HostControlResponse, { readonly op: "host_info" }>> {
    const resp = await this.send({ op: "host_info" });
    return this.expectOp(resp, "host_info");
  }

  async pairStart(
    clientLabel?: string,
  ): Promise<Extract<HostControlResponse, { readonly op: "pair_challenge" }>> {
    const req: NativeHostRequest =
      clientLabel !== undefined ? { op: "pair_start", client_label: clientLabel } : { op: "pair_start" };
    const resp = await this.send(req, INTERACTIVE_TIMEOUT_MS);
    return this.expectOp(resp, "pair_challenge");
  }

  async pairFinish(): Promise<Extract<HostControlResponse, { readonly op: "pair_complete" }>> {
    const resp = await this.send({ op: "pair_finish" }, INTERACTIVE_TIMEOUT_MS);
    return this.expectOp(resp, "pair_complete");
  }

  async pair(
    clientLabel?: string,
  ): Promise<Extract<HostControlResponse, { readonly op: "pair_complete" }>> {
    const req: NativeHostRequest =
      clientLabel !== undefined ? { op: "pair", client_label: clientLabel } : { op: "pair" };
    const resp = await this.send(req, INTERACTIVE_TIMEOUT_MS);
    return this.expectOp(resp, "pair_complete");
  }

  async unpair(): Promise<Extract<HostControlResponse, { readonly op: "unpaired" }>> {
    const resp = await this.send({ op: "unpair" });
    return this.expectOp(resp, "unpaired");
  }

  // --- Vault IPC Ops (`IpcRequest`) ---

  async ping(): Promise<Extract<IpcResponse, { readonly op: "pong" }>> {
    const resp = await this.send({ op: "ping" });
    return this.expectOp(resp, "pong");
  }

  async status(): Promise<Extract<IpcResponse, { readonly op: "status" }>> {
    const resp = await this.send({ op: "status" });
    return this.expectOp(resp, "status");
  }

  async unlock(
    method: UnlockMethod,
    vaultId?: string,
  ): Promise<Extract<IpcResponse, { readonly op: "unlocked" }>> {
    const req: IpcRequest =
      vaultId !== undefined
        ? { op: "unlock", vault_id: vaultId, method }
        : { op: "unlock", method };
    const resp = await this.send(req, INTERACTIVE_TIMEOUT_MS);
    return this.expectOp(resp, "unlocked");
  }

  async lock(vaultId?: string): Promise<Extract<IpcResponse, { readonly op: "locked" }>> {
    const req: IpcRequest =
      vaultId !== undefined ? { op: "lock", vault_id: vaultId } : { op: "lock" };
    const resp = await this.send(req);
    return this.expectOp(resp, "locked");
  }

  async itemQuery(
    filter: ItemQueryFilter = {},
    vaultId?: string,
  ): Promise<Extract<IpcResponse, { readonly op: "item_query_result" }>> {
    const req: IpcRequest =
      vaultId !== undefined
        ? { op: "item_query", vault_id: vaultId, filter }
        : { op: "item_query", filter };
    const resp = await this.send(req);
    return this.expectOp(resp, "item_query_result");
  }

  async itemGet(
    vaultId: string,
    itemId: string,
    includeSecrets: boolean,
  ): Promise<Extract<IpcResponse, { readonly op: "item_detail" }>> {
    const timeout = includeSecrets ? INTERACTIVE_TIMEOUT_MS : this.defaultTimeoutMs;
    const resp = await this.send(
      {
        op: "item_get",
        vault_id: vaultId,
        item_id: itemId,
        include_secrets: includeSecrets,
      },
      timeout,
    );
    return this.expectOp(resp, "item_detail");
  }

  async totpCode(
    vaultId: string,
    itemId: string,
  ): Promise<Extract<IpcResponse, { readonly op: "totp_code" }>> {
    const resp = await this.send({
      op: "totp_code",
      vault_id: vaultId,
      item_id: itemId,
    });
    return this.expectOp(resp, "totp_code");
  }

  async passkeyCreate(params: {
    readonly origin: string;
    readonly rpId: string;
    readonly rpName?: string;
    readonly userIdB64: string;
    readonly userName: string;
    readonly userDisplayName?: string;
    readonly challengeB64: string;
    readonly pubKeyCredParams: readonly number[];
    readonly excludeCredentialIdsB64?: readonly string[];
    readonly userVerification?: UserVerificationRequirement;
    readonly discoverable?: boolean;
    readonly prfEvalFirstB64?: string;
  }): Promise<Extract<IpcResponse, { readonly op: "passkey_created" }>> {
    const req: {
      op: "passkey_create";
      origin: string;
      rp_id: string;
      rp_name?: string;
      user_id_b64: string;
      user_name: string;
      user_display_name?: string;
      challenge_b64: string;
      pub_key_cred_params: readonly number[];
      exclude_credential_ids_b64?: readonly string[];
      user_verification?: UserVerificationRequirement;
      discoverable?: boolean;
      prf_eval_first_b64?: string;
    } = {
      op: "passkey_create",
      origin: params.origin,
      rp_id: params.rpId,
      user_id_b64: params.userIdB64,
      user_name: params.userName,
      challenge_b64: params.challengeB64,
      pub_key_cred_params: params.pubKeyCredParams,
    };
    if (params.rpName !== undefined) req.rp_name = params.rpName;
    if (params.userDisplayName !== undefined) req.user_display_name = params.userDisplayName;
    if (params.excludeCredentialIdsB64 !== undefined) {
      req.exclude_credential_ids_b64 = params.excludeCredentialIdsB64;
    }
    if (params.userVerification !== undefined) req.user_verification = params.userVerification;
    if (params.discoverable !== undefined) req.discoverable = params.discoverable;
    if (params.prfEvalFirstB64 !== undefined) req.prf_eval_first_b64 = params.prfEvalFirstB64;

    const resp = await this.send(req, INTERACTIVE_TIMEOUT_MS);
    return this.expectOp(resp, "passkey_created");
  }

  async passkeyGet(params: {
    readonly origin: string;
    readonly rpId: string;
    readonly challengeB64: string;
    readonly allowCredentialIdsB64?: readonly string[];
    readonly userVerification?: UserVerificationRequirement;
    readonly prfEvalFirstB64?: string;
    readonly prfEvalSecondB64?: string;
  }): Promise<Extract<IpcResponse, { readonly op: "passkey_assertion" }>> {
    const req: {
      op: "passkey_get";
      origin: string;
      rp_id: string;
      challenge_b64: string;
      allow_credential_ids_b64?: readonly string[];
      user_verification?: UserVerificationRequirement;
      prf_eval_first_b64?: string;
      prf_eval_second_b64?: string;
    } = {
      op: "passkey_get",
      origin: params.origin,
      rp_id: params.rpId,
      challenge_b64: params.challengeB64,
    };
    if (params.allowCredentialIdsB64 !== undefined) {
      req.allow_credential_ids_b64 = params.allowCredentialIdsB64;
    }
    if (params.userVerification !== undefined) req.user_verification = params.userVerification;
    if (params.prfEvalFirstB64 !== undefined) req.prf_eval_first_b64 = params.prfEvalFirstB64;
    if (params.prfEvalSecondB64 !== undefined) req.prf_eval_second_b64 = params.prfEvalSecondB64;

    const resp = await this.send(req, INTERACTIVE_TIMEOUT_MS);
    return this.expectOp(resp, "passkey_assertion");
  }

  async clipboardCopy(params: {
    readonly value: string;
    readonly concealed?: boolean;
    readonly clearAfterSecs?: number;
  }): Promise<Extract<IpcResponse, { readonly op: "clipboard_copied" }>> {
    const req: {
      op: "clipboard_copy";
      value: string;
      concealed?: boolean;
      clear_after_secs?: number;
    } = {
      op: "clipboard_copy",
      value: params.value,
      concealed: params.concealed ?? true,
    };
    if (params.clearAfterSecs !== undefined) {
      req.clear_after_secs = params.clearAfterSecs;
    }
    const resp = await this.send(req, INTERACTIVE_TIMEOUT_MS);
    return this.expectOp(resp, "clipboard_copied");
  }

  // --- Internal Helpers ---

  private allocateId(): number {
    const id = this.nextRequestId;
    this.nextRequestId = this.nextRequestId >= Number.MAX_SAFE_INTEGER ? 1 : this.nextRequestId + 1;
    return id;
  }

  private ensurePort(): NativePortLike {
    if (this.port !== null) {
      return this.port;
    }
    if (this.connectPortFn === null) {
      throw new NativeHostError("host_unavailable", "connectNative is unavailable");
    }
    try {
      const port = this.connectPortFn(this.hostName);
      port.onMessage.addListener(this.onPortMessageBound);
      port.onDisconnect.addListener(this.onPortDisconnectBound);
      this.port = port;
      return port;
    } catch (err) {
      throw new NativeHostError(
        "host_unavailable",
        err instanceof Error ? err.message : "Unable to connect to com.basedatum.cipharx.native_host",
      );
    }
  }

  private handlePortMessage(raw: unknown): void {
    if (!isNativeResponseEnvelope(raw)) {
      return;
    }
    const id = raw.id;
    if (id !== undefined) {
      const entry = this.pending.get(id);
      if (entry !== undefined) {
        clearTimeout(entry.timer);
        this.pending.delete(id);
        entry.resolve(raw);
      }
      return;
    }

    // Correlation-less fatal error (e.g. host failed to parse frame): settle oldest waiter.
    const first = this.pending.entries().next();
    if (!first.done) {
      const [pendingId, entry] = first.value;
      clearTimeout(entry.timer);
      this.pending.delete(pendingId);
      entry.resolve(raw);
    }
  }

  private handlePortDisconnect(): void {
    const reason =
      this.getLastErrorFn?.() ?? "CiphArx native messaging host disconnected unexpectedly";
    this.port = null;
    this.rejectAllPending(new NativeHostError("host_unavailable", reason));
  }

  private rejectAllPending(error: NativeHostError): void {
    for (const [, entry] of this.pending) {
      clearTimeout(entry.timer);
      entry.reject(error);
    }
    this.pending.clear();
  }

  private expectOp<TOp extends NativeResponseEnvelope["op"]>(
    response: NativeResponseEnvelope,
    expectedOp: TOp,
  ): Extract<NativeResponseEnvelope, { readonly op: TOp }> {
    if (isIpcErrorResponse(response)) {
      throw new NativeHostError(response.code, response.message);
    }
    if (response.op !== expectedOp) {
      throw new NativeHostError(
        "protocol_error",
        `Unexpected native host response op "${response.op}"; expected "${expectedOp}"`,
      );
    }
    return response as Extract<NativeResponseEnvelope, { readonly op: TOp }>;
  }
}
