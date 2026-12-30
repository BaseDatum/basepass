// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

/**
 * Exact wire-protocol types matching:
 *   - `crates/basepass-native-host/src/lib.rs` (`NATIVE_HOST_NAME`, `MAX_NATIVE_FRAME_BYTES`)
 *   - `crates/basepass-native-host/src/bridge.rs` (`NativeRequestEnvelope`, `NativeResponseEnvelope`,
 *     `HostControlRequest`, `HostControlResponse`)
 *   - `crates/basepass-ipc/src/{lib,messages,error}.rs` (`IpcRequest`, `IpcResponse`,
 *     `IpcErrorCode`, `ItemSummary`, `ItemPayload`, `PROTOCOL_VERSION`, `KEM_ALG_XWING_V1`,
 *     `AEAD_ALG_XCHACHA20_POLY1305_V1`)
 *
 * Security invariant: This module is imported ONLY by background, popup, and tests —
 * NEVER by content scripts under `extension/src/content/**`.
 */

/** Canonical WebExtension Native Messaging host identifier. */
export const NATIVE_HOST_NAME = "io.basepass.native_host" as const;

/** BasePass local IPC protocol version (`basepass_ipc::PROTOCOL_VERSION`). */
export const IPC_PROTOCOL_VERSION = 1 as const;

/** Post-quantum X-Wing KEM algorithm ID (`X25519 + ML-KEM-768`, `basepass_ipc::KEM_ALG_XWING_V1`). */
export const KEM_ALG_XWING_V1 = 0x01 as const;

/** XChaCha20-Poly1305 AEAD algorithm ID (`basepass_ipc::AEAD_ALG_XCHACHA20_POLY1305_V1`). */
export const AEAD_ALG_XCHACHA20_POLY1305_V1 = 0x01 as const;

/** Maximum WebExtension native messaging frame size (1 MiB). */
export const MAX_NATIVE_FRAME_BYTES = 1024 * 1024;

/** IANA COSE algorithm IDs for WebAuthn passkeys (PQ ML-DSA preferred when RP advertises). */
export const COSE_ALG_ML_DSA_65 = -49 as const;
export const COSE_ALG_ML_DSA_44 = -48 as const;
export const COSE_ALG_ES256 = -7 as const;
export const COSE_ALG_EDDSA = -8 as const;
export const COSE_ALG_ED25519 = -19 as const;
export const COSE_ALG_RS256 = -257 as const;

/** All 18 wire error codes from `basepass_ipc::IpcErrorCode` (`snake_case`). */
export type IpcErrorCode =
  | "unsupported_version"
  | "invalid_frame"
  | "frame_too_large"
  | "unauthenticated"
  | "not_paired"
  | "pairing_required"
  | "pairing_failed"
  | "pairing_expired"
  | "peer_credential_mismatch"
  | "handshake_failed"
  | "replay_or_out_of_order"
  | "vault_locked"
  | "not_found"
  | "user_denied"
  | "permission_denied"
  | "invalid_request"
  | "rate_limited"
  | "internal";

/** All 7 canonical item categories from `basepass_crypto::ItemType` (`snake_case`). */
export type IpcItemType =
  | "login"
  | "secure_note"
  | "card"
  | "identity"
  | "ssh_key"
  | "api_credential"
  | "passkey";

/** WebAuthn user verification requirement (`basepass_ipc::UserVerificationRequirement`). */
export type UserVerificationRequirement = "required" | "preferred" | "discouraged";

/** Unlock method (`basepass_ipc::UnlockMethod`). */
export type UnlockMethod =
  | { readonly kind: "biometric"; readonly prompt?: string }
  | { readonly kind: "passphrase"; readonly passphrase: string }
  | { readonly kind: "interactive" };

/** Filter parameters for `IpcRequest::ItemQuery`. */
export interface ItemQueryFilter {
  readonly uri?: string;
  readonly text?: string;
  readonly item_type?: IpcItemType;
  readonly folder_id?: string;
  readonly limit?: number;
}

/** Non-secret item summary returned by `IpcResponse::ItemQueryResult`. */
export interface ItemSummary {
  readonly vault_id: string;
  readonly item_id: string;
  readonly item_type: IpcItemType;
  readonly title: string;
  readonly subtitle?: string;
  readonly uris?: readonly string[];
  readonly has_totp?: boolean;
  readonly has_passkey?: boolean;
  readonly folder_id?: string;
  readonly updated_at_unix_secs: number;
}

/** Custom item field inside `ItemPayload`. */
export interface ItemField {
  readonly name: string;
  readonly secret: boolean;
  readonly value: string;
}

/** Full item payload returned by `IpcResponse::ItemDetail` (background-only; never in content scripts). */
export interface ItemPayload {
  readonly summary: ItemSummary;
  readonly username?: string;
  readonly password?: string;
  readonly notes?: string;
  readonly fields?: readonly ItemField[];
  readonly ssh_public_key?: string;
}

/** Control ops handled directly by `basepass-native-host` (`HostControlRequest`). */
export type HostControlRequest =
  | { readonly op: "host_info" }
  | { readonly op: "pair"; readonly client_label?: string }
  | { readonly op: "pair_start"; readonly client_label?: string }
  | { readonly op: "pair_finish" }
  | { readonly op: "unpair" };

/** Control responses emitted by `basepass-native-host` (`HostControlResponse`). */
export type HostControlResponse =
  | {
      readonly op: "host_info";
      readonly host_name: string;
      readonly protocol_version: number;
      readonly kem_alg_id: number;
      readonly aead_alg_id: number;
      readonly paired: boolean;
      readonly client_id?: string;
      readonly client_label?: string;
    }
  | {
      readonly op: "pair_challenge";
      readonly code: string;
    }
  | {
      readonly op: "pair_complete";
      readonly client_id: string;
      readonly label: string;
      readonly code?: string;
    }
  | {
      readonly op: "unpaired";
    };

/** Vault IPC requests forwarded over X-Wing encrypted IPC (`basepass_ipc::IpcRequest`). */
export type IpcRequest =
  | { readonly op: "ping" }
  | { readonly op: "status" }
  | {
      readonly op: "unlock";
      readonly vault_id?: string;
      readonly method: UnlockMethod;
    }
  | {
      readonly op: "lock";
      readonly vault_id?: string;
    }
  | {
      readonly op: "item_query";
      readonly vault_id?: string;
      readonly filter?: ItemQueryFilter;
    }
  | {
      readonly op: "item_get";
      readonly vault_id: string;
      readonly item_id: string;
      readonly include_secrets?: boolean;
    }
  | {
      readonly op: "totp_code";
      readonly vault_id: string;
      readonly item_id: string;
    }
  | {
      readonly op: "passkey_create";
      readonly origin: string;
      readonly rp_id: string;
      readonly rp_name?: string;
      readonly user_id_b64: string;
      readonly user_name: string;
      readonly user_display_name?: string;
      readonly challenge_b64: string;
      readonly pub_key_cred_params: readonly number[];
      readonly exclude_credential_ids_b64?: readonly string[];
      readonly user_verification?: UserVerificationRequirement;
      readonly discoverable?: boolean;
      readonly prf_eval_first_b64?: string;
    }
  | {
      readonly op: "passkey_get";
      readonly origin: string;
      readonly rp_id: string;
      readonly challenge_b64: string;
      readonly allow_credential_ids_b64?: readonly string[];
      readonly user_verification?: UserVerificationRequirement;
      readonly prf_eval_first_b64?: string;
      readonly prf_eval_second_b64?: string;
    }
  | {
      readonly op: "clipboard_copy";
      readonly value: string;
      readonly concealed?: boolean;
      readonly clear_after_secs?: number;
    };

/** Vault IPC responses (`basepass_ipc::IpcResponse`). */
export type IpcResponse =
  | { readonly op: "pong"; readonly protocol_version: number }
  | {
      readonly op: "status";
      readonly locked: boolean;
      readonly unlocked_vault_ids: readonly string[];
      readonly protocol_version: number;
      readonly app_version: string;
    }
  | { readonly op: "unlocked"; readonly vault_ids: readonly string[] }
  | { readonly op: "locked" }
  | { readonly op: "item_query_result"; readonly items: readonly ItemSummary[] }
  | { readonly op: "item_detail"; readonly item: ItemPayload }
  | {
      readonly op: "totp_code";
      readonly code: string;
      readonly remaining_secs: number;
      readonly period_secs: number;
    }
  | {
      readonly op: "passkey_created";
      readonly credential_id_b64: string;
      readonly attestation_object_b64: string;
      readonly client_data_json_b64: string;
      readonly public_key_b64: string;
      readonly algorithm: number;
      readonly transports?: readonly string[];
      readonly prf_enabled?: boolean;
      readonly prf_first_b64?: string;
    }
  | {
      readonly op: "passkey_assertion";
      readonly credential_id_b64: string;
      readonly authenticator_data_b64: string;
      readonly client_data_json_b64: string;
      readonly signature_b64: string;
      readonly user_handle_b64?: string;
      readonly prf_first_b64?: string;
      readonly prf_second_b64?: string;
    }
  | {
      readonly op: "clipboard_copied";
      readonly clear_after_secs?: number;
    }
  | {
      readonly op: "error";
      readonly code: IpcErrorCode;
      readonly message: string;
    };

export type NativeHostRequest = HostControlRequest | IpcRequest;
export type NativeHostResponse = HostControlResponse | IpcResponse;

/** Exact `NativeRequestEnvelope` schema from `crates/basepass-native-host/src/bridge.rs`. */
export type NativeRequestEnvelope = NativeHostRequest & {
  readonly id?: number;
};

/** Exact `NativeResponseEnvelope` schema from `crates/basepass-native-host/src/bridge.rs`. */
export type NativeResponseEnvelope = NativeHostResponse & {
  readonly id?: number;
};

export type IpcErrorResponse = Extract<IpcResponse, { readonly op: "error" }> & {
  readonly id?: number;
};

/** Type guard verifying an incoming object is a structured `NativeResponseEnvelope`. */
export function isNativeResponseEnvelope(value: unknown): value is NativeResponseEnvelope {
  if (typeof value !== "object" || value === null) {
    return false;
  }
  const record = value as Record<string, unknown>;
  if (typeof record["op"] !== "string" || record["op"].length === 0) {
    return false;
  }
  if (record["id"] !== undefined && typeof record["id"] !== "number") {
    return false;
  }
  return true;
}

/** Type guard checking whether a response envelope is an `IpcResponse::Error`. */
export function isIpcErrorResponse(
  response: NativeResponseEnvelope,
): response is IpcErrorResponse {
  return response.op === "error";
}

const REDACTED_KEYS = new Set<string>([
  "password",
  "passphrase",
  "notes",
  "code",
  "value",
  "prf_first_b64",
  "prf_second_b64",
  "pairing_key_b64",
]);

/**
 * Produce a safe, loggable copy of any protocol envelope with all secret-bearing fields
 * replaced by `"[REDACTED]"`.
 */
export function redactEnvelopeForLog(value: unknown): unknown {
  if (Array.isArray(value)) {
    return value.map((entry) => redactEnvelopeForLog(entry));
  }
  if (typeof value !== "object" || value === null) {
    return value;
  }
  const source = value as Record<string, unknown>;
  const sanitized: Record<string, unknown> = {};
  for (const [key, fieldValue] of Object.entries(source)) {
    if (REDACTED_KEYS.has(key)) {
      sanitized[key] = "[REDACTED]";
    } else if (key === "fields" && Array.isArray(fieldValue)) {
      sanitized[key] = fieldValue.map((entry) => {
        if (typeof entry === "object" && entry !== null) {
          const rec = entry as Record<string, unknown>;
          return {
            name: rec["name"],
            secret: rec["secret"],
            value: "[REDACTED]",
          };
        }
        return "[REDACTED]";
      });
    } else {
      sanitized[key] = redactEnvelopeForLog(fieldValue);
    }
  }
  return sanitized;
}

/** Verify UTF-8 serialized byte length fits within `MAX_NATIVE_FRAME_BYTES` (1 MiB). */
export function assertWithinNativeFrameLimit(payloadJson: string): void {
  const byteLen = new TextEncoder().encode(payloadJson).byteLength;
  if (byteLen === 0) {
    throw new Error("Native messaging frame must not be empty");
  }
  if (byteLen > MAX_NATIVE_FRAME_BYTES) {
    throw new Error(
      `Native messaging frame (${byteLen} bytes) exceeds 1 MiB limit (${MAX_NATIVE_FRAME_BYTES} bytes)`,
    );
  }
}
