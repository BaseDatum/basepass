// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

/**
 * Pure, DOM-independent Request portal controller built directly over `cipharx-wasm`'s
 * `viewer.rs` exports (`parse_link_fragment_json`, `open_request_link_json`,
 * `submit_request_link_json`, `inspect_request_manifest_with_password_json`,
 * `seal_request_submission_json`).
 *
 * Security invariants:
 * - Never persists secrets, `#1` link fragments, or responder answers in browser storage.
 * - Scrubs `window.location.hash` immediately via `history.replaceState` before any fetch.
 * - Verifies ML-DSA-65 + Ed25519 manifest signatures and pins the ephemeral post-quantum
 *   X-Wing (`X25519 + ML-KEM-768`) `request_key` before sealing responder answers.
 * - Enforces required fields, single-line constraints, and v1 `MAX_SUBMISSION_BYTES = 32_764`.
 * - Sends ONLY opaque `SealedCollectSubmission` wire bytes to the intake endpoint; zero
 *   plaintext answers ever touch URLs, query parameters, headers, or logs.
 */

import {
  buildStoreManifestUrl,
  captureAndScrubFragment,
  extractLinkErrorCode,
  type LocationHistoryAdapter,
  type ParsedLinkFragment,
  type ParsedLinkHint,
} from "../send/portal.ts";

export const REQUEST_PORTAL_META_CSP =
  "default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self'; img-src 'self' blob: data:; connect-src 'self' https: wss:; font-src 'none'; form-action 'none'; base-uri 'none'";

export const RECOMMENDED_REQUEST_HEADERS: Readonly<Record<string, string>> = Object.freeze({
  "Content-Security-Policy": `${REQUEST_PORTAL_META_CSP}; frame-ancestors 'none'`,
  "Referrer-Policy": "no-referrer",
  "Cache-Control": "no-store",
  "X-Content-Type-Options": "nosniff",
  "X-Robots-Tag": "noindex, nofollow",
});

/** Frozen v1 inline submission plaintext cap (`link_core::LINK_COLLECT_MAX_SUBMISSION_BYTES`). */
export const MAX_REQUEST_SUBMISSION_BYTES = 32_764;

export interface InspectedRequestField {
  readonly name: string;
  readonly label: string;
  readonly kind: "text" | "secret" | "multiline" | "file";
  readonly required: boolean;
}

export interface InspectedRequestManifest {
  readonly locator_hex: string;
  readonly title: string;
  readonly message: string | null;
  readonly requester_label: string | null;
  readonly fields: readonly InspectedRequestField[];
  readonly max_submissions: number;
  readonly max_submission_bytes: number;
  readonly intake: "store" | "device";
  readonly built_at_ms: number;
  readonly expires_at_ms: number;
  readonly request_key_fingerprint_hex: string;
  readonly verified_manifest_b64: string;
}

export interface SubmittedRequestReceipt {
  readonly submission_id_hex: string;
  readonly submissions_left?: number | null;
}

export type ResponderAnswerDraft =
  | {
      readonly kind: "text";
      readonly name: string;
      readonly value: string;
    }
  | {
      readonly kind: "file";
      readonly name: string;
      readonly file_name: string;
      readonly mime: string;
      readonly bytes: Uint8Array;
    };

export interface RequestWasmBridge {
  parse_link_fragment_json(fragment: string): string;
  inspect_request_manifest_with_password_json(
    fragment: string,
    manifestBytes: Uint8Array,
    password: string | undefined,
  ): string;
  seal_request_submission_json(
    manifestBytes: Uint8Array,
    answersJson: string,
    nowUnixSecs: bigint | number,
  ): Uint8Array;
  open_request_link_json?: (
    url: string,
    password: string | undefined,
    sameOriginLan: boolean,
  ) => Promise<string>;
  submit_request_link_json?: (
    url: string,
    password: string | undefined,
    answersJson: string,
    sameOriginLan: boolean,
  ) => Promise<string>;
}

export interface RequestTransport {
  fetchManifest(fragment: ParsedLinkFragment): Promise<Uint8Array>;
  submitSealed(fragment: ParsedLinkFragment, sealedBytes: Uint8Array): Promise<void>;
}

export type RequestPortalState =
  | { readonly phase: "missing_fragment"; readonly message: string }
  | { readonly phase: "locked"; readonly fragment: ParsedLinkFragment }
  | {
      readonly phase: "form";
      readonly fragment: ParsedLinkFragment;
      readonly manifest: InspectedRequestManifest;
    }
  | {
      readonly phase: "submitted";
      readonly locatorHex: string;
      readonly sealedBytesLen: number;
      readonly submissionIdHex?: string;
    }
  | {
      readonly phase: "gone";
      readonly code: string;
      readonly title: string;
      readonly message: string;
    }
  | {
      readonly phase: "error";
      readonly code: string | null;
      readonly message: string;
      readonly fragment: ParsedLinkFragment | null;
      readonly manifest: InspectedRequestManifest | null;
    };

const UTF8_ENCODER = new TextEncoder();

/**
 * Decode a base64url (no-pad) or standard base64 string into bytes without Node Buffer reliance.
 */
export function decodeBase64Url(input: string): Uint8Array {
  const normalized = input.replace(/-/g, "+").replace(/_/g, "/");
  const pad = normalized.length % 4 === 0 ? "" : "=".repeat(4 - (normalized.length % 4));
  const binary = atob(`${normalized}${pad}`);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) {
    out[i] = binary.charCodeAt(i);
  }
  return out;
}

/**
 * Encode raw bytes to base64url (no padding) for `cipharx-wasm`'s `FriendlyAnswerInput::File`.
 */
export function encodeBase64Url(bytes: Uint8Array): string {
  let binary = "";
  for (let i = 0; i < bytes.length; i += 1) {
    binary += String.fromCharCode(bytes[i] ?? 0);
  }
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

/**
 * Build the `link-core` intake endpoint path `<base_url>/<locator_hex>/s`.
 */
export function buildRequestIntakeUrl(baseUrl: string, locatorHex: string): string {
  const trimmed = baseUrl.replace(/\/+$/, "");
  return `${trimmed}/${locatorHex}/s`;
}

export function describeRequestError(err: unknown): {
  readonly code: string | null;
  readonly gone: boolean;
  readonly title: string;
  readonly message: string;
} {
  const code = extractLinkErrorCode(err);
  switch (code) {
    case "E7800":
      return {
        code,
        gone: true,
        title: "This CiphArx Request has expired",
        message: "The request link passed its signed expiry and can no longer accept responses.",
      };
    case "E7801":
      return {
        code,
        gone: true,
        title: "This CiphArx Request was revoked",
        message: "The requester closed this request link.",
      };
    case "E7821":
      return {
        code,
        gone: true,
        title: "This CiphArx Request is full",
        message: "This request has already received all the responses it accepts.",
      };
    case "E7803":
      return {
        code,
        gone: false,
        title: "Wrong password",
        message: "The password does not match this Request. Ask the requester for the password.",
      };
    case "E7804":
      return {
        code,
        gone: false,
        title: "Password required",
        message: "This Request is password-protected. Enter the password from the requester.",
      };
    case "E7813":
      return {
        code,
        gone: false,
        title: "Manifest verification failed",
        message:
          "The request form failed ML-DSA-65 + Ed25519 signature verification and was not opened.",
      };
    case "E7814":
      return {
        code,
        gone: false,
        title: "Response too large",
        message: `Your response exceeds the ${MAX_REQUEST_SUBMISSION_BYTES.toLocaleString()} byte v1 encrypted submission limit.`,
      };
    case "E7822":
      return {
        code,
        gone: false,
        title: "Wrong portal for this link",
        message: "This link is a CiphArx Send link, not a Request. Open it in the Send portal.",
      };
    case "E7823":
      return {
        code,
        gone: false,
        title: "Incomplete or invalid response",
        message: "Fill in every required field and verify single-line fields contain no newlines.",
      };
    default:
      return {
        code,
        gone: false,
        title: "Unable to complete Request",
        message: "The encrypted request could not be verified or submitted right now.",
      };
  }
}

/**
 * Validate responder draft answers against the verified manifest schema and byte cap
 * before sealing to the requester's X-Wing public key.
 */
export function validateResponderAnswers(
  manifest: InspectedRequestManifest,
  drafts: readonly ResponderAnswerDraft[],
): { readonly ok: true; readonly totalBytes: number } | { readonly ok: false; readonly error: string } {
  const cap = Math.min(manifest.max_submission_bytes, MAX_REQUEST_SUBMISSION_BYTES);
  const byName = new Map<string, ResponderAnswerDraft>();
  for (const draft of drafts) {
    byName.set(draft.name, draft);
  }

  let totalBytes = 0;

  for (const field of manifest.fields) {
    const draft = byName.get(field.name);
    if (!draft) {
      if (field.required) {
        return { ok: false, error: `E7823: missing required field "${field.label}"` };
      }
      continue;
    }

    totalBytes += UTF8_ENCODER.encode(draft.name).byteLength;

    if (field.kind === "file") {
      if (draft.kind !== "file") {
        return { ok: false, error: `E7823: field "${field.label}" requires a file attachment` };
      }
      if (field.required && draft.bytes.byteLength === 0) {
        return { ok: false, error: `E7823: required file "${field.label}" is empty` };
      }
      totalBytes +=
        UTF8_ENCODER.encode(draft.file_name).byteLength +
        UTF8_ENCODER.encode(draft.mime).byteLength +
        draft.bytes.byteLength;
    } else {
      if (draft.kind !== "text") {
        return { ok: false, error: `E7823: field "${field.label}" requires a text value` };
      }
      if (field.required && draft.value.trim().length === 0) {
        return { ok: false, error: `E7823: required field "${field.label}" cannot be empty` };
      }
      if ((field.kind === "text" || field.kind === "secret") && /[\r\n]/.test(draft.value)) {
        return {
          ok: false,
          error: `E7823: single-line field "${field.label}" must not contain newlines`,
        };
      }
      totalBytes += UTF8_ENCODER.encode(draft.value).byteLength;
    }
  }

  if (totalBytes > cap) {
    return {
      ok: false,
      error: `E7814: submission (${totalBytes} bytes) exceeds ${cap} byte v1 limit`,
    };
  }

  return { ok: true, totalBytes };
}

/**
 * Default HTTP transport for store-backed Request manifests (`<base>/<locator>/m`) and
 * sealed X-Wing submission uploads (`POST <base>/<locator>/s`).
 */
export class HttpRequestTransport implements RequestTransport {
  private readonly fetchImpl: typeof fetch;

  constructor(fetchImpl: typeof fetch = globalThis.fetch.bind(globalThis)) {
    this.fetchImpl = fetchImpl;
  }

  private resolveStoreBase(fragment: ParsedLinkFragment): string {
    const storeHint = fragment.hints.find(
      (hint): hint is Extract<ParsedLinkHint, { kind: "store" | "counted_store" }> =>
        hint.kind === "store" || hint.kind === "counted_store",
    );
    if (!storeHint) {
      throw new Error("E7802: no HTTPS store hint found in Request link fragment");
    }
    return storeHint.base_url;
  }

  async fetchManifest(fragment: ParsedLinkFragment): Promise<Uint8Array> {
    const baseUrl = this.resolveStoreBase(fragment);
    const url = buildStoreManifestUrl(baseUrl, fragment.locator_hex);
    const res = await this.fetchImpl(url, {
      method: "GET",
      cache: "no-store",
      credentials: "omit",
      referrerPolicy: "no-referrer",
    });
    if (res.status === 410) {
      throw new Error("E7821: Request is no longer accepting submissions");
    }
    if (res.status === 404) {
      throw new Error("E7801: Request manifest not found");
    }
    if (!res.ok) {
      throw new Error(`E7802: store returned HTTP ${res.status}`);
    }
    return new Uint8Array(await res.arrayBuffer());
  }

  async submitSealed(fragment: ParsedLinkFragment, sealedBytes: Uint8Array): Promise<void> {
    const baseUrl = this.resolveStoreBase(fragment);
    const url = buildRequestIntakeUrl(baseUrl, fragment.locator_hex);
    const bodyCopy = new Uint8Array(sealedBytes.byteLength);
    bodyCopy.set(sealedBytes);
    const res = await this.fetchImpl(url, {
      method: "POST",
      headers: {
        "Content-Type": "application/octet-stream",
      },
      body: bodyCopy,
      cache: "no-store",
      credentials: "omit",
      referrerPolicy: "no-referrer",
    });
    if (res.status === 409 || res.status === 410) {
      throw new Error("E7821: Request submission limit reached");
    }
    if (res.status === 413) {
      throw new Error("E7814: Sealed submission exceeds server cap");
    }
    if (!res.ok) {
      throw new Error(`E7802: intake endpoint returned HTTP ${res.status}`);
    }
  }
}

export class RequestPortalController {
  private readonly wasm: RequestWasmBridge;
  private readonly transport: RequestTransport;
  private readonly nowMs: () => number;
  private readonly sameOriginLan: boolean;
  private rawFragment: string | null = null;
  private parsedFragment: ParsedLinkFragment | null = null;
  private manifest: InspectedRequestManifest | null = null;
  private lastPassword: string | undefined = undefined;
  private state: RequestPortalState = {
    phase: "missing_fragment",
    message: "Open a CiphArx Request link containing a #1 encrypted fragment.",
  };

  constructor(
    wasm: RequestWasmBridge,
    transport: RequestTransport,
    nowMs: () => number = () => Date.now(),
    sameOriginLan = false,
  ) {
    this.wasm = wasm;
    this.transport = transport;
    this.nowMs = nowMs;
    this.sameOriginLan = sameOriginLan;
  }

  getState(): RequestPortalState {
    return this.state;
  }

  initializeFromLocation(loc: LocationHistoryAdapter): RequestPortalState {
    const raw = captureAndScrubFragment(loc);
    return this.initializeFromFragment(raw);
  }

  initializeFromFragment(rawFragment: string): RequestPortalState {
    const trimmed = rawFragment.trim();
    this.lastPassword = undefined;
    if (!trimmed) {
      this.rawFragment = null;
      this.parsedFragment = null;
      this.manifest = null;
      this.state = {
        phase: "missing_fragment",
        message: "This link is missing its #1 decryption key fragment.",
      };
      return this.state;
    }

    try {
      const parsed = JSON.parse(this.wasm.parse_link_fragment_json(trimmed)) as ParsedLinkFragment;
      if (!parsed.is_collect || parsed.kind !== "request") {
        this.rawFragment = null;
        this.parsedFragment = null;
        this.manifest = null;
        const info = describeRequestError(new Error("E7822: kind mismatch"));
        this.state = {
          phase: "error",
          code: info.code,
          message: info.message,
          fragment: null,
          manifest: null,
        };
        return this.state;
      }

      if (parsed.expires_at_ms !== null && this.nowMs() >= parsed.expires_at_ms) {
        this.rawFragment = null;
        this.parsedFragment = null;
        this.manifest = null;
        const info = describeRequestError(new Error("E7800: expired"));
        this.state = {
          phase: "gone",
          code: info.code ?? "E7800",
          title: info.title,
          message: info.message,
        };
        return this.state;
      }

      this.rawFragment = trimmed;
      this.parsedFragment = parsed;
      this.manifest = null;
      this.state = { phase: "locked", fragment: parsed };
      return this.state;
    } catch (err) {
      this.rawFragment = null;
      this.parsedFragment = null;
      this.manifest = null;
      const info = describeRequestError(err);
      this.state = info.gone
        ? {
            phase: "gone",
            code: info.code ?? "E7801",
            title: info.title,
            message: info.message,
          }
        : {
            phase: "error",
            code: info.code,
            message: info.message,
            fragment: null,
            manifest: null,
          };
      return this.state;
    }
  }

  /**
   * Fetch and verify the `CollectManifestV1` ML-DSA-65 + Ed25519 signature via `cipharx-wasm`.
   *
   * Prefers `open_request_link_json` (`link_core::CollectClient<WebLinkFetch>`) when exported
   * by the loaded WASM module so Device (LAN / Relay) and Store hints work seamlessly.
   */
  async inspectManifest(password?: string | undefined): Promise<RequestPortalState> {
    if (!this.rawFragment || !this.parsedFragment) {
      this.state = {
        phase: "missing_fragment",
        message: "No Request link fragment is loaded.",
      };
      return this.state;
    }

    if (this.parsedFragment.password_required && (!password || password.trim().length === 0)) {
      const info = describeRequestError(new Error("E7804: password required"));
      this.state = {
        phase: "error",
        code: info.code,
        message: info.message,
        fragment: this.parsedFragment,
        manifest: null,
      };
      return this.state;
    }

    try {
      let inspectedJson: string;
      if (typeof this.wasm.open_request_link_json === "function") {
        inspectedJson = await this.wasm.open_request_link_json(
          this.rawFragment,
          password,
          this.sameOriginLan,
        );
      } else {
        const manifestBytes = await this.transport.fetchManifest(this.parsedFragment);
        inspectedJson = this.wasm.inspect_request_manifest_with_password_json(
          this.rawFragment,
          manifestBytes,
          password,
        );
      }
      const manifest = JSON.parse(inspectedJson) as InspectedRequestManifest;
      if (manifest.expires_at_ms > 0 && this.nowMs() >= manifest.expires_at_ms) {
        this.rawFragment = null;
        this.manifest = null;
        this.lastPassword = undefined;
        const info = describeRequestError(new Error("E7800: expired"));
        this.state = {
          phase: "gone",
          code: info.code ?? "E7800",
          title: info.title,
          message: info.message,
        };
        return this.state;
      }

      this.manifest = manifest;
      this.lastPassword = password;
      this.state = {
        phase: "form",
        fragment: this.parsedFragment,
        manifest,
      };
      return this.state;
    } catch (err) {
      const info = describeRequestError(err);
      if (info.gone) {
        this.rawFragment = null;
        this.manifest = null;
        this.lastPassword = undefined;
        this.state = {
          phase: "gone",
          code: info.code ?? "E7801",
          title: info.title,
          message: info.message,
        };
      } else {
        this.state = {
          phase: "error",
          code: info.code,
          message: info.message,
          fragment: this.parsedFragment,
          manifest: null,
        };
      }
      return this.state;
    }
  }

  /**
   * Validate responder drafts, seal them to the verified manifest's post-quantum X-Wing
   * (`X25519 + ML-KEM-768`) `request_key`, and transmit only the opaque sealed bytes.
   */
  async submitAnswers(drafts: readonly ResponderAnswerDraft[]): Promise<RequestPortalState> {
    if (!this.parsedFragment || !this.manifest) {
      this.state = {
        phase: "error",
        code: null,
        message: "Verify the request form before submitting.",
        fragment: this.parsedFragment,
        manifest: null,
      };
      return this.state;
    }

    const validation = validateResponderAnswers(this.manifest, drafts);
    if (!validation.ok) {
      const info = describeRequestError(new Error(validation.error));
      this.state = {
        phase: "error",
        code: info.code,
        message: info.message,
        fragment: this.parsedFragment,
        manifest: this.manifest,
      };
      return this.state;
    }

    const wireAnswers = drafts.map((draft) =>
      draft.kind === "file"
        ? {
            kind: "file",
            name: draft.name,
            file_name: draft.file_name,
            mime: draft.mime,
            bytes_b64: encodeBase64Url(draft.bytes),
          }
        : {
            kind: "text",
            name: draft.name,
            value: draft.value,
          },
    );
    const answersJson = JSON.stringify(wireAnswers);

    try {
      const locatorHex = this.parsedFragment.locator_hex;
      let sealedBytesLen = validation.totalBytes;
      let submissionIdHex: string | undefined;

      if (typeof this.wasm.submit_request_link_json === "function" && this.rawFragment) {
        const receiptJson = await this.wasm.submit_request_link_json(
          this.rawFragment,
          this.lastPassword,
          answersJson,
          this.sameOriginLan,
        );
        const receipt = JSON.parse(receiptJson) as SubmittedRequestReceipt;
        submissionIdHex = receipt.submission_id_hex;
      } else {
        const verifiedManifestBytes = decodeBase64Url(this.manifest.verified_manifest_b64);
        const nowUnixSecs = BigInt(Math.floor(Math.max(0, this.nowMs()) / 1000));
        const sealedBytes = this.wasm.seal_request_submission_json(
          verifiedManifestBytes,
          answersJson,
          nowUnixSecs,
        );
        await this.transport.submitSealed(this.parsedFragment, sealedBytes);
        sealedBytesLen = sealedBytes.byteLength;
      }

      // Drop link key, password, and manifest from memory once submitted.
      this.rawFragment = null;
      this.manifest = null;
      this.lastPassword = undefined;
      this.state = {
        phase: "submitted",
        locatorHex,
        sealedBytesLen,
        ...(submissionIdHex ? { submissionIdHex } : {}),
      };
      return this.state;
    } catch (err) {
      const info = describeRequestError(err);
      if (info.gone) {
        this.rawFragment = null;
        this.manifest = null;
        this.lastPassword = undefined;
        this.state = {
          phase: "gone",
          code: info.code ?? "E7821",
          title: info.title,
          message: info.message,
        };
      } else {
        this.state = {
          phase: "error",
          code: info.code,
          message: info.message,
          fragment: this.parsedFragment,
          manifest: this.manifest,
        };
      }
      return this.state;
    }
  }
}
