// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

/**
 * Pure, DOM-independent Send portal controller built directly over `arxiph-wasm`'s
 * `viewer.rs` exports (`parse_link_fragment_json`, `open_send_link_json`,
 * `download_send_entry_bytes`, `open_send_bundle_at_json`).
 *
 * Security invariants:
 * - Never persists secrets, `#1` link fragments, or passwords in browser storage.
 * - Scrubs `window.location.hash` immediately via `history.replaceState` before any fetch.
 * - Never echoes bearer secrets, passwords, or decrypted payloads in error messages.
 * - Enforces Send vs Request (`is_collect === false`) kind matching and maps `E7800`/`E7801`/
 *   `E7806` to an unambiguous unavailable ("gone") state.
 */

export const SEND_PORTAL_META_CSP =
  "default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self'; img-src 'self' blob: data:; connect-src 'self' https: wss:; font-src 'none'; form-action 'none'; base-uri 'none'";

export const RECOMMENDED_SEND_HEADERS: Readonly<Record<string, string>> = Object.freeze({
  "Content-Security-Policy": `${SEND_PORTAL_META_CSP}; frame-ancestors 'none'`,
  "Referrer-Policy": "no-referrer",
  "Cache-Control": "no-store",
  "X-Content-Type-Options": "nosniff",
  "X-Robots-Tag": "noindex, nofollow",
});

export type ParsedLinkHint =
  | { readonly kind: "lan"; readonly addr: string }
  | { readonly kind: "relay"; readonly ws_url: string; readonly inbox_hex: string }
  | { readonly kind: "store"; readonly base_url: string }
  | { readonly kind: "counted_store"; readonly base_url: string }
  | { readonly kind: "unknown"; readonly hint_kind: number; readonly body_len: number };

export interface ParsedLinkFragment {
  readonly kind: "send" | "request";
  readonly is_collect: boolean;
  readonly locator_hex: string;
  readonly link_fingerprint_hex: string;
  readonly password_required: boolean;
  readonly live: boolean;
  readonly edit: boolean;
  readonly joinable: boolean;
  readonly expires_at_ms: number | null;
  readonly hints: readonly ParsedLinkHint[];
}

export interface SendPayloadView {
  readonly schema_version: number;
  readonly kind: string;
  readonly hide_sender: boolean;
  readonly text?: string;
  readonly username?: string;
  readonly password?: string;
  readonly notes?: string;
  readonly file_name?: string;
  readonly file_mime?: string;
  readonly file_size_bytes?: number;
  readonly attachment_path?: string;
}

export interface OpenedSendEntryMeta {
  readonly path: string;
  readonly mime: string;
  readonly size: number;
  readonly content_hash_hex: string;
  readonly chunk_ids_hex: readonly string[];
}

export interface OpenedSendBundle {
  readonly locator_hex: string;
  readonly title: string | null;
  readonly kind: "rows" | "file" | "folder";
  readonly version: number;
  readonly built_at_ms: number;
  readonly expires_at_ms: number;
  readonly send_payload?: SendPayloadView;
  readonly raw_utf8?: string;
  readonly raw_b64?: string;
  readonly attachment_b64?: string;
  readonly entries: readonly OpenedSendEntryMeta[];
}

export interface SendWasmBridge {
  parse_link_fragment_json(fragment: string): string;
  open_send_bundle_at_json(
    fragment: string,
    manifestBytes: Uint8Array,
    rowsBytes: Uint8Array,
    password: string | undefined,
    nowMs: bigint | number,
  ): string;
  open_send_link_json?: (
    url: string,
    password: string | undefined,
    sameOriginLan: boolean,
  ) => Promise<string>;
  download_send_entry_bytes?: (
    url: string,
    password: string | undefined,
    entryPath: string,
    sameOriginLan: boolean,
  ) => Promise<Uint8Array>;
}

export interface SealedSendBundleBytes {
  readonly manifestBytes: Uint8Array;
  readonly rowsBytes: Uint8Array;
}

export interface SendBundleFetcher {
  fetchBundle(fragment: ParsedLinkFragment): Promise<SealedSendBundleBytes>;
}

export interface LocationHistoryAdapter {
  readonly pathname: string;
  readonly search: string;
  readonly hash: string;
  replaceState(data: unknown, unused: string, url: string): void;
}

export type SendPortalState =
  | { readonly phase: "missing_fragment"; readonly message: string }
  | { readonly phase: "ready"; readonly fragment: ParsedLinkFragment }
  | {
      readonly phase: "gone";
      readonly code: string;
      readonly title: string;
      readonly message: string;
    }
  | {
      readonly phase: "error";
      readonly code: string | null;
      readonly title: string;
      readonly message: string;
      readonly retryable: boolean;
      readonly fragment: ParsedLinkFragment | null;
    }
  | {
      readonly phase: "opened";
      readonly fragment: ParsedLinkFragment;
      readonly bundle: OpenedSendBundle;
    };

/**
 * Decode a base64url (no-pad) or standard base64 string into raw bytes.
 */
export function decodeBase64Flexible(input: string): Uint8Array {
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
 * Extract the Private Base / `link-core` error code (e.g. `E7806`) from an error message.
 */
export function extractLinkErrorCode(err: unknown): string | null {
  const raw = err instanceof Error ? err.message : String(err);
  const match = /\b(E\d{4})\b/.exec(raw);
  return match?.[1] ?? null;
}

/** Plain-language description of a Send failure (never echoes secrets). */
export interface SendErrorInfo {
  readonly code: string | null;
  /** `true` when the Send can never be opened again (expired, revoked, used up). */
  readonly gone: boolean;
  /** `true` when trying again later may work (sender offline, rate limited, network). */
  readonly retryable: boolean;
  readonly title: string;
  readonly message: string;
}

/**
 * Map a `link-core` error code to a safe, user-facing message that never echoes secrets.
 */
export function describeSendError(err: unknown): SendErrorInfo {
  const code = extractLinkErrorCode(err);
  const info = (
    gone: boolean,
    retryable: boolean,
    title: string,
    message: string,
  ): SendErrorInfo => ({ code, gone, retryable, title, message });
  switch (code) {
    case "E7800":
      return info(
        true,
        false,
        "This Send has expired",
        "The sender set it to stop working after a certain time, and that time has passed. Ask them to send it again.",
      );
    case "E7801":
      return info(
        true,
        false,
        "This Send was withdrawn",
        "The sender cancelled this Send, so it can no longer be opened. Ask them if you still need it.",
      );
    case "E7806":
      return info(
        true,
        false,
        "This Send has already been opened",
        "It could only be viewed a limited number of times, and those views have been used. Ask the sender to send it again.",
      );
    case "E7803":
      return info(
        false,
        false,
        "That password didn't work",
        "Check the password the sender gave you and try again. It is case-sensitive.",
      );
    case "E7804":
      return info(
        false,
        false,
        "Password needed",
        "This Send is protected with a password. The sender should have given it to you separately.",
      );
    case "E7809":
      return info(
        false,
        false,
        "This link is incomplete",
        "The part of the link that unlocks the Send is missing. Ask the sender to copy the whole link again.",
      );
    case "E7812":
    case "E7815":
      return info(
        false,
        false,
        "This link doesn't work",
        "It may have been cut off or changed while it was being shared. Ask the sender to copy the whole link again.",
      );
    case "E7813":
      return info(
        false,
        false,
        "This Send couldn't be checked",
        "Its contents failed the security check, so nothing was shown. Ask the sender to send it again.",
      );
    case "E7802":
      return info(
        false,
        true,
        "The sender's device is offline",
        "This Send is delivered straight from the sender's own devices, and none of them is online right now. Ask the sender to open Arxiph, then try again.",
      );
    case "E7819":
      return info(
        false,
        true,
        "Too many attempts",
        "Please wait a minute, then try again.",
      );
    case "E7822":
      return info(
        false,
        false,
        "This is a request link",
        "This link asks you to send something, rather than sharing something with you. Open it as a request.",
      );
    default:
      return info(
        false,
        true,
        "This Send couldn't be opened",
        "Something went wrong while fetching it. Check your connection and try again.",
      );
  }
}

/**
 * Scrub `#1...` from the browser address bar immediately after capture so the bearer key
 * is not retained in browser history or leaked via window navigation.
 */
export function captureAndScrubFragment(loc: LocationHistoryAdapter): string {
  const captured = loc.hash.trim();
  if (captured.length > 0) {
    const cleanUrl = `${loc.pathname || "/"}${loc.search || ""}`;
    loc.replaceState(null, "", cleanUrl);
  }
  return captured;
}

/**
 * Build the `link-core` object fetch URLs for a store/counted_store hint:
 * `<base_url>/<locator_hex>/m` and `<base_url>/<locator_hex>/c/<chunk_id_hex>`.
 */
export function buildStoreManifestUrl(baseUrl: string, locatorHex: string): string {
  const trimmed = baseUrl.replace(/\/+$/, "");
  return `${trimmed}/${locatorHex}/m`;
}

export function buildStoreChunkUrl(
  baseUrl: string,
  locatorHex: string,
  chunkIdHex: string,
): string {
  const trimmed = baseUrl.replace(/\/+$/, "");
  return `${trimmed}/${locatorHex}/c/${chunkIdHex}`;
}

/**
 * Default static HTTP fetcher for store-backed Send bundles (manifest + single rows chunk).
 * Maps HTTP 404/410 responses to `E7801` / `E7806` so callers get clean gone states.
 */
export class HttpSendBundleFetcher implements SendBundleFetcher {
  private readonly fetchImpl: typeof fetch;
  private readonly rowsChunkId: string;

  /**
   * Local offline fixture fetcher over Private Base `link-core` `/m` and `/c/<chunk>` paths.
   *
   * When `arxiph-wasm` exports `open_send_link_json` (built over `link_core::LinkClient<WebLinkFetch>`),
   * `SendPortalController` prefers the native WASM `LinkClient` transport automatically so
   * Relay, LAN, CountedStore, Store, and multi-chunk attachments work end-to-end.
   */
  constructor(
    fetchImpl: typeof fetch = globalThis.fetch.bind(globalThis),
    rowsChunkId = "rows",
  ) {
    this.fetchImpl = fetchImpl;
    this.rowsChunkId = rowsChunkId;
  }

  async fetchBundle(fragment: ParsedLinkFragment): Promise<SealedSendBundleBytes> {
    const storeHint = fragment.hints.find(
      (hint): hint is Extract<ParsedLinkHint, { kind: "store" | "counted_store" }> =>
        hint.kind === "store" || hint.kind === "counted_store",
    );
    if (!storeHint) {
      throw new Error("E7802: no HTTPS store hint found in Send link fragment");
    }

    const manifestUrl = buildStoreManifestUrl(storeHint.base_url, fragment.locator_hex);
    const manifestRes = await this.fetchImpl(manifestUrl, {
      method: "GET",
      cache: "no-store",
      credentials: "omit",
      referrerPolicy: "no-referrer",
    });

    if (manifestRes.status === 410) {
      throw new Error(
        storeHint.kind === "counted_store"
          ? "E7806: Send open limit reached"
          : "E7801: Send is no longer available",
      );
    }
    if (manifestRes.status === 404) {
      throw new Error("E7801: Send object not found");
    }
    if (!manifestRes.ok) {
      throw new Error(`E7802: store returned HTTP ${manifestRes.status}`);
    }

    const manifestBytes = new Uint8Array(await manifestRes.arrayBuffer());
    const rowsUrl = buildStoreChunkUrl(
      storeHint.base_url,
      fragment.locator_hex,
      this.rowsChunkId,
    );

    const rowsRes = await this.fetchImpl(rowsUrl, {
      method: "GET",
      cache: "no-store",
      credentials: "omit",
      referrerPolicy: "no-referrer",
    });
    if (rowsRes.status === 410) {
      throw new Error("E7806: Send open limit reached");
    }
    if (!rowsRes.ok) {
      throw new Error(`E7802: chunk store returned HTTP ${rowsRes.status}`);
    }

    const rowsBytes = new Uint8Array(await rowsRes.arrayBuffer());
    return { manifestBytes, rowsBytes };
  }
}

export class SendPortalController {
  private readonly wasm: SendWasmBridge;
  private readonly fetcher: SendBundleFetcher;
  private readonly nowMs: () => number;
  private readonly sameOriginLan: boolean;
  private rawFragment: string | null = null;
  private parsedFragment: ParsedLinkFragment | null = null;
  private lastPassword: string | undefined = undefined;
  private state: SendPortalState = {
    phase: "missing_fragment",
    message: "The part of the link that unlocks the Send is missing. Ask the sender to copy the whole link again.",
  };

  constructor(
    wasm: SendWasmBridge,
    fetcher: SendBundleFetcher,
    nowMs: () => number = () => Date.now(),
    sameOriginLan = false,
  ) {
    this.wasm = wasm;
    this.fetcher = fetcher;
    this.nowMs = nowMs;
    this.sameOriginLan = sameOriginLan;
  }

  getState(): SendPortalState {
    return this.state;
  }

  /**
   * Capture `#1...` from `location`, immediately scrub the URL bar via `history.replaceState`,
   * and parse non-secret link metadata through `arxiph-wasm`.
   */
  initializeFromLocation(loc: LocationHistoryAdapter): SendPortalState {
    const raw = captureAndScrubFragment(loc);
    return this.initializeFromFragment(raw);
  }

  /**
   * Parse a captured `#1...` fragment and validate that it is a Send link (`!is_collect`).
   */
  initializeFromFragment(rawFragment: string): SendPortalState {
    const trimmed = rawFragment.trim();
    this.lastPassword = undefined;
    if (!trimmed) {
      this.rawFragment = null;
      this.parsedFragment = null;
      this.state = {
        phase: "missing_fragment",
        message: "The part of the link that unlocks the Send is missing. Ask the sender to copy the whole link again.",
      };
      return this.state;
    }

    try {
      const parsed = JSON.parse(this.wasm.parse_link_fragment_json(trimmed)) as ParsedLinkFragment;
      if (parsed.is_collect || parsed.kind !== "send") {
        this.rawFragment = null;
        this.parsedFragment = null;
        const info = describeSendError(new Error("E7822: kind mismatch"));
        this.state = {
          phase: "error",
          code: info.code,
          title: info.title,
          message: info.message,
          retryable: info.retryable,
          fragment: null,
        };
        return this.state;
      }

      if (parsed.expires_at_ms !== null && this.nowMs() >= parsed.expires_at_ms) {
        this.rawFragment = null;
        this.parsedFragment = null;
        const info = describeSendError(new Error("E7800: expired"));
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
      this.state = { phase: "ready", fragment: parsed };
      return this.state;
    } catch (err) {
      this.rawFragment = null;
      this.parsedFragment = null;
      const info = describeSendError(err);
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
            title: info.title,
            message: info.message,
            retryable: info.retryable,
            fragment: null,
          };
      return this.state;
    }
  }

  /**
   * Open and verify the Send link through `arxiph-wasm`.
   *
   * Prefers `open_send_link_json` (`link_core::LinkClient<WebLinkFetch>`) when exported by
   * the loaded WASM module; falls back to `fetcher.fetchBundle` + `open_send_bundle_at_json`
   * for offline fixtures and unit tests.
   */
  async open(password?: string | undefined): Promise<SendPortalState> {
    if (!this.rawFragment || !this.parsedFragment) {
      this.state = {
        phase: "missing_fragment",
        message: "The part of the link that unlocks the Send is missing. Ask the sender to copy the whole link again.",
      };
      return this.state;
    }

    if (this.parsedFragment.password_required && (!password || password.trim().length === 0)) {
      const info = describeSendError(new Error("E7804: password required"));
      this.state = {
        phase: "error",
        code: info.code,
        title: info.title,
        message: info.message,
        retryable: info.retryable,
        fragment: this.parsedFragment,
      };
      return this.state;
    }

    try {
      let openedJson: string;
      if (typeof this.wasm.open_send_link_json === "function") {
        openedJson = await this.wasm.open_send_link_json(
          this.rawFragment,
          password,
          this.sameOriginLan,
        );
      } else {
        const sealed = await this.fetcher.fetchBundle(this.parsedFragment);
        openedJson = this.wasm.open_send_bundle_at_json(
          this.rawFragment,
          sealed.manifestBytes,
          sealed.rowsBytes,
          password,
          BigInt(Math.max(0, Math.trunc(this.nowMs()))),
        );
      }
      const bundle = JSON.parse(openedJson) as OpenedSendBundle;
      this.lastPassword = password;
      this.state = {
        phase: "opened",
        fragment: this.parsedFragment,
        bundle,
      };
      return this.state;
    } catch (err) {
      const info = describeSendError(err);
      if (info.gone) {
        this.rawFragment = null;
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
          title: info.title,
          message: info.message,
          retryable: info.retryable,
          fragment: this.parsedFragment,
        };
      }
      return this.state;
    }
  }

  /**
   * Download and BLAKE3-verify a Send file entry (`attachment_path` or multi-chunk file entry).
   *
   * Uses in-memory bytes if already fetched during `open()`, otherwise calls
   * `arxiph-wasm`'s `download_send_entry_bytes` (`LinkClient<WebLinkFetch>::read_entry`).
   */
  async downloadEntry(entryPath: string): Promise<Uint8Array> {
    if (this.state.phase === "opened") {
      const { bundle } = this.state;
      if (
        bundle.attachment_b64 &&
        bundle.send_payload?.attachment_path === entryPath
      ) {
        return decodeBase64Flexible(bundle.attachment_b64);
      }
      if (
        bundle.raw_b64 &&
        bundle.entries.length > 0 &&
        bundle.entries[0]?.path === entryPath
      ) {
        return decodeBase64Flexible(bundle.raw_b64);
      }
      if (
        bundle.raw_utf8 !== undefined &&
        bundle.entries.length > 0 &&
        bundle.entries[0]?.path === entryPath
      ) {
        return new TextEncoder().encode(bundle.raw_utf8);
      }
    }

    if (!this.rawFragment) {
      throw new Error("E7809: Send link key has been cleared from memory");
    }
    if (typeof this.wasm.download_send_entry_bytes !== "function") {
      throw new Error(
        "E7802: multi-chunk attachment download requires arxiph-wasm download_send_entry_bytes",
      );
    }
    return this.wasm.download_send_entry_bytes(
      this.rawFragment,
      this.lastPassword,
      entryPath,
      this.sameOriginLan,
    );
  }

  /**
   * Drop the in-memory `#1` fragment, password, and decrypted payload from controller state.
   */
  clearSecrets(): SendPortalState {
    this.rawFragment = null;
    this.parsedFragment = null;
    this.lastPassword = undefined;
    this.state = {
      phase: "missing_fragment",
      message: "The Send was cleared from this page. Open the link again if you need it.",
    };
    return this.state;
  }
}
