// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

/**
 * Paired Mode `cipharx-wasm` loader and typed bridge (`extension/src/wasm/loader.ts`).
 *
 * Security & architecture boundaries (Wave 4 Contract Ruling #2 & §6.7.1):
 *   - Loaded STRICTLY inside the background service worker (`extension/src/background/**`),
 *     NEVER inside content scripts (`extension/src/content/**`).
 *   - Targets the default Paired Mode `cipharx-wasm` build (NO `standalone-sync` feature)
 *     so the packaged extension remains well below the `< 1.5 MiB` gzipped budget.
 *   - Provides a deterministic, zero-dependency pure-TS test double (`createPureTsWasmTestDouble`)
 *     for offline unit tests before `wasm-pack` runs, while truthfully reporting
 *     `backend: "wasm" | "ts_fallback"`.
 */

import type {
  GeneratedSecretResult,
  GeneratorConfigInput,
  StrengthReportResult,
  TotpCodeResult,
} from "../shared/messages.ts";

export type UriMatchMode =
  | "domain"
  | "host"
  | "starts_with"
  | "exact"
  | "regular_expression"
  | "regex"
  | "never";

/**
 * Stateful handle wrapping `cipharx_wasm::WasmIpcClient` (`crates/cipharx-wasm/src/ipc_client.rs`).
 * Exposed strictly for the separate `DirectTunnelTransport` path (S2) — NEVER double-wrapped
 * inside `NativeHostBridge`.
 */
export interface DirectIpcClientHandle {
  state_name(): string;
  is_connected(): boolean;
  pairing_code(): string | undefined;
  last_request_id(): bigint | number;
  close(): void;
  start_pairing(clientLabel: string): string;
  handle_pair_challenge(challengeFrameJson: string): string;
  handle_pair_complete(completeFrameJson: string): string;
  start_handshake(credentialsJson: string): string;
  finish_handshake(serverHelloFrameJson: string): string;
  seal_request_json(requestJson: string): string;
  seal_request_with_id_json(id: bigint | number, requestJson: string): string;
  open_response_json(responseFrameJson: string): string;
}

/** Tagged SQL parameter value matching `privatebase-wasm`'s `BrowserSqlValue`. */
export type BrowserSqlValue =
  | { readonly kind: "Null" }
  | { readonly kind: "Integer"; readonly integerValue: number }
  | { readonly kind: "Real"; readonly realValue: number }
  | { readonly kind: "Text"; readonly textValue: string }
  | { readonly kind: "Blob"; readonly blobValue: readonly number[] };

/** Minimal handle shape for `privatebase-wasm`'s `#[wasm_bindgen(js_name = "Database")]`. */
export interface PrivateBaseBrowserDatabaseHandle {
  execute?(sql: string, params: readonly BrowserSqlValue[]): number | Promise<number>;
  syncTable?(table: string, options?: unknown): unknown;
  declareSecretColumn?(table: string, column: string): void | Promise<void>;
  getSecret?(
    table: string,
    pk: readonly BrowserSqlValue[],
    column: string,
  ): { readonly token: string; readonly kind: "text" | "blob" } | null;
  setSecretText?(
    table: string,
    pk: readonly BrowserSqlValue[],
    column: string,
    value: string,
  ): void;
  revealSecretText?(token: string): string;
  closeSecretHandle?(token: string): void;
}

/**
 * Optional Standalone Mode exports exposed when `crates/cipharx-wasm` is built with
 * `--features standalone-sync` (`privatebase-wasm` OPFS database + relay sync + CiphArx AEAD).
 */
export interface StandaloneWasmExports {
  standalone_schema_ddl_json(): string;
  standalone_seal_item_json(vaultItemKeyHex: string, itemJson: string): string;
  standalone_open_item_json(vaultItemKeyHex: string, wrappedRowJson: string): string;
  initOpfsPool?: (config?: unknown) => Promise<unknown>;
  createNewAccount?: (displayName?: string) => string;
  Database?: {
    open?: (
      credentialsJson: string,
      config: {
        readonly path: string;
        readonly databaseName: string;
        readonly encryptionMode?: "Encrypted" | "PlaintextOptOut";
        readonly keySlot?: string;
        readonly keyMode?: unknown;
      },
    ) => Promise<PrivateBaseBrowserDatabaseHandle>;
  };
  Blobs?: unknown;
  LiveConnection?: unknown;
  syncBrowserWithRelayPeer?: (
    db: unknown,
    relayWsUrl: string,
    remotePeerIdHex: string,
    relayToken?: Uint8Array,
    timeoutMs?: number,
  ) => Promise<unknown>;
}

/**
 * Exact raw wasm-bindgen exports exposed by `crates/cipharx-wasm` (default Paired Mode features,
 * plus optional `standalone-sync` exports when enabled).
 */
export interface RawCipharxWasmExports {
  default?(moduleOrPath?: unknown): Promise<unknown>;
  cipharx_wasm_version(): string;
  supported_item_kind_count(): number;
  match_uri(storedUri: string, targetUri: string, mode: string): boolean;
  registrable_domain(host: string): string | undefined;
  is_valid_rp_id(rpId: string, origin: string): boolean;
  generate_secret_json(configJson: string): string;
  estimate_strength_json(password: string, userInputsJson: string): string;
  totp_code_from_uri(otpauthUri: string, unixSecs: bigint): string;
  WasmIpcClient?: new () => DirectIpcClientHandle;
  standalone_schema_ddl_json?: () => string;
  standalone_seal_item_json?: (vaultItemKeyHex: string, itemJson: string) => string;
  standalone_open_item_json?: (vaultItemKeyHex: string, wrappedRowJson: string) => string;
  initOpfsPool?: StandaloneWasmExports["initOpfsPool"];
  createNewAccount?: StandaloneWasmExports["createNewAccount"];
  Database?: StandaloneWasmExports["Database"];
  Blobs?: unknown;
  LiveConnection?: unknown;
  syncBrowserWithRelayPeer?: StandaloneWasmExports["syncBrowserWithRelayPeer"];
}

/** High-level typed bridge consumed by `BackgroundService`. */
export interface WasmCryptoBridge {
  readonly backend: "wasm" | "ts_fallback";
  version(): string;
  supportedItemKindCount(): number;
  matchUri(storedUri: string, targetUri: string, mode: UriMatchMode): boolean;
  registrableDomain(host: string): string | null;
  isValidRpId(rpId: string, origin: string): boolean;
  generateSecret(config: GeneratorConfigInput): GeneratedSecretResult;
  estimateStrength(password: string, userInputs?: readonly string[]): StrengthReportResult;
  totpCodeFromUri(otpauthUri: string, unixSecs: number): TotpCodeResult;
  createDirectIpcClient(): DirectIpcClientHandle | null;
  standaloneExports(): StandaloneWasmExports | null;
}

/** Wrap initialized `cipharx-wasm` wasm-bindgen exports into a typed `WasmCryptoBridge`. */
export function wrapCipharxWasmExports(exports: RawCipharxWasmExports): WasmCryptoBridge {
  const standalone: StandaloneWasmExports | null =
    typeof exports.standalone_schema_ddl_json === "function" &&
    typeof exports.standalone_seal_item_json === "function" &&
    typeof exports.standalone_open_item_json === "function"
      ? {
          standalone_schema_ddl_json: exports.standalone_schema_ddl_json,
          standalone_seal_item_json: exports.standalone_seal_item_json,
          standalone_open_item_json: exports.standalone_open_item_json,
          ...(exports.initOpfsPool ? { initOpfsPool: exports.initOpfsPool } : {}),
          ...(exports.createNewAccount ? { createNewAccount: exports.createNewAccount } : {}),
          ...(exports.Database ? { Database: exports.Database } : {}),
          ...(exports.Blobs !== undefined ? { Blobs: exports.Blobs } : {}),
          ...(exports.LiveConnection !== undefined
            ? { LiveConnection: exports.LiveConnection }
            : {}),
          ...(exports.syncBrowserWithRelayPeer
            ? { syncBrowserWithRelayPeer: exports.syncBrowserWithRelayPeer }
            : {}),
        }
      : null;

  return {
    backend: "wasm",
    version() {
      return exports.cipharx_wasm_version();
    },
    supportedItemKindCount() {
      return exports.supported_item_kind_count();
    },
    matchUri(storedUri, targetUri, mode) {
      return exports.match_uri(storedUri, targetUri, mode);
    },
    registrableDomain(host) {
      const value = exports.registrable_domain(host);
      return value === undefined ? null : value;
    },
    isValidRpId(rpId, origin) {
      return exports.is_valid_rp_id(rpId, origin);
    },
    generateSecret(config) {
      const raw = exports.generate_secret_json(JSON.stringify(config));
      return JSON.parse(raw) as GeneratedSecretResult;
    },
    estimateStrength(password, userInputs = []) {
      const raw = exports.estimate_strength_json(password, JSON.stringify(userInputs));
      return JSON.parse(raw) as StrengthReportResult;
    },
    totpCodeFromUri(otpauthUri, unixSecs) {
      const raw = exports.totp_code_from_uri(otpauthUri, BigInt(Math.max(0, Math.floor(unixSecs))));
      return JSON.parse(raw) as TotpCodeResult;
    },
    createDirectIpcClient() {
      if (typeof exports.WasmIpcClient !== "function") {
        return null;
      }
      return new exports.WasmIpcClient();
    },
    standaloneExports() {
      return standalone;
    },
  };
}

export interface LoadWasmOptions {
  readonly moduleUrl?: string;
  readonly wasmUrl?: string;
  readonly allowTsFallback?: boolean;
  readonly importer?: (url: string) => Promise<unknown>;
}

/**
 * Load the Paired Mode `cipharx-wasm` module inside the background service worker.
 *
 * When `allowTsFallback` is true (default for dev builds before `wasm-pack` runs),
 * returns `createPureTsWasmTestDouble()` if the packaged `.wasm` artifact is not yet present.
 */
export async function loadPairedModeWasm(
  options: LoadWasmOptions = {},
): Promise<WasmCryptoBridge> {
  const allowFallback = options.allowTsFallback ?? true;
  const moduleUrl = options.moduleUrl;
  const importer =
    options.importer ?? (async (url: string): Promise<unknown> => import(/* @vite-ignore */ url));

  if (moduleUrl) {
    try {
      const loaded = (await importer(moduleUrl)) as RawCipharxWasmExports;
      if (typeof loaded.default === "function") {
        await loaded.default(options.wasmUrl);
      }
      if (
        typeof loaded.cipharx_wasm_version === "function" &&
        typeof loaded.match_uri === "function" &&
        typeof loaded.is_valid_rp_id === "function"
      ) {
        return wrapCipharxWasmExports(loaded);
      }
    } catch {
      if (!allowFallback) {
        throw new Error(`Failed to instantiate cipharx-wasm from ${moduleUrl}`);
      }
    }
  } else if (!allowFallback) {
    throw new Error("cipharx-wasm moduleUrl is required when allowTsFallback is false");
  }

  return createPureTsWasmTestDouble();
}

// ---------------------------------------------------------------------------
// Deterministic Pure-TS Test Double (mirrors cipharx-core URI/RP/Generator)
// ---------------------------------------------------------------------------

/** Common multi-label public suffixes (ICANN + Private) matching `cipharx-core/src/uri` tests. */
const MULTI_LABEL_PUBLIC_SUFFIXES = new Set<string>([
  "co.uk",
  "org.uk",
  "ac.uk",
  "gov.uk",
  "com.au",
  "net.au",
  "org.au",
  "co.jp",
  "or.jp",
  "ne.jp",
  "co.nz",
  "com.br",
  "com.cn",
  "co.in",
  "github.io",
  "gitlab.io",
  "pages.dev",
  "vercel.app",
  "netlify.app",
  "herokuapp.com",
  "appspot.com",
]);

const SINGLE_LABEL_PUBLIC_SUFFIXES = new Set<string>([
  "com",
  "org",
  "net",
  "edu",
  "gov",
  "mil",
  "int",
  "io",
  "app",
  "dev",
  "uk",
  "de",
  "fr",
  "jp",
  "au",
  "ca",
  "us",
  "eu",
  "co",
  "me",
  "ai",
  "ch",
  "nl",
  "se",
  "xn--p1ai",
]);

const MAX_REGEX_PATTERN_BYTES = 1024;
const UPPERCASE = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
const LOWERCASE = "abcdefghijklmnopqrstuvwxyz";
const DIGITS = "0123456789";
const SYMBOLS = "!@#$%^&*()-_=+[]{}|;:,.<>?";
const AMBIGUOUS = new Set<string>(["I", "l", "1", "O", "0", "|"]);

const SAMPLE_WORDLIST = [
  "abacus",
  "acorn",
  "alpine",
  "amber",
  "anchor",
  "apricot",
  "archive",
  "atlas",
  "aurora",
  "bamboo",
  "basalt",
  "beacon",
  "birch",
  "boulder",
  "breeze",
  "canyon",
  "cedar",
  "cobalt",
  "compass",
  "copper",
  "coral",
  "cypress",
  "delta",
  "dune",
  "ember",
  "falcon",
  "fjord",
  "flint",
  "forest",
  "glacier",
  "granite",
  "harbor",
  "hazel",
  "horizon",
  "indigo",
  "island",
  "jasper",
  "juniper",
  "kelp",
  "lagoon",
  "lantern",
  "larch",
  "laurel",
  "lichen",
  "linden",
  "maple",
  "marble",
  "meadow",
  "mesa",
  "meteor",
  "mineral",
  "moss",
  "nebula",
  "obsidian",
  "olive",
  "onyx",
  "orchid",
  "osprey",
  "pebble",
  "pine",
  "quartz",
  "ridge",
  "river",
  "saffron",
];

function isIpv4(host: string): boolean {
  const parts = host.split(".");
  if (parts.length !== 4) {
    return false;
  }
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) {
      return false;
    }
    const n = Number(part);
    if (n < 0 || n > 255) {
      return false;
    }
  }
  return true;
}

function isIpv6(host: string): boolean {
  return host.includes(":") || (host.startsWith("[") && host.endsWith("]"));
}

function normalizeDomainHost(rawHost: string): string | null {
  if (
    rawHost.length === 0 ||
    rawHost.includes("%") ||
    /[\s\u0000-\u001f\u007f]/.test(rawHost) ||
    rawHost.includes("/") ||
    rawHost.includes(":")
  ) {
    return null;
  }
  const trimmed = rawHost.endsWith(".") ? rawHost.slice(0, -1) : rawHost;
  if (
    trimmed.length === 0 ||
    trimmed.startsWith(".") ||
    trimmed.endsWith(".") ||
    trimmed.includes("..")
  ) {
    return null;
  }
  if (isIpv4(trimmed) || isIpv6(trimmed)) {
    return null;
  }
  try {
    const parsed = new URL(`https://${trimmed}`);
    const hostname = parsed.hostname;
    if (
      hostname.length === 0 ||
      hostname.startsWith(".") ||
      hostname.endsWith(".") ||
      hostname.includes("..") ||
      isIpv4(hostname) ||
      isIpv6(hostname)
    ) {
      return null;
    }
    return hostname.toLowerCase();
  } catch {
    return null;
  }
}

function tsIsPublicSuffix(host: string): boolean {
  const canonical = normalizeDomainHost(host);
  if (canonical === null) {
    return false;
  }
  return SINGLE_LABEL_PUBLIC_SUFFIXES.has(canonical) || MULTI_LABEL_PUBLIC_SUFFIXES.has(canonical);
}

function tsRegistrableDomain(host: string): string | null {
  const canonical = normalizeDomainHost(host);
  if (canonical === null) {
    return null;
  }
  const labels = canonical.split(".");
  if (labels.length < 2) {
    return null;
  }
  if (MULTI_LABEL_PUBLIC_SUFFIXES.has(canonical) || SINGLE_LABEL_PUBLIC_SUFFIXES.has(canonical)) {
    return null;
  }
  const lastTwo = `${labels[labels.length - 2] ?? ""}.${labels[labels.length - 1] ?? ""}`;
  if (MULTI_LABEL_PUBLIC_SUFFIXES.has(lastTwo)) {
    if (labels.length < 3) {
      return null;
    }
    return `${labels[labels.length - 3] ?? ""}.${lastTwo}`;
  }
  return lastTwo;
}

function tsIsValidRpId(rpId: string, origin: string): boolean {
  if (rpId.length === 0 || rpId.startsWith(".") || rpId.endsWith(".")) {
    return false;
  }
  const normalizedRp = normalizeDomainHost(rpId);
  if (normalizedRp === null) {
    return false;
  }

  let parsedOrigin: URL;
  try {
    parsedOrigin = new URL(origin.trim());
  } catch {
    return false;
  }

  const originHost = parsedOrigin.hostname.toLowerCase();
  if (
    originHost.length === 0 ||
    originHost.startsWith(".") ||
    originHost.endsWith(".") ||
    originHost.includes("..") ||
    isIpv4(originHost) ||
    isIpv6(originHost)
  ) {
    return false;
  }

  const scheme = parsedOrigin.protocol.toLowerCase();
  const schemeOk = scheme === "https:" || (scheme === "http:" && originHost === "localhost");
  if (!schemeOk) {
    return false;
  }

  if (normalizedRp === "localhost") {
    return originHost === "localhost";
  }

  if (tsRegistrableDomain(normalizedRp) === null) {
    return false;
  }

  if (originHost === normalizedRp) {
    return true;
  }

  return originHost.endsWith(`.${normalizedRp}`);
}

function parseLenientUri(raw: string): URL | null {
  const trimmed = raw.trim();
  if (trimmed.length === 0) {
    return null;
  }
  try {
    return new URL(trimmed.includes("://") ? trimmed : `https://${trimmed}`);
  } catch {
    return null;
  }
}

function effectivePort(url: URL): string {
  if (url.port.length > 0) {
    return url.port;
  }
  if (url.protocol === "https:") {
    return "443";
  }
  if (url.protocol === "http:") {
    return "80";
  }
  return "";
}

function isAppScheme(protocol: string): boolean {
  return protocol === "androidapp:" || protocol === "iosapp:";
}

function tsMatchUri(storedUri: string, targetUri: string, mode: UriMatchMode): boolean {
  switch (mode) {
    case "never":
      return false;
    case "exact":
      return storedUri.length > 0 && storedUri === targetUri;
    case "starts_with":
      return storedUri.length > 0 && targetUri.startsWith(storedUri);
    case "regular_expression":
    case "regex": {
      if (storedUri.length === 0) {
        throw new Error("URI regular-expression pattern must not be empty");
      }
      const byteLen = new TextEncoder().encode(storedUri).byteLength;
      if (byteLen > MAX_REGEX_PATTERN_BYTES) {
        throw new Error(`regex pattern length ${byteLen} bytes exceeds ${MAX_REGEX_PATTERN_BYTES}`);
      }
      const re = new RegExp(storedUri);
      return re.test(targetUri);
    }
    case "host": {
      const stored = parseLenientUri(storedUri);
      const target = parseLenientUri(targetUri);
      if (stored === null || target === null) {
        return false;
      }
      if (
        (isAppScheme(stored.protocol) || isAppScheme(target.protocol)) &&
        stored.protocol !== target.protocol
      ) {
        return false;
      }
      const sHost = stored.hostname.replace(/\.$/, "").toLowerCase();
      const tHost = target.hostname.replace(/\.$/, "").toLowerCase();
      return sHost.length > 0 && sHost === tHost && effectivePort(stored) === effectivePort(target);
    }
    case "domain": {
      const stored = parseLenientUri(storedUri);
      const target = parseLenientUri(targetUri);
      if (stored === null || target === null) {
        return false;
      }
      if (isAppScheme(stored.protocol) || isAppScheme(target.protocol)) {
        if (stored.protocol !== target.protocol) {
          return false;
        }
        return stored.hostname.toLowerCase() === target.hostname.toLowerCase();
      }
      const sHost = stored.hostname.replace(/\.$/, "").toLowerCase();
      const tHost = target.hostname.replace(/\.$/, "").toLowerCase();
      if (sHost.length === 0 || tHost.length === 0) {
        return false;
      }
      const sReg = tsRegistrableDomain(sHost);
      const tReg = tsRegistrableDomain(tHost);
      if (sReg !== null && tReg !== null) {
        return sReg === tReg;
      }
      if (tsIsPublicSuffix(sHost) || tsIsPublicSuffix(tHost)) {
        return false;
      }
      return sHost === tHost;
    }
  }
}

/** Rejection-sampled uniform random integer in `[0, upper)` using WebCrypto CSPRNG. */
function randomUniformIndex(upper: number): number {
  if (upper <= 1) {
    return 0;
  }
  const buf = new Uint32Array(1);
  const limit = Math.floor(0x1_0000_0000 / upper) * upper;
  for (;;) {
    globalThis.crypto.getRandomValues(buf);
    const sample = buf[0] ?? 0;
    if (sample < limit) {
      return sample % upper;
    }
  }
}

function shuffleInPlace<T>(items: T[]): void {
  for (let i = items.length - 1; i > 0; i -= 1) {
    const j = randomUniformIndex(i + 1);
    const tmp = items[i];
    const swap = items[j];
    if (tmp !== undefined && swap !== undefined) {
      items[i] = swap;
      items[j] = tmp;
    }
  }
}

function filterAmbiguous(alphabet: string, excludeAmbiguous: boolean): string {
  if (!excludeAmbiguous) {
    return alphabet;
  }
  return [...alphabet].filter((ch) => !AMBIGUOUS.has(ch)).join("");
}

function tsGenerateSecret(config: GeneratorConfigInput): GeneratedSecretResult {
  if (config.kind === "pin") {
    const length = config.length ?? 6;
    if (length < 1 || length > 64) {
      throw new Error(`PIN length ${length} is outside 1..=64`);
    }
    const chars: string[] = [];
    for (let i = 0; i < length; i += 1) {
      chars.push(DIGITS[randomUniformIndex(DIGITS.length)] ?? "0");
    }
    return {
      value: chars.join(""),
      entropy_bits: length * Math.log2(10),
    };
  }

  if (config.kind === "passphrase") {
    const wordCount = config.word_count ?? 6;
    if (wordCount < 1 || wordCount > 64) {
      throw new Error(`Passphrase word_count ${wordCount} is outside 1..=64`);
    }
    const separator = config.separator ?? "-";
    const casing = config.casing ?? "lowercase";
    const includeNumber = config.include_number ?? false;
    const words: string[] = [];
    for (let i = 0; i < wordCount; i += 1) {
      let word = SAMPLE_WORDLIST[randomUniformIndex(SAMPLE_WORDLIST.length)] ?? "beacon";
      if (casing === "title_case") {
        word = `${word.charAt(0).toUpperCase()}${word.slice(1)}`;
      } else if (casing === "uppercase") {
        word = word.toUpperCase();
      }
      words.push(word);
    }
    if (includeNumber && words.length > 0) {
      const idx = randomUniformIndex(words.length);
      const digit = DIGITS[randomUniformIndex(DIGITS.length)] ?? "7";
      words[idx] = `${words[idx] ?? ""}${digit}`;
    }
    return {
      value: words.join(separator),
      entropy_bits: wordCount * Math.log2(SAMPLE_WORDLIST.length) + (includeNumber ? Math.log2(10) : 0),
    };
  }

  const length = config.length ?? 20;
  if (length < 1 || length > 256) {
    throw new Error(`Password length ${length} is outside 1..=256`);
  }
  const useUpper = config.uppercase ?? true;
  const useLower = config.lowercase ?? true;
  const useDigits = config.digits ?? true;
  const useSymbols = config.symbols ?? true;
  const excludeAmbiguous = config.exclude_ambiguous ?? false;
  const requireEach = config.require_each_enabled ?? true;

  const classes: string[] = [];
  if (useUpper) classes.push(filterAmbiguous(UPPERCASE, excludeAmbiguous));
  if (useLower) classes.push(filterAmbiguous(LOWERCASE, excludeAmbiguous));
  if (useDigits) classes.push(filterAmbiguous(DIGITS, excludeAmbiguous));
  if (useSymbols) classes.push(filterAmbiguous(SYMBOLS, excludeAmbiguous));

  const pool = classes.join("");
  if (pool.length === 0) {
    throw new Error("character pool cannot be empty");
  }
  if (requireEach && length < classes.length) {
    throw new Error(`password length ${length} is shorter than enabled character classes`);
  }

  const chars: string[] = [];
  if (requireEach) {
    for (const cls of classes) {
      chars.push(cls[randomUniformIndex(cls.length)] ?? "a");
    }
  }
  while (chars.length < length) {
    chars.push(pool[randomUniformIndex(pool.length)] ?? "a");
  }
  shuffleInPlace(chars);

  return {
    value: chars.join(""),
    entropy_bits: length * Math.log2(pool.length),
  };
}

function tsEstimateStrength(
  password: string,
  userInputs: readonly string[] = [],
): StrengthReportResult {
  if (password.length === 0) {
    return {
      score: "very_weak",
      guesses: 0,
      guesses_log10: 0,
      entropy_bits: 0,
      crack_times: {
        online_throttling_100_per_hour: "less than a second",
        online_no_throttling_10_per_second: "less than a second",
        offline_slow_hashing_1e4_per_second: "less than a second",
        offline_fast_hashing_1e10_per_second: "less than a second",
      },
      feedback: {
        warning: "Password is empty.",
        suggestions: ["Use at least 16 random characters or 6 random words."],
      },
    };
  }

  let alphabet = 0;
  if (/[a-z]/.test(password)) alphabet += 26;
  if (/[A-Z]/.test(password)) alphabet += 26;
  if (/[0-9]/.test(password)) alphabet += 10;
  if (/[^a-zA-Z0-9]/.test(password)) alphabet += 32;
  alphabet = Math.max(alphabet, 10);

  let entropyBits = password.length * Math.log2(alphabet);
  const lower = password.toLowerCase();
  const commonPenalty = ["password", "123456", "qwerty", "admin", "letmein"].some((w) =>
    lower.includes(w),
  );
  const contextPenalty = userInputs.some(
    (u) => u.trim().length >= 3 && lower.includes(u.trim().toLowerCase()),
  );
  if (commonPenalty) {
    entropyBits = Math.min(entropyBits, 8);
  } else if (contextPenalty) {
    entropyBits = Math.max(0, entropyBits - 24);
  }

  const guessesLog10 = entropyBits / Math.log2(10);
  const guesses = Math.min(Number.MAX_SAFE_INTEGER, Math.round(10 ** Math.min(guessesLog10, 15)));

  let score: StrengthReportResult["score"];
  let warning: string | null = null;
  const suggestions: string[] = [];
  if (guessesLog10 < 3) {
    score = "very_weak";
    warning = commonPenalty ? "This is a common password." : "Very easy to guess.";
    suggestions.push("Add more length and mix character classes.");
  } else if (guessesLog10 < 6) {
    score = "weak";
    warning = "Easy to guess.";
    suggestions.push("Increase length to at least 16 characters.");
  } else if (guessesLog10 < 8) {
    score = "fair";
    suggestions.push("Add a few more random characters or words.");
  } else if (guessesLog10 < 10) {
    score = "strong";
  } else {
    score = "very_strong";
  }

  return {
    score,
    guesses,
    guesses_log10: guessesLog10,
    entropy_bits: entropyBits,
    crack_times: {
      online_throttling_100_per_hour: score === "very_strong" ? "centuries" : "days",
      online_no_throttling_10_per_second: score === "very_strong" ? "centuries" : "hours",
      offline_slow_hashing_1e4_per_second: score === "very_strong" ? "centuries" : "minutes",
      offline_fast_hashing_1e10_per_second: score === "very_strong" ? "years" : "seconds",
    },
    feedback: {
      warning,
      suggestions,
    },
  };
}

/**
 * Create a pure-TypeScript deterministic double implementing `WasmCryptoBridge` for
 * offline unit tests and development previews before `wasm-pack` compiles `cipharx-wasm`.
 */
export function createPureTsWasmTestDouble(): WasmCryptoBridge {
  return {
    backend: "ts_fallback",
    version() {
      return "0.1.0-ts-double";
    },
    supportedItemKindCount() {
      return 7;
    },
    matchUri: tsMatchUri,
    registrableDomain: tsRegistrableDomain,
    isValidRpId: tsIsValidRpId,
    generateSecret: tsGenerateSecret,
    estimateStrength: tsEstimateStrength,
    totpCodeFromUri(_otpauthUri: string, _unixSecs: number): TotpCodeResult {
      throw new Error(
        "Direct TOTP URI evaluation requires compiled cipharx-wasm; in Paired Mode fetch live codes via desktop native host totp_code.",
      );
    },
    createDirectIpcClient() {
      return null;
    },
    standaloneExports() {
      return null;
    },
  };
}
