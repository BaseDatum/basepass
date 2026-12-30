// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

/**
 * Ephemeral loopback `127.0.0.1` HTTP portal and extension fixture server for
 * Wave 5 Web E2E tests (`e2e/web/fixtures/portal_server.ts`).
 *
 * Strictly test-only harness (NEVER shipped as product code — BasePass has zero
 * backend server component). Emulates Private Base `/s/*`, `/s/b/*`, and `/s/r/*`
 * response headers verbatim from `privatebase@f51b6f8f:docs/contracts/branded-link-viewer.md`
 * (Invariant I2) and Wave 5 Contract Section 6.4.3 / Section 6.8.
 */

import {
  createCipheriv,
  createDecipheriv,
  createHash,
  hkdfSync,
  randomBytes,
  scryptSync,
} from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import type { IncomingMessage, Server, ServerResponse } from "node:http";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

export const REPO_ROOT = path.resolve(__dirname, "../../..");
export const WEB_ROOT = path.join(REPO_ROOT, "web");
export const EXTENSION_ROOT = path.join(REPO_ROOT, "extension");
export const FIXTURES_DIR = __dirname;

/** Canonical BasePass Private Base public project ID (Wave 5 Contract §2.2). */
export const DEFAULT_APP_ID_HEX = "16b298ce987a15b1100107555f7a8ca2" as const;

/** Exact `link_core::LINK_COLLECT_MAX_SUBMISSION_BYTES` v1 cap (`32_764` bytes). */
export const MAX_REQUEST_SUBMISSION_BYTES = 32_764 as const;

/** Strict Content-Security-Policy for `/s/*` and `/s/b/*` viewers (Wave 5 Contract §6.4.3). */
export const PRIVATEBASE_VIEWER_CSP =
  "default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self'; img-src 'self' blob: data:; connect-src 'self' https: wss:; font-src 'none'; form-action 'none'; base-uri 'none'; frame-ancestors 'none'" as const;

/** Strict Content-Security-Policy for `/s/r/*` raw encrypted object endpoints (I2). */
export const PRIVATEBASE_RAW_OBJECT_CSP = "default-src 'none'; sandbox" as const;

/** Exact security headers applied to `/s/*` and `/s/b/*` responses. */
export const PRIVATEBASE_VIEWER_HEADERS: Readonly<Record<string, string>> = {
  "Content-Security-Policy": PRIVATEBASE_VIEWER_CSP,
  "Referrer-Policy": "no-referrer",
  "Cache-Control": "no-store",
  "X-Content-Type-Options": "nosniff",
  "X-Robots-Tag": "noindex, nofollow",
};

/** Exact security headers applied to `/s/r/*` raw encrypted bundle/intake responses. */
export const PRIVATEBASE_RAW_OBJECT_HEADERS: Readonly<Record<string, string>> = {
  "Cache-Control": "no-store",
  "Content-Security-Policy": PRIVATEBASE_RAW_OBJECT_CSP,
  "X-Content-Type-Options": "nosniff",
  "Cross-Origin-Resource-Policy": "same-origin",
  "Referrer-Policy": "no-referrer",
  "Content-Disposition": "attachment",
};

export interface RecordedHttpRequest {
  readonly method: string;
  readonly url: string;
  readonly headers: Readonly<Record<string, string>>;
  readonly bodyBytes: Uint8Array;
}

export interface RegisteredSendFixture {
  readonly locator: string;
  readonly manifestBytes: Uint8Array;
  readonly rowsBytes: Uint8Array;
  readonly maxViews: number;
  readonly expiresAtMs: number;
  viewsConsumed: number;
}

export interface RegisteredRequestFixture {
  readonly locator: string;
  readonly manifestBytes: Uint8Array;
  readonly maxSubmissions: number;
  readonly expiresAtMs: number;
  readonly submissions: Uint8Array[];
}

export interface PortalServerOptions {
  /** Also spin up a second loopback server on a distinct ephemeral port for cross-origin iframe tests. */
  readonly withCrossOriginPeer?: boolean;
  /** Allow overriding clock for deterministic expiry assertions. */
  readonly nowMs?: () => number;
}

export interface PortalFixtureServerHandle {
  readonly baseUrl: string;
  readonly origin: string;
  readonly port: number;
  readonly secondaryBaseUrl: string | null;
  readonly secondaryOrigin: string | null;
  readonly sendDir: string;
  readonly requestDir: string;
  readonly brandedViewerDir: string;
  readonly sendSourceKind: "dist" | "src";
  readonly requestSourceKind: "dist" | "src";
  readonly requestLog: RecordedHttpRequest[];
  registerSend(spec: {
    readonly locator: string;
    readonly manifestBytes: Uint8Array;
    readonly rowsBytes: Uint8Array;
    readonly maxViews?: number;
    readonly expiresAtMs?: number;
  }): void;
  registerRequest(spec: {
    readonly locator: string;
    readonly manifestBytes: Uint8Array;
    readonly maxSubmissions?: number;
    readonly expiresAtMs?: number;
  }): void;
  getSubmissions(locator: string): readonly Uint8Array[];
  close(): Promise<void>;
}

const MIME_TYPES: Readonly<Record<string, string>> = {
  ".html": "text/html; charset=utf-8",
  ".js": "text/javascript; charset=utf-8",
  ".mjs": "text/javascript; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".png": "image/png",
  ".webp": "image/webp",
  ".svg": "image/svg+xml",
  ".wasm": "application/wasm",
  ".txt": "text/plain; charset=utf-8",
};

function mimeForPath(filePath: string): string {
  const ext = path.extname(filePath).toLowerCase();
  return MIME_TYPES[ext] ?? "application/octet-stream";
}

function safeResolveWithin(rootDir: string, relativePath: string): string | null {
  const cleaned = relativePath.replace(/^\/+/, "");
  const rootResolved = path.resolve(rootDir);
  const candidate = path.resolve(rootResolved, cleaned);
  if (candidate !== rootResolved && !candidate.startsWith(`${rootResolved}${path.sep}`)) {
    return null;
  }
  return candidate;
}

function resolvePortalDirectory(portalName: "send" | "request"): {
  readonly dir: string;
  readonly kind: "dist" | "src";
} {
  const distCandidate = path.join(WEB_ROOT, "dist", portalName);
  if (fs.existsSync(path.join(distCandidate, "index.html"))) {
    return { dir: distCandidate, kind: "dist" };
  }
  const srcCandidate = path.join(WEB_ROOT, portalName);
  if (fs.existsSync(path.join(srcCandidate, "index.html"))) {
    return { dir: srcCandidate, kind: "src" };
  }
  throw new Error(
    `Missing web portal "${portalName}" at both ${distCandidate} and ${srcCandidate}. Run \`node web/scripts/build.mjs\` first.`,
  );
}

function flattenHeaders(
  headers: Record<string, string | string[] | undefined>,
): Record<string, string> {
  const out: Record<string, string> = {};
  for (const [key, value] of Object.entries(headers)) {
    if (typeof value === "string") {
      out[key.toLowerCase()] = value;
    } else if (Array.isArray(value)) {
      out[key.toLowerCase()] = value.join(", ");
    }
  }
  return out;
}

function readRequestBody(req: IncomingMessage, maxBytes: number): Promise<Buffer> {
  return new Promise<Buffer>((resolve, reject) => {
    const chunks: Uint8Array[] = [];
    let total = 0;
    let settled = false;

    req.on("data", (chunk: Buffer) => {
      if (settled) return;
      total += chunk.byteLength;
      if (total > maxBytes) {
        settled = true;
        reject(new Error(`Request body exceeded hard cap (${maxBytes} bytes)`));
        return;
      }
      chunks.push(chunk);
    });
    req.on("end", () => {
      if (settled) return;
      settled = true;
      resolve(Buffer.concat(chunks, total));
    });
    req.on("error", (err: Error) => {
      if (settled) return;
      settled = true;
      reject(err);
    });
  });
}

function applyHeaders(res: ServerResponse, headers: Readonly<Record<string, string>>): void {
  for (const [k, v] of Object.entries(headers)) {
    res.setHeader(k, v);
  }
}

function serveFileWithHeaders(
  res: ServerResponse,
  filePath: string,
  securityHeaders: Readonly<Record<string, string>>,
): void {
  const bytes = fs.readFileSync(filePath);
  applyHeaders(res, securityHeaders);
  res.setHeader("Content-Type", mimeForPath(filePath));
  res.setHeader("Content-Length", String(bytes.byteLength));
  res.statusCode = 200;
  res.end(bytes);
}

function sendJson(
  res: ServerResponse,
  statusCode: number,
  body: unknown,
  securityHeaders: Readonly<Record<string, string>>,
): void {
  const payload = Buffer.from(JSON.stringify(body), "utf8");
  applyHeaders(res, securityHeaders);
  res.setHeader("Content-Type", "application/json; charset=utf-8");
  res.setHeader("Content-Length", String(payload.byteLength));
  res.statusCode = statusCode;
  res.end(payload);
}

function sendBytes(
  res: ServerResponse,
  statusCode: number,
  bytes: Uint8Array,
  securityHeaders: Readonly<Record<string, string>>,
): void {
  applyHeaders(res, securityHeaders);
  res.setHeader("Content-Type", "application/octet-stream");
  res.setHeader("Content-Length", String(bytes.byteLength));
  res.statusCode = statusCode;
  res.end(bytes);
}

function listenLoopback(server: Server): Promise<number> {
  return new Promise<number>((resolve, reject) => {
    server.on("error", reject);
    server.listen(0, "127.0.0.1", () => {
      const addr = server.address();
      if (addr === null || typeof addr === "string") {
        reject(new Error("Expected TCP AddressInfo from loopback http.Server"));
        return;
      }
      resolve(addr.port);
    });
  });
}

function closeServer(server: Server): Promise<void> {
  return new Promise<void>((resolve, reject) => {
    server.close((err?: Error) => {
      if (err !== undefined) {
        reject(err);
      } else {
        resolve();
      }
    });
  });
}

/**
 * Start an ephemeral loopback `127.0.0.1` HTTP server serving BasePass Send/Request
 * portals (`web/dist/{send,request}/` or `web/{send,request}/` fallback),
 * `web/branded-viewer/`, `web/tokens/basepass.css`, `e2e/web/fixtures/*.html`, and
 * `/s/r/*` sealed fixture endpoints.
 */
export async function startPortalFixtureServer(
  options: PortalServerOptions = {},
): Promise<PortalFixtureServerHandle> {
  const sendResolved = resolvePortalDirectory("send");
  const requestResolved = resolvePortalDirectory("request");
  const brandedViewerDir = path.join(WEB_ROOT, "branded-viewer");
  const tokensCssPath = path.join(WEB_ROOT, "tokens", "basepass.css");
  const wellKnownDir = path.join(WEB_ROOT, "well-known");
  const nowMs = options.nowMs ?? (() => Date.now());

  const requestLog: RecordedHttpRequest[] = [];
  const sends = new Map<string, RegisteredSendFixture>();
  const requests = new Map<string, RegisteredRequestFixture>();

  // Optional distinct-origin loopback peer for real-browser cross-origin iframe E2E tests.
  let secondaryServer: Server | null = null;
  let secondaryOrigin: string | null = null;
  let secondaryBaseUrl: string | null = null;

  if (options.withCrossOriginPeer) {
    secondaryServer = http.createServer((req, res) => {
      const parsed = new URL(req.url ?? "/", "http://127.0.0.1");
      if (parsed.pathname === "/fixtures/iframe-child.html") {
        const childPath = path.join(FIXTURES_DIR, "iframe-child.html");
        serveFileWithHeaders(res, childPath, {
          "Cache-Control": "no-store",
          "X-Content-Type-Options": "nosniff",
        });
        return;
      }
      res.statusCode = 404;
      res.end("not found");
    });
    const secondaryPort = await listenLoopback(secondaryServer);
    secondaryOrigin = `http://127.0.0.1:${secondaryPort}`;
    secondaryBaseUrl = secondaryOrigin;
  }

  const servePortalMount = (
    res: ServerResponse,
    mountDir: string,
    subPath: string,
  ): boolean => {
    const rel = subPath === "" || subPath === "/" ? "index.html" : subPath;
    const resolved = safeResolveWithin(mountDir, rel);
    if (resolved !== null && fs.existsSync(resolved) && fs.statSync(resolved).isFile()) {
      serveFileWithHeaders(res, resolved, PRIVATEBASE_VIEWER_HEADERS);
      return true;
    }
    // Fallback for read-only `web/tokens/basepass.css` when serving unbuilt source portals.
    if (
      (rel === "tokens/basepass.css" || rel === "/tokens/basepass.css" || rel === "basepass.css") &&
      fs.existsSync(tokensCssPath)
    ) {
      serveFileWithHeaders(res, tokensCssPath, PRIVATEBASE_VIEWER_HEADERS);
      return true;
    }
    return false;
  };

  const server = http.createServer(async (req, res) => {
    const method = (req.method ?? "GET").toUpperCase();
    const rawUrl = req.url ?? "/";
    let bodyBytes: Uint8Array = new Uint8Array(0);
    if (method === "POST" || method === "PUT") {
      try {
        bodyBytes = await readRequestBody(req, MAX_REQUEST_SUBMISSION_BYTES + 65_536);
      } catch {
        sendJson(
          res,
          413,
          { ok: false, error: "Payload exceeds fixture server intake cap" },
          PRIVATEBASE_RAW_OBJECT_HEADERS,
        );
        return;
      }
    }

    requestLog.push({
      method,
      url: rawUrl,
      headers: flattenHeaders(req.headers),
      bodyBytes,
    });

    const parsed = new URL(rawUrl, "http://127.0.0.1");
    const pathname = parsed.pathname;

    // 1. Canonical read-only Faience CSS tokens
    if (
      (pathname === "/tokens/basepass.css" || pathname === "/s/tokens/basepass.css") &&
      fs.existsSync(tokensCssPath)
    ) {
      serveFileWithHeaders(res, tokensCssPath, PRIVATEBASE_VIEWER_HEADERS);
      return;
    }

    // 2. Send portal mount (`/s/send` & `/s/send/*`)
    if (pathname === "/s/send" || pathname.startsWith("/s/send/")) {
      const sub = pathname === "/s/send" ? "" : pathname.slice("/s/send/".length);
      if (servePortalMount(res, sendResolved.dir, sub)) {
        return;
      }
      sendJson(res, 404, { ok: false, error: "Send portal asset not found" }, PRIVATEBASE_VIEWER_HEADERS);
      return;
    }

    // 3. Request portal mount (`/s/request` & `/s/request/*`)
    if (pathname === "/s/request" || pathname.startsWith("/s/request/")) {
      const sub = pathname === "/s/request" ? "" : pathname.slice("/s/request/".length);
      if (servePortalMount(res, requestResolved.dir, sub)) {
        return;
      }
      sendJson(res, 404, { ok: false, error: "Request portal asset not found" }, PRIVATEBASE_VIEWER_HEADERS);
      return;
    }

    // 4. Branded Link Viewer theme & PNG assets (`/s/b/<app_id>/<key_id>/*` & `/branded-viewer/*`)
    const brandedMatch = /^\/s\/b\/([0-9a-f]{32})\/([0-9a-f]{64})(?:\/(.*))?$/.exec(pathname);
    if (brandedMatch !== null) {
      const sub = brandedMatch[3] && brandedMatch[3].length > 0 ? brandedMatch[3] : "theme.json";
      const resolved = safeResolveWithin(brandedViewerDir, sub);
      if (resolved !== null && fs.existsSync(resolved) && fs.statSync(resolved).isFile()) {
        serveFileWithHeaders(res, resolved, PRIVATEBASE_VIEWER_HEADERS);
        return;
      }
      sendJson(res, 404, { ok: false, error: "Branded viewer asset not found" }, PRIVATEBASE_VIEWER_HEADERS);
      return;
    }

    if (pathname.startsWith("/branded-viewer/")) {
      const sub = pathname.slice("/branded-viewer/".length);
      const resolved = safeResolveWithin(brandedViewerDir, sub);
      if (resolved !== null && fs.existsSync(resolved) && fs.statSync(resolved).isFile()) {
        serveFileWithHeaders(res, resolved, PRIVATEBASE_VIEWER_HEADERS);
        return;
      }
      sendJson(res, 404, { ok: false, error: "Branded viewer asset not found" }, PRIVATEBASE_VIEWER_HEADERS);
      return;
    }

    // 5. Well-known association templates
    if (pathname.startsWith("/well-known/")) {
      const sub = pathname.slice("/well-known/".length);
      const resolved = safeResolveWithin(wellKnownDir, sub);
      if (resolved !== null && fs.existsSync(resolved) && fs.statSync(resolved).isFile()) {
        serveFileWithHeaders(res, resolved, PRIVATEBASE_VIEWER_HEADERS);
        return;
      }
      sendJson(res, 404, { ok: false, error: "Well-known template not found" }, PRIVATEBASE_VIEWER_HEADERS);
      return;
    }

    // 6. Raw encrypted Send bundle endpoints (`/s/r/send/<locator>/{manifest,rows}`)
    const sendRawMatch = /^\/s\/r\/send\/([0-9a-f]{16,64})\/(manifest|rows)$/.exec(pathname);
    if (sendRawMatch !== null && method === "GET") {
      const locator = sendRawMatch[1] ?? "";
      const part = sendRawMatch[2] ?? "";
      const entry = sends.get(locator);
      if (entry === undefined) {
        sendJson(res, 404, { ok: false, code: "E7801", error: "Send not found" }, PRIVATEBASE_RAW_OBJECT_HEADERS);
        return;
      }
      if (nowMs() >= entry.expiresAtMs || entry.viewsConsumed >= entry.maxViews) {
        sendJson(
          res,
          410,
          { ok: false, code: "E7800", error: "Send expired or view limit reached" },
          PRIVATEBASE_RAW_OBJECT_HEADERS,
        );
        return;
      }
      if (part === "rows") {
        entry.viewsConsumed += 1;
        sendBytes(res, 200, entry.rowsBytes, PRIVATEBASE_RAW_OBJECT_HEADERS);
        return;
      }
      sendBytes(res, 200, entry.manifestBytes, PRIVATEBASE_RAW_OBJECT_HEADERS);
      return;
    }

    // 7. Raw encrypted Request manifest & sealed submission endpoints (`/s/r/request/<locator>/{manifest,submit}`)
    const reqRawMatch = /^\/s\/r\/request\/([0-9a-f]{16,64})\/(manifest|submit)$/.exec(pathname);
    if (reqRawMatch !== null) {
      const locator = reqRawMatch[1] ?? "";
      const action = reqRawMatch[2] ?? "";
      const entry = requests.get(locator);
      if (entry === undefined) {
        sendJson(res, 404, { ok: false, code: "E7801", error: "Request not found" }, PRIVATEBASE_RAW_OBJECT_HEADERS);
        return;
      }
      if (nowMs() >= entry.expiresAtMs || entry.submissions.length >= entry.maxSubmissions) {
        sendJson(
          res,
          410,
          { ok: false, code: "E7800", error: "Request expired or submission cap reached" },
          PRIVATEBASE_RAW_OBJECT_HEADERS,
        );
        return;
      }
      if (action === "manifest" && method === "GET") {
        sendBytes(res, 200, entry.manifestBytes, PRIVATEBASE_RAW_OBJECT_HEADERS);
        return;
      }
      if (action === "submit" && method === "POST") {
        if (bodyBytes.byteLength === 0) {
          sendJson(
            res,
            400,
            { ok: false, code: "E7812", error: "Empty submission body" },
            PRIVATEBASE_RAW_OBJECT_HEADERS,
          );
          return;
        }
        if (bodyBytes.byteLength > MAX_REQUEST_SUBMISSION_BYTES) {
          sendJson(
            res,
            413,
            {
              ok: false,
              code: "E7814",
              error: `Sealed submission (${bodyBytes.byteLength} bytes) exceeds v1 cap (${MAX_REQUEST_SUBMISSION_BYTES} bytes)`,
            },
            PRIVATEBASE_RAW_OBJECT_HEADERS,
          );
          return;
        }
        const copy = new Uint8Array(bodyBytes.byteLength);
        copy.set(bodyBytes);
        entry.submissions.push(copy);
        const submissionId = createHash("sha256").update(copy).digest("hex").slice(0, 32);
        sendJson(
          res,
          201,
          {
            ok: true,
            submission_id: submissionId,
            received_bytes: copy.byteLength,
          },
          PRIVATEBASE_RAW_OBJECT_HEADERS,
        );
        return;
      }
    }

    // 8. Browser extension HTML fixtures (`/fixtures/*.html`)
    if (pathname.startsWith("/fixtures/")) {
      const sub = pathname.slice("/fixtures/".length);
      const resolved = safeResolveWithin(FIXTURES_DIR, sub);
      if (
        resolved !== null &&
        resolved.endsWith(".html") &&
        fs.existsSync(resolved) &&
        fs.statSync(resolved).isFile()
      ) {
        let html = fs.readFileSync(resolved, "utf8");
        if (sub === "iframe-host.html" && secondaryOrigin !== null) {
          html = html.replace(/\{\{CHILD_ORIGIN\}\}/g, secondaryOrigin);
        }
        const buf = Buffer.from(html, "utf8");
        res.setHeader("Content-Type", "text/html; charset=utf-8");
        res.setHeader("Cache-Control", "no-store");
        res.setHeader("X-Content-Type-Options", "nosniff");
        res.setHeader("Content-Length", String(buf.byteLength));
        res.statusCode = 200;
        res.end(buf);
        return;
      }
    }

    sendJson(res, 404, { ok: false, error: "Not found" }, PRIVATEBASE_VIEWER_HEADERS);
  });

  const port = await listenLoopback(server);
  const origin = `http://127.0.0.1:${port}`;

  return {
    baseUrl: origin,
    origin,
    port,
    secondaryBaseUrl,
    secondaryOrigin,
    sendDir: sendResolved.dir,
    requestDir: requestResolved.dir,
    brandedViewerDir,
    sendSourceKind: sendResolved.kind,
    requestSourceKind: requestResolved.kind,
    requestLog,
    registerSend(spec) {
      sends.set(spec.locator, {
        locator: spec.locator,
        manifestBytes: spec.manifestBytes,
        rowsBytes: spec.rowsBytes,
        maxViews: spec.maxViews ?? 1,
        expiresAtMs: spec.expiresAtMs ?? nowMs() + 3_600_000,
        viewsConsumed: 0,
      });
    },
    registerRequest(spec) {
      requests.set(spec.locator, {
        locator: spec.locator,
        manifestBytes: spec.manifestBytes,
        maxSubmissions: spec.maxSubmissions ?? 1,
        expiresAtMs: spec.expiresAtMs ?? nowMs() + 3_600_000,
        submissions: [],
      });
    },
    getSubmissions(locator) {
      return requests.get(locator)?.submissions ?? [];
    },
    async close() {
      await closeServer(server);
      if (secondaryServer !== null) {
        await closeServer(secondaryServer);
      }
    },
  };
}

// ---------------------------------------------------------------------------
// Test-Only Sealed Wire Fixture Helpers (audited `node:crypto` primitives)
//
// NOTE: Production Send/Request cryptography lives exclusively in Rust
// `link-core` + `basepass-wasm` (X-Wing KEM + ML-DSA-65/Ed25519 + AEAD).
// These helpers provide opaque authenticated test envelopes for loopback HTTP
// wire-privacy, password-gating, burn-after-read, and byte-cap E2E tests.
// ---------------------------------------------------------------------------

const SEND_FIXTURE_MAGIC = Buffer.from("BPW5SND1", "utf8");
const REQUEST_FIXTURE_MAGIC = Buffer.from("BPW5REQ1", "utf8");

function deriveSendFixtureKey(bearerSecret: Uint8Array, locator: string, password?: string): Buffer {
  const salt = Buffer.from(`basepass-e2e-send:${locator}`, "utf8");
  const ikm =
    password !== undefined && password.length > 0
      ? Buffer.concat([bearerSecret, scryptSync(password, salt, 32)])
      : bearerSecret;
  const raw = hkdfSync("sha256", ikm, salt, Buffer.from("rows.json", "utf8"), 32);
  return Buffer.from(raw);
}

export interface SealedSendFixture {
  readonly locator: string;
  readonly fragment: string;
  readonly bearerSecretHex: string;
  readonly manifestBytes: Uint8Array;
  readonly rowsBytes: Uint8Array;
}

export function createSealedSendFixture(params: {
  readonly payload: Record<string, unknown>;
  readonly password?: string;
}): SealedSendFixture {
  const bearerSecret = randomBytes(32);
  const locator = createHash("sha256").update(bearerSecret).digest("hex").slice(0, 32);
  const fragment = `#1${bearerSecret.toString("base64url")}`;

  const key = deriveSendFixtureKey(bearerSecret, locator, params.password);
  const iv = randomBytes(12);
  const aad = Buffer.from(`send:${locator}`, "utf8");
  const cipher = createCipheriv("aes-256-gcm", key, iv);
  cipher.setAAD(aad);
  const plaintext = Buffer.from(JSON.stringify(params.payload), "utf8");
  const ct = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  const tag = cipher.getAuthTag();

  const rowsBytes = Buffer.concat([SEND_FIXTURE_MAGIC, iv, tag, ct]);
  const manifestBytes = Buffer.from(
    JSON.stringify({
      schema_version: 1,
      locator,
      password_required: params.password !== undefined && params.password.length > 0,
      signature_alg: "ml-dsa-65+ed25519",
      rows_sha256: createHash("sha256").update(rowsBytes).digest("hex"),
    }),
    "utf8",
  );

  return {
    locator,
    fragment,
    bearerSecretHex: bearerSecret.toString("hex"),
    manifestBytes,
    rowsBytes,
  };
}

export function decryptSealedSendFixture(params: {
  readonly fragment: string;
  readonly locator: string;
  readonly rowsBytes: Uint8Array;
  readonly password?: string;
}): Record<string, unknown> {
  if (!params.fragment.startsWith("#1")) {
    throw new Error("E7802: invalid link fragment prefix");
  }
  const bearerSecret = Buffer.from(params.fragment.slice(2), "base64url");
  const raw = Buffer.from(params.rowsBytes);
  const headerLen = SEND_FIXTURE_MAGIC.byteLength + 12 + 16;
  if (raw.byteLength <= headerLen) {
    throw new Error("E7813: truncated sealed Send payload");
  }
  const magic = raw.subarray(0, SEND_FIXTURE_MAGIC.byteLength);
  if (new TextDecoder("utf-8").decode(magic) !== "BPW5SND1") {
    throw new Error("E7813: invalid sealed Send magic");
  }
  const iv = raw.subarray(SEND_FIXTURE_MAGIC.byteLength, SEND_FIXTURE_MAGIC.byteLength + 12);
  const tag = raw.subarray(SEND_FIXTURE_MAGIC.byteLength + 12, headerLen);
  const ct = raw.subarray(headerLen);

  const key = deriveSendFixtureKey(bearerSecret, params.locator, params.password);
  const decipher = createDecipheriv("aes-256-gcm", key, iv);
  decipher.setAAD(Buffer.from(`send:${params.locator}`, "utf8"));
  decipher.setAuthTag(tag);
  try {
    const plain = Buffer.concat([decipher.update(ct), decipher.final()]);
    return JSON.parse(plain.toString("utf8")) as Record<string, unknown>;
  } catch {
    throw new Error("E7803: failed to authenticate Send payload (wrong password or tampered ciphertext)");
  }
}

export interface SealedRequestFixture {
  readonly locator: string;
  readonly fragment: string;
  readonly requestKeySecret: Uint8Array;
  readonly requestKeyFingerprintHex: string;
  readonly manifestBytes: Uint8Array;
}

export function createSealedRequestFixture(params: {
  readonly title: string;
  readonly fields: readonly {
    readonly name: string;
    readonly label: string;
    readonly kind: "text" | "secret" | "multiline" | "file";
    readonly required: boolean;
  }[];
}): SealedRequestFixture {
  const bearerSecret = randomBytes(32);
  const locator = createHash("sha256").update(bearerSecret).digest("hex").slice(0, 32);
  const fragment = `#1${bearerSecret.toString("base64url")}`;
  const requestKeySecret = randomBytes(32);
  const requestKeyFingerprintHex = createHash("sha256")
    .update(requestKeySecret)
    .digest("hex");

  const manifestBytes = Buffer.from(
    JSON.stringify({
      schema_version: 1,
      locator,
      title: params.title,
      fields: params.fields,
      request_key_alg: "x-wing-x25519-ml-kem-768",
      signature_alg: "ml-dsa-65+ed25519",
      request_key_fingerprint_hex: requestKeyFingerprintHex,
      max_submission_bytes: MAX_REQUEST_SUBMISSION_BYTES,
    }),
    "utf8",
  );

  return {
    locator,
    fragment,
    requestKeySecret,
    requestKeyFingerprintHex,
    manifestBytes,
  };
}

export function sealRequestSubmissionFixture(params: {
  readonly locator: string;
  readonly requestKeySecret: Uint8Array;
  readonly answers: readonly { readonly name: string; readonly value: string }[];
}): Uint8Array {
  const iv = randomBytes(12);
  const aad = Buffer.from(`request:${params.locator}`, "utf8");
  const key = Buffer.from(
    hkdfSync("sha256", params.requestKeySecret, aad, Buffer.from("x-wing-fixture", "utf8"), 32),
  );
  const cipher = createCipheriv("aes-256-gcm", key, iv);
  cipher.setAAD(aad);
  const plaintext = Buffer.from(JSON.stringify({ answers: params.answers }), "utf8");
  const ct = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  const tag = cipher.getAuthTag();

  const sealed = Buffer.concat([REQUEST_FIXTURE_MAGIC, iv, tag, ct]);
  if (sealed.byteLength > MAX_REQUEST_SUBMISSION_BYTES) {
    throw new Error(
      `E7814: sealed submission (${sealed.byteLength} bytes) exceeds cap (${MAX_REQUEST_SUBMISSION_BYTES} bytes)`,
    );
  }
  return sealed;
}

export function openRequestSubmissionFixture(params: {
  readonly locator: string;
  readonly requestKeySecret: Uint8Array;
  readonly sealedBytes: Uint8Array;
}): { readonly answers: readonly { readonly name: string; readonly value: string }[] } {
  const raw = Buffer.from(params.sealedBytes);
  const headerLen = REQUEST_FIXTURE_MAGIC.byteLength + 12 + 16;
  if (raw.byteLength <= headerLen) {
    throw new Error("E7812: truncated sealed submission");
  }
  const magic = raw.subarray(0, REQUEST_FIXTURE_MAGIC.byteLength);
  if (new TextDecoder("utf-8").decode(magic) !== "BPW5REQ1") {
    throw new Error("E7812: invalid sealed submission magic");
  }
  const iv = raw.subarray(REQUEST_FIXTURE_MAGIC.byteLength, REQUEST_FIXTURE_MAGIC.byteLength + 12);
  const tag = raw.subarray(REQUEST_FIXTURE_MAGIC.byteLength + 12, headerLen);
  const ct = raw.subarray(headerLen);

  const aad = Buffer.from(`request:${params.locator}`, "utf8");
  const key = Buffer.from(
    hkdfSync("sha256", params.requestKeySecret, aad, Buffer.from("x-wing-fixture", "utf8"), 32),
  );
  const decipher = createDecipheriv("aes-256-gcm", key, iv);
  decipher.setAAD(aad);
  decipher.setAuthTag(tag);
  const plain = Buffer.concat([decipher.update(ct), decipher.final()]);
  return JSON.parse(plain.toString("utf8")) as {
    readonly answers: readonly { readonly name: string; readonly value: string }[];
  };
}
