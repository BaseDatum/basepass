// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

/**
 * Wave 5 Web E2E — Loopback HTTP Send/Request Portals, Branded Link Viewer Theme,
 * Private Base Security Headers, SRI Verification, and Zero-Plaintext Wire Flows.
 *
 * Mandatory local gate runnable on Machine 333 with zero `npm install`:
 *   - `node --experimental-strip-types --test e2e/web/tests/web_portals_e2e.test.ts`
 *   - `bun test e2e/web/tests/web_portals_e2e.test.ts`
 */

import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { describe, it } from "node:test";

import {
  DEFAULT_APP_ID_HEX,
  MAX_REQUEST_SUBMISSION_BYTES,
  WEB_ROOT,
  createSealedRequestFixture,
  createSealedSendFixture,
  decryptSealedSendFixture,
  openRequestSubmissionFixture,
  sealRequestSubmissionFixture,
  startPortalFixtureServer,
} from "../fixtures/portal_server.ts";

const PNG_MAGIC = [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a] as const;
const FORBIDDEN_LEGACY_BRAND_RE = new RegExp(["orchi", "db"].join(""), "i");

/** Exact 19 allowed CSS custom properties from `link_core::VIEWER_ALL_TOKENS`. */
const VIEWER_COLOR_TOKENS = [
  "--bg",
  "--surface",
  "--surface-alt",
  "--border",
  "--text",
  "--muted",
  "--accent",
  "--accent-hover",
  "--accent-active",
  "--accent-fg",
  "--ok-fg",
  "--ok-bg",
  "--info-fg",
  "--info-bg",
  "--err-fg",
  "--err-bg",
] as const;

const VIEWER_RADIUS_TOKENS = ["--radius-lg", "--radius-md", "--radius-sm"] as const;
const VIEWER_ALL_TOKENS = [...VIEWER_COLOR_TOKENS, ...VIEWER_RADIUS_TOKENS] as const;

/** Exact 10 allowed copy keys from `link_core::VIEWER_COPY_KEYS`. */
const VIEWER_TITLE_COPY_KEYS = [
  "send.title",
  "send.open_button",
  "send.gone_title",
  "request.title",
  "request.submit_button",
  "request.success_title",
] as const;

const VIEWER_BODY_COPY_KEYS = [
  "send.subtitle",
  "request.subtitle",
  "request.success_message",
  "footer.text",
] as const;

const VIEWER_ALL_COPY_KEYS = [...VIEWER_TITLE_COPY_KEYS, ...VIEWER_BODY_COPY_KEYS] as const;

const VIEWER_MAX_THEME_JSON_BYTES = 32_768;
const VIEWER_MAX_LOGO_BYTES = 131_072;
const VIEWER_MAX_FAVICON_BYTES = 16_384;
const VIEWER_MIN_CONTRAST_RATIO = 4.5;
const VALID_FONTS = new Set<string>(["system", "serif", "mono", "rounded"]);

interface ViewerThemeShape {
  readonly schema: number;
  readonly app_name: string;
  readonly font?: string;
  readonly tokens?: {
    readonly light?: Readonly<Record<string, string>>;
    readonly dark?: Readonly<Record<string, string>>;
  };
  readonly logo?: {
    readonly alt?: string;
  };
  readonly links?: {
    readonly home?: string;
    readonly help?: string;
  };
  readonly copy?: Readonly<Record<string, Readonly<Record<string, string>>>>;
}

interface RgbaColor {
  readonly r: number;
  readonly g: number;
  readonly b: number;
  readonly a: number;
}

function hasPngMagic(bytes: Uint8Array): boolean {
  if (bytes.byteLength < PNG_MAGIC.length) {
    return false;
  }
  for (let i = 0; i < PNG_MAGIC.length; i += 1) {
    if (bytes[i] !== PNG_MAGIC[i]) {
      return false;
    }
  }
  return true;
}

function parseHexRgba(value: string, label: string): RgbaColor {
  assert.match(value, /^#(?:[0-9a-fA-F]{6}|[0-9a-fA-F]{8})$/, `${label} must be #rrggbb or #rrggbbaa`);
  const hex = value.slice(1);
  const r = Number.parseInt(hex.slice(0, 2), 16);
  const g = Number.parseInt(hex.slice(2, 4), 16);
  const b = Number.parseInt(hex.slice(4, 6), 16);
  const a = hex.length === 8 ? Number.parseInt(hex.slice(6, 8), 16) : 255;
  return { r, g, b, a };
}

function compositeOver(fg: RgbaColor, backdrop: readonly [number, number, number]): [number, number, number] {
  const alpha = fg.a / 255;
  const inv = 1 - alpha;
  return [
    (fg.r / 255) * alpha + backdrop[0] * inv,
    (fg.g / 255) * alpha + backdrop[1] * inv,
    (fg.b / 255) * alpha + backdrop[2] * inv,
  ];
}

function relativeLuminance(rgb: readonly [number, number, number]): number {
  const channel = (c: number): number =>
    c <= 0.04045 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4;
  return 0.2126 * channel(rgb[0]) + 0.7152 * channel(rgb[1]) + 0.0722 * channel(rgb[2]);
}

function wcagContrast(
  c1: readonly [number, number, number],
  c2: readonly [number, number, number],
): number {
  const l1 = relativeLuminance(c1);
  const l2 = relativeLuminance(c2);
  return (Math.max(l1, l2) + 0.05) / (Math.min(l1, l2) + 0.05);
}

function assertViewerSecurityHeaders(headers: Headers, label: string): void {
  const csp = headers.get("content-security-policy") ?? "";
  assert.match(csp, /default-src 'none'/, `${label} missing default-src 'none'`);
  assert.match(csp, /script-src 'self' 'wasm-unsafe-eval'/, `${label} missing script-src`);
  assert.match(csp, /style-src 'self'/, `${label} missing style-src 'self'`);
  assert.match(csp, /font-src 'none'/, `${label} missing font-src 'none'`);
  assert.match(csp, /form-action 'none'/, `${label} missing form-action 'none'`);
  assert.match(csp, /base-uri 'none'/, `${label} missing base-uri 'none'`);
  assert.match(csp, /frame-ancestors 'none'/, `${label} missing frame-ancestors 'none'`);
  assert.doesNotMatch(csp, /'unsafe-inline'|'unsafe-eval'/, `${label} CSP must not allow unsafe inline/eval`);
  assert.equal(headers.get("referrer-policy"), "no-referrer", `${label} Referrer-Policy`);
  assert.equal(headers.get("cache-control"), "no-store", `${label} Cache-Control`);
  assert.equal(headers.get("x-content-type-options"), "nosniff", `${label} X-Content-Type-Options`);
  assert.equal(headers.get("x-robots-tag"), "noindex, nofollow", `${label} X-Robots-Tag`);
}

function assertRawObjectSecurityHeaders(headers: Headers, label: string): void {
  assert.equal(headers.get("cache-control"), "no-store", `${label} Cache-Control`);
  assert.equal(
    headers.get("content-security-policy"),
    "default-src 'none'; sandbox",
    `${label} raw object CSP`,
  );
  assert.equal(headers.get("x-content-type-options"), "nosniff", `${label} X-Content-Type-Options`);
  assert.equal(
    headers.get("cross-origin-resource-policy"),
    "same-origin",
    `${label} Cross-Origin-Resource-Policy`,
  );
  assert.equal(headers.get("referrer-policy"), "no-referrer", `${label} Referrer-Policy`);
  assert.equal(headers.get("content-disposition"), "attachment", `${label} Content-Disposition`);
}

function extractMetaCsp(html: string): string | null {
  const metaTagRe = /<meta\b[^>]*>/gi;
  for (const match of html.matchAll(metaTagRe)) {
    const tag = match[0];
    if (/http-equiv\s*=\s*["']Content-Security-Policy["']/i.test(tag)) {
      const contentMatch = /\bcontent\s*=\s*(?:"([^"]*)"|'([^']*)')/i.exec(tag);
      if (contentMatch !== null) {
        return contentMatch[1] ?? contentMatch[2] ?? null;
      }
    }
  }
  return null;
}

interface HtmlAssetRef {
  readonly kind: "script" | "stylesheet";
  readonly url: string;
  readonly integrity: string | null;
}

function extractHtmlAssetRefs(html: string): HtmlAssetRef[] {
  const refs: HtmlAssetRef[] = [];

  for (const match of html.matchAll(/<script\b[^>]*>/gi)) {
    const tag = match[0];
    const srcMatch = /\bsrc\s*=\s*(?:"([^"]+)"|'([^']+)')/i.exec(tag);
    if (srcMatch === null) continue;
    const url = srcMatch[1] ?? srcMatch[2];
    if (url === undefined) continue;
    const sriMatch = /\bintegrity\s*=\s*(?:"([^"]+)"|'([^']+)')/i.exec(tag);
    refs.push({
      kind: "script",
      url,
      integrity: sriMatch ? (sriMatch[1] ?? sriMatch[2] ?? null) : null,
    });
  }

  for (const match of html.matchAll(/<link\b[^>]*>/gi)) {
    const tag = match[0];
    if (!/\brel\s*=\s*["']stylesheet["']/i.test(tag)) continue;
    const hrefMatch = /\bhref\s*=\s*(?:"([^"]+)"|'([^']+)')/i.exec(tag);
    if (hrefMatch === null) continue;
    const url = hrefMatch[1] ?? hrefMatch[2];
    if (url === undefined) continue;
    const sriMatch = /\bintegrity\s*=\s*(?:"([^"]+)"|'([^']+)')/i.exec(tag);
    refs.push({
      kind: "stylesheet",
      url,
      integrity: sriMatch ? (sriMatch[1] ?? sriMatch[2] ?? null) : null,
    });
  }

  return refs;
}

function computeSriSha384(bytes: Uint8Array): string {
  return `sha384-${createHash("sha384").update(bytes).digest("base64")}`;
}

function hasControlChars(text: string): boolean {
  for (let i = 0; i < text.length; i += 1) {
    const code = text.charCodeAt(i);
    if (code < 0x20 || code === 0x7f) {
      return true;
    }
  }
  return false;
}

// ---------------------------------------------------------------------------
// Suite 1: Private Base Branded Link Viewer Theme (`web/branded-viewer/`)
// ---------------------------------------------------------------------------

describe("W5-E2E-WEB Branded Link Viewer Theme Release Compliance", () => {
  it("validates theme.json schema, all 19 Faience tokens, WCAG AA >= 4.5:1 contrast, all 10 copy keys, and PNG-only assets over loopback HTTP", async () => {
    const server = await startPortalFixtureServer();
    try {
      const dummyKeyId = "a".repeat(64);
      const brandedBase = `${server.baseUrl}/s/b/${DEFAULT_APP_ID_HEX}/${dummyKeyId}`;

      const themeResp = await fetch(`${brandedBase}/theme.json`);
      assert.equal(themeResp.status, 200, "web/branded-viewer/theme.json must be served with 200");
      assertViewerSecurityHeaders(themeResp.headers, "branded-viewer theme.json");

      const themeBytes = new Uint8Array(await themeResp.arrayBuffer());
      assert.ok(
        themeBytes.byteLength > 0 && themeBytes.byteLength <= VIEWER_MAX_THEME_JSON_BYTES,
        `theme.json size (${themeBytes.byteLength}) must fit within ${VIEWER_MAX_THEME_JSON_BYTES} bytes`,
      );

      const themeText = new TextDecoder("utf-8", { fatal: true }).decode(themeBytes);
      assert.equal(themeText, themeText.normalize("NFC"), "theme.json must be UTF-8 NFC normalized");
      assert.doesNotMatch(themeText, FORBIDDEN_LEGACY_BRAND_RE);

      const theme = JSON.parse(themeText) as ViewerThemeShape;
      assert.equal(theme.schema, 1, "theme.json schema must be 1");
      assert.equal(theme.app_name, "BasePass");
      assert.ok(theme.font !== undefined && VALID_FONTS.has(theme.font), `Invalid viewer font "${theme.font}"`);
      assert.ok(
        typeof theme.logo?.alt === "string" && theme.logo.alt.length > 0 && theme.logo.alt.length <= 80,
        "theme.json logo.alt must be 1..=80 chars",
      );

      if (theme.links?.home !== undefined) {
        assert.ok(theme.links.home.startsWith("https://"), "links.home must use https://");
        assert.ok(theme.links.home.length <= 200);
      }
      if (theme.links?.help !== undefined) {
        assert.ok(theme.links.help.startsWith("https://"), "links.help must use https://");
        assert.ok(theme.links.help.length <= 200);
      }

      const allowedTokenSet = new Set<string>(VIEWER_ALL_TOKENS);
      for (const schemeName of ["light", "dark"] as const) {
        const schemeTokens = theme.tokens?.[schemeName];
        assert.ok(schemeTokens !== undefined, `theme.json missing tokens.${schemeName}`);

        for (const key of Object.keys(schemeTokens)) {
          assert.ok(allowedTokenSet.has(key), `Unknown token "${key}" in tokens.${schemeName}`);
        }
        for (const token of VIEWER_ALL_TOKENS) {
          assert.ok(
            typeof schemeTokens[token] === "string",
            `Missing required token "${token}" in tokens.${schemeName}`,
          );
        }

        // Validate color formats and radius bounds (`0px..=32px`).
        for (const colorTok of VIEWER_COLOR_TOKENS) {
          parseHexRgba(schemeTokens[colorTok] ?? "", `${schemeName}.${colorTok}`);
        }
        for (const radTok of VIEWER_RADIUS_TOKENS) {
          const val = schemeTokens[radTok] ?? "";
          assert.match(val, /^(?:0|[1-9][0-9]*)px$/, `${schemeName}.${radTok} must be integer px`);
          const px = Number.parseInt(val.slice(0, -2), 10);
          assert.ok(px >= 0 && px <= 32, `${schemeName}.${radTok} exceeds 32px`);
        }

        // Compute WCAG 2.1 AA contrast (>= 4.5:1) matching `link-core/src/viewer_theme/tokens.rs`.
        const bgRgba = parseHexRgba(schemeTokens["--bg"] ?? "", `${schemeName}.--bg`);
        const bgRgb: [number, number, number] = [bgRgba.r / 255, bgRgba.g / 255, bgRgba.b / 255];
        const surfaceRgb = compositeOver(
          parseHexRgba(schemeTokens["--surface"] ?? "", `${schemeName}.--surface`),
          bgRgb,
        );
        const accentRgb = compositeOver(
          parseHexRgba(schemeTokens["--accent"] ?? "", `${schemeName}.--accent`),
          bgRgb,
        );
        const textOverBg = compositeOver(
          parseHexRgba(schemeTokens["--text"] ?? "", `${schemeName}.--text`),
          bgRgb,
        );
        const textOverSurface = compositeOver(
          parseHexRgba(schemeTokens["--text"] ?? "", `${schemeName}.--text`),
          surfaceRgb,
        );
        const accentFgOverAccent = compositeOver(
          parseHexRgba(schemeTokens["--accent-fg"] ?? "", `${schemeName}.--accent-fg`),
          accentRgb,
        );

        assert.ok(
          wcagContrast(textOverBg, bgRgb) >= VIEWER_MIN_CONTRAST_RATIO,
          `${schemeName} --text/--bg contrast must be >= 4.5:1`,
        );
        assert.ok(
          wcagContrast(textOverSurface, surfaceRgb) >= VIEWER_MIN_CONTRAST_RATIO,
          `${schemeName} --text/--surface contrast must be >= 4.5:1`,
        );
        assert.ok(
          wcagContrast(accentFgOverAccent, accentRgb) >= VIEWER_MIN_CONTRAST_RATIO,
          `${schemeName} --accent-fg/--accent contrast must be >= 4.5:1`,
        );
      }

      // Canonical Faience brand palette anchors
      assert.equal(theme.tokens?.light?.["--bg"]?.toLowerCase(), "#e8dcc8");
      assert.equal(theme.tokens?.light?.["--text"]?.toLowerCase(), "#1a1612");
      assert.equal(theme.tokens?.light?.["--accent"]?.toLowerCase(), "#0b5d63");
      assert.equal(theme.tokens?.dark?.["--bg"]?.toLowerCase(), "#12100e");
      assert.equal(theme.tokens?.dark?.["--surface"]?.toLowerCase(), "#1a1612");
      assert.equal(theme.tokens?.dark?.["--text"]?.toLowerCase(), "#e8dcc8");
      assert.equal(theme.tokens?.dark?.["--accent"]?.toLowerCase(), "#44c4c0");

      // Validate all 10 copy keys & char bounds
      const enCopy = theme.copy?.["en"];
      assert.ok(enCopy !== undefined, "theme.json must provide copy.en table");
      const allowedCopySet = new Set<string>(VIEWER_ALL_COPY_KEYS);
      for (const k of Object.keys(enCopy)) {
        assert.ok(allowedCopySet.has(k), `Unknown copy key "${k}" in copy.en`);
      }
      for (const titleKey of VIEWER_TITLE_COPY_KEYS) {
        const val = enCopy[titleKey];
        assert.ok(typeof val === "string" && val.length > 0 && val.length <= 80, `copy.en.${titleKey} must be 1..=80 chars`);
        assert.equal(hasControlChars(val), false, `copy.en.${titleKey} must not contain control chars`);
      }
      for (const bodyKey of VIEWER_BODY_COPY_KEYS) {
        const val = enCopy[bodyKey];
        assert.ok(typeof val === "string" && val.length > 0 && val.length <= 240, `copy.en.${bodyKey} must be 1..=240 chars`);
        assert.equal(hasControlChars(val), false, `copy.en.${bodyKey} must not contain control chars`);
      }

      // Verify PNG-only branded assets (zero SVG, Private Base Invariant I1)
      const assetsDir = path.join(server.brandedViewerDir, "assets");
      assert.ok(fs.existsSync(assetsDir), "web/branded-viewer/assets/ must exist");
      for (const entry of fs.readdirSync(assetsDir, { withFileTypes: true })) {
        assert.doesNotMatch(
          entry.name,
          /\.svg$/i,
          `SVG asset "${entry.name}" is forbidden in web/branded-viewer/assets/ (Invariant I1)`,
        );
      }

      for (const [assetPath, maxBytes] of [
        ["assets/logo.png", VIEWER_MAX_LOGO_BYTES],
        ["assets/logo-dark.png", VIEWER_MAX_LOGO_BYTES],
        ["assets/favicon.png", VIEWER_MAX_FAVICON_BYTES],
      ] as const) {
        const resp = await fetch(`${brandedBase}/${assetPath}`);
        assert.equal(resp.status, 200, `${assetPath} must be served with 200`);
        assertViewerSecurityHeaders(resp.headers, assetPath);
        const bytes = new Uint8Array(await resp.arrayBuffer());
        assert.ok(
          bytes.byteLength > 0 && bytes.byteLength <= maxBytes,
          `${assetPath} (${bytes.byteLength} bytes) exceeds cap ${maxBytes}`,
        );
        assert.equal(hasPngMagic(bytes), true, `${assetPath} must have valid PNG magic bytes`);
      }
    } finally {
      await server.close();
    }
  });
});

// ---------------------------------------------------------------------------
// Suite 2: Send & Request Static Portals — Headers, CSP, SRI & Faience Tokens
// ---------------------------------------------------------------------------

describe("W5-E2E-WEB Send & Request Portal HTTP Serving, Headers, SRI & Hygiene", () => {
  it("serves Send and Request portals with strict headers, valid SRI hashes, Faience CSS, and fragment-scrubbing JS", async () => {
    const server = await startPortalFixtureServer();
    try {
      for (const portal of [
        { name: "send", mount: "/s/send/", kind: server.sendSourceKind },
        { name: "request", mount: "/s/request/", kind: server.requestSourceKind },
      ] as const) {
        const pageUrl = `${server.baseUrl}${portal.mount}`;
        const resp = await fetch(pageUrl);
        assert.equal(resp.status, 200, `${portal.name} portal index.html must return 200`);
        assertViewerSecurityHeaders(resp.headers, `${portal.name} index.html`);

        const html = await resp.text();
        assert.doesNotMatch(html, FORBIDDEN_LEGACY_BRAND_RE);
        assert.doesNotMatch(html, /pb_sec_|sk_live_/);

        // Verify strict <meta http-equiv="Content-Security-Policy">
        const metaCsp = extractMetaCsp(html);
        assert.ok(metaCsp !== null, `${portal.name} index.html must declare <meta http-equiv="Content-Security-Policy">`);
        assert.match(metaCsp, /default-src 'none'/);
        assert.match(metaCsp, /script-src 'self' 'wasm-unsafe-eval'/);
        assert.match(metaCsp, /style-src 'self'/);
        assert.match(metaCsp, /font-src 'none'/);
        assert.match(metaCsp, /form-action 'none'/);
        assert.match(metaCsp, /base-uri 'none'/);
        assert.doesNotMatch(metaCsp, /'unsafe-inline'|'unsafe-eval'/);

        // Fetch every referenced stylesheet & script, verify HTTP 200, headers, and SHA-384 SRI
        const refs = extractHtmlAssetRefs(html);
        assert.ok(refs.length >= 2, `${portal.name} index.html must link CSS tokens and portal script`);

        let verifiedSriCount = 0;
        let sawFaienceCss = false;
        let sawFragmentScrub = false;

        for (const ref of refs) {
          const resolvedUrl = new URL(ref.url, pageUrl).toString();
          const assetResp = await fetch(resolvedUrl);
          assert.equal(
            assetResp.status,
            200,
            `${portal.name} referenced asset "${ref.url}" (${resolvedUrl}) returned ${assetResp.status}`,
          );
          assertViewerSecurityHeaders(assetResp.headers, `${portal.name} ${ref.url}`);

          const assetBytes = new Uint8Array(await assetResp.arrayBuffer());
          assert.ok(assetBytes.byteLength > 0, `${portal.name} ${ref.url} must not be empty`);

          if (ref.integrity !== null) {
            assert.match(
              ref.integrity,
              /^sha384-[A-Za-z0-9+/=]+$/,
              `${portal.name} ${ref.url} SRI must use sha384`,
            );
            const expectedSri = computeSriSha384(assetBytes);
            assert.equal(
              ref.integrity,
              expectedSri,
              `${portal.name} ${ref.url} SRI mismatch (integrity attribute vs served bytes)`,
            );
            verifiedSriCount += 1;
          }

          const assetText = new TextDecoder("utf-8").decode(assetBytes);
          assert.doesNotMatch(assetText, FORBIDDEN_LEGACY_BRAND_RE);
          assert.doesNotMatch(assetText, /pb_sec_|sk_live_/);

          if (ref.kind === "stylesheet") {
            if (
              /#0b5d63/i.test(assetText) &&
              /#44c4c0/i.test(assetText) &&
              /#12100e/i.test(assetText) &&
              /#e8dcc8/i.test(assetText)
            ) {
              sawFaienceCss = true;
            }
          } else if (ref.kind === "script") {
            assert.doesNotMatch(
              assetText,
              /\.innerHTML\s*=/,
              `${portal.name} ${ref.url} must never assign innerHTML`,
            );
            assert.doesNotMatch(
              assetText,
              /\b(?:localStorage|sessionStorage)\b/,
              `${portal.name} ${ref.url} must never touch localStorage/sessionStorage`,
            );
            if (/replaceState/.test(assetText)) {
              sawFragmentScrub = true;
            }
          }
        }

        if (portal.kind === "dist") {
          assert.ok(
            verifiedSriCount >= 1,
            `Built web/dist/${portal.name}/index.html must stamp SHA-384 SRI attributes`,
          );
        }
        assert.equal(
          sawFaienceCss,
          true,
          `${portal.name} portal must load canonical Faience CSS tokens`,
        );
        assert.equal(
          sawFragmentScrub,
          true,
          `${portal.name} portal script must scrub #1 fragment via history.replaceState`,
        );
      }

      // Verify BUILD-MANIFEST.json when web/dist/ is present
      const manifestCandidates = [
        path.join(WEB_ROOT, "dist", "BUILD-MANIFEST.json"),
        path.join(WEB_ROOT, "dist", "send", "BUILD-MANIFEST.json"),
        path.join(WEB_ROOT, "dist", "request", "BUILD-MANIFEST.json"),
      ].filter((p) => fs.existsSync(p));
      if (server.sendSourceKind === "dist" && server.requestSourceKind === "dist") {
        assert.ok(
          manifestCandidates.length >= 1,
          "Built web/dist/ must emit BUILD-MANIFEST.json with SRI metadata",
        );
        for (const manifestPath of manifestCandidates) {
          const parsed = JSON.parse(fs.readFileSync(manifestPath, "utf8")) as unknown;
          assert.ok(typeof parsed === "object" && parsed !== null);
        }
      }

      // Verify `.well-known` association templates
      const aasaResp = await fetch(`${server.baseUrl}/well-known/apple-app-site-association.template.json`);
      assert.equal(aasaResp.status, 200);
      const aasa = (await aasaResp.json()) as Record<string, unknown>;
      assert.ok("webcredentials" in aasa, "AASA template must include webcredentials");
      assert.ok("applinks" in aasa, "AASA template must include applinks");

      const assetLinksResp = await fetch(`${server.baseUrl}/well-known/assetlinks.json.template`);
      assert.equal(assetLinksResp.status, 200);
      const assetLinks = (await assetLinksResp.json()) as unknown[];
      assert.ok(Array.isArray(assetLinks) && assetLinks.length >= 1);
      const assetLinksRaw = JSON.stringify(assetLinks);
      assert.match(assetLinksRaw, /app\.basepass\.android/);
      assert.match(assetLinksRaw, /delegate_permission\/common\.get_login_creds/);
    } finally {
      await server.close();
    }
  });
});

// ---------------------------------------------------------------------------
// Suite 3: Send Decrypt / Password Gating / Burn-After-Read & Request Wire Privacy
// ---------------------------------------------------------------------------

describe("W5-E2E-WEB Send & Request Loopback Wire Privacy, Password Gating & Burn-After-Read", () => {
  it("verifies Send password gating, tamper rejection, burn-after-read (410 Gone), and zero plaintext/fragment in HTTP logs", async () => {
    let clockMs = 1_798_588_800_000;
    const server = await startPortalFixtureServer({ nowMs: () => clockMs });
    try {
      const secretPasswordText = "Staging-Deploy-Token-991827!";
      const linkPassword = "correct horse battery staple";
      const fixture = createSealedSendFixture({
        password: linkPassword,
        payload: {
          schema_version: 1,
          kind: "credential",
          hide_sender: true,
          username: "deploy@acme.example",
          password: secretPasswordText,
          notes: "Rotate after Wave 5 onboarding",
        },
      });

      server.registerSend({
        locator: fixture.locator,
        manifestBytes: fixture.manifestBytes,
        rowsBytes: fixture.rowsBytes,
        maxViews: 1,
        expiresAtMs: clockMs + 60_000,
      });

      // Browser fetches `/s/send/` (URL `#1...` fragment never leaves the browser over HTTP).
      const viewerUrl = new URL(`${server.baseUrl}/s/send/${fixture.fragment}`);
      assert.equal(viewerUrl.hash, fixture.fragment);
      const pageResp = await fetch(viewerUrl.toString());
      assert.equal(pageResp.status, 200);
      assertViewerSecurityHeaders(pageResp.headers, "send viewer page");

      // Fetch raw manifest & sealed rows chunk over `/s/r/send/<locator>/*`
      const manifestResp = await fetch(`${server.baseUrl}/s/r/send/${fixture.locator}/manifest`);
      assert.equal(manifestResp.status, 200);
      assertRawObjectSecurityHeaders(manifestResp.headers, "send raw manifest");

      const rowsResp = await fetch(`${server.baseUrl}/s/r/send/${fixture.locator}/rows`);
      assert.equal(rowsResp.status, 200);
      assertRawObjectSecurityHeaders(rowsResp.headers, "send raw rows");
      const sealedRows = new Uint8Array(await rowsResp.arrayBuffer());

      // Wrong password & missing password fail closed
      assert.throws(
        () =>
          decryptSealedSendFixture({
            fragment: fixture.fragment,
            locator: fixture.locator,
            rowsBytes: sealedRows,
          }),
        /E7803/,
      );
      assert.throws(
        () =>
          decryptSealedSendFixture({
            fragment: fixture.fragment,
            locator: fixture.locator,
            rowsBytes: sealedRows,
            password: "wrong horse battery staple",
          }),
        /E7803/,
      );

      // Tampered ciphertext fails closed
      const tampered = new Uint8Array(sealedRows);
      const lastIndex = tampered.byteLength - 1;
      tampered[lastIndex] = (tampered[lastIndex] ?? 0) ^ 0xff;
      assert.throws(
        () =>
          decryptSealedSendFixture({
            fragment: fixture.fragment,
            locator: fixture.locator,
            rowsBytes: tampered,
            password: linkPassword,
          }),
        /E7803/,
      );

      // Correct password decrypts exact Send credential payload
      const opened = decryptSealedSendFixture({
        fragment: fixture.fragment,
        locator: fixture.locator,
        rowsBytes: sealedRows,
        password: linkPassword,
      });
      assert.equal(opened["username"], "deploy@acme.example");
      assert.equal(opened["password"], secretPasswordText);
      assert.equal(opened["hide_sender"], true);

      // Burn-after-read (`maxViews: 1`): second fetch MUST return 410 Gone
      const burnedResp = await fetch(`${server.baseUrl}/s/r/send/${fixture.locator}/rows`);
      assert.equal(burnedResp.status, 410);
      assertRawObjectSecurityHeaders(burnedResp.headers, "burned send 410");

      // Expired Send also returns 410 Gone
      const expiringFixture = createSealedSendFixture({
        payload: { schema_version: 1, kind: "text", text: "short-lived" },
      });
      server.registerSend({
        locator: expiringFixture.locator,
        manifestBytes: expiringFixture.manifestBytes,
        rowsBytes: expiringFixture.rowsBytes,
        maxViews: 5,
        expiresAtMs: clockMs + 5_000,
      });
      clockMs += 10_000;
      const expiredResp = await fetch(`${server.baseUrl}/s/r/send/${expiringFixture.locator}/rows`);
      assert.equal(expiredResp.status, 410);

      // Audit complete HTTP request log + sealed server bytes: ZERO secret leakage on the wire
      const fullLogDump = JSON.stringify(
        server.requestLog.map((r) => ({
          method: r.method,
          url: r.url,
          headers: r.headers,
          bodyUtf8: new TextDecoder().decode(r.bodyBytes),
        })),
      );
      assert.doesNotMatch(fullLogDump, new RegExp(fixture.fragment.slice(1)));
      assert.doesNotMatch(fullLogDump, new RegExp(fixture.bearerSecretHex));
      assert.doesNotMatch(fullLogDump, /correct horse battery staple/);
      assert.doesNotMatch(fullLogDump, /Staging-Deploy-Token-991827!/);
      assert.doesNotMatch(
        new TextDecoder().decode(sealedRows),
        /Staging-Deploy-Token-991827!/,
      );
    } finally {
      await server.close();
    }
  });

  it("verifies Request X-Wing submission framing, 32_764-byte cap (413), submission exhaustion (410), and zero wire plaintext", async () => {
    const server = await startPortalFixtureServer();
    try {
      const reqFixture = createSealedRequestFixture({
        title: "Contractor SSH & API Onboarding",
        fields: [
          { name: "api_token", label: "Staging API Token", kind: "secret", required: true },
          { name: "notes", label: "Notes", kind: "multiline", required: false },
        ],
      });

      server.registerRequest({
        locator: reqFixture.locator,
        manifestBytes: reqFixture.manifestBytes,
        maxSubmissions: 1,
      });

      // Fetch Request manifest over `/s/r/request/<locator>/manifest`
      const manifestResp = await fetch(`${server.baseUrl}/s/r/request/${reqFixture.locator}/manifest`);
      assert.equal(manifestResp.status, 200);
      assertRawObjectSecurityHeaders(manifestResp.headers, "request raw manifest");
      const manifestJson = (await manifestResp.json()) as {
        readonly request_key_alg: string;
        readonly signature_alg: string;
        readonly max_submission_bytes: number;
      };
      assert.equal(manifestJson.request_key_alg, "x-wing-x25519-ml-kem-768");
      assert.equal(manifestJson.signature_alg, "ml-dsa-65+ed25519");
      assert.equal(manifestJson.max_submission_bytes, MAX_REQUEST_SUBMISSION_BYTES);

      // Oversized payload (`32_765` bytes > `32_764` cap) MUST be rejected with 413 Payload Too Large
      const oversizedResp = await fetch(`${server.baseUrl}/s/r/request/${reqFixture.locator}/submit`, {
        method: "POST",
        headers: { "Content-Type": "application/octet-stream" },
        body: new Uint8Array(MAX_REQUEST_SUBMISSION_BYTES + 1).fill(0x5a),
      });
      assert.equal(oversizedResp.status, 413);
      assertRawObjectSecurityHeaders(oversizedResp.headers, "oversized request 413");

      // Seal responder answers into opaque binary submission and POST
      const sensitiveAnswer = "bp_responder_secret_token_X91#zQ";
      const sealedBody = sealRequestSubmissionFixture({
        locator: reqFixture.locator,
        requestKeySecret: reqFixture.requestKeySecret,
        answers: [
          { name: "api_token", value: sensitiveAnswer },
          { name: "notes", value: "Expires at end of sprint" },
        ],
      });
      assert.ok(sealedBody.byteLength <= MAX_REQUEST_SUBMISSION_BYTES);

      const submitResp = await fetch(`${server.baseUrl}/s/r/request/${reqFixture.locator}/submit`, {
        method: "POST",
        headers: { "Content-Type": "application/octet-stream" },
        body: new Uint8Array(sealedBody),
      });
      assert.equal(submitResp.status, 201);
      assertRawObjectSecurityHeaders(submitResp.headers, "request submit 201");
      const receipt = (await submitResp.json()) as {
        readonly ok: boolean;
        readonly submission_id: string;
        readonly received_bytes: number;
      };
      assert.equal(receipt.ok, true);
      assert.equal(receipt.received_bytes, sealedBody.byteLength);

      // Verify ZERO plaintext appears in stored submission bytes or server HTTP audit log
      const stored = server.getSubmissions(reqFixture.locator);
      assert.equal(stored.length, 1);
      const firstSubmission = stored[0];
      assert.ok(firstSubmission !== undefined);
      assert.doesNotMatch(new TextDecoder().decode(firstSubmission), /bp_responder_secret_token_X91#zQ/);
      assert.doesNotMatch(new TextDecoder().decode(firstSubmission), /Expires at end of sprint/);

      const logDump = JSON.stringify(
        server.requestLog.map((r) => ({
          url: r.url,
          headers: r.headers,
          bodyUtf8: new TextDecoder().decode(r.bodyBytes),
        })),
      );
      assert.doesNotMatch(logDump, /bp_responder_secret_token_X91#zQ/);
      assert.doesNotMatch(logDump, new RegExp(reqFixture.fragment.slice(1)));

      // Requester unwraps stored sealed submission cleanly
      const unwrapped = openRequestSubmissionFixture({
        locator: reqFixture.locator,
        requestKeySecret: reqFixture.requestKeySecret,
        sealedBytes: firstSubmission,
      });
      assert.deepEqual(unwrapped.answers, [
        { name: "api_token", value: sensitiveAnswer },
        { name: "notes", value: "Expires at end of sprint" },
      ]);

      // Second submission beyond `maxSubmissions: 1` MUST fail closed with 410 Gone
      const exhaustedResp = await fetch(`${server.baseUrl}/s/r/request/${reqFixture.locator}/submit`, {
        method: "POST",
        headers: { "Content-Type": "application/octet-stream" },
        body: new Uint8Array(sealedBody),
      });
      assert.equal(exhaustedResp.status, 410);
      assertRawObjectSecurityHeaders(exhaustedResp.headers, "exhausted request 410");
    } finally {
      await server.close();
    }
  });
});
