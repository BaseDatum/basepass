// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const WEB_ROOT = path.resolve(__dirname, "..");

const PNG_MAGIC = [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a];

const ALLOWED_COLOR_TOKENS = [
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

const ALLOWED_RADIUS_TOKENS = ["--radius-lg", "--radius-md", "--radius-sm"] as const;

const ALLOWED_ALL_TOKENS = [...ALLOWED_COLOR_TOKENS, ...ALLOWED_RADIUS_TOKENS] as const;

const ALLOWED_COPY_KEYS: Readonly<Record<string, number>> = {
  "send.title": 80,
  "send.subtitle": 240,
  "send.open_button": 80,
  "send.gone_title": 80,
  "request.title": 80,
  "request.subtitle": 240,
  "request.submit_button": 80,
  "request.success_title": 80,
  "request.success_message": 240,
  "footer.text": 240,
};

interface ThemeJson {
  schema: number;
  app_name: string;
  font: string;
  tokens: {
    light: Record<string, string>;
    dark: Record<string, string>;
  };
  logo?: {
    alt: string;
  };
  links?: {
    home?: string;
    help?: string;
  };
  copy: Record<string, Record<string, string>>;
}

function parseHexRgba(hex: string): [number, number, number, number] {
  assert.match(hex, /^#[0-9a-f]{6}([0-9a-f]{2})?$/i, `invalid hex color ${hex}`);
  const r = Number.parseInt(hex.slice(1, 3), 16) / 255;
  const g = Number.parseInt(hex.slice(3, 5), 16) / 255;
  const b = Number.parseInt(hex.slice(5, 7), 16) / 255;
  const a = hex.length === 9 ? Number.parseInt(hex.slice(7, 9), 16) / 255 : 1;
  return [r, g, b, a];
}

function relativeLuminance(rgb: [number, number, number]): number {
  const lin = (c: number): number => (c <= 0.04045 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4);
  return 0.2126 * lin(rgb[0]) + 0.7152 * lin(rgb[1]) + 0.0722 * lin(rgb[2]);
}

function contrastRatioHex(fgHex: string, bgHex: string): number {
  const [fr, fg, fb, fa] = parseHexRgba(fgHex);
  const [br, bg, bb] = parseHexRgba(bgHex);
  const bgRgb: [number, number, number] = [br, bg, bb];
  const fgRgb: [number, number, number] = [
    fr * fa + br * (1 - fa),
    fg * fa + bg * (1 - fa),
    fb * fa + bb * (1 - fa),
  ];
  const l1 = relativeLuminance(fgRgb);
  const l2 = relativeLuminance(bgRgb);
  return (Math.max(l1, l2) + 0.05) / (Math.min(l1, l2) + 0.05);
}

describe("Private Base Branded Link Viewer Theme Release & .well-known Templates", () => {
  it("validates web/branded-viewer/theme.json against Private Base v1 schema, 19 Faience tokens, WCAG AA contrast, and 10 copy keys", () => {
    const themePath = path.join(WEB_ROOT, "branded-viewer/theme.json");
    const raw = fs.readFileSync(themePath, "utf8");
    const rawBytes = new TextEncoder().encode(raw);

    assert.ok(rawBytes.byteLength > 0 && rawBytes.byteLength <= 32_768, "theme.json <= 32 KiB");
    assert.equal(raw, raw.normalize("NFC"), "theme.json must be Unicode NFC normalized");

    const theme = JSON.parse(raw) as ThemeJson;
    assert.equal(theme.schema, 1);
    assert.equal(theme.app_name, "CiphArx");
    assert.equal(theme.font, "system");
    assert.equal(theme.logo?.alt, "CiphArx");
    assert.equal(theme.links?.home, "https://cipharx.com");
    assert.equal(theme.links?.help, "https://cipharx.com/help");

    for (const schemeName of ["light", "dark"] as const) {
      const scheme = theme.tokens[schemeName];
      assert.equal(
        Object.keys(scheme).length,
        ALLOWED_ALL_TOKENS.length,
        `${schemeName} must define all 19 allowed tokens`,
      );
      for (const token of ALLOWED_COLOR_TOKENS) {
        const value = scheme[token];
        if (value === undefined) {
          assert.fail(`${schemeName} missing color token ${token}`);
        }
        parseHexRgba(value);
      }
      for (const radius of ALLOWED_RADIUS_TOKENS) {
        const value = scheme[radius];
        if (value === undefined) {
          assert.fail(`${schemeName} missing radius token ${radius}`);
        }
        assert.match(value, /^(0|[1-9][0-9]*)px$/, `${schemeName} invalid radius ${value}`);
        const px = Number.parseInt(value.slice(0, -2), 10);
        assert.ok(px >= 0 && px <= 32, `${schemeName} ${radius} exceeds 32px`);
      }

      for (const [fgKey, bgKey] of [
        ["--text", "--bg"],
        ["--text", "--surface"],
        ["--accent-fg", "--accent"],
      ] as const) {
        const ratio = contrastRatioHex(scheme[fgKey] ?? "", scheme[bgKey] ?? "");
        assert.ok(
          ratio >= 4.5,
          `${schemeName} ${fgKey}/${bgKey} contrast ${ratio.toFixed(2)}:1 < 4.5:1`,
        );
      }
    }

    assert.equal(theme.tokens.light["--accent"], "#0b5d63");
    assert.equal(theme.tokens.dark["--accent"], "#44c4c0");
    assert.equal(theme.tokens.dark["--bg"], "#12100e");
    assert.equal(theme.tokens.light["--bg"], "#e8dcc8");

    const en = theme.copy.en;
    if (en === undefined) {
      assert.fail("copy.en locale table must exist");
    }
    assert.equal(Object.keys(en).length, Object.keys(ALLOWED_COPY_KEYS).length);
    for (const [key, maxChars] of Object.entries(ALLOWED_COPY_KEYS)) {
      const text = en[key];
      if (typeof text !== "string" || text.trim().length === 0) {
        assert.fail(`copy.en.${key} must be a non-empty string`);
      }
      assert.ok([...text].length <= maxChars, `copy.en.${key} <= ${maxChars} chars`);
      assert.doesNotMatch(text, /[\u0000-\u001f\u007f]/, `copy.en.${key} has control chars`);
    }
  });

  it("verifies PNG-only brand assets (zero SVG) and publish helper script", () => {
    const assetsDir = path.join(WEB_ROOT, "branded-viewer/assets");
    const entries = fs.readdirSync(assetsDir, { withFileTypes: true });
    for (const entry of entries) {
      assert.doesNotMatch(
        entry.name,
        /\.svg$/i,
        `SVG asset forbidden in Private Base v1 Theme releases: ${entry.name}`,
      );
    }

    for (const [fileName, maxBytes] of [
      ["logo.png", 131_072],
      ["logo-dark.png", 131_072],
      ["favicon.png", 16_384],
    ] as const) {
      const bytes = fs.readFileSync(path.join(assetsDir, fileName));
      assert.ok(bytes.byteLength > 8 && bytes.byteLength <= maxBytes, `${fileName} within cap`);
      assert.deepEqual(Array.from(bytes.slice(0, 8)), PNG_MAGIC, `${fileName} PNG magic bytes`);
    }

    const scriptPath = path.join(WEB_ROOT, "branded-viewer/scripts/publish-viewer.sh");
    const script = fs.readFileSync(scriptPath, "utf8");
    assert.match(script, /viewer preview/);
    assert.match(script, /viewer publish/);
    assert.match(script, /viewer verify/);
    assert.match(script, /CIPHARX_PRIVATEBASE_VIEWER_KEY_ID/);
    assert.doesNotMatch(script, /pb_sec_|BEGIN PRIVATE KEY/i);
  });

  it("validates .well-known files and templates against canonical CiphArx identity", () => {
    for (const rel of [
      "well-known/apple-app-site-association",
      "well-known/apple-app-site-association.template.json",
    ]) {
      const aasaRaw = fs.readFileSync(path.join(WEB_ROOT, rel), "utf8");
      const aasa = JSON.parse(aasaRaw) as {
        webcredentials: { apps: string[] };
        applinks: { details: Array<{ appIDs: string[]; components: Array<{ "/": string }> }> };
      };
      assert.deepEqual(aasa.webcredentials.apps, [
        "8H548FVL95.com.cipharx.ios",
        "8H548FVL95.com.cipharx.macos",
      ]);
      assert.deepEqual(aasa.applinks.details[0]?.appIDs, [
        "8H548FVL95.com.cipharx.ios",
        "8H548FVL95.com.cipharx.macos",
      ]);
      assert.ok(
        aasa.applinks.details[0]?.components.some((c) => c["/"] === "/s/b/*"),
        "AASA must include /s/b/* branded viewer path",
      );
    }

    for (const rel of ["well-known/assetlinks.json", "well-known/assetlinks.json.template"]) {
      const assetLinksRaw = fs.readFileSync(path.join(WEB_ROOT, rel), "utf8");
      const assetLinks = JSON.parse(assetLinksRaw) as Array<{
        relation: string[];
        target: { namespace: string; package_name: string; sha256_cert_fingerprints: string[] };
      }>;
      assert.equal(assetLinks.length, 1);
      assert.deepEqual(assetLinks[0]?.relation, [
        "delegate_permission/common.handle_all_urls",
        "delegate_permission/common.get_login_creds",
      ]);
      assert.equal(assetLinks[0]?.target.namespace, "android_app");
      assert.equal(assetLinks[0]?.target.package_name, "com.cipharx.android");
      assert.deepEqual(assetLinks[0]?.target.sha256_cert_fingerprints, [
        "<SHA256_CERT_FINGERPRINT>",
      ]);
    }
  });
});
