// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

/**
 * Real-browser Firefox Playwright E2E spec verifying the built Firefox MV3 extension
 * (`extension/dist/firefox/`) and exercising its compiled `content.js` and `passkey_hook.js`
 * against ephemeral loopback login, passkey, and cross-origin iframe fixtures
 * (`e2e/web/fixtures/`).
 *
 * Harness note (Wave 6 Contract §6.1.2 & §12 #4):
 *   Unlike Chromium's `--load-extension`, Playwright's stock Firefox driver does not expose a
 *   stable unsigned temporary-addon CLI flag across releases. Therefore this spec:
 *     1. Validates the real built `extension/dist/firefox/` MV3 bundle (`manifest.json` Gecko ID
 *        `basepass@basepass.app`, `strict_min_version`, strict CSP, zero `<all_urls>`, gzipped
 *        size budget, and zero-secret `content.js`/`passkey_hook.js` isolation).
 *     2. Launches real Playwright Desktop Firefox against `e2e/web/fixtures/` and injects the
 *        compiled `extension/dist/firefox/content.js` and `extension/dist/firefox/passkey_hook.js`
 *        with a faithful `browser.runtime` bridge to exercise live Closed Shadow DOM autofill,
 *        honeypot rejection, PQ ML-DSA-65 (`-49`) / PRF passkey relay with live `userActivation`,
 *        and cross-origin iframe credential fill refusal.
 */

import fs from "node:fs";
import path from "node:path";
import { gzipSync } from "node:zlib";

import { expect, test } from "@playwright/test";

import {
  EXTENSION_ROOT,
  startPortalFixtureServer,
} from "../fixtures/portal_server.ts";
import type { PortalFixtureServerHandle } from "../fixtures/portal_server.ts";

const FIREFOX_EXTENSION_DIR = path.join(EXTENSION_ROOT, "dist", "firefox");
const PAIRED_MODE_GZIP_BUDGET_BYTES = 1_572_864; // 1.5 MiB
const FORBIDDEN_LEGACY_BRAND_RE = new RegExp(["orchi", "db"].join(""), "i");

interface FirefoxBuiltManifest {
  readonly manifest_version: number;
  readonly name: string;
  readonly version: string;
  readonly permissions?: readonly string[];
  readonly host_permissions?: readonly string[];
  readonly background?: {
    readonly scripts?: readonly string[];
    readonly type?: string;
  };
  readonly action?: {
    readonly default_popup?: string;
  };
  readonly content_scripts?: readonly {
    readonly matches?: readonly string[];
    readonly js?: readonly string[];
    readonly run_at?: string;
    readonly world?: string;
    readonly all_frames?: boolean;
  }[];
  readonly browser_specific_settings?: {
    readonly gecko?: {
      readonly id?: string;
      readonly strict_min_version?: string;
    };
  };
  readonly content_security_policy?: {
    readonly extension_pages?: string;
  };
}

function walkFiles(dir: string): string[] {
  const files: string[] = [];
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      files.push(...walkFiles(full));
    } else if (entry.isFile()) {
      files.push(full);
    }
  }
  return files;
}

function readBuiltFirefoxAsset(relPath: string): string {
  const fullPath = path.join(FIREFOX_EXTENSION_DIR, relPath);
  if (!fs.existsSync(fullPath)) {
    throw new Error(
      `Built Firefox extension asset missing at ${fullPath}. Run \`node extension/scripts/build.mjs\` first.`,
    );
  }
  return fs.readFileSync(fullPath, "utf8");
}

interface FirefoxBridgeCapture {
  readonly sentMessages: readonly Record<string, unknown>[];
  readonly dispatchPopupFill: (message: Record<string, unknown>) => Record<string, unknown>;
}

/**
 * Install a Firefox-style Promise-returning `globalThis.browser.runtime` bridge inside the
 * target window before injecting the real built `extension/dist/firefox/content.js`.
 */
function buildFirefoxRuntimeShimScript(tokensCssUrl: string): string {
  return `
    (() => {
      const sentMessages = [];
      const listeners = [];
      const bridgeState = {
        sentMessages,
        dispatchPopupFill(message) {
          let capturedResponse = { ok: false, error: "no_listener" };
          for (const listener of listeners) {
            listener(message, {}, (resp) => {
              capturedResponse = resp;
            });
          }
          return capturedResponse;
        },
      };
      globalThis.__basepassFirefoxBridge = bridgeState;
      globalThis.browser = {
        runtime: {
          getURL(resourcePath) {
            if (resourcePath === "tokens/basepass.css") {
              return ${JSON.stringify(tokensCssUrl)};
            }
            return resourcePath;
          },
          onMessage: {
            addListener(listener) {
              listeners.push(listener);
            },
          },
          sendMessage(message) {
            sentMessages.push(message);
            if (message && message.type === "QUERY_MATCHES") {
              const isCrossOrigin = message.isTopFrame === false;
              return Promise.resolve({
                ok: true,
                paired: true,
                locked: false,
                hostAvailable: true,
                security: {
                  eligible: true,
                  secure: !isCrossOrigin,
                  isLocalhost: true,
                  isInsecureHttp: false,
                  isCrossOriginFrame: isCrossOrigin,
                  origin: message.pageUrl,
                  frameOrigin: message.frameUrl,
                  warning: isCrossOrigin
                    ? "Embedded sign-in frame differs from page origin. Click explicitly to fill."
                    : null,
                },
                matches: isCrossOrigin
                  ? []
                  : [
                      {
                        vaultId: "11111111-1111-4111-8111-111111111111",
                        itemId: "22222222-2222-4222-8222-222222222222",
                        title: "Acme Sign-In",
                        subtitle: "alice@acme.example",
                        hasTotp: true,
                        hasPasskey: true,
                      },
                    ],
              });
            }
            if (message && message.type === "PASSKEY_CREATE_REQUEST") {
              const algs = Array.isArray(message.options && message.options.pubKeyCredParams)
                ? message.options.pubKeyCredParams
                : [];
              const selectedAlg = algs.includes(-49) ? -49 : algs.includes(-48) ? -48 : -7;
              return Promise.resolve({
                ok: true,
                credentialIdB64: "ZmlyZWZveF9wcV9jcmVkXzAx",
                attestationObjectB64: "o2NmbXRkbm9uZWdhdHRTdG10oGhhdXRoRGF0YVQAAAAAAAAAAAAAAAAAAAA",
                clientDataJsonB64: "eyJ0eXBlIjoid2ViYXV0aG4uY3JlYXRlIn0",
                publicKeyB64: "ZmlyZWZveF9tbF9kc2FfNjVfcGs",
                algorithm: selectedAlg,
                transports: ["internal", "hybrid"],
                prfEnabled: true,
                prfFirstB64: "ZmlyZWZveF9wcmZfb3V0cHV0X2ZpcnN0XzMyX2J5dGVz",
              });
            }
            if (message && message.type === "PASSKEY_GET_REQUEST") {
              return Promise.resolve({
                ok: true,
                credentialIdB64: "ZmlyZWZveF9wcV9jcmVkXzAx",
                authenticatorDataB64: "YXV0aF9kYXRhX2ZpcmVmb3hfc2lnbl9jb3VudF8x",
                clientDataJsonB64: "eyJ0eXBlIjoid2ViYXV0aG4uZ2V0In0",
                signatureB64: "bWxfZHNhXzY1X2ZpcmVmb3hfc2lnbmF0dXJl",
                userHandleB64: "YWxpY2VfdXNlcl9oYW5kbGU",
                prfFirstB64: "ZmlyZWZveF9wcmZfb3V0cHV0X2ZpcnN0XzMyX2J5dGVz",
                prfSecondB64: "ZmlyZWZveF9wcmZfb3V0cHV0X3NlY29uZF8zMl9ieXRlcw",
              });
            }
            return Promise.resolve({ ok: false, fallbackToBrowser: true, error: "Unhandled message" });
          },
        },
      };
    })();
  `;
}

test.describe("BasePass MV3 Extension — Firefox Bundle & Live Playwright Firefox E2E", () => {
  let server: PortalFixtureServerHandle;

  test.beforeAll(async () => {
    server = await startPortalFixtureServer({ withCrossOriginPeer: true });
  });

  test.afterAll(async () => {
    await server.close();
  });

  test("verifies built Firefox MV3 manifest, Gecko ID, strict CSP, size budget, and zero-secret content.js isolation", () => {
    const manifestRaw = readBuiltFirefoxAsset("manifest.json");
    expect(manifestRaw).not.toMatch(/<all_urls>/);
    expect(manifestRaw).not.toMatch(FORBIDDEN_LEGACY_BRAND_RE);

    const manifest = JSON.parse(manifestRaw) as FirefoxBuiltManifest;
    expect(manifest.manifest_version).toBe(3);
    expect(manifest.name).toBe("BasePass");
    expect(manifest.action?.default_popup).toBe("popup.html");
    expect(manifest.background?.scripts).toEqual(["background.js"]);
    expect(manifest.background?.type).toBe("module");
    expect(manifest.browser_specific_settings?.gecko?.id).toBe("basepass@basepass.app");
    expect(manifest.browser_specific_settings?.gecko?.strict_min_version).toBe("128.0");
    expect(manifest.host_permissions).toBeUndefined();

    for (const perm of ["nativeMessaging", "activeTab", "scripting", "storage", "alarms"]) {
      expect(manifest.permissions).toContain(perm);
    }

    const csp = manifest.content_security_policy?.extension_pages ?? "";
    expect(csp).toMatch(/script-src[^;]*'self'/);
    expect(csp).toContain("'wasm-unsafe-eval'");
    expect(csp).not.toContain("'unsafe-inline'");
    expect(csp).not.toContain("'unsafe-eval'");

    const contentScripts = manifest.content_scripts ?? [];
    const isolatedScript = contentScripts.find((s) => s.js?.includes("content.js"));
    const mainPasskeyScript = contentScripts.find((s) => s.js?.includes("passkey_hook.js"));
    expect(isolatedScript?.all_frames).toBe(true);
    expect(mainPasskeyScript?.world).toBe("MAIN");
    expect(mainPasskeyScript?.run_at).toBe("document_start");
    expect(mainPasskeyScript?.all_frames).toBe(false);

    const contentJs = readBuiltFirefoxAsset("content.js");
    const passkeyJs = readBuiltFirefoxAsset("passkey_hook.js");
    const forbiddenPatterns = [
      /WasmIpcClient/,
      /basepass-wasm/,
      /\blocalStorage\b/,
      /\bsessionStorage\b/,
      /\bchrome\.storage\b/,
      /\bbrowser\.storage\b/,
      /\bItemPayload\b/,
      /pb_sec_/,
      FORBIDDEN_LEGACY_BRAND_RE,
      /attachShadow\(\s*\{\s*mode:\s*["']open["']\s*\}\s*\)/,
    ];
    for (const pattern of forbiddenPatterns) {
      expect(contentJs).not.toMatch(pattern);
      expect(passkeyJs).not.toMatch(pattern);
    }
    expect(contentJs).toMatch(/attachShadow\(\s*\{\s*mode:\s*["']closed["']\s*\}\s*\)/);
    expect(passkeyJs).toContain("io.basepass.webauthn.bridge.v1");

    const bundleFiles = walkFiles(FIREFOX_EXTENSION_DIR);
    let totalGzipBytes = 0;
    for (const filePath of bundleFiles) {
      totalGzipBytes += gzipSync(fs.readFileSync(filePath), { level: 9 }).byteLength;
    }
    expect(totalGzipBytes).toBeGreaterThan(0);
    expect(totalGzipBytes).toBeLessThan(PAIRED_MODE_GZIP_BUDGET_BYTES);
  });

  test("executes Firefox content.js Closed Shadow DOM overlay, explicit login fill, and honeypot rejection in live Firefox", async ({
    browser,
  }) => {
    const contentJs = readBuiltFirefoxAsset("content.js");
    const context = await browser.newContext({ colorScheme: "dark" });
    try {
      const page = await context.newPage();
      const pageErrors: string[] = [];
      page.on("pageerror", (err) => pageErrors.push(err.message));

      await page.goto(`${server.baseUrl}/fixtures/login.html`, { waitUntil: "networkidle" });
      await page.addScriptTag({
        content: buildFirefoxRuntimeShimScript(`${server.baseUrl}/tokens/basepass.css`),
      });
      await page.addScriptTag({ content: contentJs });

      // Before focusing an input, no overlay host is mounted and all fields remain empty.
      await expect(page.locator("div[data-basepass-overlay='1']")).toHaveCount(0);

      // Focus the visible email input -> content.js queries background and mounts Closed Shadow DOM.
      await page.locator("#username").click();
      const overlayHost = page.locator("div[data-basepass-overlay='1']");
      await expect(overlayHost).toBeAttached({ timeout: 10_000 });

      const shadowState = await page.evaluate(() => {
        const host = document.querySelector("div[data-basepass-overlay='1']");
        return {
          exists: host !== null,
          shadowRootIsNull: host !== null && host.shadowRoot === null,
          hostInnerHtmlEmpty: host !== null && host.innerHTML === "",
        };
      });
      expect(shadowState).toEqual({
        exists: true,
        shadowRootIsNull: true,
        hostInnerHtmlEmpty: true,
      });

      // Dispatch explicit single-use fill via Firefox browser.runtime.onMessage and verify
      // visible fields fill while every hidden/disabled/readOnly/zero-size honeypot stays empty.
      const fillResult = await page.evaluate(() => {
        const bridge = (window as unknown as { __basepassFirefoxBridge?: FirefoxBridgeCapture })
          .__basepassFirefoxBridge;
        if (bridge === undefined) {
          return { ok: false, error: "missing_bridge" };
        }
        return bridge.dispatchPopupFill({
          type: "APPLY_FILL_FROM_POPUP",
          allowInsecureHttp: false,
          instruction: {
            username: "alice@acme.example",
            secret: "Firefox-Single-Use-Fill#2026!",
            totpCode: "839201",
          },
        });
      });
      expect(fillResult).toEqual({ ok: true });

      await expect(page.locator("#username")).toHaveValue("alice@acme.example");
      await expect(page.locator("#password")).toHaveValue("Firefox-Single-Use-Fill#2026!");
      await expect(page.locator("#totp")).toHaveValue("839201");

      const trapValues = await page.evaluate(() =>
        [
          "#honeypot-hidden",
          "#honeypot-display-none",
          "#honeypot-zero",
          "#honeypot-aria",
          "#honeypot-readonly",
          "#honeypot-disabled",
        ].map((sel) => (document.querySelector(sel) as HTMLInputElement | null)?.value ?? ""),
      );
      expect(trapValues).toEqual(["", "", "", "", "", ""]);

      // Verify Escape keeps the Closed Shadow DOM hidden and zero web storage is touched.
      await page.keyboard.press("Escape");
      const postState = await page.evaluate(() => {
        const host = document.querySelector("div[data-basepass-overlay='1']") as HTMLElement | null;
        return {
          display: host?.style.display ?? "",
          localLen: window.localStorage.length,
          sessionLen: window.sessionStorage.length,
        };
      });
      expect(postState).toEqual({
        display: "none",
        localLen: 0,
        sessionLen: 0,
      });
      expect(pageErrors).toEqual([]);
    } finally {
      await context.close();
    }
  });

  test("relays PQ ML-DSA-65 (-49) passkey registration, assertion, and PRF inputs through passkey_hook.js + content.js in live Firefox", async ({
    browser,
  }) => {
    const contentJs = readBuiltFirefoxAsset("content.js");
    const passkeyJs = readBuiltFirefoxAsset("passkey_hook.js");
    const context = await browser.newContext({ colorScheme: "dark" });
    try {
      const page = await context.newPage();
      const pageErrors: string[] = [];
      page.on("pageerror", (err) => pageErrors.push(err.message));

      const localhostUrl = `${server.baseUrl.replace("127.0.0.1", "localhost")}/fixtures/passkey.html`;
      await page.goto(localhostUrl, { waitUntil: "networkidle" });
      await page.addScriptTag({
        content: buildFirefoxRuntimeShimScript(`${server.baseUrl}/tokens/basepass.css`),
      });
      await page.addScriptTag({ content: passkeyJs });
      await page.addScriptTag({ content: contentJs });

      const hooked = await page.evaluate(() => {
        const container = navigator.credentials as unknown as { __basepassHooked?: boolean };
        return Boolean(container?.__basepassHooked);
      });
      expect(hooked).toBe(true);

      // Click Register Passkey -> real Firefox user gesture triggers ML-DSA-65 (-49) create flow.
      await page.locator("#btn-create-passkey").click();
      await expect(page.locator("#passkey-status")).toContainText('"ok": true');
      await expect(page.locator("#passkey-status")).toContainText("ZmlyZWZveF9wcV9jcmVkXzAx");

      // Click Sign In With Passkey -> real Firefox user gesture triggers assertion + PRF relay.
      await page.locator("#btn-get-passkey").click();
      await expect(page.locator("#passkey-status")).toContainText('"ok": true');

      const forwarded = await page.evaluate(() => {
        const bridge = (window as unknown as { __basepassFirefoxBridge?: FirefoxBridgeCapture })
          .__basepassFirefoxBridge;
        return {
          messages: bridge?.sentMessages ?? [],
          localLen: window.localStorage.length,
          sessionLen: window.sessionStorage.length,
        };
      });

      const createMsg = forwarded.messages.find((m) => m["type"] === "PASSKEY_CREATE_REQUEST");
      expect(createMsg).toBeDefined();
      if (createMsg !== undefined) {
        expect(createMsg["userGesture"]).toBe(true);
        const opts = createMsg["options"] as Record<string, unknown> | undefined;
        expect(opts?.["pubKeyCredParams"]).toEqual([-49, -7]);
        expect(typeof opts?.["prfEvalFirstB64"]).toBe("string");
      }

      const getMsg = forwarded.messages.find((m) => m["type"] === "PASSKEY_GET_REQUEST");
      expect(getMsg).toBeDefined();
      if (getMsg !== undefined) {
        expect(getMsg["userGesture"]).toBe(true);
        const opts = getMsg["options"] as Record<string, unknown> | undefined;
        expect(typeof opts?.["prfEvalFirstB64"]).toBe("string");
        expect(typeof opts?.["prfEvalSecondB64"]).toBe("string");
      }

      expect(forwarded.localLen).toBe(0);
      expect(forwarded.sessionLen).toBe(0);
      expect(pageErrors).toEqual([]);
    } finally {
      await context.close();
    }
  });

  test("refuses cross-origin iframe popup credential push and avoids automatic fill in live Firefox", async ({
    browser,
  }) => {
    const contentJs = readBuiltFirefoxAsset("content.js");
    const context = await browser.newContext({ colorScheme: "dark" });
    try {
      const page = await context.newPage();
      const pageErrors: string[] = [];
      page.on("pageerror", (err) => pageErrors.push(err.message));

      await page.goto(`${server.baseUrl}/fixtures/iframe-host.html`, { waitUntil: "networkidle" });

      const iframeElement = page.locator("#cross-origin-login");
      await expect(iframeElement).toBeVisible();
      const iframeSrc = await iframeElement.getAttribute("src");
      expect(iframeSrc).toBeTruthy();
      expect(new URL(iframeSrc ?? "").origin).not.toBe(server.origin);

      const childLocator = page.frameLocator("#cross-origin-login");
      await expect(childLocator.locator("#iframe-username")).toBeVisible();

      const childFrame = page
        .frames()
        .find((frame) => frame !== page.mainFrame() && frame.url().includes("/fixtures/iframe-child.html"));
      expect(childFrame).toBeDefined();

      if (childFrame !== undefined) {
        await childFrame.addScriptTag({
          content: buildFirefoxRuntimeShimScript(`${server.baseUrl}/tokens/basepass.css`),
        });
        await childFrame.addScriptTag({ content: contentJs });

        // Focusing inside the cross-origin iframe MUST NEVER auto-fill credentials.
        await childLocator.locator("#iframe-username").click();
        await expect(childLocator.locator("#iframe-username")).toHaveValue("");
        await expect(childLocator.locator("#iframe-password")).toHaveValue("");

        // Attempting APPLY_FILL_FROM_POPUP inside a cross-origin iframe MUST be refused by content.js.
        const refusal = await childFrame.evaluate(() => {
          const bridge = (window as unknown as { __basepassFirefoxBridge?: FirefoxBridgeCapture })
            .__basepassFirefoxBridge;
          if (bridge === undefined) {
            return {
              isTopFrameReported: undefined as unknown,
              resp: { ok: false, error: "missing_bridge" } as Record<string, unknown>,
            };
          }
          const queryMsg = bridge.sentMessages.find((m) => m["type"] === "QUERY_MATCHES");
          const resp = bridge.dispatchPopupFill({
            type: "APPLY_FILL_FROM_POPUP",
            allowInsecureHttp: false,
            instruction: {
              username: "victim@top-origin.example",
              secret: "Must-Never-Leak-To-Cross-Origin-Iframe!",
              totpCode: null,
            },
          });
          return {
            isTopFrameReported: queryMsg?.["isTopFrame"],
            resp,
          };
        });

        expect(refusal.isTopFrameReported).toBe(false);
        expect((refusal.resp as Record<string, unknown>)["ok"]).toBe(false);
        expect(String((refusal.resp as Record<string, unknown>)["error"] ?? "")).toMatch(
          /cross-origin|differs from page origin/i,
        );
        await expect(childLocator.locator("#iframe-username")).toHaveValue("");
        await expect(childLocator.locator("#iframe-password")).toHaveValue("");
      }

      expect(pageErrors).toEqual([]);
    } finally {
      await context.close();
    }
  });
});
