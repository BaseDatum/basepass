// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

/**
 * Real-browser Chromium Playwright E2E spec loading the built MV3 extension from
 * `extension/dist/chrome` against ephemeral loopback login, passkey, and cross-origin
 * iframe fixtures (`e2e/web/fixtures/`).
 *
 * Security invariants verified in real Chromium:
 *   - Built MV3 service worker registers cleanly and popup applies Faience dark/light tokens
 *     with zero CSP errors and zero secret storage.
 *   - Focusing a visible login input mounts BasePass's Closed Shadow DOM overlay host
 *     (`div[data-basepass-overlay="1"]`) whose `.shadowRoot` is strictly `null` to page scripts.
 *   - Hidden, zero-size, aria-hidden, readOnly, and disabled honeypot fields remain untouched.
 *   - MAIN-world `passkey_hook.js` hooks `navigator.credentials` without storing secrets.
 *   - Cross-origin embedded iframes never receive automatic parent-origin credential fills.
 */

import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import { chromium, expect, test } from "@playwright/test";
import type { BrowserContext } from "@playwright/test";

import {
  EXTENSION_ROOT,
  startPortalFixtureServer,
} from "../fixtures/portal_server.ts";
import type { PortalFixtureServerHandle } from "../fixtures/portal_server.ts";

const CHROME_EXTENSION_DIR = path.join(EXTENSION_ROOT, "dist", "chrome");

interface ChromeBuiltManifest {
  readonly manifest_version: number;
  readonly name: string;
  readonly permissions?: readonly string[];
  readonly host_permissions?: readonly string[];
  readonly content_scripts?: readonly {
    readonly matches?: readonly string[];
    readonly js?: readonly string[];
    readonly run_at?: string;
    readonly world?: string;
    readonly all_frames?: boolean;
  }[];
  readonly content_security_policy?: {
    readonly extension_pages?: string;
  };
}

async function launchExtensionContext(): Promise<{
  readonly context: BrowserContext;
  readonly extensionId: string;
  readonly cleanup: () => Promise<void>;
}> {
  if (!fs.existsSync(path.join(CHROME_EXTENSION_DIR, "manifest.json"))) {
    throw new Error(
      `Built Chrome extension missing at ${CHROME_EXTENSION_DIR}. Run \`node extension/scripts/build.mjs\` first.`,
    );
  }

  const userDataDir = fs.mkdtempSync(path.join(os.tmpdir(), "basepass-pw-chrome-"));
  const headless = process.env["BASEPASS_E2E_HEADED"] !== "1";

  const context = await chromium.launchPersistentContext(userDataDir, {
    channel: "chromium",
    headless,
    args: [
      `--disable-extensions-except=${CHROME_EXTENSION_DIR}`,
      `--load-extension=${CHROME_EXTENSION_DIR}`,
    ],
  });

  let worker = context.serviceWorkers()[0];
  if (worker === undefined) {
    worker = await context.waitForEvent("serviceworker", { timeout: 15_000 });
  }
  const extUrl = new URL(worker.url());
  const extensionId = extUrl.host;

  return {
    context,
    extensionId,
    async cleanup() {
      await context.close();
      fs.rmSync(userDataDir, { recursive: true, force: true });
    },
  };
}

test.describe("BasePass MV3 Extension — Real Chromium E2E", () => {
  let server: PortalFixtureServerHandle;

  test.beforeAll(async () => {
    server = await startPortalFixtureServer({ withCrossOriginPeer: true });
  });

  test.afterAll(async () => {
    await server.close();
  });

  test("loads built MV3 popup cleanly with Faience tokens, zero CSP errors, and zero secret storage", async () => {
    // Verify built Chrome MV3 manifest & content script security invariants before launching.
    const manifestRaw = fs.readFileSync(path.join(CHROME_EXTENSION_DIR, "manifest.json"), "utf8");
    expect(manifestRaw).not.toMatch(/<all_urls>/);
    const manifest = JSON.parse(manifestRaw) as ChromeBuiltManifest;
    expect(manifest.manifest_version).toBe(3);
    expect(manifest.name).toBe("BasePass");
    expect(manifest.host_permissions).toBeUndefined();
    for (const perm of ["nativeMessaging", "activeTab", "scripting", "storage", "alarms"]) {
      expect(manifest.permissions).toContain(perm);
    }
    const csp = manifest.content_security_policy?.extension_pages ?? "";
    expect(csp).toMatch(/script-src[^;]*'self'/);
    expect(csp).toContain("'wasm-unsafe-eval'");
    expect(csp).not.toContain("'unsafe-eval'");
    expect(csp).not.toContain("'unsafe-inline'");

    const contentScripts = manifest.content_scripts ?? [];
    const mainPasskeyScript = contentScripts.find((s) => s.js?.includes("passkey_hook.js"));
    expect(mainPasskeyScript?.world).toBe("MAIN");
    expect(mainPasskeyScript?.run_at).toBe("document_start");
    expect(mainPasskeyScript?.all_frames).toBe(false);

    const contentJs = fs.readFileSync(path.join(CHROME_EXTENSION_DIR, "content.js"), "utf8");
    expect(contentJs).toMatch(/attachShadow\(\s*\{\s*mode:\s*["']closed["']\s*\}\s*\)/);
    expect(contentJs).not.toMatch(/attachShadow\(\s*\{\s*mode:\s*["']open["']\s*\}\s*\)/);

    const ext = await launchExtensionContext();
    try {
      const page = await ext.context.newPage();
      const pageErrors: string[] = [];
      const cspViolations: string[] = [];

      page.on("pageerror", (err) => pageErrors.push(err.message));
      page.on("console", (msg) => {
        if (msg.type() === "error" && /Content Security Policy/i.test(msg.text())) {
          cspViolations.push(msg.text());
        }
      });

      await page.emulateMedia({ colorScheme: "dark" });
      await page.goto(`chrome-extension://${ext.extensionId}/popup.html`);
      await expect(page.locator("#bp-app")).toBeVisible();
      await expect(page.locator(".bp-title")).toHaveText("BasePass");

      const darkBg = await page.evaluate(() =>
        getComputedStyle(document.documentElement).getPropertyValue("--bp-bg").trim(),
      );
      expect(darkBg.toLowerCase()).toBe("#12100e");

      await page.emulateMedia({ colorScheme: "light" });
      const lightBg = await page.evaluate(() =>
        getComputedStyle(document.documentElement).getPropertyValue("--bp-bg").trim(),
      );
      expect(lightBg.toLowerCase()).toBe("#e8dcc8");

      const storageCounts = await page.evaluate(() => ({
        localLen: window.localStorage.length,
        sessionLen: window.sessionStorage.length,
      }));
      expect(storageCounts).toEqual({ localLen: 0, sessionLen: 0 });
      expect(pageErrors).toEqual([]);
      expect(cspViolations).toEqual([]);
    } finally {
      await ext.cleanup();
    }
  });

  test("mounts Closed Shadow DOM autofill menu on explicit input focus and leaves honeypots empty", async () => {
    const ext = await launchExtensionContext();
    try {
      const page = await ext.context.newPage();
      await page.goto(`${server.baseUrl}/fixtures/login.html`);

      // Before focusing an input, no BasePass overlay is mounted and all fields are empty.
      await expect(page.locator("div[data-basepass-overlay='1']")).toHaveCount(0);

      // Focus the visible username field -> content.js queries background and mounts Closed Shadow DOM overlay.
      await page.locator("#username").click();
      const overlayHost = page.locator("div[data-basepass-overlay='1']");
      await expect(overlayHost).toBeAttached({ timeout: 10_000 });

      // Page JavaScript MUST NOT be able to inspect the Closed Shadow DOM (`shadowRoot === null`).
      const shadowVisibility = await page.evaluate(() => {
        const host = document.querySelector("div[data-basepass-overlay='1']");
        return {
          exists: host !== null,
          shadowRootIsNull: host !== null && host.shadowRoot === null,
          hostInnerHtmlEmpty: host !== null && host.innerHTML === "",
        };
      });
      expect(shadowVisibility).toEqual({
        exists: true,
        shadowRootIsNull: true,
        hostInnerHtmlEmpty: true,
      });

      // Verify Escape dismisses the overlay cleanly.
      await page.keyboard.press("Escape");
      const displayAfterEscape = await page.evaluate(() => {
        const host = document.querySelector("div[data-basepass-overlay='1']") as HTMLElement | null;
        return host?.style.display ?? "";
      });
      expect(displayAfterEscape).toBe("none");

      // Verify every hidden/zero-size/aria-hidden/readOnly/disabled trap field remained untouched.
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
    } finally {
      await ext.cleanup();
    }
  });

  test("hooks MAIN-world navigator.credentials on passkey fixture without leaking secrets to storage", async () => {
    const ext = await launchExtensionContext();
    try {
      const page = await ext.context.newPage();

      // MAIN-world passkey_hook.js matches `https://*/*` and `http://localhost/*`.
      const localhostUrl = `${server.baseUrl.replace("127.0.0.1", "localhost")}/fixtures/passkey.html`;
      await page.goto(localhostUrl);

      const hookState = await page.evaluate(() => {
        const container = navigator.credentials as unknown as { __basepassHooked?: boolean };
        return {
          hooked: Boolean(container?.__basepassHooked),
          origin: window.location.origin,
          localLen: window.localStorage.length,
          sessionLen: window.sessionStorage.length,
        };
      });
      expect(hookState.hooked).toBe(true);
      expect(hookState.origin).toMatch(/^http:\/\/localhost:\d+$/);
      expect(hookState.localLen).toBe(0);
      expect(hookState.sessionLen).toBe(0);

      // Verify the fixture advertises PQ ML-DSA-65 (-49) alongside classical ES256 (-7).
      const pageHtml = await page.content();
      expect(pageHtml).toContain("-49");
      expect(pageHtml).toContain("-7");
    } finally {
      await ext.cleanup();
    }
  });

  test("enforces cross-origin iframe isolation without automatic credential fill", async () => {
    const ext = await launchExtensionContext();
    try {
      const page = await ext.context.newPage();
      await page.goto(`${server.baseUrl}/fixtures/iframe-host.html`);

      const iframeElement = page.locator("#cross-origin-login");
      await expect(iframeElement).toBeVisible();

      const iframeSrc = await iframeElement.getAttribute("src");
      expect(iframeSrc).toBeTruthy();
      expect(new URL(iframeSrc ?? "").origin).not.toBe(server.origin);

      const frame = page.frameLocator("#cross-origin-login");
      const iframeUser = frame.locator("#iframe-username");
      const iframePass = frame.locator("#iframe-password");

      await expect(iframeUser).toBeVisible();
      await expect(iframeUser).toHaveValue("");
      await expect(iframePass).toHaveValue("");

      // Even after focusing the embedded third-party iframe input, BasePass NEVER auto-fills
      // without an explicit user selection inside that frame.
      await iframeUser.click();
      await expect(iframeUser).toHaveValue("");
      await expect(iframePass).toHaveValue("");
    } finally {
      await ext.cleanup();
    }
  });
});
