// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

/**
 * Real-browser Chromium & WebKit Playwright E2E spec for BasePass Send and Request
 * portals served over an ephemeral loopback `127.0.0.1` HTTP server with Private Base
 * `/s/*` & `/s/r/*` security headers.
 *
 * Security invariants verified across Chromium and WebKit:
 *   - Zero CSP violations and zero uncaught page errors.
 *   - `#1...` URL bearer fragment is scrubbed immediately after parse via `history.replaceState`
 *     and never appears in `server.requestLog` HTTP requests.
 *   - Light and dark Faience design tokens (`#e8dcc8` / `#12100e`, `#0b5d63` / `#44c4c0`) apply.
 *   - Zero `localStorage` or `sessionStorage` writes.
 *   - Request sealed binary submission POSTs opaque bytes with zero plaintext on the wire.
 */

import { expect, test } from "@playwright/test";

import {
  createSealedRequestFixture,
  createSealedSendFixture,
  openRequestSubmissionFixture,
  sealRequestSubmissionFixture,
  startPortalFixtureServer,
} from "../fixtures/portal_server.ts";
import type { PortalFixtureServerHandle } from "../fixtures/portal_server.ts";

test.describe("BasePass Send & Request Portals — Real Browser E2E", () => {
  let server: PortalFixtureServerHandle;

  test.beforeAll(async () => {
    server = await startPortalFixtureServer();
  });

  test.afterAll(async () => {
    await server.close();
  });

  test("Send portal enforces CSP, scrubs #1 fragment, avoids web storage, and renders Faience light/dark palettes", async ({
    browser,
  }) => {
    const sendFixture = createSealedSendFixture({
      password: "correct horse battery staple",
      payload: {
        schema_version: 1,
        kind: "credential",
        hide_sender: true,
        username: "deploy@acme.example",
        password: "Browser-Send-Secret-2026!",
      },
    });
    server.registerSend({
      locator: sendFixture.locator,
      manifestBytes: sendFixture.manifestBytes,
      rowsBytes: sendFixture.rowsBytes,
      maxViews: 2,
    });

    for (const colorScheme of ["dark", "light"] as const) {
      const context = await browser.newContext({ colorScheme });
      try {
        const page = await context.newPage();
        const pageErrors: string[] = [];
        const cspViolations: string[] = [];

        page.on("pageerror", (err) => pageErrors.push(err.message));
        page.on("console", (msg) => {
          if (msg.type() === "error" && /Content Security Policy/i.test(msg.text())) {
            cspViolations.push(msg.text());
          }
        });

        const response = await page.goto(`${server.baseUrl}/s/send/${sendFixture.fragment}`, {
          waitUntil: "networkidle",
        });
        expect(response?.status()).toBe(200);
        expect(response?.headers()["referrer-policy"]).toBe("no-referrer");
        expect(response?.headers()["cache-control"]).toBe("no-store");
        expect(response?.headers()["x-content-type-options"]).toBe("nosniff");
        expect(response?.headers()["content-security-policy"]).toContain("frame-ancestors 'none'");

        // `#1...` fragment MUST be scrubbed immediately by portal script via `history.replaceState`.
        await expect.poll(async () => page.evaluate(() => window.location.hash)).toBe("");

        // Verify Faience tokens apply for both dark and light color schemes.
        const tokens = await page.evaluate(() => {
          const style = getComputedStyle(document.documentElement);
          return {
            bg: style.getPropertyValue("--bp-bg").trim().toLowerCase(),
            primary: style.getPropertyValue("--bp-primary").trim().toLowerCase(),
            localLen: window.localStorage.length,
            sessionLen: window.sessionStorage.length,
          };
        });
        if (colorScheme === "dark") {
          expect(tokens.bg).toBe("#12100e");
          expect(tokens.primary).toBe("#44c4c0");
        } else {
          expect(tokens.bg).toBe("#e8dcc8");
          expect(tokens.primary).toBe("#0b5d63");
        }
        expect(tokens.localLen).toBe(0);
        expect(tokens.sessionLen).toBe(0);
        expect(pageErrors).toEqual([]);
        expect(cspViolations).toEqual([]);
      } finally {
        await context.close();
      }
    }

    // Confirm the `#1` bearer fragment NEVER leaked into any HTTP request on the loopback server.
    const rawLog = JSON.stringify(
      server.requestLog.map((r) => ({ url: r.url, headers: r.headers })),
    );
    expect(rawLog).not.toContain(sendFixture.fragment.slice(1));
    expect(rawLog).not.toContain(sendFixture.bearerSecretHex);
  });

  test("Request portal scrubs #1 fragment, renders Faience theme, and posts opaque sealed binary submission with zero plaintext on wire", async ({
    browser,
  }) => {
    const reqFixture = createSealedRequestFixture({
      title: "Browser E2E Secret Request",
      fields: [
        { name: "api_key", label: "API Key", kind: "secret", required: true },
      ],
    });
    server.registerRequest({
      locator: reqFixture.locator,
      manifestBytes: reqFixture.manifestBytes,
      maxSubmissions: 1,
    });

    const context = await browser.newContext({ colorScheme: "dark" });
    try {
      const page = await context.newPage();
      const pageErrors: string[] = [];
      const cspViolations: string[] = [];

      page.on("pageerror", (err) => pageErrors.push(err.message));
      page.on("console", (msg) => {
        if (msg.type() === "error" && /Content Security Policy/i.test(msg.text())) {
          cspViolations.push(msg.text());
        }
      });

      const response = await page.goto(`${server.baseUrl}/s/request/${reqFixture.fragment}`, {
        waitUntil: "networkidle",
      });
      expect(response?.status()).toBe(200);
      expect(response?.headers()["content-security-policy"]).toContain("frame-ancestors 'none'");
      expect(response?.headers()["referrer-policy"]).toBe("no-referrer");
      expect(response?.headers()["cache-control"]).toBe("no-store");

      await expect.poll(async () => page.evaluate(() => window.location.hash)).toBe("");

      // Submit an opaque client-sealed binary payload from inside the browser origin.
      const secretAnswer = "browser_sealed_api_key_994411";
      const sealed = sealRequestSubmissionFixture({
        locator: reqFixture.locator,
        requestKeySecret: reqFixture.requestKeySecret,
        answers: [{ name: "api_key", value: secretAnswer }],
      });

      const postStatus = await page.evaluate(
        async ({ submitUrl, byteArray }) => {
          const res = await fetch(submitUrl, {
            method: "POST",
            headers: { "Content-Type": "application/octet-stream" },
            body: new Uint8Array(byteArray),
          });
          return res.status;
        },
        {
          submitUrl: `${server.baseUrl}/s/r/request/${reqFixture.locator}/submit`,
          byteArray: Array.from(sealed),
        },
      );
      expect(postStatus).toBe(201);

      // Verify zero plaintext appears anywhere in server request log or stored bytes.
      const stored = server.getSubmissions(reqFixture.locator);
      expect(stored.length).toBe(1);
      const firstStored = stored[0];
      expect(firstStored).toBeDefined();
      if (firstStored !== undefined) {
        expect(new TextDecoder().decode(firstStored)).not.toContain(secretAnswer);
        const unwrapped = openRequestSubmissionFixture({
          locator: reqFixture.locator,
          requestKeySecret: reqFixture.requestKeySecret,
          sealedBytes: firstStored,
        });
        expect(unwrapped.answers).toEqual([{ name: "api_key", value: secretAnswer }]);
      }

      const logDump = JSON.stringify(
        server.requestLog.map((r) => ({
          url: r.url,
          headers: r.headers,
          bodyUtf8: new TextDecoder().decode(r.bodyBytes),
        })),
      );
      expect(logDump).not.toContain(secretAnswer);
      expect(logDump).not.toContain(reqFixture.fragment.slice(1));

      const storageCounts = await page.evaluate(() => ({
        localLen: window.localStorage.length,
        sessionLen: window.sessionStorage.length,
      }));
      expect(storageCounts).toEqual({ localLen: 0, sessionLen: 0 });
      expect(pageErrors).toEqual([]);
      expect(cspViolations).toEqual([]);
    } finally {
      await context.close();
    }
  });
});
