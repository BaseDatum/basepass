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
  MAX_REQUEST_SUBMISSION_BYTES,
  PRIVATEBASE_RAW_OBJECT_CSP,
  createSealedRequestFixture,
  createSealedSendFixture,
  decryptSealedSendFixture,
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

  test("Send burn-after-read returns 410 Gone, wrong password fails closed, and oversized Request returns 413 with strict CSP", async ({
    browser,
  }) => {
    const sendPassword = "correct-horse-burn-send-2026";
    const secretPayload = "OneTime-Burn-Secret-9981!";
    const sendFixture = createSealedSendFixture({
      password: sendPassword,
      payload: {
        schema_version: 1,
        kind: "credential",
        hide_sender: true,
        username: "burn@acme.example",
        password: secretPayload,
      },
    });
    server.registerSend({
      locator: sendFixture.locator,
      manifestBytes: sendFixture.manifestBytes,
      rowsBytes: sendFixture.rowsBytes,
      maxViews: 1,
    });

    const reqFixture = createSealedRequestFixture({
      title: "Oversized Request Guard",
      fields: [{ name: "note", label: "Note", kind: "multiline", required: true }],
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

      const sendPageRes = await page.goto(`${server.baseUrl}/s/send/${sendFixture.fragment}`, {
        waitUntil: "networkidle",
      });
      expect(sendPageRes?.status()).toBe(200);
      const sendCsp = sendPageRes?.headers()["content-security-policy"] ?? "";
      expect(sendCsp).toContain("default-src 'none'");
      expect(sendCsp).not.toContain("'unsafe-eval'");
      await expect.poll(async () => page.evaluate(() => window.location.hash)).toBe("");

      // 1. Raw manifest and first view succeed with strict raw-object CSP & security headers.
      const firstResult = await page.evaluate(
        async ({ manifestUrl, rowsUrl }) => {
          const mRes = await fetch(manifestUrl);
          const rRes = await fetch(rowsUrl);
          const rBytes = Array.from(new Uint8Array(await rRes.arrayBuffer()));
          return {
            manifestStatus: mRes.status,
            manifestCsp: mRes.headers.get("content-security-policy") ?? "",
            manifestCorp: mRes.headers.get("cross-origin-resource-policy") ?? "",
            rowsStatus: rRes.status,
            rowsCache: rRes.headers.get("cache-control") ?? "",
            rowsReferrer: rRes.headers.get("referrer-policy") ?? "",
            rowsBytes: rBytes,
          };
        },
        {
          manifestUrl: `${server.baseUrl}/s/r/send/${sendFixture.locator}/manifest`,
          rowsUrl: `${server.baseUrl}/s/r/send/${sendFixture.locator}/rows`,
        },
      );
      expect(firstResult.manifestStatus).toBe(200);
      expect(firstResult.manifestCsp).toBe(PRIVATEBASE_RAW_OBJECT_CSP);
      expect(firstResult.manifestCorp).toBe("same-origin");
      expect(firstResult.rowsStatus).toBe(200);
      expect(firstResult.rowsCache).toBe("no-store");
      expect(firstResult.rowsReferrer).toBe("no-referrer");

      const fetchedRows = new Uint8Array(firstResult.rowsBytes);
      expect(new TextDecoder().decode(fetchedRows)).not.toContain(secretPayload);

      // 2. Wrong password MUST fail closed (E7803) without leaking plaintext.
      expect(() =>
        decryptSealedSendFixture({
          fragment: sendFixture.fragment,
          locator: sendFixture.locator,
          rowsBytes: fetchedRows,
          password: "wrong-browser-password",
        }),
      ).toThrow(/E7803/);

      // Correct password decrypts the exact credential payload.
      const decrypted = decryptSealedSendFixture({
        fragment: sendFixture.fragment,
        locator: sendFixture.locator,
        rowsBytes: fetchedRows,
        password: sendPassword,
      });
      expect(decrypted["password"]).toBe(secretPayload);

      // 3. Burn-after-read: second fetch of maxViews=1 Send MUST return 410 Gone (E7800).
      const secondFetch = await page.evaluate(
        async (rowsUrl) => {
          const res = await fetch(rowsUrl);
          return { status: res.status, body: await res.text() };
        },
        `${server.baseUrl}/s/r/send/${sendFixture.locator}/rows`,
      );
      expect(secondFetch.status).toBe(410);
      expect(secondFetch.body).toContain("E7800");
      expect(secondFetch.body).not.toContain(secretPayload);

      // 4. Oversized Request submission (> 32_764 bytes) MUST be rejected with 413 (E7814).
      const reqPageRes = await page.goto(`${server.baseUrl}/s/request/${reqFixture.fragment}`, {
        waitUntil: "networkidle",
      });
      expect(reqPageRes?.status()).toBe(200);
      await expect.poll(async () => page.evaluate(() => window.location.hash)).toBe("");

      const oversizedResult = await page.evaluate(
        async ({ submitUrl, byteLength }) => {
          const payload = new Uint8Array(byteLength);
          payload.fill(0x5a);
          const res = await fetch(submitUrl, {
            method: "POST",
            headers: { "Content-Type": "application/octet-stream" },
            body: payload,
          });
          return { status: res.status, body: await res.text() };
        },
        {
          submitUrl: `${server.baseUrl}/s/r/request/${reqFixture.locator}/submit`,
          byteLength: MAX_REQUEST_SUBMISSION_BYTES + 1,
        },
      );
      expect(oversizedResult.status).toBe(413);
      expect(oversizedResult.body).toContain("E7814");
      expect(server.getSubmissions(reqFixture.locator).length).toBe(0);

      expect(pageErrors).toEqual([]);
      expect(cspViolations).toEqual([]);
    } finally {
      await context.close();
    }
  });
});
