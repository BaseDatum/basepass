// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

/**
 * Playwright configuration for BasePass Wave 5 real-browser Web E2E tests.
 *
 * Compatible with `@playwright/test ^1.52.0` and Playwright CLI `1.61.0`.
 * Run in CI after building extension & web portals and installing `@playwright/test`:
 *   - `node extension/scripts/build.mjs`
 *   - `node web/scripts/build.mjs`
 *   - `cd e2e/web && npm ci && npx playwright test`
 */

import { defineConfig, devices } from "@playwright/test";

export default defineConfig({
  testDir: "./playwright",
  outputDir: "./test-results",
  fullyParallel: false,
  forbidOnly: Boolean(process.env["CI"]),
  retries: process.env["CI"] ? 1 : 0,
  workers: 1,
  timeout: 45_000,
  expect: {
    timeout: 10_000,
  },
  reporter: [
    ["list"],
    ["html", { open: "never", outputFolder: "playwright-report" }],
  ],
  use: {
    trace: "retain-on-failure",
    screenshot: "only-on-failure",
  },
  projects: [
    {
      name: "chromium-extension",
      testMatch: /extension_chromium\.spec\.ts/,
      use: {
        ...devices["Desktop Chrome"],
      },
    },
    {
      name: "chromium-portals",
      testMatch: /portals_browser\.spec\.ts/,
      use: {
        ...devices["Desktop Chrome"],
      },
    },
    {
      name: "firefox-portals",
      testMatch: /portals_browser\.spec\.ts/,
      use: {
        ...devices["Desktop Firefox"],
      },
    },
    {
      name: "firefox-extension",
      testMatch: /extension_firefox\.spec\.ts/,
      use: {
        ...devices["Desktop Firefox"],
      },
    },
    {
      name: "webkit-portals",
      testMatch: /portals_browser\.spec\.ts/,
      use: {
        ...devices["Desktop Safari"],
      },
    },
  ],
});
