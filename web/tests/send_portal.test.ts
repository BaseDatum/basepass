// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";

import {
  HttpSendBundleFetcher,
  RECOMMENDED_SEND_HEADERS,
  SEND_PORTAL_META_CSP,
  SendPortalController,
  buildStoreChunkUrl,
  buildStoreManifestUrl,
  type ParsedLinkFragment,
  type SendBundleFetcher,
  type SendWasmBridge,
} from "../send/portal.ts";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const WEB_ROOT = path.resolve(__dirname, "..");

function sampleSendFragment(overrides?: Partial<ParsedLinkFragment>): ParsedLinkFragment {
  return {
    kind: "send",
    is_collect: false,
    locator_hex: "00112233445566778899aabbccddeeff",
    link_fingerprint_hex: "aabbccddeeff00112233445566778899",
    password_required: false,
    live: false,
    edit: false,
    joinable: false,
    expires_at_ms: 2_000_000_000_000,
    hints: [{ kind: "counted_store", base_url: "https://vd.privatebase.test/l/v1" }],
    ...overrides,
  };
}

describe("BasePass Static Send Portal", () => {
  it("immediately scrubs #1 link fragment via history.replaceState and unlocks password-protected Sends", async () => {
    const replacedUrls: string[] = [];
    const expectedSecretText = "one-time-deploy-token-9f3a";

    const wasm: SendWasmBridge = {
      parse_link_fragment_json(fragment) {
        assert.equal(fragment, "#1mock-send-fragment");
        return JSON.stringify(sampleSendFragment({ password_required: true }));
      },
      open_send_bundle_at_json(fragment, manifestBytes, rowsBytes, password, nowMs) {
        assert.equal(fragment, "#1mock-send-fragment");
        assert.ok(manifestBytes.byteLength > 0);
        assert.ok(rowsBytes.byteLength > 0);
        assert.equal(nowMs, 1_767_052_800_000n);
        if (password !== "correct-horse-battery") {
          throw new Error("E7803: wrong password");
        }
        return JSON.stringify({
          locator_hex: "00112233445566778899aabbccddeeff",
          title: "Staging Deploy Secret",
          kind: "rows",
          version: 1,
          built_at_ms: 1_767_052_000_000,
          expires_at_ms: 2_000_000_000_000,
          send_payload: {
            schema_version: 1,
            kind: "credential",
            hide_sender: false,
            username: "deploy-bot",
            password: expectedSecretText,
          },
          entries: [],
        });
      },
    };

    const fetcher: SendBundleFetcher = {
      async fetchBundle() {
        return {
          manifestBytes: new Uint8Array([1, 2, 3, 4]),
          rowsBytes: new Uint8Array([5, 6, 7, 8]),
        };
      },
    };

    const controller = new SendPortalController(wasm, fetcher, () => 1_767_052_800_000);
    const initial = controller.initializeFromLocation({
      pathname: "/send/",
      search: "",
      hash: "#1mock-send-fragment",
      replaceState(_data, _unused, url) {
        replacedUrls.push(url);
      },
    });

    assert.deepEqual(replacedUrls, ["/send/"], "#1 fragment must be scrubbed immediately");
    assert.equal(initial.phase, "ready");

    // Password missing -> E7804 error while staying ready for retry.
    const missingPw = await controller.open("");
    if (missingPw.phase !== "error") {
      assert.fail(`expected error phase, got ${missingPw.phase}`);
    }
    assert.equal(missingPw.code, "E7804");

    // Wrong password -> E7803 error without echoing the wrong password.
    const wrongPw = await controller.open("bad-guess-secret");
    if (wrongPw.phase !== "error") {
      assert.fail(`expected error phase, got ${wrongPw.phase}`);
    }
    assert.equal(wrongPw.code, "E7803");
    assert.doesNotMatch(wrongPw.message, /bad-guess-secret/);

    // Correct password -> verified decrypted bundle.
    const opened = await controller.open("correct-horse-battery");
    if (opened.phase !== "opened") {
      assert.fail(`expected opened phase, got ${opened.phase}`);
    }
    assert.equal(opened.bundle.send_payload?.username, "deploy-bot");
    assert.equal(opened.bundle.send_payload?.password, expectedSecretText);

    // Clearing secrets drops the in-memory fragment.
    const cleared = controller.clearSecrets();
    assert.equal(cleared.phase, "missing_fragment");
  });

  it("enforces Send vs Request kind mismatch (E7822), burn-after-read (E7806), and expiry (E7800)", async () => {
    const requestWasm: SendWasmBridge = {
      parse_link_fragment_json() {
        return JSON.stringify(sampleSendFragment({ kind: "request", is_collect: true }));
      },
      open_send_bundle_at_json() {
        throw new Error("must not be called");
      },
    };
    const dummyFetcher: SendBundleFetcher = {
      async fetchBundle() {
        return { manifestBytes: new Uint8Array(), rowsBytes: new Uint8Array() };
      },
    };

    const mismatchCtrl = new SendPortalController(requestWasm, dummyFetcher);
    const mismatchState = mismatchCtrl.initializeFromFragment("#1collect-link");
    if (mismatchState.phase !== "error") {
      assert.fail(`expected error phase, got ${mismatchState.phase}`);
    }
    assert.equal(mismatchState.code, "E7822");

    // Already-expired fragment transitions directly to gone state without fetching.
    const expiredWasm: SendWasmBridge = {
      parse_link_fragment_json() {
        return JSON.stringify(sampleSendFragment({ expires_at_ms: 1_000 }));
      },
      open_send_bundle_at_json() {
        throw new Error("must not be called");
      },
    };
    const expiredCtrl = new SendPortalController(expiredWasm, dummyFetcher, () => 2_000);
    const expiredState = expiredCtrl.initializeFromFragment("#1expired");
    if (expiredState.phase !== "gone") {
      assert.fail(`expected gone phase, got ${expiredState.phase}`);
    }
    assert.equal(expiredState.code, "E7800");

    // Burn-after-read exhaustion (`E7806`) transitions to gone state.
    const burnedWasm: SendWasmBridge = {
      parse_link_fragment_json() {
        return JSON.stringify(sampleSendFragment());
      },
      open_send_bundle_at_json() {
        throw new Error("E7806: max opens reached");
      },
    };
    const burnedCtrl = new SendPortalController(burnedWasm, dummyFetcher, () => 1_767_052_800_000);
    burnedCtrl.initializeFromFragment("#1burn-after-read");
    const burnedState = await burnedCtrl.open();
    if (burnedState.phase !== "gone") {
      assert.fail(`expected gone phase, got ${burnedState.phase}`);
    }
    assert.equal(burnedState.code, "E7806");
  });

  it("constructs exact link-core store paths and enforces no-referrer / omit credentials on fetch", async () => {
    assert.equal(
      buildStoreManifestUrl("https://vd.privatebase.test/l/v1/", "00112233445566778899aabbccddeeff"),
      "https://vd.privatebase.test/l/v1/00112233445566778899aabbccddeeff/m",
    );
    assert.equal(
      buildStoreChunkUrl(
        "https://vd.privatebase.test/l/v1",
        "00112233445566778899aabbccddeeff",
        "deadbeef",
      ),
      "https://vd.privatebase.test/l/v1/00112233445566778899aabbccddeeff/c/deadbeef",
    );

    const seenCalls: Array<{ url: string; init: RequestInit | undefined }> = [];
    const mockFetch: typeof fetch = async (input, init) => {
      const url = typeof input === "string" ? input : input.toString();
      seenCalls.push({ url, init });
      return new Response(null, { status: 410 });
    };

    const fetcher = new HttpSendBundleFetcher(mockFetch);
    await assert.rejects(fetcher.fetchBundle(sampleSendFragment()), /E7806/);
    assert.equal(seenCalls.length, 1);
    assert.equal(seenCalls[0]?.init?.credentials, "omit");
    assert.equal(seenCalls[0]?.init?.referrerPolicy, "no-referrer");
    assert.equal(seenCalls[0]?.init?.cache, "no-store");
  });

  it("enforces strict CSP, read-only basepass.css linkage, zero innerHTML, and zero browser storage", () => {
    const html = fs.readFileSync(path.join(WEB_ROOT, "send/index.html"), "utf8");
    const portalTs = fs.readFileSync(path.join(WEB_ROOT, "send/portal.ts"), "utf8");
    const indexTs = fs.readFileSync(path.join(WEB_ROOT, "send/index.ts"), "utf8");
    const tokensCss = fs.readFileSync(path.join(WEB_ROOT, "tokens/basepass.css"), "utf8");

    assert.ok(html.includes(SEND_PORTAL_META_CSP), "send/index.html must embed exact strict CSP");
    assert.match(html, /name="referrer"\s+content="no-referrer"/);
    assert.match(html, /name="robots"\s+content="noindex, nofollow"/);
    assert.match(html, /href="tokens\/basepass\.css"/);
    assert.match(tokensCss, /@generated by `cargo xtask tokens`/);
    assert.equal(RECOMMENDED_SEND_HEADERS["Referrer-Policy"], "no-referrer");
    assert.equal(RECOMMENDED_SEND_HEADERS["Cache-Control"], "no-store");
    assert.equal(RECOMMENDED_SEND_HEADERS["X-Content-Type-Options"], "nosniff");
    assert.match(RECOMMENDED_SEND_HEADERS["Content-Security-Policy"] ?? "", /frame-ancestors 'none'/);

    for (const [label, src] of [
      ["send/portal.ts", portalTs],
      ["send/index.ts", indexTs],
    ] as const) {
      assert.doesNotMatch(src, /\binnerHTML\b|\bouterHTML\b|\binsertAdjacentHTML\b/, `${label} must not use innerHTML`);
      assert.doesNotMatch(src, /\blocalStorage\b|\bsessionStorage\b/, `${label} must not use Web Storage`);
    }
  });
});
