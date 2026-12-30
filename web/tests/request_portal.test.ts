// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";

import {
  HttpRequestTransport,
  MAX_REQUEST_SUBMISSION_BYTES,
  RECOMMENDED_REQUEST_HEADERS,
  REQUEST_PORTAL_META_CSP,
  RequestPortalController,
  buildRequestIntakeUrl,
  encodeBase64Url,
  validateResponderAnswers,
  type InspectedRequestManifest,
  type RequestTransport,
  type RequestWasmBridge,
} from "../request/portal.ts";
import type { ParsedLinkFragment } from "../send/portal.ts";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const WEB_ROOT = path.resolve(__dirname, "..");

function sampleRequestFragment(overrides?: Partial<ParsedLinkFragment>): ParsedLinkFragment {
  return {
    kind: "request",
    is_collect: true,
    locator_hex: "ffeeddccbbaa99887766554433221100",
    link_fingerprint_hex: "11223344556677889900aabbccddeeff",
    password_required: false,
    live: false,
    edit: false,
    joinable: false,
    expires_at_ms: 2_000_000_000_000,
    hints: [{ kind: "store", base_url: "https://vd.privatebase.test/l/v1" }],
    ...overrides,
  };
}

function sampleInspectedManifest(): InspectedRequestManifest {
  return {
    locator_hex: "ffeeddccbbaa99887766554433221100",
    title: "Share AWS Staging Credentials",
    message: "Please share the staging API token and SSH public key.",
    requester_label: "BasePass Ops",
    fields: [
      { name: "api_key", label: "API Key", kind: "secret", required: true },
      { name: "notes", label: "Notes", kind: "multiline", required: false },
      { name: "pubkey", label: "SSH Public Key", kind: "file", required: true },
    ],
    max_submissions: 1,
    max_submission_bytes: MAX_REQUEST_SUBMISSION_BYTES,
    intake: "store",
    built_at_ms: 1_767_052_000_000,
    expires_at_ms: 2_000_000_000_000,
    request_key_fingerprint_hex: "0123456789abcdef0123456789abcdef",
    verified_manifest_b64: encodeBase64Url(new Uint8Array([0x4f, 0x4c, 0x4d, 0x31])),
  };
}

describe("BasePass Static Request Portal", () => {
  it("scrubs #1 fragment, verifies CollectManifestV1, seals answers to X-Wing request_key, and sends zero plaintext on wire", async () => {
    const replacedUrls: string[] = [];
    const submittedBlobs: Uint8Array[] = [];
    const secretAnswer = "sk_live_responder_super_secret_42";

    const wasm: RequestWasmBridge = {
      parse_link_fragment_json(fragment) {
        assert.equal(fragment, "#1mock-request-fragment");
        return JSON.stringify(sampleRequestFragment({ password_required: true }));
      },
      inspect_request_manifest_with_password_json(fragment, manifestBytes, password) {
        assert.equal(fragment, "#1mock-request-fragment");
        assert.ok(manifestBytes.byteLength > 0);
        if (password !== "ops-passphrase-2026") {
          throw new Error("E7803: wrong password");
        }
        return JSON.stringify(sampleInspectedManifest());
      },
      seal_request_submission_json(manifestBytes, answersJson, nowUnixSecs) {
        assert.deepEqual(Array.from(manifestBytes), [0x4f, 0x4c, 0x4d, 0x31]);
        assert.equal(nowUnixSecs, 1_767_052_800n);
        const parsed = JSON.parse(answersJson) as Array<{ kind: string; name: string }>;
        assert.equal(parsed.length, 3);
        // Simulate opaque X-Wing SealedCollectSubmission (`OLS1` magic + ciphertext bytes).
        return new Uint8Array([0x4f, 0x4c, 0x53, 0x31, 0x01, 0xde, 0xad, 0xbe, 0xef]);
      },
    };

    const transport: RequestTransport = {
      async fetchManifest() {
        return new Uint8Array([9, 8, 7, 6]);
      },
      async submitSealed(_fragment, sealedBytes) {
        submittedBlobs.push(sealedBytes);
      },
    };

    const controller = new RequestPortalController(wasm, transport, () => 1_767_052_800_000);
    const initial = controller.initializeFromLocation({
      pathname: "/request/",
      search: "",
      hash: "#1mock-request-fragment",
      replaceState(_data, _unused, url) {
        replacedUrls.push(url);
      },
    });
    assert.deepEqual(replacedUrls, ["/request/"], "#1 fragment must be scrubbed immediately");
    assert.equal(initial.phase, "locked");

    // Password required before inspecting manifest.
    const noPw = await controller.inspectManifest("");
    if (noPw.phase !== "error") {
      assert.fail(`expected error phase, got ${noPw.phase}`);
    }
    assert.equal(noPw.code, "E7804");

    // Correct password unlocks the verified CollectManifestV1 form.
    const formState = await controller.inspectManifest("ops-passphrase-2026");
    if (formState.phase !== "form") {
      assert.fail(`expected form phase, got ${formState.phase}`);
    }
    assert.equal(formState.manifest.fields.length, 3);

    // Submit text + multiline + inline file answer.
    const fileBytes = new TextEncoder().encode("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMockKey");
    const submitted = await controller.submitAnswers([
      { kind: "text", name: "api_key", value: secretAnswer },
      { kind: "text", name: "notes", value: "line 1\nline 2" },
      {
        kind: "file",
        name: "pubkey",
        file_name: "id_ed25519.pub",
        mime: "text/plain",
        bytes: fileBytes,
      },
    ]);

    assert.equal(submitted.phase, "submitted");
    assert.equal(submittedBlobs.length, 1);
    const wireText = new TextDecoder().decode(submittedBlobs[0]);
    assert.ok(!wireText.includes(secretAnswer), "wire submission must never contain plaintext secret");
    assert.ok(
      !wireText.includes("AAAAC3NzaC1lZDI1NTE5"),
      "wire submission must never contain plaintext file content",
    );
  });

  it("enforces required fields, single-line constraints, 32,764-byte inline cap, and kind mismatch", async () => {
    const manifest = sampleInspectedManifest();

    const missingRequired = validateResponderAnswers(manifest, [
      { kind: "text", name: "api_key", value: "token" },
    ]);
    if (missingRequired.ok) {
      assert.fail("expected missing required field error");
    }
    assert.match(missingRequired.error, /E7823/);

    const newlineInSecret = validateResponderAnswers(manifest, [
      { kind: "text", name: "api_key", value: "line1\nline2" },
      {
        kind: "file",
        name: "pubkey",
        file_name: "k.pub",
        mime: "text/plain",
        bytes: new Uint8Array([1, 2, 3]),
      },
    ]);
    if (newlineInSecret.ok) {
      assert.fail("expected newline rejection for secret field");
    }
    assert.match(newlineInSecret.error, /E7823/);

    const oversized = validateResponderAnswers(manifest, [
      { kind: "text", name: "api_key", value: "token" },
      {
        kind: "file",
        name: "pubkey",
        file_name: "big.bin",
        mime: "application/octet-stream",
        bytes: new Uint8Array(MAX_REQUEST_SUBMISSION_BYTES + 1),
      },
    ]);
    if (oversized.ok) {
      assert.fail("expected oversized submission rejection");
    }
    assert.match(oversized.error, /E7814/);

    // Send link passed to Request portal must fail with E7822.
    const sendWasm: RequestWasmBridge = {
      parse_link_fragment_json() {
        return JSON.stringify(sampleRequestFragment({ kind: "send", is_collect: false }));
      },
      inspect_request_manifest_with_password_json() {
        throw new Error("must not be called");
      },
      seal_request_submission_json() {
        throw new Error("must not be called");
      },
    };
    const dummyTransport: RequestTransport = {
      async fetchManifest() {
        return new Uint8Array();
      },
      async submitSealed() {},
    };
    const ctrl = new RequestPortalController(sendWasm, dummyTransport);
    const mismatch = ctrl.initializeFromFragment("#1send-link");
    if (mismatch.phase !== "error") {
      assert.fail(`expected error phase, got ${mismatch.phase}`);
    }
    assert.equal(mismatch.code, "E7822");
  });

  it("posts sealed bytes to exact link-core intake path (<base>/<locator>/s) and maps HTTP 410 to E7821", async () => {
    assert.equal(
      buildRequestIntakeUrl(
        "https://vd.privatebase.test/l/v1/",
        "ffeeddccbbaa99887766554433221100",
      ),
      "https://vd.privatebase.test/l/v1/ffeeddccbbaa99887766554433221100/s",
    );

    const calls: Array<{ url: string; method: string | undefined; init: RequestInit | undefined }> =
      [];
    const mockFetch: typeof fetch = async (input, init) => {
      const url = typeof input === "string" ? input : input.toString();
      calls.push({ url, method: init?.method, init });
      return new Response(null, { status: 410 });
    };

    const transport = new HttpRequestTransport(mockFetch);
    await assert.rejects(
      transport.submitSealed(sampleRequestFragment(), new Uint8Array([1, 2, 3])),
      /E7821/,
    );
    assert.equal(calls.length, 1);
    assert.equal(calls[0]?.method, "POST");
    assert.equal(calls[0]?.init?.credentials, "omit");
    assert.equal(calls[0]?.init?.referrerPolicy, "no-referrer");
    assert.equal(calls[0]?.init?.cache, "no-store");
  });

  it("enforces strict CSP, read-only basepass.css linkage, zero innerHTML, and zero browser storage", () => {
    const html = fs.readFileSync(path.join(WEB_ROOT, "request/index.html"), "utf8");
    const portalTs = fs.readFileSync(path.join(WEB_ROOT, "request/portal.ts"), "utf8");
    const indexTs = fs.readFileSync(path.join(WEB_ROOT, "request/index.ts"), "utf8");

    assert.ok(
      html.includes(REQUEST_PORTAL_META_CSP),
      "request/index.html must embed exact strict CSP",
    );
    assert.match(html, /name="referrer"\s+content="no-referrer"/);
    assert.match(html, /name="robots"\s+content="noindex, nofollow"/);
    assert.match(html, /href="tokens\/basepass\.css"/);
    assert.equal(RECOMMENDED_REQUEST_HEADERS["Referrer-Policy"], "no-referrer");
    assert.equal(RECOMMENDED_REQUEST_HEADERS["Cache-Control"], "no-store");
    assert.equal(RECOMMENDED_REQUEST_HEADERS["X-Content-Type-Options"], "nosniff");
    assert.match(
      RECOMMENDED_REQUEST_HEADERS["Content-Security-Policy"] ?? "",
      /frame-ancestors 'none'/,
    );

    for (const [label, src] of [
      ["request/portal.ts", portalTs],
      ["request/index.ts", indexTs],
    ] as const) {
      assert.doesNotMatch(
        src,
        /\binnerHTML\b|\bouterHTML\b|\binsertAdjacentHTML\b/,
        `${label} must not use innerHTML`,
      );
      assert.doesNotMatch(
        src,
        /\blocalStorage\b|\bsessionStorage\b/,
        `${label} must not use Web Storage`,
      );
    }
  });
});
