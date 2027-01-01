// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

import assert from "node:assert/strict";
import { describe, it } from "node:test";

import { describeSendError, type OpenedSendBundle, type SendPayloadView } from "../send/portal.ts";
import { buildSendView, formatExpiry, formatFileSize, type SendView } from "../send/view_model.ts";

const NOW = Date.UTC(2027, 0, 1, 9, 0, 0);
const OPTS = { nowMs: NOW, locale: "en-GB", timeZone: "UTC" } as const;

function bundle(payload: SendPayloadView | undefined, extra?: Partial<OpenedSendBundle>): OpenedSendBundle {
  return {
    locator_hex: "00112233445566778899aabbccddeeff",
    title: "Wi-Fi password",
    kind: "rows",
    version: 3,
    built_at_ms: NOW,
    expires_at_ms: NOW + 7 * 24 * 3_600_000,
    ...(payload ? { send_payload: payload } : {}),
    entries: [],
    ...extra,
  };
}

/** Everything a reader could see, flattened to one string. */
function visibleText(view: SendView): string {
  return JSON.stringify(view);
}

function assertNoInternals(view: SendView): void {
  const text = visibleText(view);
  for (const leak of [
    "send_payloads",
    "payload_json",
    "attachment_ref",
    "schema_version",
    "send_kind",
    "00112233445566778899aabbccddeeff",
    "{\\\"",
  ]) {
    assert.ok(!text.includes(leak), `view must not expose ${leak}`);
  }
}

describe("Arxiph Send page view model", () => {
  it("renders a text Send as a titled, copyable message", () => {
    const view = buildSendView(
      bundle({ schema_version: 1, kind: "text", hide_sender: false, text: "test\nsecond line" }),
      OPTS,
    );
    assert.equal(view.title, "Wi-Fi password");
    assert.equal(view.kindLabel, "Text");
    assert.equal(view.senderLine, null);
    assert.equal(view.expiryLine, "Stops working 8 Jan 2027, 09:00 (in 7 days)");
    assert.match(view.snapshotLine, /^View only\./);
    assert.deepEqual(view.body, {
      type: "text",
      field: { id: "text", label: "Message", value: "test\nsecond line", concealed: false, multiline: true },
    });
    assertNoInternals(view);
  });

  it("renders a login Send as labelled fields with the password concealed", () => {
    const view = buildSendView(
      bundle({
        schema_version: 1,
        kind: "credential",
        hide_sender: true,
        username: "deploy-bot",
        password: "correct horse battery",
        notes: "Rotate after use",
      }),
      OPTS,
    );
    assert.equal(view.kindLabel, "Login");
    assert.equal(view.senderLine, "The sender chose not to show their name.");
    assert.equal(view.body.type, "credential");
    if (view.body.type !== "credential") return;
    assert.deepEqual(
      view.body.fields.map((f) => [f.label, f.concealed]),
      [
        ["Username", false],
        ["Password", true],
        ["Notes", false],
      ],
    );
    assertNoInternals(view);
  });

  it("omits empty login fields", () => {
    const view = buildSendView(
      bundle({ schema_version: 1, kind: "credential", hide_sender: false, password: "pw-only" }),
      OPTS,
    );
    assert.equal(view.body.type, "credential");
    if (view.body.type !== "credential") return;
    assert.deepEqual(view.body.fields.map((f) => f.label), ["Password"]);
  });

  it("renders a file Send with name, friendly size and type, and a download path", () => {
    const view = buildSendView(
      bundle(
        {
          schema_version: 1,
          kind: "file",
          hide_sender: false,
          file_name: "contract.pdf",
          file_mime: "application/pdf",
          file_size_bytes: 2_450_000,
          attachment_path: "files/ab12/contract.pdf",
        },
        { title: "Signed contract" },
      ),
      OPTS,
    );
    assert.equal(view.kindLabel, "File");
    assert.equal(view.body.type, "file");
    if (view.body.type !== "file") return;
    assert.equal(view.body.file.name, "contract.pdf");
    assert.equal(view.body.file.sizeLabel, "2.5 MB");
    assert.equal(view.body.file.typeLabel, "PDF document");
    assert.equal(view.body.file.entryPath, "files/ab12/contract.pdf");
    assertNoInternals(view);
  });

  it("shows an update-needed message for unknown kinds and newer payload schemas, never a dump", () => {
    for (const payload of [
      { schema_version: 1, kind: "passkey", hide_sender: false } as SendPayloadView,
      { schema_version: 2, kind: "text", hide_sender: false, text: "secret" } as SendPayloadView,
    ]) {
      const view = buildSendView(bundle(payload), OPTS);
      assert.equal(view.body.type, "update_needed");
      assert.equal(view.kindLabel, "Send");
      assert.ok(!visibleText(view).includes("secret"));
      assertNoInternals(view);
    }
  });

  it("falls back to a generic title when the sender gave none", () => {
    const view = buildSendView(
      bundle({ schema_version: 1, kind: "text", hide_sender: false, text: "x" }, { title: "  " }),
      OPTS,
    );
    assert.equal(view.title, "Text shared with you");
  });

  it("formats sizes and expiry in plain words", () => {
    assert.equal(formatFileSize(1), "1 byte");
    assert.equal(formatFileSize(999), "999 bytes");
    assert.equal(formatFileSize(1_500), "1.5 KB");
    assert.equal(formatFileSize(150_000_000), "150 MB");
    assert.equal(formatExpiry(null, OPTS), null);
    assert.equal(formatExpiry(NOW - 1, OPTS), "Expired");
    assert.equal(formatExpiry(NOW + 90 * 60_000, OPTS), "Stops working 1 Jan 2027, 10:30 (in 2 hours)");
  });

  it("describes every failure state in plain words without codes", () => {
    const cases: Array<[string, boolean, boolean, RegExp]> = [
      ["E7800", true, false, /expired/i],
      ["E7801", true, false, /withdrawn/i],
      ["E7806", true, false, /already been opened/i],
      ["E7803", false, false, /password/i],
      ["E7809", false, false, /incomplete/i],
      ["E7815", false, false, /doesn't work/i],
      ["E7802", false, true, /offline/i],
    ];
    for (const [code, gone, retryable, title] of cases) {
      const info = describeSendError(new Error(`${code}: detail`));
      assert.equal(info.gone, gone, code);
      assert.equal(info.retryable, retryable, code);
      assert.match(info.title, title, code);
      assert.doesNotMatch(`${info.title} ${info.message}`, /E\d{4}|fragment|locator|ML-DSA/);
    }
  });
});
