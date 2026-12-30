// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

import assert from "node:assert/strict";
import { describe, it } from "node:test";

import {
  createPureTsWasmTestDouble,
  loadPairedModeWasm,
  wrapBasePassWasmExports,
} from "../src/wasm/loader.ts";
import type { RawBasePassWasmExports } from "../src/wasm/loader.ts";

describe("WASM Crypto Bridge, URI Matching & RP ID Validation", () => {
  const wasm = createPureTsWasmTestDouble();

  it("matches all six Bitwarden-compatible URI modes including multi-label PSL", () => {
    assert.equal(wasm.backend, "ts_fallback");
    assert.equal(wasm.supportedItemKindCount(), 7);

    // Domain mode
    assert.equal(
      wasm.matchUri("https://login.example.com/a", "https://app.example.com:8443/b", "domain"),
      true,
    );
    assert.equal(wasm.matchUri("example.com", "https://sub.example.com", "domain"), true);
    assert.equal(wasm.matchUri("https://example.com", "https://evil-example.com", "domain"), false);
    assert.equal(wasm.matchUri("https://a.bbc.co.uk", "https://b.bbc.co.uk", "domain"), true);
    assert.equal(wasm.matchUri("https://bbc.co.uk", "https://guardian.co.uk", "domain"), false);
    assert.equal(wasm.matchUri("https://co.uk", "https://bbc.co.uk", "domain"), false);
    assert.equal(wasm.matchUri("https://sub.alice.github.io", "https://alice.github.io", "domain"), true);
    assert.equal(wasm.matchUri("https://alice.github.io", "https://bob.github.io", "domain"), false);
    assert.equal(wasm.matchUri("https://github.io", "https://alice.github.io", "domain"), false);

    // Host mode
    assert.equal(wasm.matchUri("https://example.com/a", "https://example.com:443/b", "host"), true);
    assert.equal(wasm.matchUri("https://example.com", "https://sub.example.com", "host"), false);
    assert.equal(wasm.matchUri("https://example.com", "https://example.com:8443", "host"), false);

    // StartsWith, Exact, Regex, Never
    assert.equal(
      wasm.matchUri("https://example.com/admin", "https://example.com/admin/users", "starts_with"),
      true,
    );
    assert.equal(
      wasm.matchUri("https://example.com/login", "https://example.com/login", "exact"),
      true,
    );
    assert.equal(
      wasm.matchUri("https://example.com/login", "https://example.com/login/", "exact"),
      false,
    );
    assert.equal(
      wasm.matchUri("^https://[a-z]+\\.example\\.com/login$", "https://auth.example.com/login", "regular_expression"),
      true,
    );
    assert.equal(wasm.matchUri("https://example.com", "https://example.com", "never"), false);
  });

  it("extracts registrable domains and enforces strict WebAuthn Level 2/3 RP ID validation", () => {
    assert.equal(wasm.registrableDomain("login.bbc.co.uk"), "bbc.co.uk");
    assert.equal(wasm.registrableDomain("co.uk"), null);
    assert.equal(wasm.registrableDomain("sub.alice.github.io"), "alice.github.io");
    assert.equal(wasm.registrableDomain("github.io"), null);
    assert.equal(wasm.registrableDomain("127.0.0.1"), null);

    // Valid HTTPS & localhost RP IDs
    assert.equal(wasm.isValidRpId("example.com", "https://login.example.com:8443/auth"), true);
    assert.equal(wasm.isValidRpId("bbc.co.uk", "https://id.bbc.co.uk/signin"), true);
    assert.equal(wasm.isValidRpId("alice.github.io", "https://sub.alice.github.io/"), true);
    assert.equal(wasm.isValidRpId("localhost", "http://localhost:3000/login"), true);

    // Rejected attacks: HTTP non-localhost, public suffixes, label boundary, IPs, ports, trailing dots
    assert.equal(wasm.isValidRpId("example.com", "http://example.com/login"), false);
    assert.equal(wasm.isValidRpId("co.uk", "https://bbc.co.uk/"), false);
    assert.equal(wasm.isValidRpId("github.io", "https://alice.github.io/"), false);
    assert.equal(wasm.isValidRpId("example.com", "https://evil-example.com/"), false);
    assert.equal(wasm.isValidRpId("sub.example.com", "https://example.com/"), false);
    assert.equal(wasm.isValidRpId("127.0.0.1", "https://127.0.0.1/"), false);
    assert.equal(wasm.isValidRpId("example.com.", "https://example.com/"), false);
    assert.equal(wasm.isValidRpId("example.com:443", "https://example.com/"), false);
  });

  it("generates CSPRNG passwords, passphrases, and PINs and estimates strength without leaking secrets", () => {
    const pw = wasm.generateSecret({
      kind: "password",
      length: 24,
      uppercase: true,
      lowercase: true,
      digits: true,
      symbols: true,
      exclude_ambiguous: true,
    });
    assert.equal(pw.value.length, 24);
    assert.ok(pw.entropy_bits > 100);
    assert.doesNotMatch(pw.value, /[Il1O0|]/);

    const phrase = wasm.generateSecret({
      kind: "passphrase",
      word_count: 6,
      separator: "-",
      casing: "title_case",
      include_number: true,
    });
    assert.equal(phrase.value.split("-").length, 6);
    assert.match(phrase.value, /[0-9]/);

    const pin = wasm.generateSecret({ kind: "pin", length: 8 });
    assert.match(pin.value, /^\d{8}$/);

    const strongReport = wasm.estimateStrength(pw.value, ["example.com"]);
    assert.equal(strongReport.score, "very_strong");
    assert.doesNotMatch(JSON.stringify(strongReport), new RegExp(pw.value.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")));

    const weakReport = wasm.estimateStrength("password", []);
    assert.equal(weakReport.score, "very_weak");
  });

  it("wraps real wasm-bindgen export objects when loaded", async () => {
    const mockExports: RawBasePassWasmExports = {
      default: async () => undefined,
      basepass_wasm_version: () => "0.1.0",
      supported_item_kind_count: () => 7,
      match_uri: (s, t, m) => wasm.matchUri(s, t, m as "domain"),
      registrable_domain: (h) => wasm.registrableDomain(h) ?? undefined,
      is_valid_rp_id: (r, o) => wasm.isValidRpId(r, o),
      generate_secret_json: (cfg) => JSON.stringify(wasm.generateSecret(JSON.parse(cfg))),
      estimate_strength_json: (pw, inputs) =>
        JSON.stringify(wasm.estimateStrength(pw, JSON.parse(inputs))),
      totp_code_from_uri: () => JSON.stringify({ code: "123456", remaining_secs: 20, period: 30 }),
    };

    const wrapped = wrapBasePassWasmExports(mockExports);
    assert.equal(wrapped.backend, "wasm");
    assert.equal(wrapped.version(), "0.1.0");
    assert.equal(wrapped.totpCodeFromUri("otpauth://totp/test?secret=AAAA", 1000).code, "123456");

    const loaded = await loadPairedModeWasm({
      moduleUrl: "virtual://basepass_wasm.js",
      allowTsFallback: false,
      importer: async () => mockExports,
    });
    assert.equal(loaded.backend, "wasm");
  });
});
