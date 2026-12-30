// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";

import {
  classifyInputField,
  detectCredentialGroups,
  isInputEligibleForAutofill,
} from "../src/content/detector.ts";
import type { ComputedStyleLike, InputElementLike } from "../src/content/detector.ts";
import { applySingleUseFill } from "../src/content/fill.ts";
import { classifyPageSecurity } from "../src/shared/uri_policy.ts";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const CONTENT_DIR = path.resolve(__dirname, "../src/content");

interface MockInputConfig {
  type?: string;
  name?: string;
  id?: string;
  autocomplete?: string;
  placeholder?: string;
  disabled?: boolean;
  readOnly?: boolean;
  hidden?: boolean;
  isConnected?: boolean;
  form?: object | null;
  attrs?: Record<string, string>;
  width?: number;
  height?: number;
  style?: ComputedStyleLike;
}

class MockInput implements InputElementLike {
  readonly type: string;
  readonly name: string;
  readonly id: string;
  readonly autocomplete: string;
  readonly placeholder: string;
  readonly disabled: boolean;
  readonly readOnly: boolean;
  readonly hidden: boolean;
  readonly isConnected: boolean;
  readonly form: object | null;
  readonly style: ComputedStyleLike;
  private readonly attrs: Record<string, string>;
  private readonly width: number;
  private readonly height: number;
  value = "";
  readonly events: string[] = [];

  constructor(cfg: MockInputConfig = {}) {
    this.type = cfg.type ?? "text";
    this.name = cfg.name ?? "";
    this.id = cfg.id ?? "";
    this.autocomplete = cfg.autocomplete ?? "";
    this.placeholder = cfg.placeholder ?? "";
    this.disabled = cfg.disabled ?? false;
    this.readOnly = cfg.readOnly ?? false;
    this.hidden = cfg.hidden ?? false;
    this.isConnected = cfg.isConnected ?? true;
    this.form = cfg.form ?? null;
    this.attrs = cfg.attrs ?? {};
    this.width = cfg.width ?? 220;
    this.height = cfg.height ?? 36;
    this.style = cfg.style ?? { display: "block", visibility: "visible", opacity: "1" };
  }

  getAttribute(name: string): string | null {
    return this.attrs[name] ?? null;
  }

  getBoundingClientRect() {
    return { width: this.width, height: this.height };
  }

  dispatchEvent(event: Event): boolean {
    this.events.push(event.type);
    return true;
  }
}

describe("Content Script Zero-Secret & DOM Autofill Security", () => {
  it("contains zero secret-storage, ItemPayload, or WasmIpcClient references and uses Closed Shadow DOM", () => {
    const entries = fs.readdirSync(CONTENT_DIR, { withFileTypes: true });
    const tsFiles = entries.filter((e) => e.isFile() && e.name.endsWith(".ts"));
    assert.ok(tsFiles.length >= 4);

    const forbiddenPatterns = [
      /WasmIpcClient/,
      /basepass-wasm/,
      /localStorage/,
      /sessionStorage/,
      /chrome\.storage/,
      /browser\.storage/,
      /ItemPayload/,
      /mode:\s*["']open["']/,
    ];

    let foundClosedShadowDom = false;
    for (const file of tsFiles) {
      const source = fs.readFileSync(path.join(CONTENT_DIR, file.name), "utf8");
      for (const pattern of forbiddenPatterns) {
        assert.doesNotMatch(
          source,
          pattern,
          `Forbidden pattern ${pattern.source} found in extension/src/content/${file.name}`,
        );
      }
      if (/attachShadow\(\{\s*mode:\s*["']closed["']\s*\}\)/.test(source)) {
        foundClosedShadowDom = true;
      }
    }

    assert.equal(foundClosedShadowDom, true, "overlay.ts must attach a closed Shadow DOM");
  });

  it("refuses to detect or fill hidden, collapsed, disabled, readOnly, or aria-hidden inputs", () => {
    const getStyle = (el: InputElementLike): ComputedStyleLike => (el as MockInput).style;

    const hiddenType = new MockInput({ type: "hidden", name: "password" });
    const displayNone = new MockInput({
      type: "password",
      style: { display: "none", visibility: "visible", opacity: "1" },
    });
    const visibilityHidden = new MockInput({
      type: "password",
      style: { display: "block", visibility: "hidden", opacity: "1" },
    });
    const zeroOpacity = new MockInput({
      type: "password",
      style: { display: "block", visibility: "visible", opacity: "0" },
    });
    const zeroSize = new MockInput({ type: "password", width: 0, height: 0 });
    const ariaHidden = new MockInput({ type: "password", attrs: { "aria-hidden": "true" } });
    const readOnlyInput = new MockInput({ type: "password", readOnly: true });
    const disabledInput = new MockInput({ type: "password", disabled: true });

    for (const blocked of [
      hiddenType,
      displayNone,
      visibilityHidden,
      zeroOpacity,
      zeroSize,
      ariaHidden,
      readOnlyInput,
      disabledInput,
    ]) {
      assert.equal(isInputEligibleForAutofill(blocked, getStyle), false);
      assert.equal(classifyInputField(blocked, getStyle), "ignored");
    }

    const groups = detectCredentialGroups(
      [hiddenType, displayNone, visibilityHidden, zeroOpacity, zeroSize, ariaHidden, readOnlyInput, disabledInput],
      getStyle,
    );
    assert.equal(groups.length, 0);
  });

  it("detects visible login + OTP forms and applies single-use fills with bubbling input/change events", () => {
    const getStyle = (el: InputElementLike): ComputedStyleLike => (el as MockInput).style;
    const formObj = { id: "signin-form" };

    const userInput = new MockInput({
      type: "email",
      name: "email",
      autocomplete: "username",
      form: formObj,
    });
    const passInput = new MockInput({
      type: "password",
      name: "pass",
      autocomplete: "current-password",
      form: formObj,
    });
    const otpInput = new MockInput({
      type: "text",
      name: "totp",
      autocomplete: "one-time-code",
      form: formObj,
    });
    const honeypot = new MockInput({
      type: "password",
      name: "trap",
      form: formObj,
      width: 0,
      height: 0,
    });

    const groups = detectCredentialGroups([honeypot, userInput, passInput, otpInput], getStyle);
    assert.equal(groups.length, 1);
    const group = groups[0];
    if (group === undefined) {
      assert.fail("Expected one credential group");
    }

    const outcome = applySingleUseFill(
      group,
      { username: "alice@example.com", secret: "OneTimeFill!99", totpCode: "424242" },
      getStyle,
    );
    assert.deepEqual(outcome, {
      filledUsername: true,
      filledSecret: true,
      filledTotp: true,
    });
    assert.equal(userInput.value, "alice@example.com");
    assert.equal(passInput.value, "OneTimeFill!99");
    assert.equal(otpInput.value, "424242");
    assert.equal(honeypot.value, "");
    assert.deepEqual(passInput.events, ["input", "change"]);
  });

  it("classifies HTTPS, insecure HTTP, localhost, and cross-origin iframe security accurately", () => {
    const httpsTop = classifyPageSecurity("https://example.com/login", "https://example.com/login", true);
    assert.equal(httpsTop.eligible, true);
    assert.equal(httpsTop.secure, true);
    assert.equal(httpsTop.isInsecureHttp, false);
    assert.equal(httpsTop.warning, null);

    const httpRemote = classifyPageSecurity("http://example.com/login", "http://example.com/login", true);
    assert.equal(httpRemote.eligible, true);
    assert.equal(httpRemote.isInsecureHttp, true);
    assert.ok(httpRemote.warning !== null);

    const httpLocal = classifyPageSecurity("http://localhost:3000/login", "http://localhost:3000/login", true);
    assert.equal(httpLocal.eligible, true);
    assert.equal(httpLocal.isLocalhost, true);
    assert.equal(httpLocal.isInsecureHttp, false);

    const crossOrigin = classifyPageSecurity("https://shop.example/checkout", "https://auth.partner.example/embed", false);
    assert.equal(crossOrigin.eligible, true);
    assert.equal(crossOrigin.isCrossOriginFrame, true);
    assert.equal(crossOrigin.secure, false);
    assert.ok(crossOrigin.warning !== null);

    const jsScheme = classifyPageSecurity("javascript:alert(1)", "javascript:alert(1)", true);
    assert.equal(jsScheme.eligible, false);
  });
});
