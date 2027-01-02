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
import type {
  AncestorElementLike,
  ComputedStyleLike,
  InputElementLike,
  InputRectLike,
  ViewportBoundsLike,
} from "../src/content/detector.ts";
import { applySingleUseFill } from "../src/content/fill.ts";
import {
  evaluatePopupFillFrameSecurity,
  getTopPageUrl,
  isTopFrameContext,
} from "../src/content/index.ts";
import type { FrameWindowLike } from "../src/content/index.ts";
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
  parentElement?: AncestorElementLike | null;
  attrs?: Record<string, string>;
  width?: number;
  height?: number;
  left?: number;
  top?: number;
  right?: number;
  bottom?: number;
  checkVisibilityResult?: boolean;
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
  readonly parentElement: AncestorElementLike | null;
  readonly style: ComputedStyleLike;
  private readonly attrs: Record<string, string>;
  private readonly rect: InputRectLike;
  private readonly checkVisibilityResult: boolean | undefined;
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
    this.parentElement = cfg.parentElement ?? null;
    this.attrs = cfg.attrs ?? {};
    const rect: {
      width: number;
      height: number;
      left?: number;
      top?: number;
      right?: number;
      bottom?: number;
    } = {
      width: cfg.width ?? 220,
      height: cfg.height ?? 36,
    };
    if (cfg.left !== undefined) rect.left = cfg.left;
    if (cfg.top !== undefined) rect.top = cfg.top;
    if (cfg.right !== undefined) rect.right = cfg.right;
    if (cfg.bottom !== undefined) rect.bottom = cfg.bottom;
    this.rect = rect;
    this.checkVisibilityResult = cfg.checkVisibilityResult;
    this.style = cfg.style ?? { display: "block", visibility: "visible", opacity: "1" };
  }

  getAttribute(name: string): string | null {
    return this.attrs[name] ?? null;
  }

  getBoundingClientRect(): InputRectLike {
    return this.rect;
  }

  checkVisibility(): boolean {
    return this.checkVisibilityResult ?? true;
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
      /arxiph-wasm/,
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

  it("refuses tiny, near-invisible, CSS-clipped, collapsed-ancestor, and off-screen trap inputs (R1)", () => {
    const viewport: ViewportBoundsLike = { width: 1280, height: 720 };
    const getStyle = (el: InputElementLike): ComputedStyleLike =>
      (el as unknown as { style?: ComputedStyleLike }).style ?? {
        display: "block",
        visibility: "visible",
        opacity: "1",
      };

    const collapsedWrapper: AncestorElementLike & { readonly style: ComputedStyleLike } = {
      hidden: false,
      parentElement: null,
      style: { display: "block", visibility: "visible", opacity: "1", overflow: "hidden" },
      getAttribute: () => null,
      getBoundingClientRect: () => ({ width: 0, height: 0, left: 0, top: 0 }),
    };

    const tiny2x2 = new MockInput({ type: "password", width: 2, height: 2, left: 20, top: 20 });
    const faintOpacity = new MockInput({
      type: "password",
      left: 20,
      top: 20,
      style: { display: "block", visibility: "visible", opacity: "0.02" },
    });
    const srOnlyClip = new MockInput({
      type: "password",
      left: 20,
      top: 20,
      style: {
        display: "block",
        visibility: "visible",
        opacity: "1",
        clip: "rect(0px, 0px, 0px, 0px)",
      },
    });
    const clipPathHidden = new MockInput({
      type: "password",
      left: 20,
      top: 20,
      style: { display: "block", visibility: "visible", opacity: "1", clipPath: "inset(50%)" },
    });
    const offscreenLeft = new MockInput({ type: "password", left: -9999, top: 20 });
    const offscreenRight = new MockInput({ type: "password", left: 1500, top: 20 });
    const offscreenTop = new MockInput({ type: "password", left: 20, top: -500 });
    const offscreenBottom = new MockInput({ type: "password", left: 20, top: 900 });
    const hiddenByAncestor = new MockInput({
      type: "password",
      left: 20,
      top: 20,
      parentElement: collapsedWrapper,
    });
    const browserInvisible = new MockInput({
      type: "password",
      left: 20,
      top: 20,
      checkVisibilityResult: false,
    });

    for (const trap of [
      tiny2x2,
      faintOpacity,
      srOnlyClip,
      clipPathHidden,
      offscreenLeft,
      offscreenRight,
      offscreenTop,
      offscreenBottom,
      hiddenByAncestor,
      browserInvisible,
    ]) {
      assert.equal(isInputEligibleForAutofill(trap, getStyle, viewport), false);
      assert.equal(classifyInputField(trap, getStyle, viewport), "ignored");
    }

    // Even a normal-sized input inside a tiny 2x2 iframe viewport must be refused.
    const visibleInput = new MockInput({ type: "password", left: 20, top: 40, width: 220, height: 36 });
    assert.equal(isInputEligibleForAutofill(visibleInput, getStyle, { width: 2, height: 2 }), false);
    assert.equal(isInputEligibleForAutofill(visibleInput, getStyle, viewport), true);
  });

  it("never falls back to referrer/location in cross-origin iframes and rejects non-top APPLY_FILL_FROM_POPUP (R1)", () => {
    const crossOriginTop = {
      get location(): { readonly href: string } {
        throw new Error("SecurityError: Blocked a frame with origin from accessing a cross-origin frame.");
      },
      top: null,
    } as unknown as FrameWindowLike;
    const iframeWindow: FrameWindowLike = {
      top: crossOriginTop,
      location: { href: "https://attacker.example/embed" },
    };

    assert.equal(isTopFrameContext(iframeWindow), false);
    assert.equal(getTopPageUrl(iframeWindow), null);

    // Unreadable top-frame URL fails closed as cross-origin.
    const sec = classifyPageSecurity(null, "https://attacker.example/embed", false);
    assert.equal(sec.eligible, false);
    assert.equal(sec.isCrossOriginFrame, true);
    assert.equal(sec.secure, false);

    // Even if an attacker iframe has identical pageUrl & frameUrl (no-referrer / self-navigation),
    // `isTopFrame: false` MUST unconditionally reject popup/shortcut fills!
    const noReferrerBypass = evaluatePopupFillFrameSecurity(
      "https://attacker.example/embed",
      "https://attacker.example/embed",
      false,
      false,
    );
    assert.equal(noReferrerBypass.allowed, false);
  });
});
