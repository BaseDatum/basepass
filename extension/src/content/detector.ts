// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

/**
 * Pure, stateless DOM form and credential input field detector.
 *
 * Security invariants:
 *   - Never touches or caches credential values.
 *   - Strictly rejects hidden, zero-size, disabled, readOnly, inert, or aria-hidden inputs
 *     so hidden honeypot or off-screen fields are never autofilled.
 */

export type DetectedFieldKind = "username" | "password" | "new_password" | "otp" | "ignored";

export interface InputRectLike {
  readonly width: number;
  readonly height: number;
  readonly left?: number;
  readonly bottom?: number;
}

export interface ComputedStyleLike {
  readonly display: string;
  readonly visibility: string;
  readonly opacity: string;
}

/** Narrow structural interface satisfied by DOM `HTMLInputElement` and lightweight test mocks. */
export interface InputElementLike {
  readonly type: string;
  readonly name: string;
  readonly id: string;
  readonly autocomplete: string;
  readonly placeholder: string;
  readonly disabled: boolean;
  readonly readOnly: boolean;
  readonly hidden?: boolean;
  readonly isConnected?: boolean;
  readonly form?: object | null;
  value: string;
  getAttribute(name: string): string | null;
  getBoundingClientRect(): InputRectLike;
  dispatchEvent(event: Event): boolean;
}

export interface DetectedCredentialGroup {
  readonly formKey: object | null;
  readonly usernameInput: InputElementLike | null;
  readonly passwordInput: InputElementLike | null;
  readonly otpInput: InputElementLike | null;
  readonly anchorInput: InputElementLike;
}

const USERNAME_HINTS = ["user", "login", "email", "mail", "account", "identifier", "handle"];
const OTP_HINTS = ["otp", "totp", "2fa", "mfa", "passcode", "verification", "authcode", "token"];

function getStyleForElement(
  el: InputElementLike,
  getComputedStyleFn?: (target: InputElementLike) => ComputedStyleLike | null,
): ComputedStyleLike | null {
  if (getComputedStyleFn !== undefined) {
    return getComputedStyleFn(el);
  }
  if (typeof globalThis.getComputedStyle === "function" && typeof Element !== "undefined" && el instanceof Element) {
    return globalThis.getComputedStyle(el);
  }
  return null;
}

/**
 * Determine whether `input` is visible, interactive, and safe to autofill.
 * Fails closed on hidden, collapsed, disabled, readOnly, or `aria-hidden="true"` fields.
 */
export function isInputEligibleForAutofill(
  input: InputElementLike,
  getComputedStyleFn?: (target: InputElementLike) => ComputedStyleLike | null,
): boolean {
  const inputType = (input.type || "text").toLowerCase();
  if (
    inputType === "hidden" ||
    inputType === "submit" ||
    inputType === "button" ||
    inputType === "checkbox" ||
    inputType === "radio" ||
    inputType === "file" ||
    inputType === "image" ||
    inputType === "reset" ||
    inputType === "range" ||
    inputType === "color"
  ) {
    return false;
  }

  if (input.disabled || input.readOnly || input.hidden === true) {
    return false;
  }

  if (input.isConnected === false) {
    return false;
  }

  if (input.getAttribute("aria-hidden") === "true" || input.getAttribute("inert") !== null) {
    return false;
  }

  const style = getStyleForElement(input, getComputedStyleFn);
  if (style !== null) {
    if (style.display === "none" || style.visibility === "hidden" || style.visibility === "collapse") {
      return false;
    }
    const opacity = Number.parseFloat(style.opacity);
    if (Number.isFinite(opacity) && opacity <= 0.01) {
      return false;
    }
  }

  const rect = input.getBoundingClientRect();
  if (rect.width <= 1 || rect.height <= 1) {
    return false;
  }

  return true;
}

/** Classify a single eligible `<input>` element as username, password, OTP, or ignored. */
export function classifyInputField(
  input: InputElementLike,
  getComputedStyleFn?: (target: InputElementLike) => ComputedStyleLike | null,
): DetectedFieldKind {
  if (!isInputEligibleForAutofill(input, getComputedStyleFn)) {
    return "ignored";
  }

  const type = (input.type || "text").toLowerCase();
  const ac = (input.autocomplete || input.getAttribute("autocomplete") || "").toLowerCase();
  const combinedHint = `${input.name} ${input.id} ${input.placeholder} ${input.getAttribute("aria-label") ?? ""}`.toLowerCase();

  if (ac.includes("one-time-code")) {
    return "otp";
  }

  if (type === "password") {
    if (ac.includes("new-password")) {
      return "new_password";
    }
    return "password";
  }

  if (ac.includes("username") || ac.includes("email") || type === "email") {
    return "username";
  }

  const inputMode = (input.getAttribute("inputmode") ?? "").toLowerCase();
  const maxLengthAttr = input.getAttribute("maxlength");
  const maxLength = maxLengthAttr !== null ? Number.parseInt(maxLengthAttr, 10) : Number.NaN;
  if (
    (type === "text" || type === "tel" || type === "number") &&
    (OTP_HINTS.some((hint) => combinedHint.includes(hint)) ||
      (inputMode === "numeric" && maxLength >= 5 && maxLength <= 8))
  ) {
    return "otp";
  }

  if (
    (type === "text" || type === "tel") &&
    USERNAME_HINTS.some((hint) => combinedHint.includes(hint))
  ) {
    return "username";
  }

  return "ignored";
}

/**
 * Group eligible `<input>` elements into logical login / OTP credential groups.
 */
export function detectCredentialGroups(
  inputs: readonly InputElementLike[],
  getComputedStyleFn?: (target: InputElementLike) => ComputedStyleLike | null,
): DetectedCredentialGroup[] {
  const buckets = new Map<
    object | string,
    {
      formKey: object | null;
      usernameInput: InputElementLike | null;
      passwordInput: InputElementLike | null;
      otpInput: InputElementLike | null;
    }
  >();

  let orphanCounter = 0;
  let lastOrphanKey: string | null = null;

  for (const input of inputs) {
    const kind = classifyInputField(input, getComputedStyleFn);
    if (kind === "ignored") {
      continue;
    }

    const form = input.form ?? null;
    let bucketKey: object | string;
    if (form !== null) {
      bucketKey = form;
      lastOrphanKey = null;
    } else if (lastOrphanKey !== null) {
      bucketKey = lastOrphanKey;
    } else {
      orphanCounter += 1;
      lastOrphanKey = `orphan-${orphanCounter}`;
      bucketKey = lastOrphanKey;
    }

    let bucket = buckets.get(bucketKey);
    if (bucket === undefined) {
      bucket = {
        formKey: form,
        usernameInput: null,
        passwordInput: null,
        otpInput: null,
      };
      buckets.set(bucketKey, bucket);
    }

    if (kind === "username" && bucket.usernameInput === null) {
      bucket.usernameInput = input;
    } else if ((kind === "password" || kind === "new_password") && bucket.passwordInput === null) {
      bucket.passwordInput = input;
    } else if (kind === "otp" && bucket.otpInput === null) {
      bucket.otpInput = input;
    }
  }

  const groups: DetectedCredentialGroup[] = [];
  for (const bucket of buckets.values()) {
    const anchor = bucket.usernameInput ?? bucket.passwordInput ?? bucket.otpInput;
    if (anchor === null) {
      continue;
    }
    groups.push({
      formKey: bucket.formKey,
      usernameInput: bucket.usernameInput,
      passwordInput: bucket.passwordInput,
      otpInput: bucket.otpInput,
      anchorInput: anchor,
    });
  }
  return groups;
}
