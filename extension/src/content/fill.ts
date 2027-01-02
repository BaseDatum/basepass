// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

/**
 * Stateless single-use credential input filler (`extension/src/content/fill.ts`).
 *
 * Security invariants (Wave 4 Contract §6.7.2):
 *   - Re-validates field visibility and eligibility right before writing so fields that
 *     turned hidden, disabled, or read-only are never filled.
 *   - Writes directly via native `HTMLInputElement.prototype.value` setter + bubbles
 *     `input` and `change` events (framework-compatible for React/Vue/Svelte/Angular).
 *   - Retains ZERO references to filled values after returning.
 */

import type { SingleUseFillInstruction } from "../shared/messages.ts";
import { isInputEligibleForAutofill } from "./detector.ts";
import type {
  ComputedStyleLike,
  DetectedCredentialGroup,
  InputElementLike,
  ViewportBoundsLike,
} from "./detector.ts";

export interface FillOutcome {
  readonly filledUsername: boolean;
  readonly filledSecret: boolean;
  readonly filledTotp: boolean;
}

function writeInputValueNatively(input: InputElementLike, nextValue: string): void {
  if (typeof HTMLInputElement !== "undefined" && input instanceof HTMLInputElement) {
    const descriptor = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value");
    if (descriptor?.set !== undefined) {
      descriptor.set.call(input, nextValue);
    } else {
      input.value = nextValue;
    }
  } else {
    input.value = nextValue;
  }

  if (typeof Event !== "undefined") {
    input.dispatchEvent(new Event("input", { bubbles: true, composed: true }));
    input.dispatchEvent(new Event("change", { bubbles: true, composed: true }));
  }
}

/**
 * Populate eligible fields in `group` using a single-use instruction returned by the
 * background worker in response to an explicit user click.
 */
export function applySingleUseFill(
  group: DetectedCredentialGroup,
  instruction: SingleUseFillInstruction,
  getComputedStyleFn?: (target: InputElementLike) => ComputedStyleLike | null,
  viewport?: ViewportBoundsLike | null,
): FillOutcome {
  let filledUsername = false;
  let filledSecret = false;
  let filledTotp = false;

  if (
    instruction.username !== null &&
    instruction.username.length > 0 &&
    group.usernameInput !== null &&
    isInputEligibleForAutofill(group.usernameInput, getComputedStyleFn, viewport)
  ) {
    writeInputValueNatively(group.usernameInput, instruction.username);
    filledUsername = true;
  }

  if (
    instruction.secret !== null &&
    instruction.secret.length > 0 &&
    group.passwordInput !== null &&
    isInputEligibleForAutofill(group.passwordInput, getComputedStyleFn, viewport)
  ) {
    writeInputValueNatively(group.passwordInput, instruction.secret);
    filledSecret = true;
  }

  if (
    instruction.totpCode !== null &&
    instruction.totpCode.length > 0 &&
    group.otpInput !== null &&
    isInputEligibleForAutofill(group.otpInput, getComputedStyleFn, viewport)
  ) {
    writeInputValueNatively(group.otpInput, instruction.totpCode);
    filledTotp = true;
  }

  return { filledUsername, filledSecret, filledTotp };
}
