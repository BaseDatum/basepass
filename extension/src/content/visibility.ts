// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

/**
 * Visibility, geometry, and viewport bounds checks for DOM credential inputs
 * (`extension/src/content/visibility.ts`).
 *
 * Security invariants:
 *   - Strictly rejects hidden, tiny, transparent, CSS-clipped, off-screen, disabled,
 *     readOnly, inert, or aria-hidden inputs (and inputs inside hidden or zero-size
 *     overflow-clipped ancestors) so honeypot or off-screen fields are never autofilled.
 *   - Zero references to credential values, browser storage, or WASM clients.
 */

/** Minimum visible CSS pixel dimensions required to consider an input interactive. */
export const MIN_INPUT_WIDTH_PX = 12;
export const MIN_INPUT_HEIGHT_PX = 12;
/** Minimum computed opacity required so near-invisible trap inputs are refused. */
export const MIN_INPUT_OPACITY = 0.1;

const MAX_ANCESTOR_DEPTH = 32;
const ZERO_CLIP_RECT_RE = /^rect\(\s*0(?:px)?[\s,]+0(?:px)?[\s,]+0(?:px)?[\s,]+0(?:px)?\s*\)$/i;
const HIDDEN_CLIP_PATH_RE =
  /^(?:inset\(\s*(?:50%|100%)|polygon\(\s*0(?:px)?\s+0(?:px)?\s*\)|circle\(\s*0(?:px|%)?\s*\))/i;

export interface InputRectLike {
  readonly width: number;
  readonly height: number;
  readonly top?: number;
  readonly right?: number;
  readonly bottom?: number;
  readonly left?: number;
}

export interface ViewportBoundsLike {
  readonly width: number;
  readonly height: number;
}

export interface ComputedStyleLike {
  readonly display: string;
  readonly visibility: string;
  readonly opacity: string;
  readonly clip?: string;
  readonly clipPath?: string;
  readonly overflow?: string;
  readonly overflowX?: string;
  readonly overflowY?: string;
}

/** Narrow structural interface for ancestor elements walked during visibility checks. */
export interface AncestorElementLike {
  readonly hidden?: boolean;
  readonly parentElement?: AncestorElementLike | null;
  getAttribute(name: string): string | null;
  getBoundingClientRect(): InputRectLike;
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
  readonly parentElement?: AncestorElementLike | null;
  value: string;
  getAttribute(name: string): string | null;
  getBoundingClientRect(): InputRectLike;
  checkVisibility?(options?: {
    readonly checkOpacity?: boolean;
    readonly checkVisibilityCSS?: boolean;
  }): boolean;
  dispatchEvent(event: Event): boolean;
}

function getStyleForTarget(
  el: InputElementLike | AncestorElementLike,
  getComputedStyleFn?: (target: InputElementLike) => ComputedStyleLike | null,
): ComputedStyleLike | null {
  if (getComputedStyleFn !== undefined) {
    return getComputedStyleFn(el as InputElementLike);
  }
  if (
    typeof globalThis.getComputedStyle === "function" &&
    typeof Element !== "undefined" &&
    el instanceof Element
  ) {
    return globalThis.getComputedStyle(el);
  }
  return null;
}

function isStyleHidden(style: ComputedStyleLike): boolean {
  if (
    style.display === "none" ||
    style.visibility === "hidden" ||
    style.visibility === "collapse"
  ) {
    return true;
  }
  const opacity = Number.parseFloat(style.opacity);
  if (Number.isFinite(opacity) && opacity < MIN_INPUT_OPACITY) {
    return true;
  }
  if (style.clip !== undefined && ZERO_CLIP_RECT_RE.test(style.clip.trim())) {
    return true;
  }
  if (style.clipPath !== undefined && HIDDEN_CLIP_PATH_RE.test(style.clipPath.trim())) {
    return true;
  }
  return false;
}

function resolveViewport(viewport?: ViewportBoundsLike | null): ViewportBoundsLike | null {
  if (viewport !== undefined) {
    return viewport;
  }
  if (
    typeof window !== "undefined" &&
    typeof window.innerWidth === "number" &&
    typeof window.innerHeight === "number"
  ) {
    return { width: window.innerWidth, height: window.innerHeight };
  }
  return null;
}

function isRectVisibleInViewport(
  rect: InputRectLike,
  viewport: ViewportBoundsLike | null,
): boolean {
  if (
    !Number.isFinite(rect.width) ||
    !Number.isFinite(rect.height) ||
    rect.width < MIN_INPUT_WIDTH_PX ||
    rect.height < MIN_INPUT_HEIGHT_PX
  ) {
    return false;
  }

  const left =
    rect.left !== undefined
      ? rect.left
      : rect.right !== undefined
        ? rect.right - rect.width
        : undefined;
  const right =
    rect.right !== undefined
      ? rect.right
      : rect.left !== undefined
        ? rect.left + rect.width
        : undefined;
  const top =
    rect.top !== undefined
      ? rect.top
      : rect.bottom !== undefined
        ? rect.bottom - rect.height
        : undefined;
  const bottom =
    rect.bottom !== undefined
      ? rect.bottom
      : rect.top !== undefined
        ? rect.top + rect.height
        : undefined;

  if (right !== undefined && (!Number.isFinite(right) || right < MIN_INPUT_WIDTH_PX)) {
    return false;
  }
  if (bottom !== undefined && (!Number.isFinite(bottom) || bottom < MIN_INPUT_HEIGHT_PX)) {
    return false;
  }

  if (viewport !== null) {
    if (
      !Number.isFinite(viewport.width) ||
      !Number.isFinite(viewport.height) ||
      viewport.width < MIN_INPUT_WIDTH_PX ||
      viewport.height < MIN_INPUT_HEIGHT_PX
    ) {
      return false;
    }
    if (left !== undefined && right !== undefined) {
      if (!Number.isFinite(left) || !Number.isFinite(right)) {
        return false;
      }
      const visibleWidth = Math.min(viewport.width, right) - Math.max(0, left);
      if (visibleWidth < MIN_INPUT_WIDTH_PX) {
        return false;
      }
    }
    if (top !== undefined && bottom !== undefined) {
      if (!Number.isFinite(top) || !Number.isFinite(bottom)) {
        return false;
      }
      const visibleHeight = Math.min(viewport.height, bottom) - Math.max(0, top);
      if (visibleHeight < MIN_INPUT_HEIGHT_PX) {
        return false;
      }
    }
  }

  return true;
}

function hasHiddenOrCollapsedAncestor(
  input: InputElementLike,
  getComputedStyleFn?: (target: InputElementLike) => ComputedStyleLike | null,
): boolean {
  let parent = input.parentElement ?? null;
  let depth = 0;
  while (parent !== null && depth < MAX_ANCESTOR_DEPTH) {
    if (
      parent.hidden === true ||
      parent.getAttribute("aria-hidden") === "true" ||
      parent.getAttribute("inert") !== null
    ) {
      return true;
    }
    const parentStyle = getStyleForTarget(parent, getComputedStyleFn);
    if (parentStyle !== null) {
      if (isStyleHidden(parentStyle)) {
        return true;
      }
      const clips =
        parentStyle.overflow === "hidden" ||
        parentStyle.overflow === "clip" ||
        parentStyle.overflowX === "hidden" ||
        parentStyle.overflowX === "clip" ||
        parentStyle.overflowY === "hidden" ||
        parentStyle.overflowY === "clip";
      if (clips) {
        const parentRect = parent.getBoundingClientRect();
        if (
          !Number.isFinite(parentRect.width) ||
          !Number.isFinite(parentRect.height) ||
          parentRect.width < MIN_INPUT_WIDTH_PX ||
          parentRect.height < MIN_INPUT_HEIGHT_PX
        ) {
          return true;
        }
      }
    }
    parent = parent.parentElement ?? null;
    depth += 1;
  }
  return false;
}

/**
 * Determine whether `input` is visible, on-screen, interactive, and safe to autofill.
 * Fails closed on hidden, tiny, transparent, CSS-clipped, off-screen, disabled, readOnly,
 * inert, or `aria-hidden="true"` fields (and hidden/collapsed ancestors).
 */
export function isInputEligibleForAutofill(
  input: InputElementLike,
  getComputedStyleFn?: (target: InputElementLike) => ComputedStyleLike | null,
  viewport?: ViewportBoundsLike | null,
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

  if (typeof input.checkVisibility === "function") {
    if (!input.checkVisibility({ checkOpacity: true, checkVisibilityCSS: true })) {
      return false;
    }
  }

  const style = getStyleForTarget(input, getComputedStyleFn);
  if (style !== null && isStyleHidden(style)) {
    return false;
  }

  if (hasHiddenOrCollapsedAncestor(input, getComputedStyleFn)) {
    return false;
  }

  const rect = input.getBoundingClientRect();
  return isRectVisibleInViewport(rect, resolveViewport(viewport));
}
