// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

/**
 * Isolated Closed Shadow DOM inline autofill menu & autosave prompt (`extension/src/content/overlay.ts`).
 *
 * Security & visual invariants:
 *   - Uses `attachShadow({ mode: "closed" })` so page scripts cannot inspect, click, or
 *     tamper with CiphArx autofill or save-login UI elements.
 *   - Imports `tokens/cipharx.css` via extension URL and uses canonical `--cx-*` CSS
 *     variables (Faience turquoise, Obsidian Ink, Bone; zero raw brand hex overrides).
 *   - Renders ONLY non-secret metadata (`MatchCandidate`: title, subtitle, badges).
 *   - Pairs every warning/status indicator with an inline SVG icon + visible text (WCAG 1.4.1).
 *   - Displays an explicit warning + confirmation toggle on unencrypted `http://` pages or
 *     cross-origin iframes before requesting a single-use fill from the background worker.
 */

import type { MatchCandidate } from "../shared/messages.ts";
import type { PageSecurityClassification } from "../shared/uri_policy.ts";

export interface OverlayRenderState {
  readonly paired: boolean;
  readonly locked: boolean;
  readonly hostAvailable: boolean;
  readonly security: PageSecurityClassification;
  readonly matches: readonly MatchCandidate[];
  readonly error?: string;
}

export interface OverlaySelectRequest {
  readonly vaultId: string;
  readonly itemId: string;
  readonly allowInsecureHttp: boolean;
}

export interface OverlaySavePrompt {
  readonly title: string;
  readonly username: string;
  readonly onConfirmSave: () => void;
  readonly onDismiss: () => void;
}

export interface InlineAutofillOverlayOptions {
  readonly tokensCssUrl: string | null;
  readonly onSelectFill: (request: OverlaySelectRequest) => void;
}

const OVERLAY_STYLES = `
:host {
  all: initial;
  position: fixed;
  z-index: 2147483647;
  font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
  color: var(--cx-text);
}
.cx-menu {
  width: 300px;
  max-height: 320px;
  overflow-y: auto;
  background: var(--cx-surface);
  color: var(--cx-text);
  border: 1px solid var(--cx-border);
  border-radius: var(--cx-radius-lg, 12px);
  box-shadow: 0 12px 32px var(--cx-scrim);
  padding: 6px;
  box-sizing: border-box;
}
.cx-header {
  display: flex;
  align-items: center;
  justify-content: space-between;
  padding: 6px 8px;
  border-bottom: 1px solid var(--cx-border);
  margin-bottom: 6px;
  font-size: 12px;
  font-weight: 600;
  color: var(--cx-text-muted);
}
.cx-brand {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  color: var(--cx-text);
}
.cx-warning {
  display: flex;
  align-items: flex-start;
  gap: 8px;
  padding: 8px;
  margin-bottom: 6px;
  border-radius: var(--cx-radius-md, 8px);
  background: var(--cx-warning-bg);
  color: var(--cx-warning);
  font-size: 12px;
  line-height: 1.35;
}
.cx-warning-danger {
  background: var(--cx-danger-bg);
  color: var(--cx-danger);
}
.cx-confirm-row {
  display: flex;
  align-items: center;
  gap: 6px;
  padding: 4px 8px 8px;
  font-size: 12px;
  color: var(--cx-text);
}
.cx-item {
  width: 100%;
  display: flex;
  flex-direction: column;
  align-items: flex-start;
  gap: 2px;
  padding: 8px 10px;
  border: none;
  border-radius: var(--cx-radius-md, 8px);
  background: transparent;
  color: var(--cx-text);
  cursor: pointer;
  text-align: left;
  min-height: var(--cx-touch-target-min, 44px);
  box-sizing: border-box;
}
.cx-item:hover {
  background: var(--cx-hover);
}
.cx-item:active {
  background: var(--cx-pressed);
}
.cx-item:focus-visible {
  outline: 2px solid var(--cx-primary);
  outline-offset: -2px;
}
.cx-item-title {
  font-size: 13px;
  font-weight: 600;
  color: var(--cx-text);
}
.cx-item-sub {
  font-size: 12px;
  color: var(--cx-text-muted);
}
.cx-badges {
  display: inline-flex;
  gap: 6px;
  margin-top: 2px;
  font-size: 11px;
  color: var(--cx-primary);
}
.cx-empty {
  padding: 12px 10px;
  font-size: 12px;
  color: var(--cx-text-muted);
  display: flex;
  align-items: center;
  gap: 8px;
}
.cx-save-body {
  display: flex;
  flex-direction: column;
  gap: 8px;
  padding: 6px 8px 8px;
  font-size: 12px;
  color: var(--cx-text);
}
.cx-save-actions {
  display: flex;
  gap: 8px;
  margin-top: 2px;
}
.cx-save-btn {
  flex: 1;
  min-height: 34px;
  padding: 6px 10px;
  border-radius: var(--cx-radius-md, 8px);
  border: 1px solid var(--cx-border);
  background: var(--cx-surface-muted);
  color: var(--cx-text);
  font-size: 12px;
  font-weight: 600;
  cursor: pointer;
}
.cx-save-btn-primary {
  background: var(--cx-primary);
  color: var(--cx-primary-fg);
  border-color: var(--cx-primary);
}
.cx-save-btn:focus-visible {
  outline: 2px solid var(--cx-primary);
  outline-offset: 1px;
}
`;

function createSvgIcon(pathD: string): SVGSVGElement {
  const ns = "http://www.w3.org/2000/svg";
  const svg = document.createElementNS(ns, "svg");
  svg.setAttribute("viewBox", "0 0 24 24");
  svg.setAttribute("width", "14");
  svg.setAttribute("height", "14");
  svg.setAttribute("fill", "none");
  svg.setAttribute("stroke", "currentColor");
  svg.setAttribute("stroke-width", "2");
  svg.setAttribute("aria-hidden", "true");
  const path = document.createElementNS(ns, "path");
  path.setAttribute("d", pathD);
  svg.appendChild(path);
  return svg;
}

/**
 * Closed Shadow DOM inline menu anchored beneath the active credential `<input>`.
 */
export class InlineAutofillOverlay {
  private readonly tokensCssUrl: string | null;
  private readonly onSelectFill: (request: OverlaySelectRequest) => void;
  private host: HTMLDivElement | null = null;
  private shadow: ShadowRoot | null = null;
  private container: HTMLDivElement | null = null;
  private insecureHttpConfirmed = false;

  constructor(options: InlineAutofillOverlayOptions) {
    this.tokensCssUrl = options.tokensCssUrl;
    this.onSelectFill = options.onSelectFill;
  }

  /** Render or update the closed Shadow DOM menu positioned below `anchorRect`. */
  show(anchorRect: { readonly left: number; readonly bottom: number }, state: OverlayRenderState): void {
    this.ensureMounted();
    if (this.host === null || this.container === null) {
      return;
    }

    const left = Math.max(8, Math.round(anchorRect.left));
    const top = Math.max(8, Math.round(anchorRect.bottom + 6));
    this.host.style.right = "";
    this.host.style.left = `${left}px`;
    this.host.style.top = `${top}px`;
    this.host.style.display = "block";

    this.insecureHttpConfirmed = false;
    this.renderContents(state);
  }

  /**
   * Render a quiet top-right Closed Shadow DOM save-login prompt after a user submits a
   * login form. Never displays the password value; requires a trusted user click to save.
   */
  showSavePrompt(prompt: OverlaySavePrompt): void {
    this.ensureMounted();
    if (this.host === null || this.container === null) {
      return;
    }

    this.host.style.left = "";
    this.host.style.right = "16px";
    this.host.style.top = "16px";
    this.host.style.display = "block";

    const root = this.container;
    root.textContent = "";

    const header = document.createElement("div");
    header.className = "cx-header";

    const brand = document.createElement("span");
    brand.className = "cx-brand";
    brand.appendChild(createSvgIcon("M12 2L4 5v6c0 5 3.4 9.7 8 11 4.6-1.3 8-6 8-11V5l-8-3z"));
    const brandLabel = document.createElement("span");
    brandLabel.textContent = "Save Login to CiphArx?";
    brand.appendChild(brandLabel);
    header.appendChild(brand);
    root.appendChild(header);

    const body = document.createElement("div");
    body.className = "cx-save-body";

    const titleEl = document.createElement("span");
    titleEl.className = "cx-item-title";
    titleEl.textContent = prompt.title;
    body.appendChild(titleEl);

    if (prompt.username.length > 0) {
      const userEl = document.createElement("span");
      userEl.className = "cx-item-sub";
      userEl.textContent = prompt.username;
      body.appendChild(userEl);
    }

    const actions = document.createElement("div");
    actions.className = "cx-save-actions";

    const saveBtn = document.createElement("button");
    saveBtn.type = "button";
    saveBtn.className = "cx-save-btn cx-save-btn-primary";
    saveBtn.textContent = "Save";
    saveBtn.addEventListener("click", (ev) => {
      ev.preventDefault();
      ev.stopPropagation();
      if (!ev.isTrusted) {
        return;
      }
      prompt.onConfirmSave();
      this.hide();
    });

    const dismissBtn = document.createElement("button");
    dismissBtn.type = "button";
    dismissBtn.className = "cx-save-btn";
    dismissBtn.textContent = "Not now";
    dismissBtn.addEventListener("click", (ev) => {
      ev.preventDefault();
      ev.stopPropagation();
      prompt.onDismiss();
      this.hide();
    });

    actions.appendChild(saveBtn);
    actions.appendChild(dismissBtn);
    body.appendChild(actions);
    root.appendChild(body);
  }

  /** Hide and clear rendered metadata items from the closed Shadow DOM. */
  hide(): void {
    this.insecureHttpConfirmed = false;
    if (this.container !== null) {
      this.container.textContent = "";
    }
    if (this.host !== null) {
      this.host.style.display = "none";
    }
  }

  /** Detach the host element from the page DOM completely. */
  destroy(): void {
    this.hide();
    if (this.host !== null) {
      this.host.remove();
    }
    this.host = null;
    this.shadow = null;
    this.container = null;
  }

  private ensureMounted(): void {
    if (this.host !== null && this.shadow !== null && this.container !== null) {
      return;
    }
    const host = document.createElement("div");
    host.setAttribute("data-cipharx-overlay", "1");
    const shadow = host.attachShadow({ mode: "closed" });

    if (this.tokensCssUrl !== null) {
      const tokenLink = document.createElement("link");
      tokenLink.rel = "stylesheet";
      tokenLink.href = this.tokensCssUrl;
      shadow.appendChild(tokenLink);
    }

    const styleEl = document.createElement("style");
    styleEl.textContent = OVERLAY_STYLES;
    shadow.appendChild(styleEl);

    const container = document.createElement("div");
    container.className = "cx-menu";
    container.setAttribute("role", "menu");
    container.setAttribute("aria-label", "CiphArx Autofill");
    shadow.appendChild(container);

    (document.documentElement ?? document.body).appendChild(host);
    this.host = host;
    this.shadow = shadow;
    this.container = container;
  }

  private renderContents(state: OverlayRenderState): void {
    const root = this.container;
    if (root === null) {
      return;
    }
    root.textContent = "";

    const header = document.createElement("div");
    header.className = "cx-header";

    const brand = document.createElement("span");
    brand.className = "cx-brand";
    brand.appendChild(createSvgIcon("M12 2L4 5v6c0 5 3.4 9.7 8 11 4.6-1.3 8-6 8-11V5l-8-3z"));
    const brandLabel = document.createElement("span");
    brandLabel.textContent = "CiphArx";
    brand.appendChild(brandLabel);
    header.appendChild(brand);

    const statusBadge = document.createElement("span");
    if (!state.hostAvailable) {
      statusBadge.textContent = "Desktop offline";
    } else if (!state.paired) {
      statusBadge.textContent = "Not paired";
    } else if (state.locked) {
      statusBadge.textContent = "Locked";
    } else {
      statusBadge.textContent = "PQ Paired";
    }
    header.appendChild(statusBadge);
    root.appendChild(header);

    if (state.security.warning !== null) {
      const warn = document.createElement("div");
      warn.className = state.security.isInsecureHttp
        ? "cx-warning cx-warning-danger"
        : "cx-warning";
      warn.setAttribute("role", "alert");
      warn.appendChild(
        createSvgIcon("M12 9v4m0 4h.01M10.3 3.9L1.8 18a2 2 0 0 0 1.7 3h17a2 2 0 0 0 1.7-3L13.7 3.9a2 2 0 0 0-3.4 0z"),
      );
      const warnText = document.createElement("span");
      warnText.textContent = state.security.warning;
      warn.appendChild(warnText);
      root.appendChild(warn);
    }

    if (state.security.isInsecureHttp && state.matches.length > 0) {
      const confirmRow = document.createElement("label");
      confirmRow.className = "cx-confirm-row";
      const checkbox = document.createElement("input");
      checkbox.type = "checkbox";
      checkbox.addEventListener("change", () => {
        this.insecureHttpConfirmed = checkbox.checked;
      });
      const labelText = document.createElement("span");
      labelText.textContent = "Allow fill on unencrypted HTTP page";
      confirmRow.appendChild(checkbox);
      confirmRow.appendChild(labelText);
      root.appendChild(confirmRow);
    }

    if (!state.hostAvailable) {
      this.appendStatusRow(root, "Open CiphArx Desktop to enable autofill.");
      return;
    }

    if (!state.paired) {
      this.appendStatusRow(root, "Open the CiphArx toolbar popup to pair with Desktop.");
      return;
    }

    if (state.locked) {
      this.appendStatusRow(root, "Vault is locked. Unlock CiphArx Desktop to autofill.");
      return;
    }

    if (state.matches.length === 0) {
      this.appendStatusRow(root, "No saved logins match this site.");
      return;
    }

    for (const candidate of state.matches) {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "cx-item";
      btn.setAttribute("role", "menuitem");

      const title = document.createElement("span");
      title.className = "cx-item-title";
      title.textContent = candidate.title;
      btn.appendChild(title);

      if (candidate.subtitle !== null && candidate.subtitle.length > 0) {
        const sub = document.createElement("span");
        sub.className = "cx-item-sub";
        sub.textContent = candidate.subtitle;
        btn.appendChild(sub);
      }

      if (candidate.hasTotp || candidate.hasPasskey) {
        const badges = document.createElement("span");
        badges.className = "cx-badges";
        const parts: string[] = [];
        if (candidate.hasTotp) parts.push("TOTP");
        if (candidate.hasPasskey) parts.push("Passkey");
        badges.textContent = parts.join(" · ");
        btn.appendChild(badges);
      }

      btn.addEventListener("click", (ev) => {
        ev.preventDefault();
        ev.stopPropagation();
        if (!ev.isTrusted) {
          return;
        }
        if (state.security.isInsecureHttp && !this.insecureHttpConfirmed) {
          return;
        }
        this.onSelectFill({
          vaultId: candidate.vaultId,
          itemId: candidate.itemId,
          allowInsecureHttp: this.insecureHttpConfirmed,
        });
      });

      root.appendChild(btn);
    }
  }

  private appendStatusRow(root: HTMLDivElement, text: string): void {
    const empty = document.createElement("div");
    empty.className = "cx-empty";
    empty.appendChild(createSvgIcon("M12 22a10 10 0 1 0 0-20 10 10 0 0 0 0 20zm0-14v4m0 4h.01"));
    const span = document.createElement("span");
    span.textContent = text;
    empty.appendChild(span);
    root.appendChild(empty);
  }
}
