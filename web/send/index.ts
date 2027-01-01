// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

/**
 * Browser entrypoint for the Arxiph Send page (`web/send/index.html`).
 *
 * Security invariants:
 * - Uses `textContent` and `document.createElement` exclusively (zero raw HTML injection).
 * - Scrubs `window.location.hash` on boot before fetching any remote object.
 * - Uses zero persistent or session browser web storage.
 * - Decryption happens only in this page via `arxiph-wasm`; nothing is sent to any server.
 */

import {
  HttpSendBundleFetcher,
  SendPortalController,
  captureAndScrubFragment,
  describeSendError,
  type ParsedLinkFragment,
  type SendBundleFetcher,
  type SendPortalState,
  type SendWasmBridge,
} from "./portal.ts";
import {
  buildSendView,
  formatExpiry,
  type SendBodyView,
  type SendFieldView,
  type SendFileView,
} from "./view_model.ts";

interface ArxiphWindowGlobals extends Window {
  __ARXIPH_VIEWER_BRIDGE__?: SendWasmBridge;
  __ARXIPH_SEND_FETCHER__?: SendBundleFetcher;
}

async function loadSendWasmBridge(): Promise<SendWasmBridge> {
  const win = window as ArxiphWindowGlobals;
  if (win.__ARXIPH_VIEWER_BRIDGE__) {
    return win.__ARXIPH_VIEWER_BRIDGE__;
  }
  // The wasm-bindgen module is staged next to the page at build time and is not part of the
  // esbuild graph, so it must be loaded by URL at runtime.
  const wasmUrl = "./wasm/arxiph_wasm.js";
  const mod = (await import(/* @vite-ignore */ wasmUrl)) as {
    default?: () => Promise<unknown>;
    parse_link_fragment_json: SendWasmBridge["parse_link_fragment_json"];
    open_send_bundle_at_json: SendWasmBridge["open_send_bundle_at_json"];
    open_send_link_json?: SendWasmBridge["open_send_link_json"];
    download_send_entry_bytes?: SendWasmBridge["download_send_entry_bytes"];
  };
  if (typeof mod.default === "function") {
    await mod.default();
  }
  const bridge: SendWasmBridge = {
    parse_link_fragment_json: mod.parse_link_fragment_json,
    open_send_bundle_at_json: mod.open_send_bundle_at_json,
  };
  if (typeof mod.open_send_link_json === "function") {
    bridge.open_send_link_json = mod.open_send_link_json;
  }
  if (typeof mod.download_send_entry_bytes === "function") {
    bridge.download_send_entry_bytes = mod.download_send_entry_bytes;
  }
  return bridge;
}

function el<K extends keyof HTMLElementTagNameMap>(
  tag: K,
  className?: string,
  text?: string,
): HTMLElementTagNameMap[K] {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = text;
  return node;
}

function byId<T extends HTMLElement = HTMLElement>(id: string): T {
  const node = document.getElementById(id);
  if (!node) throw new Error(`missing #${id}`);
  return node as T;
}

function announce(message: string): void {
  const live = document.getElementById("cx-live");
  if (live) {
    live.textContent = "";
    window.setTimeout(() => {
      live.textContent = message;
    }, 30);
  }
}

function triggerBlobDownload(bytes: Uint8Array, fileName: string, mimeType: string): void {
  const safeCopy = new Uint8Array(bytes.byteLength);
  safeCopy.set(bytes);
  const objectUrl = URL.createObjectURL(new Blob([safeCopy], { type: mimeType || "application/octet-stream" }));
  const anchor = document.createElement("a");
  anchor.href = objectUrl;
  anchor.download = fileName || "arxiph-send";
  anchor.rel = "noopener noreferrer";
  anchor.hidden = true;
  document.body.appendChild(anchor);
  anchor.click();
  anchor.remove();
  window.setTimeout(() => URL.revokeObjectURL(objectUrl), 1500);
}

function copyButton(label: string, value: () => string): HTMLButtonElement {
  const btn = el("button", "cx-btn cx-btn-secondary cx-btn-sm", "Copy");
  btn.type = "button";
  btn.setAttribute("aria-label", `Copy ${label.toLowerCase()}`);
  btn.addEventListener("click", () => {
    if (!navigator.clipboard || typeof navigator.clipboard.writeText !== "function") {
      announce("Copying isn't available in this browser. Select the text and copy it instead.");
      return;
    }
    void navigator.clipboard.writeText(value()).then(
      () => {
        btn.textContent = "Copied";
        announce(`${label} copied`);
        window.setTimeout(() => {
          btn.textContent = "Copy";
        }, 2000);
      },
      () => announce("Couldn't copy. Select the text and copy it instead."),
    );
  });
  return btn;
}

function renderField(field: SendFieldView): HTMLElement {
  const wrap = el("div", field.multiline ? "cx-field-block cx-field-multiline" : "cx-field-block");
  const head = el("div", "cx-field-head");
  const labelId = `cx-field-${field.id}`;
  const label = el("span", "cx-field-label", field.label);
  label.id = labelId;
  head.appendChild(label);

  const actions = el("div", "cx-field-actions");
  const value = el(field.multiline ? "pre" : "p", field.concealed ? "cx-field-value cx-mono" : "cx-field-value");
  value.setAttribute("aria-labelledby", labelId);
  let revealed = !field.concealed;
  const paint = (): void => {
    value.textContent = revealed ? field.value : "•".repeat(12);
    value.classList.toggle("cx-concealed", !revealed);
  };
  paint();

  if (field.concealed) {
    const toggle = el("button", "cx-btn cx-btn-secondary cx-btn-sm", "Show");
    toggle.type = "button";
    toggle.setAttribute("aria-pressed", "false");
    toggle.setAttribute("aria-label", `Show ${field.label.toLowerCase()}`);
    toggle.addEventListener("click", () => {
      revealed = !revealed;
      toggle.textContent = revealed ? "Hide" : "Show";
      toggle.setAttribute("aria-pressed", String(revealed));
      toggle.setAttribute("aria-label", `${revealed ? "Hide" : "Show"} ${field.label.toLowerCase()}`);
      paint();
    });
    actions.appendChild(toggle);
  }
  actions.appendChild(copyButton(field.label, () => field.value));
  head.appendChild(actions);
  wrap.appendChild(head);
  wrap.appendChild(value);
  return wrap;
}

function renderFile(
  file: SendFileView,
  download: (path: string) => Promise<Uint8Array>,
  onError: (title: string, message: string) => void,
): HTMLElement {
  const card = el("div", "cx-file");
  const icon = el("div", "cx-file-icon");
  icon.setAttribute("aria-hidden", "true");
  icon.textContent = (/\.([A-Za-z0-9]{1,4})$/.exec(file.name)?.[1] ?? "file").toUpperCase();
  card.appendChild(icon);

  const info = el("div", "cx-file-info");
  info.appendChild(el("p", "cx-file-name", file.name));
  const meta = [file.typeLabel, file.sizeLabel].filter((part): part is string => !!part).join(" · ");
  if (meta) info.appendChild(el("p", "cx-file-meta", meta));
  card.appendChild(info);

  const btn = el("button", "cx-btn cx-btn-primary", "Download");
  btn.type = "button";
  btn.setAttribute("aria-label", `Download ${file.name}`);
  if (!file.entryPath) {
    btn.disabled = true;
  }
  btn.addEventListener("click", () => {
    if (!file.entryPath) return;
    btn.disabled = true;
    btn.textContent = "Downloading…";
    void download(file.entryPath)
      .then((bytes) => {
        triggerBlobDownload(bytes, file.name, file.mime);
        announce(`${file.name} downloaded`);
      })
      .catch((err: unknown) => {
        const info = describeSendError(err);
        onError(info.title, info.message);
      })
      .finally(() => {
        btn.disabled = false;
        btn.textContent = "Download";
      });
  });
  card.appendChild(btn);
  return card;
}

function renderBody(
  body: SendBodyView,
  download: (path: string) => Promise<Uint8Array>,
  onError: (title: string, message: string) => void,
): HTMLElement[] {
  switch (body.type) {
    case "text":
      return [renderField(body.field)];
    case "credential":
      return body.fields.map(renderField);
    case "file":
      return [renderFile(body.file, download, onError), ...body.fields.map(renderField)];
    case "update_needed": {
      const box = el("div", "cx-notice");
      box.appendChild(el("p", "cx-notice-title", body.title));
      box.appendChild(el("p", "cx-notice-text", body.message));
      return [box];
    }
    case "empty":
      return [el("p", "cx-muted", body.message)];
  }
}

function pageIsLanHint(wasm: SendWasmBridge, fragment: string): boolean {
  if (window.location.protocol !== "http:" || !fragment) return false;
  try {
    const parsed = JSON.parse(wasm.parse_link_fragment_json(fragment)) as ParsedLinkFragment;
    return parsed.hints.some((hint) => hint.kind === "lan" && hint.addr === window.location.host);
  } catch {
    return false;
  }
}

const THEME_ATTR = "data-theme";

function wireThemeToggle(): void {
  const btn = document.getElementById("cx-theme-toggle");
  if (!btn) return;
  const media = window.matchMedia("(prefers-color-scheme: dark)");
  const isDark = (): boolean => {
    const forced = document.documentElement.getAttribute(THEME_ATTR);
    return forced ? forced === "dark" : media.matches;
  };
  const paint = (): void => {
    const dark = isDark();
    btn.textContent = dark ? "Light mode" : "Dark mode";
    btn.setAttribute("aria-pressed", String(dark));
  };
  btn.addEventListener("click", () => {
    document.documentElement.setAttribute(THEME_ATTR, isDark() ? "light" : "dark");
    paint();
  });
  media.addEventListener("change", paint);
  paint();
}

const STATE_ICONS: Readonly<Record<string, string>> = {
  gone: "gone",
  offline: "offline",
  link: "link",
  cleared: "done",
};

async function boot(): Promise<void> {
  wireThemeToggle();

  const app = byId("cx-send-app");
  const loading = byId("cx-send-loading");
  const loadingText = byId("cx-send-loading-text");
  const openPanel = byId("cx-send-open-panel");
  const openForm = byId<HTMLFormElement>("cx-send-open-form");
  const openBtn = byId<HTMLButtonElement>("cx-send-open-btn");
  const pageTitle = byId("cx-page-title");
  const expiryFact = byId("cx-send-expiry-fact");
  const passwordFact = byId("cx-send-password-fact");
  const passwordGroup = byId("cx-send-password-group");
  const passwordInput = byId<HTMLInputElement>("cx-send-password-input");
  const errorBox = byId("cx-send-error");
  const errorTitle = byId("cx-send-error-title");
  const errorText = byId("cx-send-error-text");
  const resultPanel = byId("cx-send-result-panel");
  const resultTitle = byId("cx-send-result-title");
  const resultKind = byId("cx-send-kind");
  const resultFacts = byId("cx-send-result-facts");
  const resultBody = byId("cx-send-result-body");
  const snapshot = byId("cx-send-snapshot");
  const clearBtn = byId<HTMLButtonElement>("cx-send-clear-btn");
  const statePanel = byId("cx-send-state-panel");
  const stateIcon = byId("cx-send-state-icon");
  const stateTitle = byId("cx-send-state-title");
  const stateText = byId("cx-send-state-text");
  const retryBtn = byId<HTMLButtonElement>("cx-send-retry-btn");

  // Scrub the `#1...` fragment from the address bar before anything else happens.
  const capturedFragment = captureAndScrubFragment({
    pathname: window.location.pathname,
    search: window.location.search,
    hash: window.location.hash,
    replaceState: (data, unused, url) => window.history.replaceState(data, unused, url),
  });

  const showOnly = (panel: HTMLElement | null, phase: string): void => {
    app.setAttribute("data-state", phase);
    for (const p of [loading, openPanel, resultPanel, statePanel]) {
      p.hidden = p !== panel;
    }
  };

  const showStatePanel = (
    kind: keyof typeof STATE_ICONS,
    title: string,
    message: string,
    retry: boolean,
    phase: string,
  ): void => {
    stateIcon.setAttribute("data-icon", STATE_ICONS[kind] ?? "link");
    stateTitle.textContent = title;
    stateText.textContent = message;
    retryBtn.hidden = !retry;
    showOnly(statePanel, phase);
    stateTitle.focus();
  };

  const setInlineError = (title: string | null, message = ""): void => {
    errorTitle.textContent = title ?? "";
    errorText.textContent = message;
    errorBox.hidden = title === null;
    passwordInput.setAttribute("aria-invalid", String(title !== null && !passwordGroup.hidden));
  };

  let wasm: SendWasmBridge;
  try {
    wasm = await loadSendWasmBridge();
  } catch {
    showStatePanel(
      "link",
      "This page couldn't load",
      "Your browser blocked the part of the page that unlocks the Send. Reload the page, or try another browser.",
      false,
      "error",
    );
    return;
  }

  const win = window as ArxiphWindowGlobals;
  const fetcher = win.__ARXIPH_SEND_FETCHER__ ?? new HttpSendBundleFetcher();
  // Same-origin LAN fetches are only valid when this page is being served by the sender's own
  // device, i.e. the page origin is one of the link's LAN hints; otherwise use relay/store hints.
  const sameOriginLan = pageIsLanHint(wasm, capturedFragment);
  const controller = new SendPortalController(wasm, fetcher, () => Date.now(), sameOriginLan);
  const download = (path: string): Promise<Uint8Array> => controller.downloadEntry(path);

  const renderState = (state: SendPortalState): void => {
    setInlineError(null);
    switch (state.phase) {
      case "missing_fragment":
        showStatePanel("link", "This link is incomplete", state.message, false, state.phase);
        return;
      case "gone":
        showStatePanel("gone", state.title, state.message, false, state.phase);
        return;
      case "error":
        if (state.fragment && !state.retryable) {
          // Recoverable on this page (e.g. wrong or missing password): keep the open form.
          showOnly(openPanel, state.phase);
          setInlineError(state.title, state.message);
          if (!passwordGroup.hidden) passwordInput.focus();
          return;
        }
        showStatePanel(
          state.code === "E7802" ? "offline" : "link",
          state.title,
          state.message,
          state.retryable && state.fragment !== null,
          state.phase,
        );
        return;
      case "ready": {
        const expiry = formatExpiry(state.fragment.expires_at_ms, { nowMs: Date.now() });
        expiryFact.textContent = expiry ?? "";
        expiryFact.hidden = expiry === null;
        passwordFact.hidden = !state.fragment.password_required;
        passwordGroup.hidden = !state.fragment.password_required;
        showOnly(openPanel, state.phase);
        return;
      }
      case "opened": {
        const view = buildSendView(state.bundle, { nowMs: Date.now() });
        resultKind.textContent = view.kindLabel;
        resultTitle.textContent = view.title;
        document.title = `${view.title} · Arxiph`;
        const facts = [view.senderLine, view.expiryLine].filter((f): f is string => f !== null);
        resultFacts.replaceChildren(...facts.map((f) => el("li", "cx-fact", f)));
        resultFacts.hidden = facts.length === 0;
        resultBody.replaceChildren(
          ...renderBody(view.body, download, (title, message) => {
            const alert = el("div", "cx-alert");
            alert.setAttribute("role", "alert");
            alert.appendChild(el("p", "cx-alert-title", title));
            alert.appendChild(el("p", "cx-alert-text", message));
            resultBody.appendChild(alert);
          }),
        );
        snapshot.textContent = view.snapshotLine;
        showOnly(resultPanel, state.phase);
        resultTitle.focus();
        announce(`${view.kindLabel} Send opened`);
      }
    }
  };

  const open = (): void => {
    openBtn.disabled = true;
    retryBtn.disabled = true;
    const label = openBtn.textContent;
    openBtn.textContent = "Opening…";
    loadingText.textContent = "Opening the Send…";
    const password = passwordGroup.hidden ? undefined : passwordInput.value;
    void controller
      .open(password)
      .then((next) => {
        passwordInput.value = "";
        renderState(next);
      })
      .finally(() => {
        openBtn.disabled = false;
        retryBtn.disabled = false;
        openBtn.textContent = label;
      });
  };

  openForm.addEventListener("submit", (event) => {
    event.preventDefault();
    open();
  });
  retryBtn.addEventListener("click", () => {
    showOnly(loading, "opening");
    open();
  });
  clearBtn.addEventListener("click", () => {
    resultBody.replaceChildren();
    controller.clearSecrets();
    document.title = "Arxiph · Shared with you";
    showStatePanel(
      "cleared",
      "Cleared from this page",
      "The Send is no longer shown here. Open the link again if you still need it and it hasn't expired.",
      false,
      "cleared",
    );
  });

  renderState(controller.initializeFromFragment(capturedFragment));
  pageTitle.focus({ preventScroll: true });
}

if (typeof document !== "undefined") {
  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", () => {
      void boot();
    });
  } else {
    void boot();
  }
}
