// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

/**
 * Browser entrypoint for BasePass Static Send Portal (`web/send/index.html`).
 *
 * Security invariants:
 * - Uses `textContent` and `document.createElement` exclusively (zero raw HTML injection).
 * - Scrubs `window.location.hash` on boot before fetching any remote object.
 * - Uses zero persistent or session browser web storage.
 * - Never logs passwords, `#1` fragments, or decrypted payload text.
 */

import {
  HttpSendBundleFetcher,
  SendPortalController,
  captureAndScrubFragment,
  type OpenedSendBundle,
  type SendBundleFetcher,
  type SendPortalState,
  type SendWasmBridge,
} from "./portal.ts";

interface BasePassWindowGlobals extends Window {
  __BASEPASS_VIEWER_BRIDGE__?: SendWasmBridge;
  __BASEPASS_SEND_FETCHER__?: SendBundleFetcher;
}

async function loadSendWasmBridge(): Promise<SendWasmBridge> {
  const win = window as BasePassWindowGlobals;
  if (win.__BASEPASS_VIEWER_BRIDGE__) {
    return win.__BASEPASS_VIEWER_BRIDGE__;
  }
  const wasmUrl = "./wasm/basepass_wasm.js";
  const mod = (await import(/* @vite-ignore */ wasmUrl)) as {
    default?: () => Promise<unknown>;
    parse_link_fragment_json: SendWasmBridge["parse_link_fragment_json"];
    open_send_bundle_at_json: SendWasmBridge["open_send_bundle_at_json"];
  };
  if (typeof mod.default === "function") {
    await mod.default();
  }
  return {
    parse_link_fragment_json: mod.parse_link_fragment_json,
    open_send_bundle_at_json: mod.open_send_bundle_at_json,
  };
}

function createFieldCard(
  label: string,
  value: string,
  concealed: boolean,
): HTMLElement {
  const card = document.createElement("div");
  card.className = "bp-secret-field";

  const head = document.createElement("div");
  head.className = "bp-secret-field-head";

  const labelEl = document.createElement("span");
  labelEl.className = "bp-secret-field-label";
  labelEl.textContent = label;
  head.appendChild(labelEl);

  const controls = document.createElement("div");
  controls.className = "bp-actions";

  const valueEl = document.createElement("pre");
  valueEl.className = concealed ? "bp-secret-value bp-mono" : "bp-secret-value";

  let revealed = !concealed;
  const renderValue = (): void => {
    valueEl.textContent = revealed ? value : "•".repeat(Math.min(Math.max(value.length, 8), 24));
  };
  renderValue();

  if (concealed) {
    const toggleBtn = document.createElement("button");
    toggleBtn.type = "button";
    toggleBtn.className = "bp-btn bp-btn-ghost";
    toggleBtn.textContent = "Reveal";
    toggleBtn.addEventListener("click", () => {
      revealed = !revealed;
      toggleBtn.textContent = revealed ? "Conceal" : "Reveal";
      renderValue();
    });
    controls.appendChild(toggleBtn);
  }

  const copyBtn = document.createElement("button");
  copyBtn.type = "button";
  copyBtn.className = "bp-btn bp-btn-ghost";
  copyBtn.textContent = "Copy";
  copyBtn.addEventListener("click", () => {
    if (navigator.clipboard && typeof navigator.clipboard.writeText === "function") {
      void navigator.clipboard.writeText(value).then(() => {
        copyBtn.textContent = "Copied";
        window.setTimeout(() => {
          copyBtn.textContent = "Copy";
        }, 2000);
      });
    }
  });
  controls.appendChild(copyBtn);

  head.appendChild(controls);
  card.appendChild(head);
  card.appendChild(valueEl);
  return card;
}

function renderBundleBody(container: HTMLElement, bundle: OpenedSendBundle): void {
  container.replaceChildren();

  const payload = bundle.send_payload;
  if (payload) {
    if (payload.text !== undefined) {
      container.appendChild(createFieldCard("Shared Text", payload.text, false));
    }
    if (payload.username !== undefined) {
      container.appendChild(createFieldCard("Username", payload.username, false));
    }
    if (payload.password !== undefined) {
      container.appendChild(createFieldCard("Password", payload.password, true));
    }
    if (payload.notes !== undefined) {
      container.appendChild(createFieldCard("Notes", payload.notes, false));
    }
    if (payload.file_name !== undefined) {
      const details = [
        payload.file_name,
        payload.file_mime ? `(${payload.file_mime})` : "",
        payload.file_size_bytes !== undefined ? `${payload.file_size_bytes} bytes` : "",
      ]
        .filter((part) => part.length > 0)
        .join(" ");
      container.appendChild(createFieldCard("Attachment", details, false));
    }
    return;
  }

  if (bundle.raw_utf8 !== undefined) {
    container.appendChild(createFieldCard("Decrypted Content", bundle.raw_utf8, false));
    return;
  }

  const fallback = document.createElement("p");
  fallback.className = "bp-muted";
  fallback.textContent = `Verified ${bundle.entries.length} encrypted entry item(s).`;
  container.appendChild(fallback);
}

function wireThemeToggle(): void {
  const toggleBtn = document.getElementById("bp-theme-toggle");
  if (!toggleBtn) {
    return;
  }
  toggleBtn.addEventListener("click", () => {
    const root = document.documentElement;
    const current = root.getAttribute("data-theme");
    const prefersDark = window.matchMedia("(prefers-color-scheme: dark)").matches;
    const next = current === "dark" || (!current && prefersDark) ? "light" : "dark";
    root.setAttribute("data-theme", next);
  });
}

async function boot(): Promise<void> {
  wireThemeToggle();

  const app = document.getElementById("bp-send-app");
  const errorBox = document.getElementById("bp-send-error");
  const errorText = document.getElementById("bp-send-error-text");
  const noticeBox = document.getElementById("bp-send-notice");
  const noticeText = document.getElementById("bp-send-notice-text");
  const openPanel = document.getElementById("bp-send-open-panel");
  const gonePanel = document.getElementById("bp-send-gone-panel");
  const goneTitle = document.getElementById("bp-send-gone-title");
  const goneMessage = document.getElementById("bp-send-gone-message");
  const resultPanel = document.getElementById("bp-send-result-panel");
  const resultTitle = document.getElementById("bp-send-result-title");
  const resultMeta = document.getElementById("bp-send-result-meta");
  const resultBody = document.getElementById("bp-send-result-body");
  const locatorEl = document.getElementById("bp-send-locator");
  const expiryRow = document.getElementById("bp-send-expiry-row");
  const expiryEl = document.getElementById("bp-send-expiry");
  const passwordBadge = document.getElementById("bp-send-password-badge");
  const passwordGroup = document.getElementById("bp-send-password-group");
  const passwordInput = document.getElementById(
    "bp-send-password-input",
  ) as HTMLInputElement | null;
  const openBtn = document.getElementById("bp-send-open-btn") as HTMLButtonElement | null;
  const clearBtn = document.getElementById("bp-send-clear-btn") as HTMLButtonElement | null;

  const setError = (msg: string | null): void => {
    if (!errorBox || !errorText) {
      return;
    }
    if (msg) {
      errorText.textContent = msg;
      errorBox.hidden = false;
    } else {
      errorText.textContent = "";
      errorBox.hidden = true;
    }
  };

  const setNotice = (msg: string | null): void => {
    if (!noticeBox || !noticeText) {
      return;
    }
    if (msg) {
      noticeText.textContent = msg;
      noticeBox.hidden = false;
    } else {
      noticeText.textContent = "";
      noticeBox.hidden = true;
    }
  };

  const renderState = (state: SendPortalState): void => {
    if (app) {
      app.setAttribute("data-state", state.phase);
    }
    if (openPanel) {
      openPanel.hidden = true;
    }
    if (gonePanel) {
      gonePanel.hidden = true;
    }
    if (resultPanel) {
      resultPanel.hidden = true;
    }
    setError(null);
    setNotice(null);

    if (state.phase === "missing_fragment") {
      setNotice(state.message);
      return;
    }

    if (state.phase === "gone") {
      if (goneTitle) {
        goneTitle.textContent = state.title;
      }
      if (goneMessage) {
        goneMessage.textContent = state.message;
      }
      if (gonePanel) {
        gonePanel.hidden = false;
      }
      return;
    }

    if (state.phase === "error") {
      setError(state.message);
      if (state.fragment && openPanel) {
        openPanel.hidden = false;
      }
      return;
    }

    if (state.phase === "ready") {
      if (locatorEl) {
        locatorEl.textContent = state.fragment.locator_hex;
      }
      if (expiryRow && expiryEl) {
        if (state.fragment.expires_at_ms !== null) {
          expiryEl.textContent = new Date(state.fragment.expires_at_ms).toISOString();
          expiryRow.hidden = false;
        } else {
          expiryRow.hidden = true;
        }
      }
      if (passwordBadge) {
        passwordBadge.hidden = !state.fragment.password_required;
      }
      if (passwordGroup) {
        passwordGroup.hidden = !state.fragment.password_required;
      }
      if (openPanel) {
        openPanel.hidden = false;
      }
      return;
    }

    if (state.phase === "opened") {
      if (resultTitle) {
        resultTitle.textContent = state.bundle.title ?? "Decrypted Send";
      }
      if (resultMeta) {
        resultMeta.textContent = `Verified version ${state.bundle.version} · Locator ${state.bundle.locator_hex}`;
      }
      if (resultBody) {
        renderBundleBody(resultBody, state.bundle);
      }
      if (resultPanel) {
        resultPanel.hidden = false;
      }
    }
  };

  // Scrub the `#1...` fragment from the address bar immediately on boot before any async load.
  const capturedFragment = captureAndScrubFragment({
    pathname: window.location.pathname,
    search: window.location.search,
    hash: window.location.hash,
    replaceState: (data, unused, url) => window.history.replaceState(data, unused, url),
  });

  let wasm: SendWasmBridge;
  try {
    wasm = await loadSendWasmBridge();
  } catch {
    setError(
      "WebAssembly decryption module (./wasm/basepass_wasm.js) is not staged in this static preview.",
    );
    return;
  }

  const win = window as BasePassWindowGlobals;
  const fetcher = win.__BASEPASS_SEND_FETCHER__ ?? new HttpSendBundleFetcher();
  const controller = new SendPortalController(wasm, fetcher);

  const initialState = controller.initializeFromFragment(capturedFragment);
  renderState(initialState);

  if (openBtn) {
    openBtn.addEventListener("click", () => {
      openBtn.disabled = true;
      const password = passwordInput?.value;
      void controller
        .open(password)
        .then((nextState) => {
          if (passwordInput) {
            passwordInput.value = "";
          }
          renderState(nextState);
        })
        .finally(() => {
          openBtn.disabled = false;
        });
    });
  }

  if (clearBtn) {
    clearBtn.addEventListener("click", () => {
      if (resultBody) {
        resultBody.replaceChildren();
      }
      renderState(controller.clearSecrets());
    });
  }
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
