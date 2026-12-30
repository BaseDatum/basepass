// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

/**
 * Browser entrypoint for CiphArx Static Request Portal (`web/request/index.html`).
 *
 * Security invariants:
 * - Scrubs `window.location.hash` immediately on boot before any async WASM load or fetch.
 * - Uses `textContent` and `document.createElement` exclusively (zero raw HTML injection).
 * - Uses zero persistent or session browser web storage.
 * - Never logs passwords, `#1` fragments, or responder answers.
 */

import { captureAndScrubFragment } from "../send/portal.ts";
import {
  HttpRequestTransport,
  RequestPortalController,
  type InspectedRequestField,
  type InspectedRequestManifest,
  type RequestPortalState,
  type RequestTransport,
  type RequestWasmBridge,
  type ResponderAnswerDraft,
} from "./portal.ts";

interface CipharxRequestWindowGlobals extends Window {
  __CIPHARX_VIEWER_BRIDGE__?: RequestWasmBridge;
  __CIPHARX_REQUEST_TRANSPORT__?: RequestTransport;
}

async function loadRequestWasmBridge(): Promise<RequestWasmBridge> {
  const win = window as CipharxRequestWindowGlobals;
  if (win.__CIPHARX_VIEWER_BRIDGE__) {
    return win.__CIPHARX_VIEWER_BRIDGE__;
  }
  const wasmUrl = "./wasm/cipharx_wasm.js";
  const mod = (await import(/* @vite-ignore */ wasmUrl)) as {
    default?: () => Promise<unknown>;
    parse_link_fragment_json: RequestWasmBridge["parse_link_fragment_json"];
    inspect_request_manifest_with_password_json: RequestWasmBridge["inspect_request_manifest_with_password_json"];
    seal_request_submission_json: RequestWasmBridge["seal_request_submission_json"];
    open_request_link_json?: RequestWasmBridge["open_request_link_json"];
    submit_request_link_json?: RequestWasmBridge["submit_request_link_json"];
  };
  if (typeof mod.default === "function") {
    await mod.default();
  }
  const bridge: RequestWasmBridge = {
    parse_link_fragment_json: mod.parse_link_fragment_json,
    inspect_request_manifest_with_password_json: mod.inspect_request_manifest_with_password_json,
    seal_request_submission_json: mod.seal_request_submission_json,
  };
  if (typeof mod.open_request_link_json === "function") {
    bridge.open_request_link_json = mod.open_request_link_json;
  }
  if (typeof mod.submit_request_link_json === "function") {
    bridge.submit_request_link_json = mod.submit_request_link_json;
  }
  return bridge;
}

function wireThemeToggle(): void {
  const toggleBtn = document.getElementById("cx-theme-toggle");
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

function renderFormFields(
  container: HTMLElement,
  fields: readonly InspectedRequestField[],
): void {
  container.replaceChildren();
  for (const field of fields) {
    const group = document.createElement("div");
    group.className = "cx-field-group";

    const inputId = `cx-req-field-${field.name}`;
    const label = document.createElement("label");
    label.className = "cx-label";
    label.htmlFor = inputId;
    label.textContent = field.label;

    if (field.required) {
      const reqTag = document.createElement("span");
      reqTag.className = "cx-required-tag";
      reqTag.textContent = "Required";
      label.appendChild(reqTag);
    }
    group.appendChild(label);

    if (field.kind === "multiline") {
      const textarea = document.createElement("textarea");
      textarea.id = inputId;
      textarea.name = field.name;
      textarea.className = "cx-textarea";
      textarea.required = field.required;
      textarea.setAttribute("data-field-kind", field.kind);
      textarea.autocomplete = "off";
      group.appendChild(textarea);
    } else {
      const input = document.createElement("input");
      input.id = inputId;
      input.name = field.name;
      input.className = "cx-input";
      input.required = field.required;
      input.setAttribute("data-field-kind", field.kind);
      input.autocomplete = "off";
      input.autocapitalize = "none";
      input.spellcheck = false;
      if (field.kind === "secret") {
        input.type = "password";
      } else if (field.kind === "file") {
        input.type = "file";
      } else {
        input.type = "text";
      }
      group.appendChild(input);
    }

    container.appendChild(group);
  }
}

async function collectDraftAnswers(
  container: HTMLElement,
  manifest: InspectedRequestManifest,
): Promise<ResponderAnswerDraft[]> {
  const drafts: ResponderAnswerDraft[] = [];
  for (const field of manifest.fields) {
    const el = container.querySelector<HTMLInputElement | HTMLTextAreaElement>(
      `[name="${CSS.escape(field.name)}"]`,
    );
    if (!el) {
      continue;
    }

    if (field.kind === "file" && el instanceof HTMLInputElement) {
      const file = el.files?.[0];
      if (file) {
        const bytes = new Uint8Array(await file.arrayBuffer());
        drafts.push({
          kind: "file",
          name: field.name,
          file_name: file.name,
          mime: file.type || "application/octet-stream",
          bytes,
        });
      }
    } else {
      const val = el.value;
      if (field.required || val.length > 0) {
        drafts.push({
          kind: "text",
          name: field.name,
          value: val,
        });
      }
    }
  }
  return drafts;
}

async function boot(): Promise<void> {
  wireThemeToggle();

  const app = document.getElementById("cx-request-app");
  const errorBox = document.getElementById("cx-request-error");
  const errorText = document.getElementById("cx-request-error-text");
  const noticeBox = document.getElementById("cx-request-notice");
  const noticeText = document.getElementById("cx-request-notice-text");
  const unlockPanel = document.getElementById("cx-request-unlock-panel");
  const formPanel = document.getElementById("cx-request-form-panel") as HTMLFormElement | null;
  const gonePanel = document.getElementById("cx-request-gone-panel");
  const goneTitle = document.getElementById("cx-request-gone-title");
  const goneMessage = document.getElementById("cx-request-gone-message");
  const successPanel = document.getElementById("cx-request-success-panel");
  const locatorEl = document.getElementById("cx-request-locator");
  const expiryRow = document.getElementById("cx-request-expiry-row");
  const expiryEl = document.getElementById("cx-request-expiry");
  const passwordBadge = document.getElementById("cx-request-password-badge");
  const passwordGroup = document.getElementById("cx-request-password-group");
  const passwordInput = document.getElementById(
    "cx-request-password-input",
  ) as HTMLInputElement | null;
  const inspectBtn = document.getElementById(
    "cx-request-inspect-btn",
  ) as HTMLButtonElement | null;
  const formTitle = document.getElementById("cx-request-form-title");
  const formMessage = document.getElementById("cx-request-form-message");
  const requesterRow = document.getElementById("cx-request-requester-row");
  const requesterLabel = document.getElementById("cx-request-requester-label");
  const keyFprEl = document.getElementById("cx-request-key-fpr");
  const maxBytesEl = document.getElementById("cx-request-max-bytes");
  const fieldsContainer = document.getElementById("cx-request-fields");
  const submitBtn = document.getElementById("cx-request-submit-btn") as HTMLButtonElement | null;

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

  let activeManifest: InspectedRequestManifest | null = null;

  const renderState = (state: RequestPortalState): void => {
    if (app) {
      app.setAttribute("data-state", state.phase);
    }
    if (unlockPanel) {
      unlockPanel.hidden = true;
    }
    if (formPanel) {
      formPanel.hidden = true;
    }
    if (gonePanel) {
      gonePanel.hidden = true;
    }
    if (successPanel) {
      successPanel.hidden = true;
    }
    setError(null);
    setNotice(null);

    if (state.phase === "missing_fragment") {
      setNotice(state.message);
      return;
    }

    if (state.phase === "gone") {
      activeManifest = null;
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

    if (state.phase === "submitted") {
      activeManifest = null;
      if (fieldsContainer) {
        fieldsContainer.replaceChildren();
      }
      if (successPanel) {
        successPanel.hidden = false;
      }
      return;
    }

    if (state.phase === "error") {
      setError(state.message);
      if (state.manifest && formPanel) {
        activeManifest = state.manifest;
        formPanel.hidden = false;
      } else if (state.fragment && unlockPanel) {
        unlockPanel.hidden = false;
      }
      return;
    }

    if (state.phase === "locked") {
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
      if (unlockPanel) {
        unlockPanel.hidden = false;
      }
      return;
    }

    if (state.phase === "form") {
      activeManifest = state.manifest;
      if (formTitle) {
        formTitle.textContent = state.manifest.title;
      }
      if (formMessage) {
        if (state.manifest.message) {
          formMessage.textContent = state.manifest.message;
          formMessage.hidden = false;
        } else {
          formMessage.textContent = "";
          formMessage.hidden = true;
        }
      }
      if (requesterRow && requesterLabel) {
        if (state.manifest.requester_label) {
          requesterLabel.textContent = state.manifest.requester_label;
          requesterRow.hidden = false;
        } else {
          requesterRow.hidden = true;
        }
      }
      if (keyFprEl) {
        keyFprEl.textContent = state.manifest.request_key_fingerprint_hex;
      }
      if (maxBytesEl) {
        maxBytesEl.textContent = `${state.manifest.max_submission_bytes.toLocaleString()} bytes`;
      }
      if (fieldsContainer) {
        renderFormFields(fieldsContainer, state.manifest.fields);
      }
      if (formPanel) {
        formPanel.hidden = false;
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

  let wasm: RequestWasmBridge;
  try {
    wasm = await loadRequestWasmBridge();
  } catch {
    setError(
      "WebAssembly encryption module (./wasm/cipharx_wasm.js) is not staged. Run `npm run build:wasm` in web/.",
    );
    return;
  }

  const win = window as CipharxRequestWindowGlobals;
  const transport = win.__CIPHARX_REQUEST_TRANSPORT__ ?? new HttpRequestTransport();
  const sameOriginLan = window.location.protocol === "http:";
  const controller = new RequestPortalController(wasm, transport, () => Date.now(), sameOriginLan);

  const initialState = controller.initializeFromFragment(capturedFragment);
  renderState(initialState);

  if (inspectBtn) {
    inspectBtn.addEventListener("click", () => {
      inspectBtn.disabled = true;
      const password = passwordInput?.value;
      void controller
        .inspectManifest(password)
        .then((nextState) => {
          if (passwordInput) {
            passwordInput.value = "";
          }
          renderState(nextState);
        })
        .finally(() => {
          inspectBtn.disabled = false;
        });
    });
  }

  if (formPanel) {
    formPanel.addEventListener("submit", (event) => {
      event.preventDefault();
      if (!activeManifest || !fieldsContainer) {
        return;
      }
      if (submitBtn) {
        submitBtn.disabled = true;
      }
      const manifestSnapshot = activeManifest;
      void collectDraftAnswers(fieldsContainer, manifestSnapshot)
        .then((drafts) => controller.submitAnswers(drafts))
        .then((nextState) => {
          renderState(nextState);
        })
        .finally(() => {
          if (submitBtn) {
            submitBtn.disabled = false;
          }
        });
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
