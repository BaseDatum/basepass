// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

/**
 * Browser entrypoint for CiphArx Static Send Portal (`web/send/index.html`).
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
  decodeBase64Flexible,
  describeSendError,
  type OpenedSendBundle,
  type OpenedSendEntryMeta,
  type SendBundleFetcher,
  type SendPortalState,
  type SendWasmBridge,
} from "./portal.ts";

interface CipharxWindowGlobals extends Window {
  __CIPHARX_VIEWER_BRIDGE__?: SendWasmBridge;
  __CIPHARX_SEND_FETCHER__?: SendBundleFetcher;
}

async function loadSendWasmBridge(): Promise<SendWasmBridge> {
  const win = window as CipharxWindowGlobals;
  if (win.__CIPHARX_VIEWER_BRIDGE__) {
    return win.__CIPHARX_VIEWER_BRIDGE__;
  }
  const wasmUrl = "./wasm/cipharx_wasm.js";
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

function triggerBlobDownload(bytes: Uint8Array, fileName: string, mimeType: string): void {
  const safeCopy = new Uint8Array(bytes.byteLength);
  safeCopy.set(bytes);
  const blob = new Blob([safeCopy], {
    type: mimeType || "application/octet-stream",
  });
  const objectUrl = URL.createObjectURL(blob);
  const anchor = document.createElement("a");
  anchor.href = objectUrl;
  anchor.download = fileName || "cipharx-send.bin";
  anchor.rel = "noopener noreferrer";
  anchor.style.display = "none";
  document.body.appendChild(anchor);
  anchor.click();
  anchor.remove();
  window.setTimeout(() => {
    URL.revokeObjectURL(objectUrl);
  }, 1500);
}

function formatByteSize(bytes: number): string {
  if (bytes < 1024) {
    return `${bytes} B`;
  }
  if (bytes < 1024 * 1024) {
    return `${(bytes / 1024).toFixed(1)} KiB`;
  }
  return `${(bytes / (1024 * 1024)).toFixed(2)} MiB`;
}

function createFieldCard(
  label: string,
  value: string,
  concealed: boolean,
): HTMLElement {
  const card = document.createElement("div");
  card.className = "cx-secret-field";

  const head = document.createElement("div");
  head.className = "cx-secret-field-head";

  const labelEl = document.createElement("span");
  labelEl.className = "cx-secret-field-label";
  labelEl.textContent = label;
  head.appendChild(labelEl);

  const controls = document.createElement("div");
  controls.className = "cx-actions";

  const valueEl = document.createElement("pre");
  valueEl.className = concealed ? "cx-secret-value cx-mono" : "cx-secret-value";

  let revealed = !concealed;
  const renderValue = (): void => {
    valueEl.textContent = revealed ? value : "•".repeat(Math.min(Math.max(value.length, 8), 24));
  };
  renderValue();

  if (concealed) {
    const toggleBtn = document.createElement("button");
    toggleBtn.type = "button";
    toggleBtn.className = "cx-btn cx-btn-ghost";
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
  copyBtn.className = "cx-btn cx-btn-ghost";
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

function createAttachmentCard(
  fileName: string,
  mimeType: string,
  sizeBytes: number | undefined,
  onDownload: () => Promise<Uint8Array>,
  onError: (msg: string) => void,
): HTMLElement {
  const card = document.createElement("div");
  card.className = "cx-secret-field";

  const head = document.createElement("div");
  head.className = "cx-secret-field-head";

  const labelEl = document.createElement("span");
  labelEl.className = "cx-secret-field-label";
  labelEl.textContent = "Encrypted File Attachment";
  head.appendChild(labelEl);

  const controls = document.createElement("div");
  controls.className = "cx-actions";

  const downloadBtn = document.createElement("button");
  downloadBtn.type = "button";
  downloadBtn.className = "cx-btn cx-btn-primary";
  downloadBtn.textContent = "Download file";
  downloadBtn.addEventListener("click", () => {
    downloadBtn.disabled = true;
    downloadBtn.textContent = "Decrypting…";
    void onDownload()
      .then((bytes) => {
        triggerBlobDownload(bytes, fileName, mimeType);
        downloadBtn.textContent = "Downloaded";
        window.setTimeout(() => {
          downloadBtn.textContent = "Download file";
        }, 2000);
      })
      .catch((err) => {
        const info = describeSendError(err);
        onError(info.message);
        downloadBtn.textContent = "Download file";
      })
      .finally(() => {
        downloadBtn.disabled = false;
      });
  });
  controls.appendChild(downloadBtn);

  head.appendChild(controls);
  card.appendChild(head);

  const meta = document.createElement("p");
  meta.className = "cx-secret-value";
  const parts = [
    fileName,
    mimeType ? `(${mimeType})` : "",
    sizeBytes !== undefined ? `· ${formatByteSize(sizeBytes)}` : "",
  ].filter((part) => part.length > 0);
  meta.textContent = parts.join(" ");
  card.appendChild(meta);

  return card;
}

function renderBundleBody(
  container: HTMLElement,
  bundle: OpenedSendBundle,
  controller: SendPortalController,
  onError: (msg: string) => void,
): void {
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
    if (payload.file_name !== undefined || payload.attachment_path !== undefined) {
      const attPath = payload.attachment_path ?? payload.file_name ?? "";
      const matchedEntry: OpenedSendEntryMeta | undefined = bundle.entries.find(
        (entry) => entry.path === attPath,
      );
      const fileName = payload.file_name ?? matchedEntry?.path ?? "attachment.bin";
      const fileMime =
        payload.file_mime ?? matchedEntry?.mime ?? "application/octet-stream";
      const fileSize = payload.file_size_bytes ?? matchedEntry?.size;

      if (attPath.length > 0) {
        container.appendChild(
          createAttachmentCard(
            fileName,
            fileMime,
            fileSize,
            () => controller.downloadEntry(attPath),
            onError,
          ),
        );
      } else {
        const details = [fileName, `(${fileMime})`, fileSize !== undefined ? formatByteSize(fileSize) : ""]
          .filter((part) => part.length > 0)
          .join(" ");
        container.appendChild(createFieldCard("Attachment", details, false));
      }
    }
    return;
  }

  if (bundle.raw_utf8 !== undefined) {
    container.appendChild(createFieldCard("Decrypted Content", bundle.raw_utf8, false));
  }

  if (bundle.entries.length > 0) {
    for (const entry of bundle.entries) {
      const baseName = entry.path.split("/").pop() || entry.path;
      container.appendChild(
        createAttachmentCard(
          baseName,
          entry.mime || "application/octet-stream",
          entry.size,
          async () => {
            if (bundle.raw_b64 && bundle.entries[0]?.path === entry.path) {
              return decodeBase64Flexible(bundle.raw_b64);
            }
            return controller.downloadEntry(entry.path);
          },
          onError,
        ),
      );
    }
    return;
  }

  const fallback = document.createElement("p");
  fallback.className = "cx-muted";
  fallback.textContent = `Verified ${bundle.entries.length} encrypted entry item(s).`;
  container.appendChild(fallback);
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

async function boot(): Promise<void> {
  wireThemeToggle();

  const app = document.getElementById("cx-send-app");
  const errorBox = document.getElementById("cx-send-error");
  const errorText = document.getElementById("cx-send-error-text");
  const noticeBox = document.getElementById("cx-send-notice");
  const noticeText = document.getElementById("cx-send-notice-text");
  const openPanel = document.getElementById("cx-send-open-panel");
  const gonePanel = document.getElementById("cx-send-gone-panel");
  const goneTitle = document.getElementById("cx-send-gone-title");
  const goneMessage = document.getElementById("cx-send-gone-message");
  const resultPanel = document.getElementById("cx-send-result-panel");
  const resultTitle = document.getElementById("cx-send-result-title");
  const resultMeta = document.getElementById("cx-send-result-meta");
  const resultBody = document.getElementById("cx-send-result-body");
  const locatorEl = document.getElementById("cx-send-locator");
  const expiryRow = document.getElementById("cx-send-expiry-row");
  const expiryEl = document.getElementById("cx-send-expiry");
  const passwordBadge = document.getElementById("cx-send-password-badge");
  const passwordGroup = document.getElementById("cx-send-password-group");
  const passwordInput = document.getElementById(
    "cx-send-password-input",
  ) as HTMLInputElement | null;
  const openBtn = document.getElementById("cx-send-open-btn") as HTMLButtonElement | null;
  const clearBtn = document.getElementById("cx-send-clear-btn") as HTMLButtonElement | null;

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
      "WebAssembly decryption module (./wasm/cipharx_wasm.js) is not staged. Run `npm run build:wasm` in web/.",
    );
    return;
  }

  const win = window as CipharxWindowGlobals;
  const fetcher = win.__CIPHARX_SEND_FETCHER__ ?? new HttpSendBundleFetcher();
  const sameOriginLan = window.location.protocol === "http:";
  const controller = new SendPortalController(wasm, fetcher, () => Date.now(), sameOriginLan);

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
        renderBundleBody(resultBody, state.bundle, controller, (msg) => setError(msg));
      }
      if (resultPanel) {
        resultPanel.hidden = false;
      }
    }
  };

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
