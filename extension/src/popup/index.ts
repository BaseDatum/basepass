// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

/**
 * MV3 Browser Action Popup controller (`extension/src/popup/index.ts`).
 *
 * Talks exclusively to the background service worker via typed runtime messages.
 * Displays pairing SAS codes, lock/unlock controls, site-matched logins, search,
 * WASM password/passphrase/PIN generator, and post-quantum transport metadata.
 */

import { getWebExtensionApi } from "../shared/browser_api.ts";
import type {
  GeneratorConfigInput,
  MatchCandidate,
  PopupActionReply,
  PopupStateReply,
  PopupToBackgroundMessage,
} from "../shared/messages.ts";

type PopupTab = "vault" | "generator" | "security";

export interface ClipboardWriterLike {
  writeText(text: string): Promise<void>;
}

export interface CopyGeneratedOutcome {
  readonly ok: boolean;
  readonly via: "desktop_ipc" | "browser_clipboard" | "none";
  readonly message: string;
  readonly tone: "success" | "info" | "error";
}

/**
 * Copy a freshly generated secret using BasePass Desktop's concealed auto-clearing clipboard
 * (`POPUP_COPY_GENERATED` -> `clipboard_copy` with `concealed: true`). Falls back to
 * `navigator.clipboard.writeText` ONLY when desktop IPC is unavailable, reporting an honest
 * status message (never bypassing explicit user denial).
 */
export async function copyGeneratedSecret(
  value: string,
  sendMessage: (message: PopupToBackgroundMessage) => Promise<PopupActionReply>,
  clipboard?: ClipboardWriterLike,
  clearAfterSecs = 30,
): Promise<CopyGeneratedOutcome> {
  if (value.length === 0) {
    return { ok: false, via: "none", message: "No generated secret to copy.", tone: "error" };
  }

  let ipcUnavailable = false;
  let ipcError = "Concealed clipboard copy failed.";
  try {
    const reply = await sendMessage({
      type: "POPUP_COPY_GENERATED",
      value,
      clearAfterSecs,
    });
    if (reply.ok) {
      const secs = reply.clearAfterSecs ?? clearAfterSecs;
      return {
        ok: true,
        via: "desktop_ipc",
        message:
          reply.message ??
          `Copied generated secret via BasePass Desktop (concealed, auto-clears in ${secs}s).`,
        tone: "success",
      };
    }
    ipcUnavailable = Boolean(reply.desktopUnavailable);
    if (reply.error !== undefined && reply.error.length > 0) {
      ipcError = reply.error;
    }
  } catch (err) {
    ipcUnavailable = true;
    if (err instanceof Error && err.message.length > 0) {
      ipcError = err.message;
    }
  }

  const fallbackClipboard =
    clipboard ??
    (typeof navigator !== "undefined"
      ? (navigator.clipboard as ClipboardWriterLike | undefined)
      : undefined);

  if (ipcUnavailable && fallbackClipboard !== undefined) {
    try {
      await fallbackClipboard.writeText(value);
      return {
        ok: true,
        via: "browser_clipboard",
        message:
          "Desktop IPC unavailable; copied to browser clipboard (not concealed, no auto-clear).",
        tone: "info",
      };
    } catch {
      return {
        ok: false,
        via: "none",
        message: "Desktop IPC unavailable and browser clipboard write failed.",
        tone: "error",
      };
    }
  }

  return {
    ok: false,
    via: "none",
    message: ipcError,
    tone: "error",
  };
}

function byId<T extends HTMLElement>(id: string): T | null {
  if (typeof document === "undefined") {
    return null;
  }
  return document.getElementById(id) as T | null;
}

function setBanner(message: string | null, tone: "info" | "success" | "error" = "info"): void {
  const banner = byId<HTMLDivElement>("bp-banner");
  if (banner === null) {
    return;
  }
  if (message === null || message.length === 0) {
    banner.hidden = true;
    banner.textContent = "";
    return;
  }
  banner.hidden = false;
  banner.setAttribute("data-tone", tone);
  banner.textContent = message;
}

async function bootstrapPopup(): Promise<void> {
  const ext = getWebExtensionApi();
  if (ext === null) {
    setBanner("Extension runtime unavailable.", "error");
    return;
  }

  let activeTabId: number | null = null;
  let activeTabUrl: string | undefined;
  let activeTab: PopupTab = "vault";
  let generatorKind: "password" | "passphrase" | "pin" = "password";
  let latestGeneratedValue = "";

  if (ext.tabs !== undefined) {
    try {
      const tabs = await ext.tabs.query({ active: true, currentWindow: true });
      const current = tabs[0];
      if (current?.id !== undefined) {
        activeTabId = current.id;
      }
      if (current?.url !== undefined) {
        activeTabUrl = current.url;
      }
    } catch {
      // Active tab URL is optional.
    }
  }

  const renderItems = (items: readonly MatchCandidate[]): void => {
    const list = byId<HTMLDivElement>("bp-item-list");
    if (list === null) {
      return;
    }
    list.textContent = "";

    if (items.length === 0) {
      const empty = document.createElement("p");
      empty.className = "bp-copy";
      empty.textContent = "No matching items found.";
      list.appendChild(empty);
      return;
    }

    for (const item of items) {
      const card = document.createElement("div");
      card.className = "bp-card";
      card.setAttribute("role", "listitem");

      const head = document.createElement("div");
      head.className = "bp-card-head";
      const title = document.createElement("span");
      title.className = "bp-card-title";
      title.textContent = item.title;
      head.appendChild(title);
      card.appendChild(head);

      if (item.subtitle !== null && item.subtitle.length > 0) {
        const sub = document.createElement("span");
        sub.className = "bp-card-sub";
        sub.textContent = item.subtitle;
        card.appendChild(sub);
      }

      const actions = document.createElement("div");
      actions.className = "bp-card-actions";

      if (activeTabId !== null) {
        const tabId = activeTabId;
        const fillBtn = document.createElement("button");
        fillBtn.type = "button";
        fillBtn.className = "bp-chip-btn";
        fillBtn.textContent = "Autofill";
        fillBtn.addEventListener("click", () => {
          void ext.runtime
            .sendMessage<PopupActionReply>({
              type: "POPUP_FILL_TAB",
              tabId,
              vaultId: item.vaultId,
              itemId: item.itemId,
            })
            .then((reply) => {
              setBanner(reply.ok ? (reply.message ?? "Filled.") : (reply.error ?? "Fill failed."), reply.ok ? "success" : "error");
            });
        });
        actions.appendChild(fillBtn);
      }

      const copyUserBtn = document.createElement("button");
      copyUserBtn.type = "button";
      copyUserBtn.className = "bp-chip-btn";
      copyUserBtn.textContent = "Copy User";
      copyUserBtn.addEventListener("click", () => {
        void ext.runtime
          .sendMessage<PopupActionReply>({
            type: "POPUP_COPY_SECRET",
            vaultId: item.vaultId,
            itemId: item.itemId,
            field: "username",
          })
          .then((reply) => {
            setBanner(reply.ok ? (reply.message ?? "Copied username.") : (reply.error ?? "Copy failed."), reply.ok ? "success" : "error");
          });
      });
      actions.appendChild(copyUserBtn);

      const copyPassBtn = document.createElement("button");
      copyPassBtn.type = "button";
      copyPassBtn.className = "bp-chip-btn";
      copyPassBtn.textContent = "Copy Password";
      copyPassBtn.addEventListener("click", () => {
        void ext.runtime
          .sendMessage<PopupActionReply>({
            type: "POPUP_COPY_SECRET",
            vaultId: item.vaultId,
            itemId: item.itemId,
            field: "password",
          })
          .then((reply) => {
            setBanner(reply.ok ? (reply.message ?? "Copied password.") : (reply.error ?? "Copy failed."), reply.ok ? "success" : "error");
          });
      });
      actions.appendChild(copyPassBtn);

      if (item.hasTotp) {
        const copyTotpBtn = document.createElement("button");
        copyTotpBtn.type = "button";
        copyTotpBtn.className = "bp-chip-btn";
        copyTotpBtn.textContent = "Copy TOTP";
        copyTotpBtn.addEventListener("click", () => {
          void ext.runtime
            .sendMessage<PopupActionReply>({
              type: "POPUP_COPY_SECRET",
              vaultId: item.vaultId,
              itemId: item.itemId,
              field: "totp",
            })
            .then((reply) => {
              setBanner(reply.ok ? (reply.message ?? "Copied TOTP.") : (reply.error ?? "Copy failed."), reply.ok ? "success" : "error");
            });
        });
        actions.appendChild(copyTotpBtn);
      }

      card.appendChild(actions);
      list.appendChild(card);
    }
  };

  const applyViewVisibility = (state: PopupStateReply): void => {
    const statusLabel = byId<HTMLSpanElement>("bp-status-label");
    const lockBtn = byId<HTMLButtonElement>("bp-lock-btn");
    const navTabs = byId<HTMLElement>("bp-nav-tabs");
    const unpaired = byId<HTMLElement>("bp-view-unpaired");
    const locked = byId<HTMLElement>("bp-view-locked");
    const vault = byId<HTMLElement>("bp-view-vault");
    const generator = byId<HTMLElement>("bp-view-generator");
    const security = byId<HTMLElement>("bp-view-security");

    if (statusLabel !== null) {
      if (!state.hostAvailable) {
        statusLabel.textContent = "Desktop disconnected";
      } else if (!state.paired) {
        statusLabel.textContent = "Not paired";
      } else if (state.locked) {
        statusLabel.textContent = "Vault locked";
      } else {
        statusLabel.textContent = "Unlocked · X-Wing IPC";
      }
    }

    const metaKem = byId<HTMLElement>("bp-meta-kem");
    const metaAead = byId<HTMLElement>("bp-meta-aead");
    const metaWasm = byId<HTMLElement>("bp-meta-wasm");
    const metaApp = byId<HTMLElement>("bp-meta-app");
    if (metaKem !== null) metaKem.textContent = state.kemAlgorithm;
    if (metaAead !== null) metaAead.textContent = state.aeadAlgorithm;
    if (metaWasm !== null) {
      metaWasm.textContent =
        state.wasmBackend === "wasm" ? "basepass-wasm (Paired Mode)" : "TS fallback (build wasm)";
    }
    if (metaApp !== null) metaApp.textContent = state.appVersion ?? "Not connected";

    if (unpaired !== null) unpaired.hidden = true;
    if (locked !== null) locked.hidden = true;
    if (vault !== null) vault.hidden = true;
    if (generator !== null) generator.hidden = true;
    if (security !== null) security.hidden = true;
    if (lockBtn !== null) lockBtn.hidden = !state.paired || state.locked;
    if (navTabs !== null) navTabs.hidden = !state.paired || state.locked;

    if (state.error !== undefined) {
      setBanner(state.error, "error");
    }

    if (!state.paired) {
      if (unpaired !== null) unpaired.hidden = false;
      const sasBox = byId<HTMLDivElement>("bp-sas-box");
      const sasCode = byId<HTMLElement>("bp-sas-code");
      if (sasBox !== null && sasCode !== null) {
        sasBox.hidden = state.pendingPairingCode === null;
        if (state.pendingPairingCode !== null) {
          sasCode.textContent = state.pendingPairingCode;
        }
      }
      return;
    }

    if (state.locked) {
      if (locked !== null) locked.hidden = false;
      return;
    }

    if (activeTab === "vault" && vault !== null) {
      vault.hidden = false;
      renderItems(state.matches);
    } else if (activeTab === "generator" && generator !== null) {
      generator.hidden = false;
    } else if (activeTab === "security" && security !== null) {
      security.hidden = false;
    }
  };

  const refreshState = async (): Promise<void> => {
    const req: { type: "POPUP_GET_STATE"; activeTabUrl?: string } = {
      type: "POPUP_GET_STATE",
    };
    if (activeTabUrl !== undefined) {
      req.activeTabUrl = activeTabUrl;
    }
    const state = await ext.runtime.sendMessage<PopupStateReply>(req);
    applyViewVisibility(state);
  };

  const runGenerator = async (): Promise<void> => {
    const config: GeneratorConfigInput =
      generatorKind === "password"
        ? { kind: "password", length: 20, uppercase: true, lowercase: true, digits: true, symbols: true }
        : generatorKind === "passphrase"
          ? { kind: "passphrase", word_count: 6, separator: "-", casing: "lowercase", include_number: true }
          : { kind: "pin", length: 6 };
    const reply = await ext.runtime.sendMessage<PopupActionReply>({
      type: "POPUP_GENERATE_SECRET",
      config,
    });
    const codeEl = byId<HTMLElement>("bp-generated-value");
    const strengthEl = byId<HTMLDivElement>("bp-strength-row");
    if (reply.ok && reply.generated !== undefined) {
      latestGeneratedValue = reply.generated.value;
      if (codeEl !== null) codeEl.textContent = reply.generated.value;
      if (strengthEl !== null && reply.strength !== undefined) {
        strengthEl.textContent = `Strength: ${reply.strength.score.replace("_", " ")} (${Math.round(reply.generated.entropy_bits)} bits)`;
      }
    } else {
      setBanner(reply.error ?? "Generator error", "error");
    }
  };

  // Wire controls
  byId<HTMLButtonElement>("bp-pair-start-btn")?.addEventListener("click", () => {
    void ext.runtime
      .sendMessage<PopupActionReply>({ type: "POPUP_PAIR_START" })
      .then((reply) => {
        if (reply.ok && reply.code !== undefined) {
          const sasBox = byId<HTMLDivElement>("bp-sas-box");
          const sasCode = byId<HTMLElement>("bp-sas-code");
          if (sasBox !== null && sasCode !== null) {
            sasBox.hidden = false;
            sasCode.textContent = reply.code;
          }
          setBanner(reply.message ?? "Verify the code in BasePass Desktop.", "info");
        } else {
          setBanner(reply.error ?? "Pairing failed.", "error");
        }
      });
  });

  byId<HTMLButtonElement>("bp-pair-finish-btn")?.addEventListener("click", () => {
    void ext.runtime
      .sendMessage<PopupActionReply>({ type: "POPUP_PAIR_FINISH" })
      .then(async (reply) => {
        setBanner(reply.ok ? (reply.message ?? "Paired.") : (reply.error ?? "Pairing failed."), reply.ok ? "success" : "error");
        await refreshState();
      });
  });

  byId<HTMLButtonElement>("bp-unlock-bio-btn")?.addEventListener("click", () => {
    void ext.runtime
      .sendMessage<PopupActionReply>({ type: "POPUP_UNLOCK", method: "biometric" })
      .then(async (reply) => {
        setBanner(reply.ok ? (reply.message ?? "Unlocked.") : (reply.error ?? "Unlock failed."), reply.ok ? "success" : "error");
        await refreshState();
      });
  });

  byId<HTMLButtonElement>("bp-unlock-desktop-btn")?.addEventListener("click", () => {
    void ext.runtime
      .sendMessage<PopupActionReply>({ type: "POPUP_UNLOCK", method: "interactive" })
      .then(async (reply) => {
        setBanner(reply.ok ? (reply.message ?? "Unlocked.") : (reply.error ?? "Unlock failed."), reply.ok ? "success" : "error");
        await refreshState();
      });
  });

  byId<HTMLButtonElement>("bp-lock-btn")?.addEventListener("click", () => {
    void ext.runtime
      .sendMessage<PopupActionReply>({ type: "POPUP_LOCK" })
      .then(async (reply) => {
        setBanner(reply.ok ? "Vault locked." : (reply.error ?? "Lock failed."), reply.ok ? "info" : "error");
        await refreshState();
      });
  });

  byId<HTMLButtonElement>("bp-unpair-btn")?.addEventListener("click", () => {
    void ext.runtime
      .sendMessage<PopupActionReply>({ type: "POPUP_UNPAIR" })
      .then(async (reply) => {
        setBanner(reply.ok ? "Extension unpaired." : (reply.error ?? "Unpair failed."), reply.ok ? "info" : "error");
        await refreshState();
      });
  });

  byId<HTMLInputElement>("bp-search-input")?.addEventListener("input", (ev) => {
    const query = (ev.target as HTMLInputElement).value;
    void ext.runtime
      .sendMessage<PopupActionReply>({ type: "POPUP_SEARCH_ITEMS", query })
      .then((reply) => {
        if (reply.ok && reply.items !== undefined) {
          renderItems(reply.items);
        }
      });
  });

  for (const tabBtn of Array.from(document.querySelectorAll<HTMLButtonElement>("[data-tab]"))) {
    tabBtn.addEventListener("click", () => {
      const next = tabBtn.getAttribute("data-tab") as PopupTab | null;
      if (next === null) return;
      activeTab = next;
      for (const other of Array.from(document.querySelectorAll<HTMLButtonElement>("[data-tab]"))) {
        other.classList.toggle("bp-tab-active", other === tabBtn);
      }
      if (activeTab === "generator") {
        void runGenerator();
      }
      void refreshState();
    });
  }

  for (const segBtn of Array.from(document.querySelectorAll<HTMLButtonElement>("[data-gen-kind]"))) {
    segBtn.addEventListener("click", () => {
      const kind = segBtn.getAttribute("data-gen-kind") as "password" | "passphrase" | "pin" | null;
      if (kind === null) return;
      generatorKind = kind;
      for (const other of Array.from(document.querySelectorAll<HTMLButtonElement>("[data-gen-kind]"))) {
        other.classList.toggle("bp-seg-active", other === segBtn);
      }
      void runGenerator();
    });
  }

  byId<HTMLButtonElement>("bp-gen-refresh-btn")?.addEventListener("click", () => {
    void runGenerator();
  });

  byId<HTMLButtonElement>("bp-gen-copy-btn")?.addEventListener("click", () => {
    if (latestGeneratedValue.length === 0) {
      return;
    }
    void copyGeneratedSecret(
      latestGeneratedValue,
      (msg) => ext.runtime.sendMessage<PopupActionReply>(msg),
    ).then((outcome) => {
      setBanner(outcome.message, outcome.tone);
    });
  });

  await refreshState();
}

if (typeof document !== "undefined") {
  void bootstrapPopup();
}
