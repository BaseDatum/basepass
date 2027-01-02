// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

/**
 * MV3 Browser Action Popup controller (`extension/src/popup/index.ts`).
 *
 * Talks exclusively to the background service worker via typed runtime messages.
 * Displays pairing SAS codes, opt-in Browser Standalone Mode, lock/unlock controls,
 * site-matched logins, search, Add/Edit Login form, pending autosave confirmation,
 * configurable WASM password/passphrase/PIN generator, and post-quantum transport metadata.
 */

import { getWebExtensionApi } from "../shared/browser_api.ts";
import type {
  GeneratorConfigInput,
  MatchCandidate,
  PopupActionReply,
  PopupLoginDraft,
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
 * Copy a freshly generated secret using Arxiph Desktop's concealed auto-clearing clipboard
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
          `Copied generated secret via Arxiph Desktop (concealed, auto-clears in ${secs}s).`,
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
  const banner = byId<HTMLDivElement>("cx-banner");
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

function readGeneratorConfig(kind: "password" | "passphrase" | "pin"): GeneratorConfigInput {
  if (kind === "password") {
    const length = Number(byId<HTMLInputElement>("cx-gen-pw-length")?.value ?? "20");
    const uppercase = byId<HTMLInputElement>("cx-gen-pw-upper")?.checked ?? true;
    const lowercase = byId<HTMLInputElement>("cx-gen-pw-lower")?.checked ?? true;
    const digits = byId<HTMLInputElement>("cx-gen-pw-digits")?.checked ?? true;
    const symbols = byId<HTMLInputElement>("cx-gen-pw-symbols")?.checked ?? true;
    const excludeAmbiguous = byId<HTMLInputElement>("cx-gen-pw-no-ambig")?.checked ?? false;
    return {
      kind: "password",
      length: Number.isFinite(length) ? length : 20,
      uppercase,
      lowercase,
      digits,
      symbols,
      exclude_ambiguous: excludeAmbiguous,
    };
  }
  if (kind === "passphrase") {
    const wordCount = Number(byId<HTMLInputElement>("cx-gen-pp-words")?.value ?? "6");
    const separator = byId<HTMLSelectElement>("cx-gen-pp-sep")?.value ?? "-";
    const casing = (byId<HTMLSelectElement>("cx-gen-pp-case")?.value ?? "lowercase") as
      | "lowercase"
      | "title_case"
      | "uppercase";
    const includeNumber = byId<HTMLInputElement>("cx-gen-pp-number")?.checked ?? true;
    return {
      kind: "passphrase",
      word_count: Number.isFinite(wordCount) ? wordCount : 6,
      separator,
      casing,
      include_number: includeNumber,
    };
  }
  const pinLen = Number(byId<HTMLInputElement>("cx-gen-pin-length")?.value ?? "6");
  return {
    kind: "pin",
    length: Number.isFinite(pinLen) ? pinLen : 6,
  };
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

  const openLoginForm = (draft?: PopupLoginDraft): void => {
    const form = byId<HTMLFormElement>("cx-login-form");
    const heading = byId<HTMLSpanElement>("cx-login-form-heading");
    const itemIdInput = byId<HTMLInputElement>("cx-login-item-id");
    const vaultIdInput = byId<HTMLInputElement>("cx-login-vault-id");
    const titleInput = byId<HTMLInputElement>("cx-login-title");
    const userInput = byId<HTMLInputElement>("cx-login-username");
    const passInput = byId<HTMLInputElement>("cx-login-password");
    const uriInput = byId<HTMLInputElement>("cx-login-uri");
    const notesInput = byId<HTMLTextAreaElement>("cx-login-notes");
    if (form === null) {
      return;
    }

    if (heading !== null) {
      heading.textContent = draft?.itemId ? "Edit Login" : "New Login";
    }
    if (itemIdInput !== null) itemIdInput.value = draft?.itemId ?? "";
    if (vaultIdInput !== null) vaultIdInput.value = draft?.vaultId ?? "";
    if (titleInput !== null) titleInput.value = draft?.title ?? "";
    if (userInput !== null) userInput.value = draft?.username ?? "";
    if (passInput !== null) passInput.value = draft?.password ?? "";
    if (uriInput !== null) uriInput.value = draft?.uri ?? activeTabUrl ?? "";
    if (notesInput !== null) notesInput.value = draft?.notes ?? "";
    form.hidden = false;
    titleInput?.focus();
  };

  const closeLoginForm = (): void => {
    const form = byId<HTMLFormElement>("cx-login-form");
    const passInput = byId<HTMLInputElement>("cx-login-password");
    if (passInput !== null) passInput.value = "";
    if (form !== null) form.hidden = true;
  };

  const renderItems = (items: readonly MatchCandidate[]): void => {
    const list = byId<HTMLDivElement>("cx-item-list");
    if (list === null) {
      return;
    }
    list.textContent = "";

    if (items.length === 0) {
      const empty = document.createElement("p");
      empty.className = "cx-copy";
      empty.textContent = "No matching items found.";
      list.appendChild(empty);
      return;
    }

    for (const item of items) {
      const card = document.createElement("div");
      card.className = "cx-card";
      card.setAttribute("role", "listitem");

      const head = document.createElement("div");
      head.className = "cx-card-head";
      const title = document.createElement("span");
      title.className = "cx-card-title";
      title.textContent = item.title;
      head.appendChild(title);
      card.appendChild(head);

      if (item.subtitle !== null && item.subtitle.length > 0) {
        const sub = document.createElement("span");
        sub.className = "cx-card-sub";
        sub.textContent = item.subtitle;
        card.appendChild(sub);
      }

      const actions = document.createElement("div");
      actions.className = "cx-card-actions";

      if (activeTabId !== null) {
        const tabId = activeTabId;
        const fillBtn = document.createElement("button");
        fillBtn.type = "button";
        fillBtn.className = "cx-chip-btn";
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
              setBanner(
                reply.ok ? (reply.message ?? "Filled.") : (reply.error ?? "Fill failed."),
                reply.ok ? "success" : "error",
              );
            });
        });
        actions.appendChild(fillBtn);
      }

      const copyUserBtn = document.createElement("button");
      copyUserBtn.type = "button";
      copyUserBtn.className = "cx-chip-btn";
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
            setBanner(
              reply.ok ? (reply.message ?? "Copied username.") : (reply.error ?? "Copy failed."),
              reply.ok ? "success" : "error",
            );
          });
      });
      actions.appendChild(copyUserBtn);

      const copyPassBtn = document.createElement("button");
      copyPassBtn.type = "button";
      copyPassBtn.className = "cx-chip-btn";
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
            setBanner(
              reply.ok ? (reply.message ?? "Copied password.") : (reply.error ?? "Copy failed."),
              reply.ok ? "success" : "error",
            );
          });
      });
      actions.appendChild(copyPassBtn);

      if (item.hasTotp) {
        const copyTotpBtn = document.createElement("button");
        copyTotpBtn.type = "button";
        copyTotpBtn.className = "cx-chip-btn";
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
              setBanner(
                reply.ok ? (reply.message ?? "Copied TOTP.") : (reply.error ?? "Copy failed."),
                reply.ok ? "success" : "error",
              );
            });
        });
        actions.appendChild(copyTotpBtn);
      }

      if (item.itemType === "login") {
        const editBtn = document.createElement("button");
        editBtn.type = "button";
        editBtn.className = "cx-chip-btn";
        editBtn.textContent = "Edit";
        editBtn.addEventListener("click", () => {
          void ext.runtime
            .sendMessage<PopupActionReply>({
              type: "POPUP_GET_ITEM_FOR_EDIT",
              vaultId: item.vaultId,
              itemId: item.itemId,
            })
            .then((reply) => {
              if (reply.ok && reply.editDraft !== undefined) {
                openLoginForm(reply.editDraft);
              } else {
                setBanner(reply.error ?? "Unable to load item for editing.", "error");
              }
            });
        });
        actions.appendChild(editBtn);
      }

      card.appendChild(actions);
      list.appendChild(card);
    }
  };

  const applyViewVisibility = (state: PopupStateReply): void => {
    const statusLabel = byId<HTMLSpanElement>("cx-status-label");
    const lockBtn = byId<HTMLButtonElement>("cx-lock-btn");
    const navTabs = byId<HTMLElement>("cx-nav-tabs");
    const unpaired = byId<HTMLElement>("cx-view-unpaired");
    const locked = byId<HTMLElement>("cx-view-locked");
    const vault = byId<HTMLElement>("cx-view-vault");
    const generator = byId<HTMLElement>("cx-view-generator");
    const security = byId<HTMLElement>("cx-view-security");
    const autosaveBar = byId<HTMLElement>("cx-autosave-bar");
    const autosaveTitle = byId<HTMLElement>("cx-autosave-title");
    const autosaveSub = byId<HTMLElement>("cx-autosave-sub");

    const isStandalone = state.mode === "standalone";

    if (autosaveBar !== null) {
      if (state.pendingAutosave && state.paired && !state.locked) {
        autosaveBar.hidden = false;
        if (autosaveTitle !== null) {
          autosaveTitle.textContent = `Save login for ${state.pendingAutosave.title}?`;
        }
        if (autosaveSub !== null) {
          autosaveSub.textContent =
            state.pendingAutosave.username || state.pendingAutosave.uri;
        }
      } else {
        autosaveBar.hidden = true;
      }
    }

    if (statusLabel !== null) {
      if (isStandalone) {
        statusLabel.textContent = state.locked ? "Standalone · Locked" : "Standalone OPFS";
      } else if (!state.hostAvailable) {
        statusLabel.textContent = "Desktop disconnected";
      } else if (!state.paired) {
        statusLabel.textContent = "Not paired";
      } else if (state.locked) {
        statusLabel.textContent = "Vault locked";
      } else {
        statusLabel.textContent = "Unlocked · X-Wing IPC";
      }
    }

    const metaMode = byId<HTMLElement>("cx-meta-mode");
    const metaKem = byId<HTMLElement>("cx-meta-kem");
    const metaAead = byId<HTMLElement>("cx-meta-aead");
    const metaWasm = byId<HTMLElement>("cx-meta-wasm");
    const metaApp = byId<HTMLElement>("cx-meta-app");
    const metaStandalone = byId<HTMLElement>("cx-meta-standalone");
    const secHeading = byId<HTMLElement>("cx-security-heading");
    const standaloneSyncBtn = byId<HTMLButtonElement>("cx-standalone-sync-btn");
    const disableStandaloneBtn = byId<HTMLButtonElement>("cx-disable-standalone-btn");
    const unpairBtn = byId<HTMLButtonElement>("cx-unpair-btn");

    if (secHeading !== null) {
      secHeading.textContent = isStandalone ? "Standalone OPFS Vault" : "Paired Mode Transport";
    }
    if (metaMode !== null) {
      metaMode.textContent = isStandalone ? "Browser Standalone" : "Paired Desktop";
    }
    if (metaKem !== null) metaKem.textContent = state.kemAlgorithm;
    if (metaAead !== null) metaAead.textContent = state.aeadAlgorithm;
    if (metaWasm !== null) {
      metaWasm.textContent =
        state.wasmBackend === "wasm"
          ? state.standaloneAvailable
            ? "arxiph-wasm (standalone-sync)"
            : "arxiph-wasm (Paired Mode)"
          : "TS fallback";
    }
    if (metaApp !== null) {
      metaApp.textContent = isStandalone
        ? "Not required (Standalone)"
        : (state.appVersion ?? "Not connected");
    }
    if (metaStandalone !== null) {
      metaStandalone.textContent =
        state.standaloneSyncStatus ??
        (state.standaloneAvailable ? "Available (opt-in)" : "Not bundled (build:wasm:standalone)");
    }
    if (standaloneSyncBtn !== null) standaloneSyncBtn.hidden = !isStandalone;
    if (disableStandaloneBtn !== null) disableStandaloneBtn.hidden = !isStandalone;
    if (unpairBtn !== null) unpairBtn.hidden = isStandalone;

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
      const sasBox = byId<HTMLDivElement>("cx-sas-box");
      const sasCode = byId<HTMLElement>("cx-sas-code");
      if (sasBox !== null && sasCode !== null) {
        sasBox.hidden = state.pendingPairingCode === null;
        if (state.pendingPairingCode !== null) {
          sasCode.textContent = state.pendingPairingCode;
        }
      }
      const enableStandaloneBtn = byId<HTMLButtonElement>("cx-enable-standalone-btn");
      const setupPassInput = byId<HTMLInputElement>("cx-standalone-setup-passphrase");
      const standaloneCopy = byId<HTMLElement>("cx-standalone-unpaired-copy");
      if (enableStandaloneBtn !== null) {
        enableStandaloneBtn.disabled = state.standaloneAvailable === false;
      }
      if (setupPassInput !== null) {
        setupPassInput.disabled = state.standaloneAvailable === false;
      }
      if (standaloneCopy !== null && state.standaloneAvailable === false) {
        standaloneCopy.textContent =
          "Standalone Mode is not bundled in this Paired Mode build. Rebuild with `npm run build:wasm:standalone` to opt in.";
      }
      return;
    }

    if (state.locked) {
      if (locked !== null) locked.hidden = false;
      const lockedCopy = byId<HTMLElement>("cx-locked-copy");
      const pairedControls = byId<HTMLElement>("cx-unlock-paired-controls");
      const standaloneForm = byId<HTMLFormElement>("cx-unlock-standalone-form");
      if (lockedCopy !== null) {
        lockedCopy.textContent = isStandalone
          ? "Enter your Standalone Mode passphrase to unlock your local OPFS vault."
          : "Unlock Arxiph Desktop with biometrics or your master passphrase to autofill logins and passkeys.";
      }
      if (pairedControls !== null) pairedControls.hidden = isStandalone;
      if (standaloneForm !== null) standaloneForm.hidden = !isStandalone;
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

  const updateGeneratorOptionPanels = (): void => {
    const pwPanel = byId<HTMLElement>("cx-gen-opts-password");
    const ppPanel = byId<HTMLElement>("cx-gen-opts-passphrase");
    const pinPanel = byId<HTMLElement>("cx-gen-opts-pin");
    if (pwPanel !== null) pwPanel.hidden = generatorKind !== "password";
    if (ppPanel !== null) ppPanel.hidden = generatorKind !== "passphrase";
    if (pinPanel !== null) pinPanel.hidden = generatorKind !== "pin";
  };

  const runGenerator = async (): Promise<void> => {
    const config = readGeneratorConfig(generatorKind);
    const reply = await ext.runtime.sendMessage<PopupActionReply>({
      type: "POPUP_GENERATE_SECRET",
      config,
    });
    const codeEl = byId<HTMLElement>("cx-generated-value");
    const strengthEl = byId<HTMLDivElement>("cx-strength-row");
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

  // Wire pairing & standalone controls
  byId<HTMLButtonElement>("cx-pair-start-btn")?.addEventListener("click", () => {
    void ext.runtime
      .sendMessage<PopupActionReply>({ type: "POPUP_PAIR_START" })
      .then((reply) => {
        if (reply.ok && reply.code !== undefined) {
          const sasBox = byId<HTMLDivElement>("cx-sas-box");
          const sasCode = byId<HTMLElement>("cx-sas-code");
          if (sasBox !== null && sasCode !== null) {
            sasBox.hidden = false;
            sasCode.textContent = reply.code;
          }
          setBanner(reply.message ?? "Verify the code in Arxiph Desktop.", "info");
        } else {
          setBanner(reply.error ?? "Pairing failed.", "error");
        }
      });
  });

  byId<HTMLButtonElement>("cx-pair-finish-btn")?.addEventListener("click", () => {
    void ext.runtime
      .sendMessage<PopupActionReply>({ type: "POPUP_PAIR_FINISH" })
      .then(async (reply) => {
        setBanner(
          reply.ok ? (reply.message ?? "Paired.") : (reply.error ?? "Pairing failed."),
          reply.ok ? "success" : "error",
        );
        await refreshState();
      });
  });

  byId<HTMLButtonElement>("cx-enable-standalone-btn")?.addEventListener("click", () => {
    const passInput = byId<HTMLInputElement>("cx-standalone-setup-passphrase");
    const passphrase = passInput?.value ?? "";
    if (passphrase.trim().length === 0 || passphrase.length < 8) {
      setBanner("Enter a Standalone Mode passphrase (at least 8 characters).", "error");
      passInput?.focus();
      return;
    }
    if (passInput !== null) passInput.value = "";
    void ext.runtime
      .sendMessage<PopupActionReply>({ type: "POPUP_ENABLE_STANDALONE", passphrase })
      .then(async (reply) => {
        setBanner(
          reply.ok
            ? (reply.message ?? "Standalone Mode enabled.")
            : (reply.error ?? "Standalone Mode unavailable."),
          reply.ok ? "success" : "error",
        );
        await refreshState();
      });
  });

  byId<HTMLFormElement>("cx-unlock-standalone-form")?.addEventListener("submit", (ev) => {
    ev.preventDefault();
    const passInput = byId<HTMLInputElement>("cx-standalone-unlock-passphrase");
    const passphrase = passInput?.value ?? "";
    if (passInput !== null) passInput.value = "";
    if (passphrase.length === 0) {
      setBanner("Enter your Standalone Mode passphrase to unlock.", "error");
      passInput?.focus();
      return;
    }
    void ext.runtime
      .sendMessage<PopupActionReply>({
        type: "POPUP_UNLOCK",
        method: "passphrase",
        passphrase,
      })
      .then(async (reply) => {
        setBanner(
          reply.ok ? (reply.message ?? "Unlocked.") : (reply.error ?? "Unlock failed."),
          reply.ok ? "success" : "error",
        );
        await refreshState();
      });
  });

  byId<HTMLButtonElement>("cx-disable-standalone-btn")?.addEventListener("click", () => {
    void ext.runtime
      .sendMessage<PopupActionReply>({ type: "POPUP_DISABLE_STANDALONE" })
      .then(async (reply) => {
        setBanner(
          reply.ok ? (reply.message ?? "Switched to Paired Desktop mode.") : (reply.error ?? "Error."),
          reply.ok ? "info" : "error",
        );
        await refreshState();
      });
  });

  byId<HTMLButtonElement>("cx-standalone-sync-btn")?.addEventListener("click", () => {
    void ext.runtime
      .sendMessage<PopupActionReply>({ type: "POPUP_SYNC_STANDALONE" })
      .then(async (reply) => {
        setBanner(
          reply.ok ? (reply.message ?? "Synced.") : (reply.error ?? "Sync failed."),
          reply.ok ? "success" : "error",
        );
        await refreshState();
      });
  });

  byId<HTMLButtonElement>("cx-unlock-bio-btn")?.addEventListener("click", () => {
    void ext.runtime
      .sendMessage<PopupActionReply>({ type: "POPUP_UNLOCK", method: "biometric" })
      .then(async (reply) => {
        setBanner(
          reply.ok ? (reply.message ?? "Unlocked.") : (reply.error ?? "Unlock failed."),
          reply.ok ? "success" : "error",
        );
        await refreshState();
      });
  });

  byId<HTMLButtonElement>("cx-unlock-desktop-btn")?.addEventListener("click", () => {
    void ext.runtime
      .sendMessage<PopupActionReply>({ type: "POPUP_UNLOCK", method: "interactive" })
      .then(async (reply) => {
        setBanner(
          reply.ok ? (reply.message ?? "Unlocked.") : (reply.error ?? "Unlock failed."),
          reply.ok ? "success" : "error",
        );
        await refreshState();
      });
  });

  byId<HTMLButtonElement>("cx-lock-btn")?.addEventListener("click", () => {
    void ext.runtime
      .sendMessage<PopupActionReply>({ type: "POPUP_LOCK" })
      .then(async (reply) => {
        setBanner(
          reply.ok ? "Vault locked." : (reply.error ?? "Lock failed."),
          reply.ok ? "info" : "error",
        );
        await refreshState();
      });
  });

  byId<HTMLButtonElement>("cx-unpair-btn")?.addEventListener("click", () => {
    void ext.runtime
      .sendMessage<PopupActionReply>({ type: "POPUP_UNPAIR" })
      .then(async (reply) => {
        setBanner(
          reply.ok ? "Extension unpaired." : (reply.error ?? "Unpair failed."),
          reply.ok ? "info" : "error",
        );
        await refreshState();
      });
  });

  // Wire Add / Edit Login form & Autosave bar
  byId<HTMLButtonElement>("cx-add-login-btn")?.addEventListener("click", () => {
    openLoginForm();
  });

  byId<HTMLButtonElement>("cx-login-cancel-btn")?.addEventListener("click", () => {
    closeLoginForm();
  });

  byId<HTMLButtonElement>("cx-login-gen-btn")?.addEventListener("click", () => {
    void ext.runtime
      .sendMessage<PopupActionReply>({
        type: "POPUP_GENERATE_SECRET",
        config: readGeneratorConfig("password"),
      })
      .then((reply) => {
        const passInput = byId<HTMLInputElement>("cx-login-password");
        if (reply.ok && reply.generated !== undefined && passInput !== null) {
          passInput.value = reply.generated.value;
          passInput.type = "text";
        }
      });
  });

  byId<HTMLFormElement>("cx-login-form")?.addEventListener("submit", (ev) => {
    ev.preventDefault();
    const title = byId<HTMLInputElement>("cx-login-title")?.value.trim() ?? "";
    const username = byId<HTMLInputElement>("cx-login-username")?.value.trim() ?? "";
    const password = byId<HTMLInputElement>("cx-login-password")?.value ?? "";
    const uri = byId<HTMLInputElement>("cx-login-uri")?.value.trim() ?? "";
    const notes = byId<HTMLTextAreaElement>("cx-login-notes")?.value ?? "";
    const itemId = byId<HTMLInputElement>("cx-login-item-id")?.value.trim() || undefined;
    const vaultId = byId<HTMLInputElement>("cx-login-vault-id")?.value.trim() || undefined;

    if (title.length === 0) {
      setBanner("Login title is required.", "error");
      return;
    }

    const draft: PopupLoginDraft = {
      ...(vaultId ? { vaultId } : {}),
      ...(itemId ? { itemId } : {}),
      title,
      username,
      password,
      uri,
      ...(notes.trim().length > 0 ? { notes } : {}),
    };

    void ext.runtime
      .sendMessage<PopupActionReply>({ type: "POPUP_SAVE_LOGIN", draft })
      .then(async (reply) => {
        if (reply.ok) {
          closeLoginForm();
          setBanner(reply.message ?? "Login saved.", "success");
          await refreshState();
        } else {
          setBanner(reply.error ?? "Failed to save login.", "error");
        }
      });
  });

  byId<HTMLButtonElement>("cx-autosave-save-btn")?.addEventListener("click", () => {
    void ext.runtime
      .sendMessage<PopupActionReply>({ type: "POPUP_SAVE_PENDING_AUTOSAVE" })
      .then(async (reply) => {
        setBanner(
          reply.ok ? (reply.message ?? "Saved login.") : (reply.error ?? "Save failed."),
          reply.ok ? "success" : "error",
        );
        await refreshState();
      });
  });

  byId<HTMLButtonElement>("cx-autosave-dismiss-btn")?.addEventListener("click", () => {
    void ext.runtime
      .sendMessage<PopupActionReply>({ type: "POPUP_DISMISS_PENDING_AUTOSAVE" })
      .then(async () => {
        await refreshState();
      });
  });

  byId<HTMLInputElement>("cx-search-input")?.addEventListener("input", (ev) => {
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
        other.classList.toggle("cx-tab-active", other === tabBtn);
      }
      if (activeTab === "generator") {
        updateGeneratorOptionPanels();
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
        other.classList.toggle("cx-seg-active", other === segBtn);
      }
      updateGeneratorOptionPanels();
      void runGenerator();
    });
  }

  // Wire live generator option controls
  const bindRange = (inputId: string, labelId: string): void => {
    const input = byId<HTMLInputElement>(inputId);
    const readout = byId<HTMLElement>(labelId);
    input?.addEventListener("input", () => {
      if (readout !== null) readout.textContent = input.value;
      void runGenerator();
    });
  };
  bindRange("cx-gen-pw-length", "cx-gen-pw-length-val");
  bindRange("cx-gen-pp-words", "cx-gen-pp-words-val");
  bindRange("cx-gen-pin-length", "cx-gen-pin-length-val");

  for (const controlId of [
    "cx-gen-pw-upper",
    "cx-gen-pw-lower",
    "cx-gen-pw-digits",
    "cx-gen-pw-symbols",
    "cx-gen-pw-no-ambig",
    "cx-gen-pp-sep",
    "cx-gen-pp-case",
    "cx-gen-pp-number",
  ]) {
    byId<HTMLElement>(controlId)?.addEventListener("change", () => {
      void runGenerator();
    });
  }

  byId<HTMLButtonElement>("cx-gen-refresh-btn")?.addEventListener("click", () => {
    void runGenerator();
  });

  byId<HTMLButtonElement>("cx-gen-copy-btn")?.addEventListener("click", () => {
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

  updateGeneratorOptionPanels();
  await refreshState();
}

if (typeof document !== "undefined") {
  void bootstrapPopup();
}
