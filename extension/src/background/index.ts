// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

/**
 * MV3 Background Service Worker entrypoint (`extension/src/background/index.ts`).
 *
 * Instantiates the compiled `arxiph-wasm` bridge inside the service worker (failing closed
 * without silent TS-double fallback in production builds), connects lazily to
 * `com.basedatum.arxiph.native_host` via `NativeHostClient`, optionally attaches Standalone
 * Mode (`privatebase-wasm` OPFS backend when compiled with `--features standalone-sync`), and
 * registers runtime message, alarm, and keyboard command listeners.
 */

import { getWebExtensionApi } from "../shared/browser_api.ts";
import { isExtensionMessage } from "../shared/messages.ts";
import { loadPairedModeWasm } from "../wasm/loader.ts";
import { NativeHostClient } from "./native_host.ts";
import { BackgroundService } from "./service.ts";
import type { FillActiveTabResult } from "./service.ts";
import { StandaloneVaultController } from "./standalone.ts";

const HEALTH_ALARM_NAME = "arxiph-health-check";

export const COMMAND_FILL_ACTIVE = "arxiph-fill-active" as const;
export const COMMAND_LOCK_VAULT = "arxiph-lock-vault" as const;

interface RawActionGlobal {
  readonly browser?: { readonly action?: { openPopup?: () => Promise<void> } };
  readonly chrome?: { readonly action?: { openPopup?: () => Promise<void> } };
}

async function tryOpenActionPopup(): Promise<void> {
  const g = globalThis as unknown as RawActionGlobal;
  const openPopup = g.browser?.action?.openPopup ?? g.chrome?.action?.openPopup;
  if (typeof openPopup === "function") {
    await openPopup();
  }
}

/**
 * Dispatch a registered MV3 keyboard shortcut command (`arxiph-lock-vault` or
 * `arxiph-fill-active`). Exported for unit testing.
 */
export async function dispatchBackgroundCommand(
  command: string,
  service: BackgroundService,
  openPopup: () => Promise<void> | void = tryOpenActionPopup,
): Promise<FillActiveTabResult | unknown> {
  if (command === COMMAND_LOCK_VAULT) {
    return await service.handleMessage({ type: "POPUP_LOCK" });
  }
  if (command === COMMAND_FILL_ACTIVE) {
    return await service.handleFillActiveTab(openPopup);
  }
  return undefined;
}

let servicePromise: Promise<BackgroundService> | null = null;

async function getService(): Promise<BackgroundService> {
  if (servicePromise !== null) {
    return await servicePromise;
  }

  servicePromise = (async () => {
    const ext = getWebExtensionApi();
    if (ext === null) {
      throw new Error("WebExtension runtime API is unavailable.");
    }
    const wasmModuleUrl = ext.runtime.getURL("wasm/arxiph_wasm.js");
    const wasmBinaryUrl = ext.runtime.getURL("wasm/arxiph_wasm_bg.wasm");
    // Production extension builds must load real compiled `arxiph-wasm` — never silently
    // fall back to the Node unit-test double.
    const wasm = await loadPairedModeWasm({
      moduleUrl: wasmModuleUrl,
      wasmUrl: wasmBinaryUrl,
      allowTsFallback: false,
    });

    const nativeHost = NativeHostClient.fromRuntime(ext.runtime);
    const standalone = new StandaloneVaultController(wasm);
    const serviceOpts: {
      nativeHost: NativeHostClient;
      wasm: typeof wasm;
      standalone: StandaloneVaultController;
      requireVerifiedSender: boolean;
      tabs?: NonNullable<typeof ext.tabs>;
      storage?: NonNullable<NonNullable<typeof ext.storage>["local"]>;
    } = {
      nativeHost,
      wasm,
      standalone,
      requireVerifiedSender: true,
    };
    if (ext.tabs !== undefined) {
      serviceOpts.tabs = ext.tabs;
    }
    if (ext.storage?.local !== undefined) {
      serviceOpts.storage = ext.storage.local;
    }
    return new BackgroundService(serviceOpts);
  })().catch((err) => {
    servicePromise = null;
    throw err;
  });

  return await servicePromise;
}

function bootstrapBackground(): void {
  const ext = getWebExtensionApi();
  if (ext === null) {
    return;
  }

  ext.runtime.onMessage.addListener((rawMessage, sender, sendResponse) => {
    if (!isExtensionMessage(rawMessage)) {
      return false;
    }

    getService()
      .then((service) => service.handleMessage(rawMessage, sender))
      .then((reply) => sendResponse(reply))
      .catch((err) => {
        sendResponse({
          ok: false,
          error:
            err instanceof Error
              ? err.message
              : "Arxiph WASM core failed to load. Run `npm run build:wasm` in extension/.",
        });
      });

    // Keep message channel open for async `sendResponse`.
    return true;
  });

  if (ext.alarms !== undefined) {
    ext.alarms.create(HEALTH_ALARM_NAME, { periodInMinutes: 5 });
    ext.alarms.onAlarm.addListener((alarm) => {
      if (alarm.name === HEALTH_ALARM_NAME) {
        void getService().then((service) => service.checkConnectionHealth());
      }
    });
  }

  if (ext.commands !== undefined) {
    ext.commands.onCommand.addListener((command) => {
      void getService().then((service) =>
        dispatchBackgroundCommand(command, service, tryOpenActionPopup),
      );
    });
  }
}

bootstrapBackground();
