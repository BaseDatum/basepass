// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

/**
 * MV3 Background Service Worker entrypoint (`extension/src/background/index.ts`).
 *
 * Instantiates the Paired Mode `basepass-wasm` bridge inside the service worker,
 * connects lazily to `io.basepass.native_host` via `NativeHostClient`, and registers
 * runtime message, alarm, and keyboard command listeners.
 */

import { getWebExtensionApi } from "../shared/browser_api.ts";
import { isExtensionMessage } from "../shared/messages.ts";
import { loadPairedModeWasm } from "../wasm/loader.ts";
import { NativeHostClient } from "./native_host.ts";
import { BackgroundService } from "./service.ts";

const HEALTH_ALARM_NAME = "basepass-health-check";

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
    const wasmModuleUrl = ext.runtime.getURL("wasm/basepass_wasm.js");
    const wasmBinaryUrl = ext.runtime.getURL("wasm/basepass_wasm_bg.wasm");
    const wasm = await loadPairedModeWasm({
      moduleUrl: wasmModuleUrl,
      wasmUrl: wasmBinaryUrl,
      allowTsFallback: true,
    });

    const nativeHost = NativeHostClient.fromRuntime(ext.runtime);
    const serviceOpts: {
      nativeHost: NativeHostClient;
      wasm: typeof wasm;
      tabs?: NonNullable<typeof ext.tabs>;
      storage?: NonNullable<NonNullable<typeof ext.storage>["local"]>;
    } = {
      nativeHost,
      wasm,
    };
    if (ext.tabs !== undefined) {
      serviceOpts.tabs = ext.tabs;
    }
    if (ext.storage?.local !== undefined) {
      serviceOpts.storage = ext.storage.local;
    }
    return new BackgroundService(serviceOpts);
  })();

  return await servicePromise;
}

function bootstrapBackground(): void {
  const ext = getWebExtensionApi();
  if (ext === null) {
    return;
  }

  ext.runtime.onMessage.addListener((rawMessage, _sender, sendResponse) => {
    if (!isExtensionMessage(rawMessage)) {
      return false;
    }

    getService()
      .then((service) => service.handleMessage(rawMessage))
      .then((reply) => sendResponse(reply))
      .catch((err) => {
        sendResponse({
          ok: false,
          error: err instanceof Error ? err.message : "Background handler error",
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
      if (command === "basepass-lock-vault") {
        void getService().then((service) => service.handleMessage({ type: "POPUP_LOCK" }));
      }
    });
  }
}

bootstrapBackground();
