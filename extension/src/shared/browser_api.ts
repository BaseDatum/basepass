// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

/**
 * Strongly typed cross-browser WebExtension API facade supporting Chrome, Edge,
 * Firefox (`browser.*`), and Safari Web Extensions without requiring external
 * `@types/chrome` packages during offline `tsc --noEmit` verification.
 */

export interface NativePortLike {
  postMessage(message: unknown): void;
  disconnect(): void;
  readonly onMessage: {
    addListener(listener: (message: unknown) => void): void;
    removeListener(listener: (message: unknown) => void): void;
  };
  readonly onDisconnect: {
    addListener(listener: () => void): void;
    removeListener(listener: () => void): void;
  };
}

export interface MessageSenderLike {
  readonly tab?: { readonly id?: number; readonly url?: string };
  readonly frameId?: number;
  readonly url?: string;
  readonly origin?: string;
  readonly id?: string;
}

export interface TabSendMessageOptions {
  readonly frameId?: number;
}

export interface TabLike {
  readonly id?: number;
  readonly url?: string;
  readonly active?: boolean;
}

export interface StorageAreaLike {
  get(keys: string | readonly string[] | null): Promise<Record<string, unknown>>;
  set(items: Record<string, unknown>): Promise<void>;
  remove(keys: string | readonly string[]): Promise<void>;
}

export interface RuntimeApiLike {
  readonly lastError?: { readonly message?: string } | undefined;
  connectNative?(application: string): NativePortLike;
  sendNativeMessage?(application: string, message: unknown): Promise<unknown>;
  sendMessage<TResponse = unknown>(message: unknown): Promise<TResponse>;
  getURL(path: string): string;
  readonly onMessage: {
    addListener(
      listener: (
        message: unknown,
        sender: MessageSenderLike,
        sendResponse: (response: unknown) => void,
      ) => boolean | Promise<unknown> | void,
    ): void;
  };
}

export interface TabsApiLike {
  query(queryInfo: { readonly active?: boolean; readonly currentWindow?: boolean }): Promise<
    readonly TabLike[]
  >;
  sendMessage<TResponse = unknown>(
    tabId: number,
    message: unknown,
    options?: TabSendMessageOptions,
  ): Promise<TResponse>;
}

export interface AlarmsApiLike {
  create(name: string, alarmInfo: { readonly periodInMinutes: number }): void;
  readonly onAlarm: {
    addListener(listener: (alarm: { readonly name: string }) => void): void;
  };
}

export interface CommandsApiLike {
  readonly onCommand: {
    addListener(listener: (command: string) => void): void;
  };
}

export interface WebExtensionApi {
  readonly runtime: RuntimeApiLike;
  readonly tabs?: TabsApiLike;
  readonly storage?: { readonly local?: StorageAreaLike };
  readonly alarms?: AlarmsApiLike;
  readonly commands?: CommandsApiLike;
}

interface RawBrowserGlobal {
  readonly browser?: unknown;
  readonly chrome?: unknown;
}

interface RawChromeRuntime {
  readonly lastError?: { readonly message?: string };
  connectNative?: (application: string) => NativePortLike;
  sendNativeMessage?: (
    application: string,
    message: unknown,
    callback?: (response: unknown) => void,
  ) => Promise<unknown> | void;
  sendMessage: (
    message: unknown,
    callback?: (response: unknown) => void,
  ) => Promise<unknown> | void;
  getURL: (path: string) => string;
  readonly onMessage: RuntimeApiLike["onMessage"];
}

interface RawChromeTabs {
  query: (
    queryInfo: { readonly active?: boolean; readonly currentWindow?: boolean },
    callback?: (tabs: readonly TabLike[]) => void,
  ) => Promise<readonly TabLike[]> | void;
  sendMessage: {
    (
      tabId: number,
      message: unknown,
      callback?: (response: unknown) => void,
    ): Promise<unknown> | void;
    (
      tabId: number,
      message: unknown,
      options: TabSendMessageOptions,
      callback?: (response: unknown) => void,
    ): Promise<unknown> | void;
  };
}

interface RawChromeStorageArea {
  get: (
    keys: string | readonly string[] | null,
    callback?: (items: Record<string, unknown>) => void,
  ) => Promise<Record<string, unknown>> | void;
  set: (items: Record<string, unknown>, callback?: () => void) => Promise<void> | void;
  remove: (keys: string | readonly string[], callback?: () => void) => Promise<void> | void;
}

interface RawWebExtension {
  readonly runtime?: RawChromeRuntime;
  readonly tabs?: RawChromeTabs;
  readonly storage?: { readonly local?: RawChromeStorageArea };
  readonly alarms?: AlarmsApiLike;
  readonly commands?: CommandsApiLike;
}

function isThenable<T>(value: unknown): value is Promise<T> {
  return (
    typeof value === "object" &&
    value !== null &&
    typeof (value as { then?: unknown }).then === "function"
  );
}

function wrapStorageArea(
  area: RawChromeStorageArea,
  runtime: RawChromeRuntime,
): StorageAreaLike {
  return {
    get(keys) {
      return new Promise<Record<string, unknown>>((resolve, reject) => {
        try {
          const maybe = area.get(keys, (items) => {
            const errMsg = runtime.lastError?.message;
            if (errMsg) {
              reject(new Error(errMsg));
            } else {
              resolve(items ?? {});
            }
          });
          if (isThenable<Record<string, unknown>>(maybe)) {
            maybe.then(resolve, reject);
          }
        } catch (err) {
          reject(err instanceof Error ? err : new Error(String(err)));
        }
      });
    },
    set(items) {
      return new Promise<void>((resolve, reject) => {
        try {
          const maybe = area.set(items, () => {
            const errMsg = runtime.lastError?.message;
            if (errMsg) {
              reject(new Error(errMsg));
            } else {
              resolve();
            }
          });
          if (isThenable<void>(maybe)) {
            maybe.then(resolve, reject);
          }
        } catch (err) {
          reject(err instanceof Error ? err : new Error(String(err)));
        }
      });
    },
    remove(keys) {
      return new Promise<void>((resolve, reject) => {
        try {
          const maybe = area.remove(keys, () => {
            const errMsg = runtime.lastError?.message;
            if (errMsg) {
              reject(new Error(errMsg));
            } else {
              resolve();
            }
          });
          if (isThenable<void>(maybe)) {
            maybe.then(resolve, reject);
          }
        } catch (err) {
          reject(err instanceof Error ? err : new Error(String(err)));
        }
      });
    },
  };
}

/**
 * Resolve the active browser's WebExtension API (`browser` on Firefox/Safari, `chrome` on
 * Chrome/Edge), normalized to Promise-returning helpers. Returns `null` in non-extension
 * environments such as Node/Bun unit tests.
 */
export function getWebExtensionApi(): WebExtensionApi | null {
  const g = globalThis as unknown as RawBrowserGlobal;
  const raw = (g.browser ?? g.chrome) as RawWebExtension | undefined;
  if (!raw || !raw.runtime) {
    return null;
  }
  const rawRuntime = raw.runtime;

  const runtime: RuntimeApiLike = {
    get lastError() {
      return rawRuntime.lastError;
    },
    getURL(resourcePath: string): string {
      return rawRuntime.getURL(resourcePath);
    },
    onMessage: rawRuntime.onMessage,
    sendMessage<TResponse = unknown>(message: unknown): Promise<TResponse> {
      return new Promise<TResponse>((resolve, reject) => {
        try {
          const maybe = rawRuntime.sendMessage(message, (response) => {
            const errMsg = rawRuntime.lastError?.message;
            if (errMsg) {
              reject(new Error(errMsg));
            } else {
              resolve(response as TResponse);
            }
          });
          if (isThenable<TResponse>(maybe)) {
            maybe.then(resolve, reject);
          }
        } catch (err) {
          reject(err instanceof Error ? err : new Error(String(err)));
        }
      });
    },
  };

  if (typeof rawRuntime.connectNative === "function") {
    const connectFn = rawRuntime.connectNative.bind(rawRuntime);
    (runtime as { connectNative?: RuntimeApiLike["connectNative"] }).connectNative = (
      app: string,
    ) => connectFn(app);
  }

  if (typeof rawRuntime.sendNativeMessage === "function") {
    const sendNativeFn = rawRuntime.sendNativeMessage.bind(rawRuntime);
    (runtime as { sendNativeMessage?: RuntimeApiLike["sendNativeMessage"] }).sendNativeMessage = (
      app: string,
      message: unknown,
    ) =>
      new Promise<unknown>((resolve, reject) => {
        try {
          const maybe = sendNativeFn(app, message, (response) => {
            const errMsg = rawRuntime.lastError?.message;
            if (errMsg) {
              reject(new Error(errMsg));
            } else {
              resolve(response);
            }
          });
          if (isThenable<unknown>(maybe)) {
            maybe.then(resolve, reject);
          }
        } catch (err) {
          reject(err instanceof Error ? err : new Error(String(err)));
        }
      });
  }

  const result: {
    runtime: RuntimeApiLike;
    tabs?: TabsApiLike;
    storage?: { local?: StorageAreaLike };
    alarms?: AlarmsApiLike;
    commands?: CommandsApiLike;
  } = { runtime };

  if (raw.tabs) {
    const rawTabs = raw.tabs;
    const isPromiseBasedBrowser = g.browser !== undefined;
    result.tabs = {
      query(queryInfo) {
        return new Promise<readonly TabLike[]>((resolve, reject) => {
          try {
            const maybe = rawTabs.query(queryInfo, (tabs) => {
              const errMsg = rawRuntime.lastError?.message;
              if (errMsg) {
                reject(new Error(errMsg));
              } else {
                resolve(tabs ?? []);
              }
            });
            if (isThenable<readonly TabLike[]>(maybe)) {
              maybe.then(resolve, reject);
            }
          } catch (err) {
            reject(err instanceof Error ? err : new Error(String(err)));
          }
        });
      },
      sendMessage<TResponse = unknown>(
        tabId: number,
        message: unknown,
        options?: TabSendMessageOptions,
      ): Promise<TResponse> {
        return new Promise<TResponse>((resolve, reject) => {
          try {
            if (isPromiseBasedBrowser) {
              const maybe =
                options !== undefined
                  ? rawTabs.sendMessage(tabId, message, options)
                  : rawTabs.sendMessage(tabId, message);
              if (isThenable<TResponse>(maybe)) {
                maybe.then(resolve, reject);
                return;
              }
            }
            const onResponse = (response: unknown): void => {
              const errMsg = rawRuntime.lastError?.message;
              if (errMsg) {
                reject(new Error(errMsg));
              } else {
                resolve(response as TResponse);
              }
            };
            const maybe =
              options !== undefined
                ? rawTabs.sendMessage(tabId, message, options, onResponse)
                : rawTabs.sendMessage(tabId, message, onResponse);
            if (isThenable<TResponse>(maybe)) {
              maybe.then(resolve, reject);
            }
          } catch (err) {
            reject(err instanceof Error ? err : new Error(String(err)));
          }
        });
      },
    };
  }

  if (raw.storage?.local) {
    result.storage = {
      local: wrapStorageArea(raw.storage.local, rawRuntime),
    };
  }

  if (raw.alarms) {
    result.alarms = raw.alarms;
  }

  if (raw.commands) {
    result.commands = raw.commands;
  }

  return result;
}
