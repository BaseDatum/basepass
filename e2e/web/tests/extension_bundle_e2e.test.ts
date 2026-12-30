// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

/**
 * Wave 5 Web E2E — Built MV3 Extension Bundles & End-to-End Content/Background/NativeHost Flows.
 *
 * Mandatory local gate runnable on Machine 333 with zero `npm install`:
 *   - `node --experimental-strip-types --test e2e/web/tests/extension_bundle_e2e.test.ts`
 *   - `bun test e2e/web/tests/extension_bundle_e2e.test.ts`
 */

import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { describe, it } from "node:test";
import { gzipSync } from "node:zlib";

import { NativeHostClient } from "../../../extension/src/background/native_host.ts";
import { BackgroundService } from "../../../extension/src/background/service.ts";
import {
  classifyInputField,
  detectCredentialGroups,
  isInputEligibleForAutofill,
} from "../../../extension/src/content/detector.ts";
import type { ComputedStyleLike, InputElementLike } from "../../../extension/src/content/detector.ts";
import { applySingleUseFill } from "../../../extension/src/content/fill.ts";
import type { NativePortLike, StorageAreaLike } from "../../../extension/src/shared/browser_api.ts";
import type {
  PasskeyCreateReply,
  PasskeyGetReply,
  PopupActionReply,
  PopupStateReply,
  QueryMatchesReply,
  RequestFillReply,
} from "../../../extension/src/shared/messages.ts";
import {
  AEAD_ALG_XCHACHA20_POLY1305_V1,
  COSE_ALG_ES256,
  COSE_ALG_ML_DSA_44,
  COSE_ALG_ML_DSA_65,
  IPC_PROTOCOL_VERSION,
  KEM_ALG_XWING_V1,
  NATIVE_HOST_NAME,
  redactEnvelopeForLog,
} from "../../../extension/src/shared/protocol.ts";
import type {
  NativeHostResponse,
  NativeRequestEnvelope,
  NativeResponseEnvelope,
} from "../../../extension/src/shared/protocol.ts";
import { classifyPageSecurity } from "../../../extension/src/shared/uri_policy.ts";
import { createPureTsWasmTestDouble } from "../../../extension/src/wasm/loader.ts";
import { EXTENSION_ROOT } from "../fixtures/portal_server.ts";

const EXTENSION_DIST_ROOT = path.join(EXTENSION_ROOT, "dist");
const BROWSER_TARGETS = ["chrome", "firefox", "edge", "safari"] as const;
const PAIRED_MODE_GZIP_BUDGET_BYTES = 1_572_864; // 1.5 MiB (Wave 4 Ruling #2 & Wave 5 Contract §6.8)
const PNG_MAGIC = [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a] as const;
const FORBIDDEN_LEGACY_BRAND_RE = new RegExp(["orchi", "db"].join(""), "i");

interface BuiltManifest {
  readonly manifest_version: number;
  readonly name: string;
  readonly version: string;
  readonly permissions?: readonly string[];
  readonly host_permissions?: readonly string[];
  readonly background?: {
    readonly service_worker?: string;
    readonly scripts?: readonly string[];
    readonly type?: string;
    readonly persistent?: boolean;
  };
  readonly action?: {
    readonly default_popup?: string;
  };
  readonly icons?: Readonly<Record<string, string>>;
  readonly content_scripts?: readonly {
    readonly matches?: readonly string[];
    readonly js?: readonly string[];
    readonly run_at?: string;
    readonly world?: string;
    readonly all_frames?: boolean;
  }[];
  readonly web_accessible_resources?: readonly {
    readonly resources?: readonly string[];
    readonly matches?: readonly string[];
  }[];
  readonly browser_specific_settings?: {
    readonly gecko?: {
      readonly id?: string;
      readonly strict_min_version?: string;
    };
  };
  readonly content_security_policy?: {
    readonly extension_pages?: string;
  };
}

function walkFiles(dir: string): string[] {
  const out: string[] = [];
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      out.push(...walkFiles(full));
    } else if (entry.isFile()) {
      out.push(full);
    }
  }
  return out;
}

function hasPngMagic(bytes: Uint8Array): boolean {
  if (bytes.byteLength < PNG_MAGIC.length) {
    return false;
  }
  for (let i = 0; i < PNG_MAGIC.length; i += 1) {
    if (bytes[i] !== PNG_MAGIC[i]) {
      return false;
    }
  }
  return true;
}

// ---------------------------------------------------------------------------
// E2E Test Harness Doubles (DOM inputs, In-Memory Storage, Mock Native Port)
// ---------------------------------------------------------------------------

class InMemoryStorage implements StorageAreaLike {
  readonly store = new Map<string, unknown>();

  async get(keys: string | readonly string[] | null): Promise<Record<string, unknown>> {
    if (keys === null) {
      return Object.fromEntries(this.store.entries());
    }
    const list = typeof keys === "string" ? [keys] : keys;
    const out: Record<string, unknown> = {};
    for (const k of list) {
      if (this.store.has(k)) {
        out[k] = this.store.get(k);
      }
    }
    return out;
  }

  async set(items: Record<string, unknown>): Promise<void> {
    for (const [k, v] of Object.entries(items)) {
      this.store.set(k, v);
    }
  }

  async remove(keys: string | readonly string[]): Promise<void> {
    const list = typeof keys === "string" ? [keys] : keys;
    for (const k of list) {
      this.store.delete(k);
    }
  }
}

class MockNativePort implements NativePortLike {
  readonly sent: NativeRequestEnvelope[] = [];
  private readonly messageListeners = new Set<(msg: unknown) => void>();
  private readonly disconnectListeners = new Set<() => void>();
  private readonly responder: (env: NativeRequestEnvelope, port: MockNativePort) => void;
  disconnected = false;

  constructor(responder: (env: NativeRequestEnvelope, port: MockNativePort) => void) {
    this.responder = responder;
  }

  postMessage(message: unknown): void {
    const env = message as NativeRequestEnvelope;
    this.sent.push(env);
    queueMicrotask(() => {
      if (!this.disconnected) {
        this.responder(env, this);
      }
    });
  }

  emitMessage(msg: NativeResponseEnvelope): void {
    for (const listener of this.messageListeners) {
      listener(msg);
    }
  }

  disconnect(): void {
    this.disconnected = true;
    for (const listener of this.disconnectListeners) {
      listener();
    }
  }

  readonly onMessage = {
    addListener: (listener: (msg: unknown) => void): void => {
      this.messageListeners.add(listener);
    },
    removeListener: (listener: (msg: unknown) => void): void => {
      this.messageListeners.delete(listener);
    },
  };

  readonly onDisconnect = {
    addListener: (listener: () => void): void => {
      this.disconnectListeners.add(listener);
    },
    removeListener: (listener: () => void): void => {
      this.disconnectListeners.delete(listener);
    },
  };
}

interface MockInputConfig {
  readonly type?: string;
  readonly name?: string;
  readonly id?: string;
  readonly autocomplete?: string;
  readonly placeholder?: string;
  readonly disabled?: boolean;
  readonly readOnly?: boolean;
  readonly hidden?: boolean;
  readonly isConnected?: boolean;
  readonly form?: object | null;
  readonly attrs?: Readonly<Record<string, string>>;
  readonly width?: number;
  readonly height?: number;
  readonly style?: ComputedStyleLike;
}

class MockInput implements InputElementLike {
  readonly type: string;
  readonly name: string;
  readonly id: string;
  readonly autocomplete: string;
  readonly placeholder: string;
  readonly disabled: boolean;
  readonly readOnly: boolean;
  readonly hidden: boolean;
  readonly isConnected: boolean;
  readonly form: object | null;
  readonly style: ComputedStyleLike;
  private readonly attrs: Readonly<Record<string, string>>;
  private readonly width: number;
  private readonly height: number;
  value = "";
  readonly events: string[] = [];

  constructor(cfg: MockInputConfig = {}) {
    this.type = cfg.type ?? "text";
    this.name = cfg.name ?? "";
    this.id = cfg.id ?? "";
    this.autocomplete = cfg.autocomplete ?? "";
    this.placeholder = cfg.placeholder ?? "";
    this.disabled = cfg.disabled ?? false;
    this.readOnly = cfg.readOnly ?? false;
    this.hidden = cfg.hidden ?? false;
    this.isConnected = cfg.isConnected ?? true;
    this.form = cfg.form ?? null;
    this.attrs = cfg.attrs ?? {};
    this.width = cfg.width ?? 240;
    this.height = cfg.height ?? 38;
    this.style = cfg.style ?? { display: "block", visibility: "visible", opacity: "1" };
  }

  getAttribute(name: string): string | null {
    return this.attrs[name] ?? null;
  }

  getBoundingClientRect() {
    return { width: this.width, height: this.height, left: 24, bottom: 120 };
  }

  dispatchEvent(event: Event): boolean {
    this.events.push(event.type);
    return true;
  }
}

function withId(id: number | undefined, body: NativeHostResponse): NativeResponseEnvelope {
  return id !== undefined ? { ...body, id } : body;
}

interface E2eDesktopState {
  paired: boolean;
  locked: boolean;
  clientLabel: string;
}

function createEndToEndExtensionHarness(
  initialState: Partial<E2eDesktopState> = {},
  transportMode: "persistent_port" | "safari_one_shot" = "persistent_port",
) {
  const state: E2eDesktopState = {
    paired: initialState.paired ?? true,
    locked: initialState.locked ?? false,
    clientLabel: initialState.clientLabel ?? "BasePass Chrome E2E",
  };
  const vaultId = "11111111-1111-4111-8111-111111111111";
  const acmeItemId = "22222222-2222-4222-8222-222222222222";
  const shopItemId = "33333333-3333-4333-8333-333333333333";
  const seenRequests: NativeRequestEnvelope[] = [];
  const storage = new InMemoryStorage();

  const handleDesktopEnvelope = (env: NativeRequestEnvelope): NativeResponseEnvelope => {
    seenRequests.push(env);
    switch (env.op) {
      case "host_info":
        return withId(env.id, {
          op: "host_info",
          host_name: NATIVE_HOST_NAME,
          protocol_version: IPC_PROTOCOL_VERSION,
          kem_alg_id: KEM_ALG_XWING_V1,
          aead_alg_id: AEAD_ALG_XCHACHA20_POLY1305_V1,
          paired: state.paired,
          ...(state.paired
            ? {
                client_id: "44444444-4444-4444-8444-444444444444",
                client_label: state.clientLabel,
              }
            : {}),
        });
      case "pair_start":
        state.clientLabel = env.client_label ?? state.clientLabel;
        return withId(env.id, { op: "pair_challenge", code: "739-204" });
      case "pair_finish":
        state.paired = true;
        return withId(env.id, {
          op: "pair_complete",
          client_id: "44444444-4444-4444-8444-444444444444",
          label: state.clientLabel,
          code: "739-204",
        });
      case "unpair":
        state.paired = false;
        state.locked = true;
        return withId(env.id, { op: "unpaired" });
      case "status":
        if (!state.paired) {
          return withId(env.id, {
            op: "error",
            code: "pairing_required",
            message: "Extension is not paired with BasePass Desktop",
          });
        }
        return withId(env.id, {
          op: "status",
          locked: state.locked,
          unlocked_vault_ids: state.locked ? [] : [vaultId],
          protocol_version: IPC_PROTOCOL_VERSION,
          app_version: "0.1.0",
        });
      case "lock":
        state.locked = true;
        return withId(env.id, { op: "locked" });
      case "unlock":
        state.locked = false;
        return withId(env.id, { op: "unlocked", vault_ids: [vaultId] });
      case "item_query":
        if (state.locked) {
          return withId(env.id, {
            op: "error",
            code: "vault_locked",
            message: "BasePass vault is locked",
          });
        }
        return withId(env.id, {
          op: "item_query_result",
          items: [
            {
              vault_id: vaultId,
              item_id: acmeItemId,
              item_type: "login",
              title: "Acme Banking",
              subtitle: "alice@acme.example",
              uris: ["https://login.acme.example/signin", "http://127.0.0.1:4173/login"],
              has_totp: true,
              has_passkey: true,
              updated_at_unix_secs: 1_798_588_800,
            },
            {
              vault_id: vaultId,
              item_id: shopItemId,
              item_type: "login",
              title: "Shop Checkout",
              subtitle: "buyer@shop.example",
              uris: ["https://shop.example/checkout"],
              has_totp: false,
              has_passkey: false,
              updated_at_unix_secs: 1_798_588_800,
            },
          ],
        });
      case "item_get":
        if (state.locked) {
          return withId(env.id, {
            op: "error",
            code: "vault_locked",
            message: "BasePass vault is locked",
          });
        }
        if (env.item_id === acmeItemId) {
          return withId(env.id, {
            op: "item_detail",
            item: {
              summary: {
                vault_id: vaultId,
                item_id: acmeItemId,
                item_type: "login",
                title: "Acme Banking",
                subtitle: "alice@acme.example",
                uris: ["https://login.acme.example/signin"],
                has_totp: true,
                has_passkey: true,
                updated_at_unix_secs: 1_798_588_800,
              },
              username: "alice@acme.example",
              ...(env.include_secrets ? { password: "PQ-Vault-Password#2026!" } : {}),
            },
          });
        }
        return withId(env.id, {
          op: "error",
          code: "not_found",
          message: `Unknown item ${env.item_id}`,
        });
      case "totp_code":
        if (state.locked) {
          return withId(env.id, {
            op: "error",
            code: "vault_locked",
            message: "BasePass vault is locked",
          });
        }
        return withId(env.id, {
          op: "totp_code",
          code: "839201",
          remaining_secs: 19,
          period_secs: 30,
        });
      case "clipboard_copy":
        return withId(env.id, {
          op: "clipboard_copied",
          clear_after_secs: env.clear_after_secs ?? 30,
        });
      case "passkey_create": {
        if (state.locked) {
          return withId(env.id, {
            op: "error",
            code: "vault_locked",
            message: "Unlock BasePass Desktop to create a passkey",
          });
        }
        const selectedAlg = env.pub_key_cred_params.includes(COSE_ALG_ML_DSA_65)
          ? COSE_ALG_ML_DSA_65
          : env.pub_key_cred_params.includes(COSE_ALG_ML_DSA_44)
            ? COSE_ALG_ML_DSA_44
            : COSE_ALG_ES256;
        return withId(env.id, {
          op: "passkey_created",
          credential_id_b64: "cHFfY3JlZF8wMQ",
          attestation_object_b64: "o2NmbXRkbm9uZWdhdHRTdG10oGhhdXRoRGF0YVQAAAAAAAAAAAAAAAAAAAA",
          client_data_json_b64: "eyJ0eXBlIjoid2ViYXV0aG4uY3JlYXRlIn0",
          public_key_b64: "cHFfcHVibGljX2tleV9ieXRlcw",
          algorithm: selectedAlg,
          transports: ["internal", "hybrid"],
          prf_enabled: true,
          ...(env.prf_eval_first_b64 !== undefined
            ? { prf_first_b64: "cHJmX291dHB1dF9maXJzdF8zMl9ieXRlcw" }
            : {}),
        });
      }
      case "passkey_get": {
        if (state.locked) {
          return withId(env.id, {
            op: "error",
            code: "vault_locked",
            message: "Unlock BasePass Desktop to sign in with passkey",
          });
        }
        return withId(env.id, {
          op: "passkey_assertion",
          credential_id_b64: "cHFfY3JlZF8wMQ",
          authenticator_data_b64: "YXV0aF9kYXRhX21vbm90b25lX3NpZ25fY291bnRfMQ",
          client_data_json_b64: "eyJ0eXBlIjoid2ViYXV0aG4uZ2V0In0",
          signature_b64: "bWxfZHNhXzY1X3NpZ25hdHVyZV9ieXRlcw",
          user_handle_b64: "YWxpY2VfdXNlcl9oYW5kbGU",
          ...(env.prf_eval_first_b64 !== undefined
            ? { prf_first_b64: "cHJmX291dHB1dF9maXJzdF8zMl9ieXRlcw" }
            : {}),
          ...(env.prf_eval_second_b64 !== undefined
            ? { prf_second_b64: "cHJmX291dHB1dF9zZWNvbmRfMzJfYnl0ZXM" }
            : {}),
        });
      }
      default:
        return withId(env.id, {
          op: "error",
          code: "invalid_request",
          message: `Unhandled op ${env.op}`,
        });
    }
  };

  const nativeHost =
    transportMode === "persistent_port"
      ? new NativeHostClient({
          connectPort: (hostName) => {
            assert.equal(hostName, NATIVE_HOST_NAME);
            return new MockNativePort((env, p) => {
              p.emitMessage(handleDesktopEnvelope(env));
            });
          },
        })
      : new NativeHostClient({
          sendOneShot: async (hostName, env) => {
            assert.equal(hostName, NATIVE_HOST_NAME);
            return handleDesktopEnvelope(env);
          },
        });

  const service = new BackgroundService({
    nativeHost,
    wasm: createPureTsWasmTestDouble(),
    storage,
  });

  return {
    service,
    nativeHost,
    state,
    storage,
    seenRequests,
    vaultId,
    acmeItemId,
    shopItemId,
    cleanup() {
      nativeHost.disconnect();
    },
  };
}

// ---------------------------------------------------------------------------
// Suite 1: Real Built Extension Bundles (`extension/dist/{chrome,firefox,edge,safari}/`)
// ---------------------------------------------------------------------------

describe("W5-E2E-WEB Built MV3 Extension Bundles", () => {
  it("verifies all four built browser targets exist, fit strictly under 1.5 MiB gzipped, and have valid MV3 manifests", () => {
    for (const target of BROWSER_TARGETS) {
      const targetDir = path.join(EXTENSION_DIST_ROOT, target);
      assert.ok(
        fs.existsSync(targetDir) && fs.statSync(targetDir).isDirectory(),
        `Built extension bundle missing at extension/dist/${target}/ — run \`node extension/scripts/build.mjs\` first.`,
      );

      // Required entrypoint & UI files
      for (const reqFile of [
        "manifest.json",
        "background.js",
        "content.js",
        "passkey_hook.js",
        "popup.js",
        "popup.html",
        "popup.css",
        "tokens/basepass.css",
      ]) {
        const full = path.join(targetDir, reqFile);
        assert.ok(
          fs.existsSync(full) && fs.statSync(full).isFile(),
          `extension/dist/${target}/${reqFile} is missing`,
        );
      }

      // Measure total gzipped size against Paired Mode < 1.5 MiB budget
      const files = walkFiles(targetDir);
      let gzipBytes = 0;
      for (const file of files) {
        gzipBytes += gzipSync(fs.readFileSync(file), { level: 9 }).byteLength;
      }
      assert.ok(
        gzipBytes > 0 && gzipBytes < PAIRED_MODE_GZIP_BUDGET_BYTES,
        `extension/dist/${target}/ gzipped size (${gzipBytes} bytes) must be strictly under ${PAIRED_MODE_GZIP_BUDGET_BYTES} bytes (1.5 MiB)`,
      );

      // Validate MV3 manifest contract
      const manifestRaw = fs.readFileSync(path.join(targetDir, "manifest.json"), "utf8");
      assert.doesNotMatch(manifestRaw, /<all_urls>/, `${target} manifest must never request <all_urls>`);
      assert.doesNotMatch(manifestRaw, FORBIDDEN_LEGACY_BRAND_RE, `${target} manifest must never mention legacy name`);

      const manifest = JSON.parse(manifestRaw) as BuiltManifest;
      assert.equal(manifest.manifest_version, 3, `${target} must be Manifest V3`);
      assert.equal(manifest.name, "BasePass");
      assert.equal(manifest.action?.default_popup, "popup.html");

      for (const perm of ["nativeMessaging", "activeTab", "scripting", "storage", "alarms"]) {
        assert.ok(
          manifest.permissions?.includes(perm),
          `${target} manifest missing required permission "${perm}"`,
        );
      }
      assert.equal(
        manifest.host_permissions,
        undefined,
        `${target} manifest should not request broad host_permissions`,
      );

      const csp = manifest.content_security_policy?.extension_pages ?? "";
      assert.match(csp, /script-src[^;]*'self'/, `${target} CSP must lock script-src to 'self'`);
      assert.match(csp, /'wasm-unsafe-eval'/, `${target} CSP must include 'wasm-unsafe-eval'`);
      assert.doesNotMatch(csp, /'unsafe-inline'/, `${target} CSP must forbid 'unsafe-inline'`);
      assert.doesNotMatch(csp, /'unsafe-eval'/, `${target} CSP must forbid 'unsafe-eval'`);

      // Content script isolation checks
      const scripts = manifest.content_scripts ?? [];
      const isolatedContent = scripts.find((s) => s.js?.includes("content.js"));
      const passkeyMain = scripts.find((s) => s.js?.includes("passkey_hook.js"));
      assert.ok(isolatedContent !== undefined, `${target} missing content.js registration`);
      assert.equal(isolatedContent.all_frames, true, `${target} content.js must cover frames`);
      assert.ok(passkeyMain !== undefined, `${target} missing passkey_hook.js registration`);
      assert.equal(passkeyMain.world, "MAIN", `${target} passkey_hook.js must run in MAIN world`);
      assert.equal(passkeyMain.run_at, "document_start");
      assert.equal(passkeyMain.all_frames, false, `${target} passkey_hook.js must stay top-frame only`);

      // Browser-specific invariants & icon existence
      const icons = manifest.icons ?? {};
      for (const [size, relIconPath] of Object.entries(icons)) {
        const iconFull = path.join(targetDir, relIconPath);
        assert.ok(fs.existsSync(iconFull), `${target} icon ${size} (${relIconPath}) missing`);
        if (target === "chrome" || target === "edge") {
          assert.ok(
            relIconPath.endsWith(".png"),
            `${target} icon ${size} must be PNG (got ${relIconPath})`,
          );
          assert.equal(
            hasPngMagic(fs.readFileSync(iconFull)),
            true,
            `${target} icon ${relIconPath} must have valid PNG magic bytes`,
          );
        }
      }

      if (target === "chrome" || target === "edge") {
        assert.equal(manifest.background?.service_worker, "background.js");
      } else if (target === "firefox") {
        assert.deepEqual(manifest.background?.scripts, ["background.js"]);
        assert.equal(manifest.browser_specific_settings?.gecko?.id, "basepass@basepass.app");
        assert.equal(manifest.browser_specific_settings?.gecko?.strict_min_version, "128.0");
      } else if (target === "safari") {
        assert.equal(manifest.background?.service_worker, "background.js");
      }
    }
  });

  it("enforces zero secret storage, zero WasmIpcClient, and Closed Shadow DOM inside built content.js and passkey_hook.js", () => {
    const forbiddenInContent = [
      /WasmIpcClient/,
      /basepass-wasm/,
      /\blocalStorage\b/,
      /\bsessionStorage\b/,
      /\bchrome\.storage\b/,
      /\bbrowser\.storage\b/,
      /\bItemPayload\b/,
      /pb_sec_/,
      FORBIDDEN_LEGACY_BRAND_RE,
      /attachShadow\(\s*\{\s*mode:\s*["']open["']\s*\}\s*\)/,
    ];

    for (const target of BROWSER_TARGETS) {
      const targetDir = path.join(EXTENSION_DIST_ROOT, target);
      const contentJs = fs.readFileSync(path.join(targetDir, "content.js"), "utf8");
      const passkeyJs = fs.readFileSync(path.join(targetDir, "passkey_hook.js"), "utf8");
      const tokensCss = fs.readFileSync(path.join(targetDir, "tokens/basepass.css"), "utf8");

      for (const pattern of forbiddenInContent) {
        assert.doesNotMatch(
          contentJs,
          pattern,
          `Forbidden pattern ${pattern.source} leaked into extension/dist/${target}/content.js`,
        );
        assert.doesNotMatch(
          passkeyJs,
          pattern,
          `Forbidden pattern ${pattern.source} leaked into extension/dist/${target}/passkey_hook.js`,
        );
      }

      assert.match(
        contentJs,
        /attachShadow\(\s*\{\s*mode:\s*["']closed["']\s*\}\s*\)/,
        `extension/dist/${target}/content.js must use Closed Shadow DOM`,
      );
      assert.match(
        passkeyJs,
        /io\.basepass\.webauthn\.bridge\.v1/,
        `extension/dist/${target}/passkey_hook.js must use canonical bridge channel`,
      );

      // Canonical Faience palette verification in built tokens/basepass.css
      assert.match(tokensCss, /#0b5d63/i);
      assert.match(tokensCss, /#44c4c0/i);
      assert.match(tokensCss, /#12100e/i);
      assert.match(tokensCss, /#1a1612/i);
      assert.match(tokensCss, /#e8dcc8/i);
      assert.doesNotMatch(tokensCss, FORBIDDEN_LEGACY_BRAND_RE);
    }
  });
});

// ---------------------------------------------------------------------------
// Suite 2: Full E2E Extension Flows (Content + BackgroundService + NativeHostClient)
// ---------------------------------------------------------------------------

describe("W5-E2E-WEB End-to-End Extension Autofill, TOTP, Passkey & Iframe Isolation Flows", () => {
  it("completes X-Wing pairing ceremony, reports KEM/AEAD metadata, and stores zero secrets", async () => {
    const h = createEndToEndExtensionHarness({ paired: false, locked: true });
    try {
      const initial = (await h.service.handleMessage({
        type: "POPUP_GET_STATE",
        activeTabUrl: "https://login.acme.example/signin",
      })) as PopupStateReply;
      assert.equal(initial.ok, true);
      assert.equal(initial.paired, false);
      assert.equal(initial.locked, true);
      assert.match(initial.kemAlgorithm, /X-Wing/i);
      assert.match(initial.aeadAlgorithm, /XChaCha20-Poly1305/i);
      assert.equal(initial.matches.length, 0);

      const started = (await h.service.handleMessage({
        type: "POPUP_PAIR_START",
        clientLabel: "BasePass E2E Browser",
      })) as PopupActionReply;
      assert.equal(started.ok, true);
      assert.equal(started.code, "739-204");

      const finished = (await h.service.handleMessage({
        type: "POPUP_PAIR_FINISH",
      })) as PopupActionReply;
      assert.equal(finished.ok, true);
      assert.equal(h.storage.store.get("basepass_paired_label"), "BasePass E2E Browser");
      assert.equal(h.storage.store.size, 1, "storage.local must hold strictly non-secret UI label");

      const lockedMatches = (await h.service.handleMessage({
        type: "QUERY_MATCHES",
        pageUrl: "https://login.acme.example/signin",
        frameUrl: "https://login.acme.example/signin",
        isTopFrame: true,
      })) as QueryMatchesReply;
      assert.equal(lockedMatches.paired, true);
      assert.equal(lockedMatches.locked, true);
      assert.equal(lockedMatches.matches.length, 0);

      const unlocked = (await h.service.handleMessage({
        type: "POPUP_UNLOCK",
        method: "biometric",
      })) as PopupActionReply;
      assert.equal(unlocked.ok, true);
      assert.equal(h.state.locked, false);
    } finally {
      h.cleanup();
    }
  });

  it("runs full login + TOTP autofill journey while rejecting honeypots, non-gesture fills, and unconfirmed HTTP", async () => {
    const h = createEndToEndExtensionHarness({ paired: true, locked: false });
    try {
      const getStyle = (el: InputElementLike): ComputedStyleLike => (el as MockInput).style;
      const formObj = { id: "acme-login-form" };

      const honeypotHidden = new MockInput({ type: "hidden", name: "password", form: formObj });
      const honeypotZero = new MockInput({ type: "password", name: "trap", form: formObj, width: 0, height: 0 });
      const honeypotAria = new MockInput({
        type: "password",
        name: "aria_trap",
        form: formObj,
        attrs: { "aria-hidden": "true" },
      });
      const honeypotReadonly = new MockInput({ type: "password", name: "ro_trap", form: formObj, readOnly: true });
      const userInput = new MockInput({
        type: "email",
        name: "username",
        autocomplete: "username",
        form: formObj,
      });
      const passInput = new MockInput({
        type: "password",
        name: "password",
        autocomplete: "current-password",
        form: formObj,
      });
      const otpInput = new MockInput({
        type: "text",
        name: "totp",
        autocomplete: "one-time-code",
        form: formObj,
      });

      for (const trap of [honeypotHidden, honeypotZero, honeypotAria, honeypotReadonly]) {
        assert.equal(isInputEligibleForAutofill(trap, getStyle), false);
        assert.equal(classifyInputField(trap, getStyle), "ignored");
      }

      const groups = detectCredentialGroups(
        [honeypotHidden, honeypotZero, honeypotAria, honeypotReadonly, userInput, passInput, otpInput],
        getStyle,
      );
      assert.equal(groups.length, 1);
      const targetGroup = groups[0];
      assert.ok(targetGroup !== undefined);

      // 1. Metadata-only QUERY_MATCHES leaks zero secrets.
      const pageUrl = "https://login.acme.example/signin";
      const matchesReply = (await h.service.handleMessage({
        type: "QUERY_MATCHES",
        pageUrl,
        frameUrl: pageUrl,
        isTopFrame: true,
      })) as QueryMatchesReply;
      assert.equal(matchesReply.ok, true);
      assert.equal(matchesReply.security.secure, true);
      assert.equal(matchesReply.matches.length, 1);
      assert.equal(matchesReply.matches[0]?.itemId, h.acmeItemId);
      assert.doesNotMatch(JSON.stringify(matchesReply), /PQ-Vault-Password#2026!|839201/);

      // 2. Non-gesture REQUEST_FILL rejected before touching native host.
      const beforeNoGesture = h.seenRequests.length;
      const noGestureReply = (await h.service.handleMessage({
        type: "REQUEST_FILL",
        vaultId: h.vaultId,
        itemId: h.acmeItemId,
        pageUrl,
        frameUrl: pageUrl,
        isTopFrame: true,
        userGesture: false,
        allowInsecureHttp: false,
        targetKind: "login",
      })) as RequestFillReply;
      assert.equal(noGestureReply.ok, false);
      assert.equal(noGestureReply.warningCode, "user_gesture_required");
      assert.equal(h.seenRequests.length, beforeNoGesture);

      // 3. Unencrypted HTTP without confirmation rejected before touching native host.
      const insecureReply = (await h.service.handleMessage({
        type: "REQUEST_FILL",
        vaultId: h.vaultId,
        itemId: h.acmeItemId,
        pageUrl: "http://login.acme.example/signin",
        frameUrl: "http://login.acme.example/signin",
        isTopFrame: true,
        userGesture: true,
        allowInsecureHttp: false,
        targetKind: "login",
      })) as RequestFillReply;
      assert.equal(insecureReply.ok, false);
      assert.equal(insecureReply.warningCode, "insecure_http");
      assert.equal(h.seenRequests.length, beforeNoGesture);

      // 4. Explicit gesture over HTTPS returns single-use fill instruction -> populates ONLY eligible fields.
      const fillReply = (await h.service.handleMessage({
        type: "REQUEST_FILL",
        vaultId: h.vaultId,
        itemId: h.acmeItemId,
        pageUrl,
        frameUrl: pageUrl,
        isTopFrame: true,
        userGesture: true,
        allowInsecureHttp: false,
        targetKind: "login",
      })) as RequestFillReply;
      assert.equal(fillReply.ok, true);
      assert.ok(fillReply.instruction !== undefined);

      const outcome = applySingleUseFill(targetGroup, fillReply.instruction, getStyle);
      assert.deepEqual(outcome, {
        filledUsername: true,
        filledSecret: true,
        filledTotp: true,
      });
      assert.equal(userInput.value, "alice@acme.example");
      assert.equal(passInput.value, "PQ-Vault-Password#2026!");
      assert.equal(otpInput.value, "839201");
      assert.deepEqual(passInput.events, ["input", "change"]);
      assert.equal(honeypotHidden.value, "");
      assert.equal(honeypotZero.value, "");
      assert.equal(honeypotAria.value, "");
      assert.equal(honeypotReadonly.value, "");

      // 5. Standalone TOTP fill (`targetKind: "totp"`) returns TOTP code only (no password).
      const totpOnly = (await h.service.handleMessage({
        type: "REQUEST_FILL",
        vaultId: h.vaultId,
        itemId: h.acmeItemId,
        pageUrl,
        frameUrl: pageUrl,
        isTopFrame: true,
        userGesture: true,
        allowInsecureHttp: false,
        targetKind: "totp",
      })) as RequestFillReply;
      assert.equal(totpOnly.ok, true);
      assert.equal(totpOnly.instruction?.username, null);
      assert.equal(totpOnly.instruction?.secret, null);
      assert.equal(totpOnly.instruction?.totpCode, "839201");

      // 6. Concealed clipboard copy delegates to desktop with auto-clear countdown.
      const copied = (await h.service.handleMessage({
        type: "POPUP_COPY_SECRET",
        vaultId: h.vaultId,
        itemId: h.acmeItemId,
        field: "password",
        clearAfterSecs: 20,
      })) as PopupActionReply;
      assert.equal(copied.ok, true);
      assert.equal(copied.clearAfterSecs, 20);
      const copyReq = h.seenRequests.find((r) => r.op === "clipboard_copy");
      assert.ok(copyReq !== undefined && copyReq.op === "clipboard_copy");
      assert.equal(copyReq.concealed, true);
      assert.equal(copyReq.clear_after_secs, 20);

      // Verify log redaction scrubs secrets cleanly.
      const redacted = JSON.stringify(
        redactEnvelopeForLog({
          op: "clipboard_copy",
          value: "PQ-Vault-Password#2026!",
          code: "839201",
          prf_first_b64: "cHJmX291dHB1dF9maXJzdF8zMl9ieXRlcw",
        }),
      );
      assert.doesNotMatch(redacted, /PQ-Vault-Password#2026!|839201|cHJmX291dHB1dF9maXJzdF8zMl9ieXRlcw/);
    } finally {
      h.cleanup();
    }
  });

  it("isolates cross-origin iframes so parent-origin credentials never leak to embedded third-party frames", async () => {
    const h = createEndToEndExtensionHarness({ paired: true, locked: false });
    try {
      const topUrl = "https://shop.example/checkout";
      const evilFrameUrl = "https://evil.phish.example/embed";

      const sec = classifyPageSecurity(topUrl, evilFrameUrl, false);
      assert.equal(sec.eligible, true);
      assert.equal(sec.isCrossOriginFrame, true);
      assert.equal(sec.secure, false);
      assert.ok(sec.warning !== null);

      // Top frame DOES have a saved login for shop.example, but the embedded cross-origin frame
      // MUST match strictly against `frameUrl` (evil.phish.example) and receive ZERO matches!
      const iframeQuery = (await h.service.handleMessage({
        type: "QUERY_MATCHES",
        pageUrl: topUrl,
        frameUrl: evilFrameUrl,
        isTopFrame: false,
      })) as QueryMatchesReply;
      assert.equal(iframeQuery.ok, true);
      assert.equal(iframeQuery.security.isCrossOriginFrame, true);
      assert.equal(
        iframeQuery.matches.length,
        0,
        "Cross-origin embedded iframe must NEVER receive top-frame credentials",
      );

      // Meanwhile, top-frame query DOES find Shop Checkout.
      const topQuery = (await h.service.handleMessage({
        type: "QUERY_MATCHES",
        pageUrl: topUrl,
        frameUrl: topUrl,
        isTopFrame: true,
      })) as QueryMatchesReply;
      assert.equal(topQuery.matches.length, 1);
      assert.equal(topQuery.matches[0]?.itemId, h.shopItemId);

      // Non-HTTP(S) schemes fail closed before contacting desktop IPC.
      const beforeDisallowed = h.seenRequests.length;
      for (const badUrl of ["javascript:alert(1)", "data:text/html,hi", "file:///etc/passwd", "about:blank"]) {
        const res = (await h.service.handleMessage({
          type: "QUERY_MATCHES",
          pageUrl: badUrl,
          frameUrl: badUrl,
          isTopFrame: true,
        })) as QueryMatchesReply;
        assert.equal(res.security.eligible, false);
        assert.equal(res.matches.length, 0);
      }
      assert.equal(h.seenRequests.length, beforeDisallowed);
    } finally {
      h.cleanup();
    }
  });

  it("enforces passkey userGesture, RP ID validation, PQ ML-DSA-65 preference, classical fallback, PRF salts, and locked-vault fallback", async () => {
    const h = createEndToEndExtensionHarness({ paired: true, locked: false });
    try {
      // 1. Missing userGesture fails closed with zero IPC traffic.
      const noGestureCreate = (await h.service.handleMessage({
        type: "PASSKEY_CREATE_REQUEST",
        origin: "https://login.acme.example",
        userGesture: false,
        options: {
          rpId: "acme.example",
          userIdB64: "dXNlcg",
          userName: "alice@acme.example",
          challengeB64: "Y2hhbGxlbmdl",
          pubKeyCredParams: [COSE_ALG_ML_DSA_65, COSE_ALG_ES256],
        },
      })) as PasskeyCreateReply;
      assert.equal(noGestureCreate.ok, false);
      assert.equal(noGestureCreate.fallbackToBrowser, false);
      assert.equal(h.seenRequests.length, 0);

      // 2. Public-suffix (`github.io`, `co.uk`) and cross-origin RP IDs fail closed locally.
      for (const [origin, rpId] of [
        ["https://alice.github.io", "github.io"],
        ["https://bank.co.uk", "co.uk"],
        ["https://login.acme.example", "evil.example"],
      ] as const) {
        const rejected = (await h.service.handleMessage({
          type: "PASSKEY_CREATE_REQUEST",
          origin,
          userGesture: true,
          options: {
            rpId,
            userIdB64: "dXNlcg",
            userName: "alice",
            challengeB64: "Y2hhbGxlbmdl",
            pubKeyCredParams: [COSE_ALG_ML_DSA_65, COSE_ALG_ES256],
          },
        })) as PasskeyCreateReply;
        assert.equal(rejected.ok, false, `RP ID "${rpId}" on "${origin}" must be rejected`);
        assert.equal(rejected.fallbackToBrowser, false);
      }
      assert.equal(h.seenRequests.length, 0);

      // 3. PQ passkey create with PRF eval.first forwards ML-DSA-65 (-49) and PRF salt cleanly.
      const pqCreate = (await h.service.handleMessage({
        type: "PASSKEY_CREATE_REQUEST",
        origin: "https://login.acme.example",
        userGesture: true,
        options: {
          rpId: "acme.example",
          rpName: "Acme Banking",
          userIdB64: "YWxpY2U",
          userName: "alice@acme.example",
          challengeB64: "Y2hhbGxlbmdl",
          pubKeyCredParams: [COSE_ALG_ML_DSA_65, COSE_ALG_ES256],
          prfEvalFirstB64: "c2FsdF8x",
        },
      })) as PasskeyCreateReply;
      assert.equal(pqCreate.ok, true);
      assert.equal(pqCreate.algorithm, COSE_ALG_ML_DSA_65);
      assert.equal(pqCreate.isPostQuantum, true);
      assert.equal(pqCreate.prfEnabled, true);
      assert.equal(pqCreate.prfFirstB64, "cHJmX291dHB1dF9maXJzdF8zMl9ieXRlcw");

      const createReq = h.seenRequests[0];
      assert.ok(createReq !== undefined && createReq.op === "passkey_create");
      assert.equal(createReq.prf_eval_first_b64, "c2FsdF8x");

      // 4. Classical-only RP falls back cleanly to ES256 (-7) with `isPostQuantum: false`.
      const classicalCreate = (await h.service.handleMessage({
        type: "PASSKEY_CREATE_REQUEST",
        origin: "https://login.acme.example",
        userGesture: true,
        options: {
          rpId: "acme.example",
          userIdB64: "YWxpY2U",
          userName: "alice@acme.example",
          challengeB64: "Y2hhbGxlbmdl",
          pubKeyCredParams: [COSE_ALG_ES256],
        },
      })) as PasskeyCreateReply;
      assert.equal(classicalCreate.ok, true);
      assert.equal(classicalCreate.algorithm, COSE_ALG_ES256);
      assert.equal(classicalCreate.isPostQuantum, false);

      // 5. Passkey get assertion with userGesture=false rejected; userGesture=true + PRF first/second succeeds.
      const noGestureGet = (await h.service.handleMessage({
        type: "PASSKEY_GET_REQUEST",
        origin: "https://login.acme.example",
        userGesture: false,
        options: {
          rpId: "acme.example",
          challengeB64: "Y2hhbGxlbmdl",
        },
      })) as PasskeyGetReply;
      assert.equal(noGestureGet.ok, false);
      assert.equal(noGestureGet.fallbackToBrowser, false);

      const okGet = (await h.service.handleMessage({
        type: "PASSKEY_GET_REQUEST",
        origin: "https://login.acme.example",
        userGesture: true,
        options: {
          rpId: "acme.example",
          challengeB64: "Y2hhbGxlbmdl",
          prfEvalFirstB64: "c2FsdF8x",
          prfEvalSecondB64: "c2FsdF8y",
        },
      })) as PasskeyGetReply;
      assert.equal(okGet.ok, true);
      assert.equal(okGet.prfFirstB64, "cHJmX291dHB1dF9maXJzdF8zMl9ieXRlcw");
      assert.equal(okGet.prfSecondB64, "cHJmX291dHB1dF9zZWNvbmRfMzJfYnl0ZXM");

      // 6. Locked desktop falls back cleanly to browser authenticator (`fallbackToBrowser: true`).
      h.state.locked = true;
      const lockedGet = (await h.service.handleMessage({
        type: "PASSKEY_GET_REQUEST",
        origin: "https://login.acme.example",
        userGesture: true,
        options: {
          rpId: "acme.example",
          challengeB64: "Y2hhbGxlbmdl",
        },
      })) as PasskeyGetReply;
      assert.equal(lockedGet.ok, false);
      assert.equal(lockedGet.fallbackToBrowser, true);
    } finally {
      h.cleanup();
    }
  });

  it("supports Safari one-shot sendNativeMessage transport end-to-end", async () => {
    const h = createEndToEndExtensionHarness({ paired: true, locked: false }, "safari_one_shot");
    try {
      const pageUrl = "http://127.0.0.1:4173/login";
      const matches = (await h.service.handleMessage({
        type: "QUERY_MATCHES",
        pageUrl,
        frameUrl: pageUrl,
        isTopFrame: true,
      })) as QueryMatchesReply;
      assert.equal(matches.ok, true);
      assert.equal(matches.security.isLocalhost, true);
      assert.equal(matches.security.isInsecureHttp, false);
      assert.equal(matches.matches.length, 1);

      const fill = (await h.service.handleMessage({
        type: "REQUEST_FILL",
        vaultId: h.vaultId,
        itemId: h.acmeItemId,
        pageUrl,
        frameUrl: pageUrl,
        isTopFrame: true,
        userGesture: true,
        allowInsecureHttp: false,
        targetKind: "login",
      })) as RequestFillReply;
      assert.equal(fill.ok, true);
      assert.equal(fill.instruction?.username, "alice@acme.example");
      assert.equal(fill.instruction?.secret, "PQ-Vault-Password#2026!");
    } finally {
      h.cleanup();
    }
  });
});
