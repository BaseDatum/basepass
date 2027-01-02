// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";

import {
  COMMAND_FILL_ACTIVE,
  COMMAND_LOCK_VAULT,
  dispatchBackgroundCommand,
} from "../src/background/index.ts";
import { NativeHostClient } from "../src/background/native_host.ts";
import { BackgroundService } from "../src/background/service.ts";
import type { FillActiveTabResult } from "../src/background/service.ts";
import {
  evaluatePopupFillFrameSecurity,
  hasActiveUserGesture,
  relayPasskeyBridgeMessage,
} from "../src/content/index.ts";
import {
  PASSKEY_BRIDGE_CHANNEL,
  buildPublicKeyCredentialFromCreate,
  extractAuthDataFromAttestationObject,
  serializePasskeyCreateOptions,
  serializePasskeyGetOptions,
} from "../src/content/passkey_hook.ts";
import { copyGeneratedSecret } from "../src/popup/index.ts";
import type {
  MessageSenderLike,
  StorageAreaLike,
  TabLike,
  TabSendMessageOptions,
  TabsApiLike,
} from "../src/shared/browser_api.ts";
import type {
  ContentApplyFillMessage,
  ExtensionMessage,
  PasskeyCreateReply,
  PasskeyGetReply,
  PopupActionReply,
  QueryMatchesReply,
  RequestFillReply,
} from "../src/shared/messages.ts";
import {
  AEAD_ALG_XCHACHA20_POLY1305_V1,
  COSE_ALG_ES256,
  COSE_ALG_ML_DSA_44,
  COSE_ALG_ML_DSA_65,
  IPC_PROTOCOL_VERSION,
  KEM_ALG_XWING_V1,
  NATIVE_HOST_NAME,
} from "../src/shared/protocol.ts";
import type {
  ItemSummary,
  NativeHostResponse,
  NativeRequestEnvelope,
  NativeResponseEnvelope,
} from "../src/shared/protocol.ts";
import { createPureTsWasmTestDouble } from "../src/wasm/loader.ts";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const EXT_SRC_DIR = path.resolve(__dirname, "../src");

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

function toBase64Url(bytes: Uint8Array): string {
  let binary = "";
  for (let i = 0; i < bytes.byteLength; i += 1) {
    binary += String.fromCharCode(bytes[i] ?? 0);
  }
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

function encodeCborHeader(major: number, length: number): Uint8Array {
  if (length < 24) {
    return new Uint8Array([(major << 5) | length]);
  }
  if (length <= 0xff) {
    return new Uint8Array([(major << 5) | 24, length]);
  }
  if (length <= 0xffff) {
    return new Uint8Array([(major << 5) | 25, (length >> 8) & 0xff, length & 0xff]);
  }
  return new Uint8Array([
    (major << 5) | 26,
    (length >>> 24) & 0xff,
    (length >>> 16) & 0xff,
    (length >>> 8) & 0xff,
    length & 0xff,
  ]);
}

function encodeCborText(text: string): Uint8Array {
  const utf8 = new TextEncoder().encode(text);
  const head = encodeCborHeader(3, utf8.byteLength);
  const out = new Uint8Array(head.byteLength + utf8.byteLength);
  out.set(head, 0);
  out.set(utf8, head.byteLength);
  return out;
}

function encodeCborBytes(data: Uint8Array): Uint8Array {
  const head = encodeCborHeader(2, data.byteLength);
  const out = new Uint8Array(head.byteLength + data.byteLength);
  out.set(head, 0);
  out.set(data, head.byteLength);
  return out;
}

function concatBytes(...chunks: readonly Uint8Array[]): Uint8Array {
  let total = 0;
  for (const chunk of chunks) {
    total += chunk.byteLength;
  }
  const out = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    out.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return out;
}

/** Build a valid CBOR WebAuthn attestationObject `{ fmt: "none", attStmt: {}, authData }`. */
function buildTestAttestationObjectCbor(authData: Uint8Array, indefinite = false): Uint8Array {
  const mapHead = indefinite ? new Uint8Array([0xbf]) : new Uint8Array([0xa3]);
  const parts = [
    mapHead,
    encodeCborText("fmt"),
    encodeCborText("none"),
    encodeCborText("attStmt"),
    new Uint8Array([0xa0]),
    encodeCborText("authData"),
    encodeCborBytes(authData),
  ];
  if (indefinite) {
    parts.push(new Uint8Array([0xff]));
  }
  return concatBytes(...parts);
}

function withId(id: number | undefined, body: NativeHostResponse): NativeResponseEnvelope {
  return id !== undefined ? { ...body, id } : body;
}

interface HarnessOptions {
  readonly paired?: boolean;
  readonly locked?: boolean;
  readonly items?: readonly ItemSummary[];
  readonly activeTabs?: readonly TabLike[];
  readonly clipboardError?: { readonly code: "user_denied" | "vault_locked" | "not_paired"; readonly message: string };
  readonly hostOffline?: boolean;
  readonly requireVerifiedSender?: boolean;
}

function createHardeningHarness(opts: HarnessOptions = {}) {
  const seenRequests: NativeRequestEnvelope[] = [];
  const sentTabMessages: Array<{
    readonly tabId: number;
    readonly message: unknown;
    readonly options?: TabSendMessageOptions;
  }> = [];
  const storage = new InMemoryStorage();
  const vaultId = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
  const itemId1 = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb";
  const itemId2 = "cccccccc-cccc-4ccc-8ccc-cccccccccccc";

  const defaultItems: readonly ItemSummary[] = opts.items ?? [
    {
      vault_id: vaultId,
      item_id: itemId1,
      item_type: "login",
      title: "Acme Banking",
      subtitle: "alice@acme.example",
      uris: ["https://login.acme.example/signin", "http://localhost:3000/login"],
      has_totp: true,
      has_passkey: true,
      updated_at_unix_secs: 1_770_000_000,
    },
  ];

  const tabs: TabsApiLike = {
    async query() {
      return opts.activeTabs ?? [{ id: 42, url: "https://login.acme.example/signin", active: true }];
    },
    async sendMessage<TResponse = unknown>(
      tabId: number,
      message: unknown,
      options?: TabSendMessageOptions,
    ): Promise<TResponse> {
      const entry: {
        tabId: number;
        message: unknown;
        options?: TabSendMessageOptions;
      } = { tabId, message };
      if (options !== undefined) {
        entry.options = options;
      }
      sentTabMessages.push(entry);
      return { ok: true } as TResponse;
    },
  };

  const nativeHost = new NativeHostClient({
    sendOneShot: async (_hostName, env): Promise<NativeResponseEnvelope> => {
      seenRequests.push(env);
      if (opts.hostOffline) {
        throw new Error("Arxiph native host offline");
      }
      switch (env.op) {
        case "host_info":
          return withId(env.id, {
            op: "host_info",
            host_name: NATIVE_HOST_NAME,
            protocol_version: IPC_PROTOCOL_VERSION,
            kem_alg_id: KEM_ALG_XWING_V1,
            aead_alg_id: AEAD_ALG_XCHACHA20_POLY1305_V1,
            paired: opts.paired ?? true,
            client_id: "dddddddd-dddd-4ddd-8ddd-dddddddddddd",
            client_label: "Arxiph Extension",
          });
        case "status":
          return withId(env.id, {
            op: "status",
            locked: opts.locked ?? false,
            unlocked_vault_ids: opts.locked ? [] : [vaultId],
            protocol_version: IPC_PROTOCOL_VERSION,
            app_version: "0.1.0",
          });
        case "lock":
          return withId(env.id, { op: "locked" });
        case "item_query":
          return withId(env.id, {
            op: "item_query_result",
            items: defaultItems,
          });
        case "item_get":
          return withId(env.id, {
            op: "item_detail",
            item: {
              summary: defaultItems[0] ?? {
                vault_id: vaultId,
                item_id: itemId1,
                item_type: "login",
                title: "Acme Banking",
                updated_at_unix_secs: 1_770_000_000,
              },
              username: "alice@acme.example",
              ...(env.include_secrets ? { password: "S3cr3t!Pass#2026" } : {}),
            },
          });
        case "totp_code":
          return withId(env.id, {
            op: "totp_code",
            code: "123456",
            remaining_secs: 19,
            period_secs: 30,
          });
        case "clipboard_copy":
          if (opts.clipboardError !== undefined) {
            return withId(env.id, {
              op: "error",
              code: opts.clipboardError.code,
              message: opts.clipboardError.message,
            });
          }
          return withId(env.id, {
            op: "clipboard_copied",
            clear_after_secs: env.clear_after_secs ?? 30,
          });
        case "passkey_create": {
          const authData = new Uint8Array(40);
          authData.fill(0x5a);
          const attObj = buildTestAttestationObjectCbor(authData);
          const reply: {
            op: "passkey_created";
            credential_id_b64: string;
            attestation_object_b64: string;
            client_data_json_b64: string;
            public_key_b64: string;
            algorithm: number;
            transports: readonly string[];
            prf_enabled: boolean;
            prf_first_b64?: string;
          } = {
            op: "passkey_created",
            credential_id_b64: "Y3JlZC1wcQ",
            attestation_object_b64: toBase64Url(attObj),
            client_data_json_b64: "Y2xpZW50",
            public_key_b64: "cHVi",
            algorithm: env.pub_key_cred_params.includes(COSE_ALG_ML_DSA_65)
              ? COSE_ALG_ML_DSA_65
              : COSE_ALG_ES256,
            transports: ["internal", "hybrid"],
            prf_enabled: env.prf_eval_first_b64 !== undefined,
          };
          if (env.prf_eval_first_b64 !== undefined) {
            reply.prf_first_b64 = "cHJmLWZpcnN0LW91dA";
          }
          return withId(env.id, reply);
        }
        case "passkey_get": {
          const reply: {
            op: "passkey_assertion";
            credential_id_b64: string;
            authenticator_data_b64: string;
            client_data_json_b64: string;
            signature_b64: string;
            user_handle_b64: string;
            prf_first_b64?: string;
            prf_second_b64?: string;
          } = {
            op: "passkey_assertion",
            credential_id_b64: "Y3JlZC1wcQ",
            authenticator_data_b64: "YXV0aC1kYXRh",
            client_data_json_b64: "Y2xpZW50",
            signature_b64: "c2ln",
            user_handle_b64: "dXNlcg",
          };
          if (env.prf_eval_first_b64 !== undefined) {
            reply.prf_first_b64 = "cHJmLTE";
          }
          if (env.prf_eval_second_b64 !== undefined) {
            reply.prf_second_b64 = "cHJmLTI";
          }
          return withId(env.id, reply);
        }
        default:
          return withId(env.id, {
            op: "error",
            code: "invalid_request",
            message: `Unhandled op ${env.op}`,
          });
      }
    },
  });

  const service = new BackgroundService({
    nativeHost,
    wasm: createPureTsWasmTestDouble(),
    tabs,
    storage,
    ...(opts.requireVerifiedSender !== undefined
      ? { requireVerifiedSender: opts.requireVerifiedSender }
      : {}),
  });

  return { service, seenRequests, sentTabMessages, storage, vaultId, itemId1, itemId2 };
}

describe("Extension Security Hardening", () => {
  it("forwards WebAuthn PRF eval salts on create & get while preserving PQ COSE params", async () => {
    const salt1 = new Uint8Array([1, 2, 3, 4, 5, 6, 7, 8]);
    const salt2 = new Uint8Array([9, 10, 11, 12, 13, 14, 15, 16]).buffer;

    const createOpts = {
      rp: { id: "acme.example", name: "Acme" },
      user: { id: new Uint8Array([0xaa, 0xbb]), name: "alice", displayName: "Alice" },
      challenge: new Uint8Array([0x11, 0x22, 0x33]),
      pubKeyCredParams: [
        { type: "public-key", alg: COSE_ALG_ML_DSA_65 },
        { type: "public-key", alg: COSE_ALG_ML_DSA_44 },
        { type: "public-key", alg: COSE_ALG_ES256 },
      ],
      extensions: {
        prf: {
          eval: {
            first: salt1,
            second: salt2,
          },
        },
      },
    } as unknown as PublicKeyCredentialCreationOptions;

    const serializedCreate = serializePasskeyCreateOptions(createOpts, "fallback.example");
    assert.deepEqual(serializedCreate["pubKeyCredParams"], [
      COSE_ALG_ML_DSA_65,
      COSE_ALG_ML_DSA_44,
      COSE_ALG_ES256,
    ]);
    assert.equal(serializedCreate["prfEvalFirstB64"], toBase64Url(salt1));
    assert.equal(serializedCreate["prfEvalSecondB64"], toBase64Url(new Uint8Array(salt2)));

    const getOpts = {
      rpId: "acme.example",
      challenge: new Uint8Array([0x44, 0x55]),
      extensions: {
        prf: {
          eval: {
            first: salt1,
            second: salt2,
          },
        },
      },
    } as unknown as PublicKeyCredentialRequestOptions;

    const serializedGet = serializePasskeyGetOptions(getOpts, "fallback.example");
    assert.equal(serializedGet["prfEvalFirstB64"], toBase64Url(salt1));
    assert.equal(serializedGet["prfEvalSecondB64"], toBase64Url(new Uint8Array(salt2)));

    // Verify end-to-end forwarding through BackgroundService -> NativeHostClient.
    const { service, seenRequests } = createHardeningHarness();
    const createReply = (await service.handleMessage({
      type: "PASSKEY_CREATE_REQUEST",
      origin: "https://login.acme.example",
      userGesture: true,
      options: serializedCreate as unknown as {
        readonly rpId: string;
        readonly userIdB64: string;
        readonly userName: string;
        readonly challengeB64: string;
        readonly pubKeyCredParams: readonly number[];
        readonly prfEvalFirstB64?: string;
        readonly prfEvalSecondB64?: string;
      },
    })) as PasskeyCreateReply;
    assert.equal(createReply.ok, true);
    assert.equal(createReply.isPostQuantum, true);
    assert.equal(createReply.prfEnabled, true);
    assert.equal(createReply.prfFirstB64, "cHJmLWZpcnN0LW91dA");

    const getReply = (await service.handleMessage({
      type: "PASSKEY_GET_REQUEST",
      origin: "https://login.acme.example",
      userGesture: true,
      options: serializedGet as unknown as {
        readonly rpId: string;
        readonly challengeB64: string;
        readonly prfEvalFirstB64?: string;
        readonly prfEvalSecondB64?: string;
      },
    })) as PasskeyGetReply;
    assert.equal(getReply.ok, true);
    assert.equal(getReply.prfFirstB64, "cHJmLTE");
    assert.equal(getReply.prfSecondB64, "cHJmLTI");

    const wireGet = seenRequests.find((r) => r.op === "passkey_get");
    if (wireGet === undefined || wireGet.op !== "passkey_get") {
      assert.fail("Expected passkey_get wire request");
    }
    assert.equal(wireGet.prf_eval_first_b64, toBase64Url(salt1));
    assert.equal(wireGet.prf_eval_second_b64, toBase64Url(new Uint8Array(salt2)));
  });

  it("decodes authData from CBOR attestationObject (incl. >256B PQ keys) and fails safely on malformed CBOR", () => {
    // 1. Standard definite-length CBOR attestationObject with 320-byte authData (2-byte CBOR length).
    const largeAuthData = new Uint8Array(320);
    for (let i = 0; i < largeAuthData.length; i += 1) {
      largeAuthData[i] = (i * 7 + 3) & 0xff;
    }
    const cborDef = buildTestAttestationObjectCbor(largeAuthData, false);
    const extracted = new Uint8Array(extractAuthDataFromAttestationObject(cborDef));
    assert.deepEqual(extracted, largeAuthData);

    // 2. Indefinite-length CBOR map attestationObject.
    const smallAuthData = new Uint8Array([0x01, 0x02, 0x03, 0x04, 0x05]);
    const cborIndef = buildTestAttestationObjectCbor(smallAuthData, true);
    assert.deepEqual(new Uint8Array(extractAuthDataFromAttestationObject(cborIndef)), smallAuthData);

    // 3. `buildPublicKeyCredentialFromCreate().response.getAuthenticatorData()` extracts CBOR authData
    //    and returns an isolated copy (caller mutation does not corrupt subsequent calls).
    const cred = buildPublicKeyCredentialFromCreate({
      credentialIdB64: "Y3JlZA",
      attestationObjectB64: toBase64Url(cborDef),
      clientDataJsonB64: "Y2xpZW50",
      publicKeyB64: "cHVi",
      algorithm: COSE_ALG_ML_DSA_65,
    }) as unknown as {
      response: { getAuthenticatorData(): ArrayBuffer };
    };
    const firstRead = new Uint8Array(cred.response.getAuthenticatorData());
    assert.deepEqual(firstRead, largeAuthData);
    firstRead[0] = (firstRead[0] ?? 0) ^ 0xff;
    const secondRead = new Uint8Array(cred.response.getAuthenticatorData());
    assert.deepEqual(secondRead, largeAuthData);

    // 4. Explicit `authenticatorDataB64` takes precedence when supplied.
    const explicitBytes = new Uint8Array([0xde, 0xad, 0xbe, 0xef]);
    const credExplicit = buildPublicKeyCredentialFromCreate({
      credentialIdB64: "Y3JlZA",
      authenticatorDataB64: toBase64Url(explicitBytes),
      attestationObjectB64: "",
      clientDataJsonB64: "Y2xpZW50",
      publicKeyB64: "cHVi",
      algorithm: COSE_ALG_ES256,
    }) as unknown as {
      response: { getAuthenticatorData(): ArrayBuffer };
    };
    assert.deepEqual(new Uint8Array(credExplicit.response.getAuthenticatorData()), explicitBytes);

    // 5. Malformed / truncated / non-map CBOR fails safely to empty ArrayBuffer (zero exceptions).
    for (const malformed of [
      new Uint8Array([]),
      new Uint8Array([0x80]), // array, not map
      new Uint8Array([0xa3, 0x63, 0x66, 0x6d]), // truncated map
      new Uint8Array([0xa1, 0x68, 0x61, 0x75, 0x74, 0x68, 0x44, 0x61, 0x74, 0x61, 0x05]), // authData is uint, not bstr
      new Uint8Array([0xa1, 0x63, 0x66, 0x6d, 0x74, 0x64, 0x6e, 0x6f, 0x6e, 0x65]), // missing authData
    ]) {
      assert.equal(extractAuthDataFromAttestationObject(malformed).byteLength, 0);
    }
  });

  it("derives passkey relay userGesture from navigator.userActivation.isActive (fail-closed) and blocks cross-origin popup fills", async () => {
    // 1. Live activation helper fails closed when unavailable or inactive.
    assert.equal(hasActiveUserGesture(null), false);
    assert.equal(hasActiveUserGesture({}), false);
    assert.equal(hasActiveUserGesture({ userActivation: { isActive: false } }), false);
    assert.equal(hasActiveUserGesture({ userActivation: { isActive: true } }), true);

    // 2. Relay rejects background passkey create/get when userActivation.isActive is false
    //    with ZERO native-host IPC requests sent.
    const { service, seenRequests } = createHardeningHarness();
    const responses: Array<Record<string, unknown>> = [];

    const relayedNoGesture = await relayPasskeyBridgeMessage(
      {
        channel: PASSKEY_BRIDGE_CHANNEL,
        direction: "page_to_extension",
        requestId: "req-no-gesture",
        action: "get",
        options: {
          rpId: "acme.example",
          challengeB64: "Y2hhbGxlbmdl",
        },
      },
      "https://login.acme.example",
      {
        async sendMessage<TResponse = unknown>(m: unknown): Promise<TResponse> {
          return (await service.handleMessage(m as ExtensionMessage)) as TResponse;
        },
      },
      (env) => responses.push(env),
      { userActivation: { isActive: false } },
    );
    assert.equal(relayedNoGesture, true);
    assert.equal(responses[0]?.["ok"], false);
    assert.equal(responses[0]?.["fallbackToBrowser"], false);
    assert.equal(seenRequests.length, 0);

    // 3. Relay succeeds when userActivation.isActive is true.
    const relayedWithGesture = await relayPasskeyBridgeMessage(
      {
        channel: PASSKEY_BRIDGE_CHANNEL,
        direction: "page_to_extension",
        requestId: "req-with-gesture",
        action: "get",
        options: {
          rpId: "acme.example",
          challengeB64: "Y2hhbGxlbmdl",
        },
      },
      "https://login.acme.example",
      {
        async sendMessage<TResponse = unknown>(m: unknown): Promise<TResponse> {
          return (await service.handleMessage(m as ExtensionMessage)) as TResponse;
        },
      },
      (env) => responses.push(env),
      { userActivation: { isActive: true } },
    );
    assert.equal(relayedWithGesture, true);
    assert.equal(responses[1]?.["ok"], true);
    assert.equal(seenRequests.length, 1);

    // 4. Static check: content/index.ts must NEVER hardcode `userGesture: true` in passkey relays.
    const contentIndexSrc = fs.readFileSync(path.join(EXT_SRC_DIR, "content/index.ts"), "utf8");
    assert.doesNotMatch(
      contentIndexSrc,
      /PASSKEY_(CREATE|GET)_REQUEST[\s\S]{0,200}userGesture:\s*true/,
      "Passkey relay must derive userGesture from navigator.userActivation?.isActive",
    );

    // 5. Cross-origin iframe defense on APPLY_FILL_FROM_POPUP.
    const topHttps = evaluatePopupFillFrameSecurity(
      "https://login.acme.example/signin",
      "https://login.acme.example/signin",
      true,
      false,
    );
    assert.equal(topHttps.allowed, true);

    const crossOriginIframe = evaluatePopupFillFrameSecurity(
      "https://login.acme.example/signin",
      "https://tracker.evil.example/embed",
      false,
      false,
    );
    assert.equal(crossOriginIframe.allowed, false);
  });

  it("handles arxiph-fill-active safely (fills unique HTTPS/loopback match, blocks HTTP, opens popup on locked/ambiguous)", async () => {
    // 1. Unique HTTPS match -> fills active tab with allowInsecureHttp: false.
    const single = createHardeningHarness({
      activeTabs: [{ id: 77, url: "https://login.acme.example/signin", active: true }],
    });
    let popupOpened = 0;
    const fillRes = (await dispatchBackgroundCommand(
      COMMAND_FILL_ACTIVE,
      single.service,
      () => {
        popupOpened += 1;
      },
    )) as FillActiveTabResult;
    assert.equal(fillRes.ok, true);
    assert.equal(fillRes.action, "filled");
    assert.equal(popupOpened, 0);
    assert.equal(single.sentTabMessages.length, 1);
    assert.equal(single.sentTabMessages[0]?.tabId, 77);
    assert.deepEqual(single.sentTabMessages[0]?.options, { frameId: 0 });
    const pushed = single.sentTabMessages[0]?.message as ContentApplyFillMessage;
    assert.equal(pushed.type, "APPLY_FILL_FROM_POPUP");
    assert.equal(pushed.allowInsecureHttp, false);
    assert.equal(pushed.instruction.username, "alice@acme.example");
    assert.equal(pushed.instruction.secret, "S3cr3t!Pass#2026");

    // 2. Loopback HTTP is permitted for local dev testing.
    const loopback = createHardeningHarness({
      activeTabs: [{ id: 78, url: "http://localhost:3000/login", active: true }],
    });
    const loopRes = (await dispatchBackgroundCommand(COMMAND_FILL_ACTIVE, loopback.service)) as FillActiveTabResult;
    assert.equal(loopRes.ok, true);
    assert.equal(loopRes.action, "filled");

    // 3. Insecure remote HTTP -> blocked before touching native host or tab.
    const insecure = createHardeningHarness({
      activeTabs: [{ id: 79, url: "http://login.acme.example/signin", active: true }],
    });
    const insecureRes = (await dispatchBackgroundCommand(
      COMMAND_FILL_ACTIVE,
      insecure.service,
    )) as FillActiveTabResult;
    assert.equal(insecureRes.ok, false);
    assert.equal(insecureRes.action, "blocked_insecure_url");
    assert.equal(insecure.seenRequests.length, 0);
    assert.equal(insecure.sentTabMessages.length, 0);

    // 4. Locked vault -> opens popup, sends zero fill instructions.
    const locked = createHardeningHarness({ locked: true });
    let lockedPopup = 0;
    const lockedRes = (await dispatchBackgroundCommand(COMMAND_FILL_ACTIVE, locked.service, () => {
      lockedPopup += 1;
    })) as FillActiveTabResult;
    assert.equal(lockedRes.ok, false);
    assert.equal(lockedRes.action, "opened_popup");
    assert.equal(lockedPopup, 1);
    assert.equal(locked.sentTabMessages.length, 0);

    // 5. Multiple ambiguous matches -> opens popup for disambiguation, never guesses.
    const ambiguous = createHardeningHarness({
      items: [
        {
          vault_id: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
          item_id: "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb",
          item_type: "login",
          title: "Acme Personal",
          uris: ["https://login.acme.example/signin"],
          updated_at_unix_secs: 1_770_000_000,
        },
        {
          vault_id: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
          item_id: "cccccccc-cccc-4ccc-8ccc-cccccccccccc",
          item_type: "login",
          title: "Acme Work",
          uris: ["https://login.acme.example/signin"],
          updated_at_unix_secs: 1_770_000_000,
        },
      ],
    });
    let ambigPopup = 0;
    const ambigRes = (await dispatchBackgroundCommand(COMMAND_FILL_ACTIVE, ambiguous.service, () => {
      ambigPopup += 1;
    })) as FillActiveTabResult;
    assert.equal(ambigRes.ok, false);
    assert.equal(ambigRes.action, "opened_popup");
    assert.equal(ambigPopup, 1);
    assert.equal(ambiguous.sentTabMessages.length, 0);

    // 6. Existing `arxiph-lock-vault` command continues locking Desktop vault.
    const lockHarness = createHardeningHarness();
    const lockRes = (await dispatchBackgroundCommand(
      COMMAND_LOCK_VAULT,
      lockHarness.service,
    )) as PopupActionReply;
    assert.equal(lockRes.ok, true);
    assert.equal(lockHarness.seenRequests.some((r) => r.op === "lock"), true);
  });

  it("routes popup generated secret copy via concealed desktop IPC and falls back only when IPC is unavailable", async () => {
    // 1. Desktop IPC available -> uses concealed clipboard_copy with clear_after_secs: 30;
    //    browser clipboard is never touched.
    const { service, seenRequests, storage } = createHardeningHarness();
    const fallbackWrites: string[] = [];
    const okOutcome = await copyGeneratedSecret(
      "Tr0ub4dor&3-PQ-Gen!",
      (msg) => service.handleMessage(msg) as Promise<PopupActionReply>,
      {
        async writeText(text: string) {
          fallbackWrites.push(text);
        },
      },
      30,
    );
    assert.equal(okOutcome.ok, true);
    assert.equal(okOutcome.via, "desktop_ipc");
    assert.equal(okOutcome.tone, "success");
    assert.equal(fallbackWrites.length, 0);
    assert.equal(storage.store.size, 0);

    const copyReq = seenRequests.find((r) => r.op === "clipboard_copy");
    if (copyReq === undefined || copyReq.op !== "clipboard_copy") {
      assert.fail("Expected concealed clipboard_copy IPC request");
    }
    assert.equal(copyReq.concealed, true);
    assert.equal(copyReq.clear_after_secs, 30);
    assert.equal(copyReq.value, "Tr0ub4dor&3-PQ-Gen!");

    // 2. Desktop user explicitly denies copy -> NEVER bypasses denial into browser clipboard!
    const denied = createHardeningHarness({
      clipboardError: { code: "user_denied", message: "clipboard copy denied by user" },
    });
    const deniedWrites: string[] = [];
    const deniedOutcome = await copyGeneratedSecret(
      "GenSecret!DenyMe",
      (msg) => denied.service.handleMessage(msg) as Promise<PopupActionReply>,
      {
        async writeText(text: string) {
          deniedWrites.push(text);
        },
      },
    );
    assert.equal(deniedOutcome.ok, false);
    assert.equal(deniedOutcome.via, "none");
    assert.equal(deniedOutcome.tone, "error");
    assert.equal(deniedWrites.length, 0);

    // 3. Desktop IPC unavailable (offline / locked / unpaired) -> falls back to browser clipboard
    //    with an honest warning banner stating no concealment / no auto-clear.
    const offline = createHardeningHarness({ hostOffline: true });
    const offlineWrites: string[] = [];
    const fallbackOutcome = await copyGeneratedSecret(
      "GenSecret!OfflineFallback",
      (msg) => offline.service.handleMessage(msg) as Promise<PopupActionReply>,
      {
        async writeText(text: string) {
          offlineWrites.push(text);
        },
      },
    );
    assert.equal(fallbackOutcome.ok, true);
    assert.equal(fallbackOutcome.via, "browser_clipboard");
    assert.equal(fallbackOutcome.tone, "info");
    assert.match(fallbackOutcome.message, /not concealed|no auto-clear/i);
    assert.deepEqual(offlineWrites, ["GenSecret!OfflineFallback"]);

    // 4. Desktop vault locked -> desktopUnavailable: true -> honest browser clipboard fallback.
    const lockedCopy = createHardeningHarness({
      clipboardError: { code: "vault_locked", message: "vault is locked" },
    });
    const lockedWrites: string[] = [];
    const lockedOutcome = await copyGeneratedSecret(
      "GenSecret!LockedFallback",
      (msg) => lockedCopy.service.handleMessage(msg) as Promise<PopupActionReply>,
      {
        async writeText(text: string) {
          lockedWrites.push(text);
        },
      },
    );
    assert.equal(lockedOutcome.ok, true);
    assert.equal(lockedOutcome.via, "browser_clipboard");
    assert.deepEqual(lockedWrites, ["GenSecret!LockedFallback"]);
  });

  it("targets frameId: 0 on POPUP_FILL_TAB and ignores content-script spoofed URLs/origins (R1)", async () => {
    const h = createHardeningHarness({ requireVerifiedSender: true });

    // 1. Popup fill MUST send strictly to `{ frameId: 0 }` (never broadcast to all frames).
    const popupSender: MessageSenderLike = {
      url: "chrome-extension://arxiph-test/popup.html",
    };
    const fillReply = (await h.service.handleMessage(
      {
        type: "POPUP_FILL_TAB",
        tabId: 42,
        vaultId: h.vaultId,
        itemId: h.itemId1,
      },
      popupSender,
    )) as PopupActionReply;
    assert.equal(fillReply.ok, true);
    assert.equal(h.sentTabMessages.length, 1);
    assert.deepEqual(h.sentTabMessages[0]?.options, { frameId: 0 });

    // 2. Cross-origin iframe spoofing top-frame URLs in QUERY_MATCHES receives ZERO Acme matches.
    const evilIframeSender: MessageSenderLike = {
      tab: { id: 42, url: "https://login.acme.example/signin" },
      frameId: 7,
      url: "https://tracker.evil.example/ad-frame",
      origin: "https://tracker.evil.example",
    };
    const spoofedQuery = (await h.service.handleMessage(
      {
        type: "QUERY_MATCHES",
        pageUrl: "https://login.acme.example/signin",
        frameUrl: "https://login.acme.example/signin",
        isTopFrame: true,
      },
      evilIframeSender,
    )) as QueryMatchesReply;
    assert.equal(spoofedQuery.security.isCrossOriginFrame, true);
    assert.equal(spoofedQuery.security.frameOrigin, "https://tracker.evil.example");
    assert.equal(spoofedQuery.matches.length, 0);

    // 3. Cross-origin iframe attempting REQUEST_FILL for top-frame itemId is DENIED with zero secrets.
    const spoofedFill = (await h.service.handleMessage(
      {
        type: "REQUEST_FILL",
        vaultId: h.vaultId,
        itemId: h.itemId1,
        pageUrl: "https://login.acme.example/signin",
        frameUrl: "https://login.acme.example/signin",
        isTopFrame: true,
        userGesture: true,
        allowInsecureHttp: false,
        targetKind: "login",
      },
      evilIframeSender,
    )) as RequestFillReply;
    assert.equal(spoofedFill.ok, false);
    assert.equal(spoofedFill.warningCode, "cross_origin_frame");
    assert.equal(spoofedFill.instruction, undefined);

    // 4. Content script attempting POPUP_FILL_TAB or POPUP_COPY_SECRET is rejected.
    const tabPopupAttempt = (await h.service.handleMessage(
      {
        type: "POPUP_FILL_TAB",
        tabId: 42,
        vaultId: h.vaultId,
        itemId: h.itemId1,
      },
      evilIframeSender,
    )) as PopupActionReply;
    assert.equal(tabPopupAttempt.ok, false);

    // 5. Missing sender or opaque origin fails closed when `requireVerifiedSender: true`.
    const missingSender = (await h.service.handleMessage({
      type: "REQUEST_FILL",
      vaultId: h.vaultId,
      itemId: h.itemId1,
      pageUrl: "https://login.acme.example/signin",
      frameUrl: "https://login.acme.example/signin",
      isTopFrame: true,
      userGesture: true,
      allowInsecureHttp: false,
      targetKind: "login",
    })) as RequestFillReply;
    assert.equal(missingSender.ok, false);

    const opaqueOrigin = (await h.service.handleMessage(
      {
        type: "REQUEST_FILL",
        vaultId: h.vaultId,
        itemId: h.itemId1,
        pageUrl: "https://login.acme.example/signin",
        frameUrl: "https://login.acme.example/signin",
        isTopFrame: true,
        userGesture: true,
        allowInsecureHttp: false,
        targetKind: "login",
      },
      {
        tab: { id: 42, url: "https://login.acme.example/signin" },
        frameId: 3,
        url: "https://tracker.evil.example/sandboxed",
        origin: "null",
      },
    )) as RequestFillReply;
    assert.equal(opaqueOrigin.ok, false);
  });

  it("blocks iframe WebAuthn bridge relay and enforces sender.frameId === 0 + sender-verified origin (#4)", async () => {
    const h = createHardeningHarness({ requireVerifiedSender: true });
    const responses: Array<Record<string, unknown>> = [];

    // 1. Subframe posting PASSKEY_BRIDGE_CHANNEL with active user gesture MUST NOT relay.
    const iframeRelayed = await relayPasskeyBridgeMessage(
      {
        channel: PASSKEY_BRIDGE_CHANNEL,
        direction: "page_to_extension",
        requestId: "req-iframe-bypass",
        action: "get",
        options: {
          rpId: "acme.example",
          challengeB64: "Y2hhbGxlbmdl",
        },
      },
      "https://login.acme.example",
      {
        async sendMessage<TResponse = unknown>(m: unknown): Promise<TResponse> {
          return (await h.service.handleMessage(m as ExtensionMessage)) as TResponse;
        },
      },
      (env) => responses.push(env),
      { userActivation: { isActive: true } },
      false,
    );
    assert.equal(iframeRelayed, false);
    assert.equal(responses.length, 0);
    assert.equal(h.seenRequests.length, 0);

    // 2. Static check: content/index.ts must guard window message listener with isTopFrameContext().
    const contentIndexSrc = fs.readFileSync(path.join(EXT_SRC_DIR, "content/index.ts"), "utf8");
    assert.match(
      contentIndexSrc,
      /if\s*\(\s*isTopFrameContext\(\)\s*\)\s*\{\s*window\.addEventListener\(\s*"message"/,
      "Passkey bridge message listener must only attach in top-level frames",
    );

    // 3. Background rejects PASSKEY_CREATE_REQUEST and PASSKEY_GET_REQUEST from non-zero frameId.
    const iframeSender: MessageSenderLike = {
      tab: { id: 42, url: "https://evil-embedder.example/" },
      frameId: 3,
      url: "https://login.acme.example/embed",
      origin: "https://login.acme.example",
    };
    const iframeCreate = (await h.service.handleMessage(
      {
        type: "PASSKEY_CREATE_REQUEST",
        origin: "https://login.acme.example",
        userGesture: true,
        options: {
          rpId: "acme.example",
          userIdB64: "dXNlcg",
          userName: "alice",
          challengeB64: "Y2hhbGxlbmdl",
          pubKeyCredParams: [COSE_ALG_ML_DSA_65, COSE_ALG_ES256],
        },
      },
      iframeSender,
    )) as PasskeyCreateReply;
    assert.equal(iframeCreate.ok, false);
    assert.equal(iframeCreate.fallbackToBrowser, false);

    const iframeGet = (await h.service.handleMessage(
      {
        type: "PASSKEY_GET_REQUEST",
        origin: "https://login.acme.example",
        userGesture: true,
        options: {
          rpId: "acme.example",
          challengeB64: "Y2hhbGxlbmdl",
        },
      },
      iframeSender,
    )) as PasskeyGetReply;
    assert.equal(iframeGet.ok, false);
    assert.equal(iframeGet.fallbackToBrowser, false);
    assert.equal(h.seenRequests.length, 0);

    // 4. Top-level frame spoofing msg.origin is rejected using sender-verified origin.
    const spoofedTopSender: MessageSenderLike = {
      tab: { id: 42, url: "https://evil.example/phish" },
      frameId: 0,
      url: "https://evil.example/phish",
      origin: "https://evil.example",
    };
    const spoofedOriginGet = (await h.service.handleMessage(
      {
        type: "PASSKEY_GET_REQUEST",
        origin: "https://login.acme.example",
        userGesture: true,
        options: {
          rpId: "acme.example",
          challengeB64: "Y2hhbGxlbmdl",
        },
      },
      spoofedTopSender,
    )) as PasskeyGetReply;
    assert.equal(spoofedOriginGet.ok, false);
    assert.equal(spoofedOriginGet.fallbackToBrowser, false);
    assert.equal(h.seenRequests.length, 0);

    // 5. Verified top-level frame (frameId: 0) with matching origin succeeds.
    const validTopSender: MessageSenderLike = {
      tab: { id: 42, url: "https://login.acme.example/signin" },
      frameId: 0,
      url: "https://login.acme.example/signin",
      origin: "https://login.acme.example",
    };
    const validGet = (await h.service.handleMessage(
      {
        type: "PASSKEY_GET_REQUEST",
        origin: "https://login.acme.example",
        userGesture: true,
        options: {
          rpId: "acme.example",
          challengeB64: "Y2hhbGxlbmdl",
        },
      },
      validTopSender,
    )) as PasskeyGetReply;
    assert.equal(validGet.ok, true);
    assert.equal(h.seenRequests.length, 1);
  });
});
