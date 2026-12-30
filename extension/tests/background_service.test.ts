// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

import assert from "node:assert/strict";
import { describe, it } from "node:test";

import { NativeHostClient } from "../src/background/native_host.ts";
import { BackgroundService } from "../src/background/service.ts";
import type { StorageAreaLike } from "../src/shared/browser_api.ts";
import type {
  PasskeyCreateReply,
  PopupActionReply,
  QueryMatchesReply,
  RequestFillReply,
} from "../src/shared/messages.ts";
import {
  AEAD_ALG_XCHACHA20_POLY1305_V1,
  COSE_ALG_ES256,
  COSE_ALG_ML_DSA_65,
  IPC_PROTOCOL_VERSION,
  KEM_ALG_XWING_V1,
  NATIVE_HOST_NAME,
} from "../src/shared/protocol.ts";
import type {
  NativeHostResponse,
  NativeRequestEnvelope,
  NativeResponseEnvelope,
} from "../src/shared/protocol.ts";
import { createPureTsWasmTestDouble } from "../src/wasm/loader.ts";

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

function withId(id: number | undefined, body: NativeHostResponse): NativeResponseEnvelope {
  return id !== undefined ? { ...body, id } : body;
}

function createHarness() {
  const seenRequests: NativeRequestEnvelope[] = [];
  const storage = new InMemoryStorage();
  const vaultId = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
  const itemId = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb";

  const nativeHost = new NativeHostClient({
    sendOneShot: async (_hostName, env): Promise<NativeResponseEnvelope> => {
      seenRequests.push(env);
      switch (env.op) {
        case "host_info":
          return withId(env.id, {
            op: "host_info",
            host_name: NATIVE_HOST_NAME,
            protocol_version: IPC_PROTOCOL_VERSION,
            kem_alg_id: KEM_ALG_XWING_V1,
            aead_alg_id: AEAD_ALG_XCHACHA20_POLY1305_V1,
            paired: true,
            client_id: "cccccccc-cccc-4ccc-8ccc-cccccccccccc",
            client_label: "BasePass Firefox",
          });
        case "status":
          return withId(env.id, {
            op: "status",
            locked: false,
            unlocked_vault_ids: [vaultId],
            protocol_version: IPC_PROTOCOL_VERSION,
            app_version: "0.1.0",
          });
        case "item_query":
          return withId(env.id, {
            op: "item_query_result",
            items: [
              {
                vault_id: vaultId,
                item_id: itemId,
                item_type: "login",
                title: "Acme Banking",
                subtitle: "alice@acme.example",
                uris: ["https://login.acme.example/signin"],
                has_totp: true,
                has_passkey: true,
                updated_at_unix_secs: 1_770_000_000,
              },
              {
                vault_id: vaultId,
                item_id: "dddddddd-dddd-4ddd-8ddd-dddddddddddd",
                item_type: "login",
                title: "Unrelated Site",
                subtitle: "bob@other.example",
                uris: ["https://other.example/"],
                has_totp: false,
                has_passkey: false,
                updated_at_unix_secs: 1_770_000_000,
              },
            ],
          });
        case "item_get":
          return withId(env.id, {
            op: "item_detail",
            item: {
              summary: {
                vault_id: vaultId,
                item_id: itemId,
                item_type: "login",
                title: "Acme Banking",
                subtitle: "alice@acme.example",
                uris: ["https://login.acme.example/signin"],
                has_totp: true,
                has_passkey: true,
                updated_at_unix_secs: 1_770_000_000,
              },
              username: "alice@acme.example",
              ...(env.include_secrets ? { password: "S3cr3t!Pass#2026" } : {}),
            },
          });
        case "totp_code":
          return withId(env.id, {
            op: "totp_code",
            code: "654321",
            remaining_secs: 22,
            period_secs: 30,
          });
        case "clipboard_copy":
          return withId(env.id, {
            op: "clipboard_copied",
            clear_after_secs: env.clear_after_secs ?? 30,
          });
        case "passkey_create":
          return withId(env.id, {
            op: "passkey_created",
            credential_id_b64: "Y3JlZC0x",
            attestation_object_b64: "YXR0ZXN0",
            client_data_json_b64: "Y2xpZW50",
            public_key_b64: "cHVi",
            algorithm: env.pub_key_cred_params.includes(COSE_ALG_ML_DSA_65)
              ? COSE_ALG_ML_DSA_65
              : COSE_ALG_ES256,
            transports: ["internal", "hybrid"],
            prf_enabled: true,
          });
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
    storage,
  });

  return { service, seenRequests, storage, vaultId, itemId };
}

describe("BackgroundService Security Boundaries", () => {
  it("returns metadata-only matches for QUERY_MATCHES and filters via WASM URI matching", async () => {
    const { service, storage } = createHarness();
    const reply = (await service.handleMessage({
      type: "QUERY_MATCHES",
      pageUrl: "https://app.acme.example/login",
      frameUrl: "https://app.acme.example/login",
      isTopFrame: true,
    })) as QueryMatchesReply;

    assert.equal(reply.ok, true);
    assert.equal(reply.paired, true);
    assert.equal(reply.locked, false);
    assert.equal(reply.matches.length, 1);
    assert.equal(reply.matches[0]?.title, "Acme Banking");

    // Verify zero secret fields exist on the returned candidate or in storage.
    const rawReply = JSON.stringify(reply);
    assert.doesNotMatch(rawReply, /S3cr3t!Pass#2026/);
    assert.doesNotMatch(rawReply, /654321/);
    assert.equal(storage.store.size, 0);
  });

  it("blocks REQUEST_FILL without explicit user gesture or on unconfirmed insecure HTTP", async () => {
    const { service, seenRequests, vaultId, itemId } = createHarness();

    // Missing user gesture -> rejected before touching native host.
    const noGesture = (await service.handleMessage({
      type: "REQUEST_FILL",
      vaultId,
      itemId,
      pageUrl: "https://login.acme.example/signin",
      frameUrl: "https://login.acme.example/signin",
      isTopFrame: true,
      userGesture: false,
      allowInsecureHttp: false,
      targetKind: "login",
    })) as RequestFillReply;
    assert.equal(noGesture.ok, false);
    assert.equal(noGesture.warningCode, "user_gesture_required");
    assert.equal(seenRequests.length, 0);

    // Unencrypted http:// without explicit confirmation -> blocked before touching native host.
    const insecureHttp = (await service.handleMessage({
      type: "REQUEST_FILL",
      vaultId,
      itemId,
      pageUrl: "http://login.acme.example/signin",
      frameUrl: "http://login.acme.example/signin",
      isTopFrame: true,
      userGesture: true,
      allowInsecureHttp: false,
      targetKind: "login",
    })) as RequestFillReply;
    assert.equal(insecureHttp.ok, false);
    assert.equal(insecureHttp.warningCode, "insecure_http");
    assert.equal(seenRequests.length, 0);

    // Valid HTTPS + explicit user click -> returns single-use fill instruction, stores nothing.
    const allowed = (await service.handleMessage({
      type: "REQUEST_FILL",
      vaultId,
      itemId,
      pageUrl: "https://login.acme.example/signin",
      frameUrl: "https://login.acme.example/signin",
      isTopFrame: true,
      userGesture: true,
      allowInsecureHttp: false,
      targetKind: "login",
    })) as RequestFillReply;
    assert.equal(allowed.ok, true);
    assert.equal(allowed.instruction?.username, "alice@acme.example");
    assert.equal(allowed.instruction?.secret, "S3cr3t!Pass#2026");
    assert.equal(allowed.instruction?.totpCode, "654321");
  });

  it("validates WebAuthn RP ID before forwarding and preserves PQ ML-DSA-65 COSE params", async () => {
    const { service, seenRequests } = createHarness();

    // Public-suffix RP ID rejected locally with zero IPC requests sent.
    const badRp = (await service.handleMessage({
      type: "PASSKEY_CREATE_REQUEST",
      origin: "https://alice.github.io",
      userGesture: true,
      options: {
        rpId: "github.io",
        userIdB64: "dXNlcg",
        userName: "alice",
        challengeB64: "Y2hhbGxlbmdl",
        pubKeyCredParams: [COSE_ALG_ML_DSA_65, COSE_ALG_ES256],
      },
    })) as PasskeyCreateReply;
    assert.equal(badRp.ok, false);
    assert.equal(badRp.fallbackToBrowser, false);
    assert.equal(seenRequests.length, 0);

    // Valid RP ID forwards PQ COSE params intact and flags `isPostQuantum: true`.
    const goodRp = (await service.handleMessage({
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
    })) as PasskeyCreateReply;
    assert.equal(goodRp.ok, true);
    assert.equal(goodRp.algorithm, COSE_ALG_ML_DSA_65);
    assert.equal(goodRp.isPostQuantum, true);
    assert.equal(seenRequests[0]?.op, "passkey_create");
  });

  it("delegates POPUP_COPY_SECRET to desktop concealed clipboard with auto-clear", async () => {
    const { service, seenRequests, storage, vaultId, itemId } = createHarness();
    const reply = (await service.handleMessage({
      type: "POPUP_COPY_SECRET",
      vaultId,
      itemId,
      field: "password",
      clearAfterSecs: 25,
    })) as PopupActionReply;

    assert.equal(reply.ok, true);
    assert.equal(reply.clearAfterSecs, 25);
    const copyReq = seenRequests.find((r) => r.op === "clipboard_copy");
    if (copyReq === undefined || copyReq.op !== "clipboard_copy") {
      assert.fail("Expected clipboard_copy IPC request");
    }
    assert.equal(copyReq.concealed, true);
    assert.equal(copyReq.clear_after_secs, 25);
    assert.equal(storage.store.size, 0);
  });
});
