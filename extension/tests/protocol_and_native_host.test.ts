// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

import assert from "node:assert/strict";
import { describe, it } from "node:test";

import { WasmDirectTunnelClient } from "../src/background/direct_tunnel.ts";
import type { DirectTunnelTransport } from "../src/background/direct_tunnel.ts";
import { NativeHostClient, NativeHostError } from "../src/background/native_host.ts";
import type { NativePortLike } from "../src/shared/browser_api.ts";
import {
  AEAD_ALG_XCHACHA20_POLY1305_V1,
  IPC_PROTOCOL_VERSION,
  KEM_ALG_XWING_V1,
  MAX_NATIVE_FRAME_BYTES,
  NATIVE_HOST_NAME,
  assertWithinNativeFrameLimit,
  redactEnvelopeForLog,
} from "../src/shared/protocol.ts";
import type {
  NativeHostResponse,
  NativeRequestEnvelope,
  NativeResponseEnvelope,
} from "../src/shared/protocol.ts";
import type { DirectIpcClientHandle } from "../src/wasm/loader.ts";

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

  triggerDisconnect(): void {
    this.disconnected = true;
    for (const listener of this.disconnectListeners) {
      listener();
    }
  }

  disconnect(): void {
    this.disconnected = true;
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

function withId(id: number | undefined, body: NativeHostResponse): NativeResponseEnvelope {
  return id !== undefined ? { ...body, id } : body;
}

describe("NativeHostClient & Protocol Envelopes", () => {
  it("speaks exact cipharx-native-host control and vault IPC envelopes without double-wrapping", async () => {
    let connectedHost = "";
    const port = new MockNativePort((env, p) => {
      if (env.op === "host_info") {
        p.emitMessage(
          withId(env.id, {
            op: "host_info",
            host_name: NATIVE_HOST_NAME,
            protocol_version: IPC_PROTOCOL_VERSION,
            kem_alg_id: KEM_ALG_XWING_V1,
            aead_alg_id: AEAD_ALG_XCHACHA20_POLY1305_V1,
            paired: false,
          }),
        );
      } else if (env.op === "pair_start") {
        p.emitMessage(withId(env.id, { op: "pair_challenge", code: "482-915" }));
      } else if (env.op === "pair_finish") {
        p.emitMessage(
          withId(env.id, {
            op: "pair_complete",
            client_id: "11111111-1111-4111-8111-111111111111",
            label: "Chrome Extension",
          }),
        );
      } else if (env.op === "status") {
        p.emitMessage(
          withId(env.id, {
            op: "status",
            locked: false,
            unlocked_vault_ids: ["22222222-2222-4222-8222-222222222222"],
            protocol_version: IPC_PROTOCOL_VERSION,
            app_version: "0.1.0",
          }),
        );
      } else if (env.op === "unpair") {
        p.emitMessage(withId(env.id, { op: "unpaired" }));
      }
    });

    const client = new NativeHostClient({
      connectPort: (hostName) => {
        connectedHost = hostName;
        return port;
      },
    });

    const info = await client.hostInfo();
    assert.equal(connectedHost, "com.basedatum.cipharx.native_host");
    assert.equal(info.kem_alg_id, 0x01);
    assert.equal(info.aead_alg_id, 0x01);
    assert.equal(info.paired, false);

    const challenge = await client.pairStart("Chrome Extension");
    assert.equal(challenge.code, "482-915");

    const completed = await client.pairFinish();
    assert.equal(completed.label, "Chrome Extension");

    const st = await client.status();
    assert.equal(st.locked, false);
    assert.equal(st.unlocked_vault_ids.length, 1);

    const unpaired = await client.unpair();
    assert.equal(unpaired.op, "unpaired");

    // Verify monotonic correlation IDs and direct NativeRequestEnvelope ops (no WireFrame wrapping).
    assert.deepEqual(
      port.sent.map((e) => e.op),
      ["host_info", "pair_start", "pair_finish", "status", "unpair"],
    );
    assert.deepEqual(
      port.sent.map((e) => e.id),
      [1, 2, 3, 4, 5],
    );
    client.disconnect();
  });

  it("supports Safari one-shot sendNativeMessage fallback", async () => {
    const seen: NativeRequestEnvelope[] = [];
    const client = new NativeHostClient({
      sendOneShot: async (hostName, envelope) => {
        assert.equal(hostName, NATIVE_HOST_NAME);
        seen.push(envelope);
        return withId(envelope.id, {
          op: "pong" as const,
          protocol_version: IPC_PROTOCOL_VERSION,
        });
      },
    });

    const pong = await client.ping();
    assert.equal(pong.protocol_version, 1);
    assert.equal(seen.length, 1);
    assert.equal(seen[0]?.op, "ping");
  });

  it("fails closed on structured IPC error responses and abrupt disconnects", async () => {
    const port = new MockNativePort((env, p) => {
      if (env.op === "status") {
        p.emitMessage(
          withId(env.id, {
            op: "error",
            code: "pairing_required",
            message: "browser extension is not paired with CiphArx desktop",
          }),
        );
      } else if (env.op === "ping") {
        p.triggerDisconnect();
      }
    });

    const client = new NativeHostClient({
      connectPort: () => port,
      getLastError: () => "native host exited",
    });

    await assert.rejects(
      () => client.status(),
      (err: unknown) => err instanceof NativeHostError && err.code === "pairing_required",
    );

    await assert.rejects(
      () => client.ping(),
      (err: unknown) => err instanceof NativeHostError && err.code === "host_unavailable",
    );
  });

  it("enforces the 1 MiB native messaging frame limit and redacts secrets for logging", () => {
    assert.throws(() => assertWithinNativeFrameLimit(""), /must not be empty/);
    const oversized = "x".repeat(MAX_NATIVE_FRAME_BYTES + 1);
    assert.throws(() => assertWithinNativeFrameLimit(oversized), /exceeds 1 MiB/);

    const redacted = redactEnvelopeForLog({
      op: "item_detail",
      item: {
        summary: { title: "Acme Corp" },
        username: "alice@example.com",
        password: "super-secret-password-99",
        notes: "recovery pin 1234",
        fields: [{ name: "API Key", secret: true, value: "sk_live_secret" }],
      },
    });
    const serialized = JSON.stringify(redacted);
    assert.doesNotMatch(serialized, /super-secret-password-99/);
    assert.doesNotMatch(serialized, /recovery pin 1234/);
    assert.doesNotMatch(serialized, /sk_live_secret/);
    assert.match(serialized, /Acme Corp/);
  });

  it("isolates WasmIpcClient strictly behind DirectTunnelTransport (S2 compliance)", async () => {
    const sentFrames: string[] = [];
    let closed = false;
    let connected = false;

    const fakeWasmClient: DirectIpcClientHandle = {
      state_name: () => (connected ? "connected" : "idle"),
      is_connected: () => connected,
      pairing_code: () => "123-456",
      last_request_id: () => 1,
      close: () => {
        connected = false;
      },
      start_pairing: (label) => JSON.stringify({ v: 1, op: "pair_start", client_label: label }),
      handle_pair_challenge: () =>
        JSON.stringify({ sas_code: "123-456", confirm_frame: { v: 1, op: "pair_confirm" } }),
      handle_pair_complete: () => JSON.stringify({ client_id: "cid-1", label: "Direct" }),
      start_handshake: () => JSON.stringify({ v: 1, op: "client_hello" }),
      finish_handshake: () => {
        connected = true;
        return JSON.stringify({ v: 1, op: "client_finish" });
      },
      seal_request_json: () => JSON.stringify({ v: 1, op: "encrypted", seq: 0, ct: "AA==" }),
      seal_request_with_id_json: () => JSON.stringify({ v: 1, op: "encrypted", seq: 0, ct: "AA==" }),
      open_response_json: () =>
        JSON.stringify({ v: 1, id: 1, payload: { op: "pong", protocol_version: 1 } }),
    };

    const transport: DirectTunnelTransport = {
      sendWireFrameJson: async (frameJson) => {
        sentFrames.push(frameJson);
        return JSON.stringify({ v: 1, op: "ok" });
      },
      close: () => {
        closed = true;
      },
    };

    const tunnel = new WasmDirectTunnelClient(fakeWasmClient, transport);
    let observedSas = "";
    const credsJson = await tunnel.pair("Direct Test", (code) => {
      observedSas = code;
    });
    assert.equal(observedSas, "123-456");
    assert.match(credsJson, /cid-1/);

    await tunnel.connect(credsJson);
    assert.equal(tunnel.isConnected(), true);
    const pong = await tunnel.request({ op: "ping" });
    assert.equal(pong.op, "pong");

    tunnel.close();
    assert.equal(tunnel.isConnected(), false);
    assert.equal(closed, true);
    assert.equal(sentFrames.length, 5);
  });
});
