// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

/**
 * Separated Direct Tunnel Transport for future raw-passthrough mode (`S2` compliance).
 *
 * Wave 3 Seam Review S2 & Wave 4 Contract §6.7.2:
 *   - Do NOT double-wrap `WasmIpcClient` inside `NativeHostBridge`.
 *   - `NativeHostClient` (`./native_host.ts`) speaks `NativeRequestEnvelope` JSON to
 *     `basepass-native-host`, which terminates X-Wing IPC with `basepass-app`.
 *   - This module cleanly isolates `WasmIpcClient` (`basepass-wasm`) behind a dedicated
 *     `DirectTunnelTransport` interface for future raw-passthrough relays where the
 *     background service worker conducts X-Wing pairing, forward-secret handshakes,
 *     and XChaCha20-Poly1305 encrypted RPC framing end-to-end inside WASM.
 */

import type { IpcRequest, IpcResponse } from "../shared/protocol.ts";
import type { DirectIpcClientHandle } from "../wasm/loader.ts";

/**
 * Raw byte/frame transport carrying unencrypted `WireFrame` JSON strings directly to
 * `basepass-app`'s local IPC listener (without `NativeHostBridge` terminating X-Wing).
 */
export interface DirectTunnelTransport {
  sendWireFrameJson(frameJson: string): Promise<string>;
  close(): void;
}

export interface DirectTunnelPairChallenge {
  readonly sas_code: string;
  readonly confirm_frame: unknown;
}

interface RpcResponseEnvelopeJson {
  readonly v: number;
  readonly id: number;
  readonly payload: IpcResponse;
}

/**
 * End-to-end WASM X-Wing (`X25519 + ML-KEM-768`) + XChaCha20-Poly1305 IPC client operating
 * exclusively over a `DirectTunnelTransport`.
 */
export class WasmDirectTunnelClient {
  private readonly wasmClient: DirectIpcClientHandle;
  private readonly transport: DirectTunnelTransport;

  constructor(wasmClient: DirectIpcClientHandle, transport: DirectTunnelTransport) {
    this.wasmClient = wasmClient;
    this.transport = transport;
  }

  stateName(): string {
    return this.wasmClient.state_name();
  }

  isConnected(): boolean {
    return this.wasmClient.is_connected();
  }

  /**
   * Perform interactive X-Wing pairing over `DirectTunnelTransport`, invoking `onSasCode`
   * once `PairChallenge` is verified so the UI can display the 6-digit SAS code.
   * Returns serialized client credentials JSON on desktop approval.
   */
  async pair(clientLabel: string, onSasCode: (code: string) => void): Promise<string> {
    const startFrameJson = this.wasmClient.start_pairing(clientLabel);
    const challengeFrameJson = await this.transport.sendWireFrameJson(startFrameJson);
    const challengeResult = JSON.parse(
      this.wasmClient.handle_pair_challenge(challengeFrameJson),
    ) as DirectTunnelPairChallenge;
    onSasCode(challengeResult.sas_code);
    const confirmFrameJson = JSON.stringify(challengeResult.confirm_frame);
    const completeFrameJson = await this.transport.sendWireFrameJson(confirmFrameJson);
    return this.wasmClient.handle_pair_complete(completeFrameJson);
  }

  /** Establish a forward-secret X-Wing session using persisted client credentials JSON. */
  async connect(credentialsJson: string): Promise<void> {
    const helloFrameJson = this.wasmClient.start_handshake(credentialsJson);
    const serverHelloJson = await this.transport.sendWireFrameJson(helloFrameJson);
    const finishFrameJson = this.wasmClient.finish_handshake(serverHelloJson);
    await this.transport.sendWireFrameJson(finishFrameJson);
  }

  /** Seal an `IpcRequest`, transmit over `DirectTunnelTransport`, and open the encrypted response. */
  async request(ipcRequest: IpcRequest): Promise<IpcResponse> {
    if (!this.wasmClient.is_connected()) {
      throw new Error("Direct tunnel session is not connected");
    }
    const encryptedFrameJson = this.wasmClient.seal_request_json(JSON.stringify(ipcRequest));
    const replyFrameJson = await this.transport.sendWireFrameJson(encryptedFrameJson);
    const opened = JSON.parse(
      this.wasmClient.open_response_json(replyFrameJson),
    ) as RpcResponseEnvelopeJson;
    return opened.payload;
  }

  /** Immediately zeroize ephemeral WASM session keys and close the underlying transport. */
  close(): void {
    this.wasmClient.close();
    this.transport.close();
  }
}
