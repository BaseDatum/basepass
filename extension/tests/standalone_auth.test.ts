// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

import assert from "node:assert/strict";
import { describe, it } from "node:test";

import { NativeHostClient } from "../src/background/native_host.ts";
import { BackgroundService } from "../src/background/service.ts";
import { StandaloneVaultController } from "../src/background/standalone.ts";
import {
  STANDALONE_PBKDF2_ITERATIONS,
  unwrapVaultItemKeyWithPassphrase,
  wrapVaultItemKeyWithPassphrase,
} from "../src/background/standalone_kdf.ts";
import type { StandaloneWrappedKeyEnvelope } from "../src/background/standalone_kdf.ts";
import type { MessageSenderLike } from "../src/shared/browser_api.ts";
import type { PopupActionReply } from "../src/shared/messages.ts";
import { createPureTsWasmTestDouble } from "../src/wasm/loader.ts";
import type {
  PrivateBaseBrowserDatabaseHandle,
  StandaloneWasmExports,
  WasmCryptoBridge,
} from "../src/wasm/loader.ts";

interface StandaloneHarness {
  readonly service: BackgroundService;
  readonly standalone: StandaloneVaultController;
  readonly dbSecrets: Map<string, string>;
  readonly seenSealKeys: string[];
}

/**
 * Create a Standalone Mode test harness with a mock OPFS `BrowserDatabase` and a deterministic
 * key-checked seal/open shim verifying that `lock()` -> `unlock(passphrase)` restores the exact
 * same `VaultItemKey` only after passphrase authentication.
 */
function createStandaloneHarness(): StandaloneHarness {
  const baseWasm = createPureTsWasmTestDouble();
  const dbSecrets = new Map<string, string>();
  const seenSealKeys: string[] = [];

  const mockDb: PrivateBaseBrowserDatabaseHandle = {
    async execute() {
      return 1;
    },
    syncTable() {
      return undefined;
    },
    declareSecretColumn() {
      return undefined;
    },
    setSecretText(table, _pk, column, value) {
      dbSecrets.set(`${table}.${column}`, value);
    },
    getSecret(table, _pk, column) {
      const key = `${table}.${column}`;
      return dbSecrets.has(key) ? { token: key, kind: "text" } : null;
    },
    revealSecretText(token) {
      return dbSecrets.get(token) ?? "";
    },
    closeSecretHandle() {
      return undefined;
    },
  };

  const standaloneExports: StandaloneWasmExports = {
    standalone_schema_ddl_json() {
      return JSON.stringify({
        schema_version: 1,
        ddl: [],
        synced_tables: [],
        secret_columns: [],
        column_history_depths: [],
        blob_columns: [],
      });
    },
    standalone_seal_item_json(vaultItemKeyHex: string, itemJson: string) {
      seenSealKeys.push(vaultItemKeyHex);
      const parsed = JSON.parse(itemJson) as {
        metadata: Record<string, unknown>;
        payload: Record<string, unknown>;
      };
      return JSON.stringify({
        metadata: parsed.metadata,
        has_totp: false,
        has_passkey: false,
        wrapped_item_key: { key_hex_fingerprint: vaultItemKeyHex },
        wrapped_item_key_b64: "d3JhcHBlZA==",
        sealed_payload: { key_hex_fingerprint: vaultItemKeyHex, payload: parsed.payload },
        sealed_payload_b64: "c2VhbGVk",
        key_version: 1,
        rev: Number(parsed.metadata["rev"] ?? 1),
      });
    },
    standalone_open_item_json(vaultItemKeyHex: string, wrappedRowJson: string) {
      const row = JSON.parse(wrappedRowJson) as {
        metadata: Record<string, unknown>;
        wrapped_item_key: { key_hex_fingerprint: string };
        sealed_payload: { key_hex_fingerprint: string; payload: Record<string, unknown> };
      };
      if (
        row.wrapped_item_key.key_hex_fingerprint !== vaultItemKeyHex ||
        row.sealed_payload.key_hex_fingerprint !== vaultItemKeyHex
      ) {
        throw new Error("AEAD tag mismatch: wrong VaultItemKey");
      }
      return JSON.stringify({
        metadata: row.metadata,
        payload: row.sealed_payload.payload,
      });
    },
    createNewAccount() {
      return JSON.stringify({ account_id: "test-standalone-account" });
    },
    Database: {
      async open() {
        return mockDb;
      },
    },
  };

  const wasm: WasmCryptoBridge = {
    ...baseWasm,
    standaloneExports() {
      return standaloneExports;
    },
  };

  const standalone = new StandaloneVaultController(wasm);
  const nativeHost = new NativeHostClient({});
  const service = new BackgroundService({
    nativeHost,
    wasm,
    standalone,
    requireVerifiedSender: true,
  });

  return { service, standalone, dbSecrets, seenSealKeys };
}

describe("Standalone Mode Passphrase-Authenticated Lock & Unlock (#7)", () => {
  const popupSender: MessageSenderLike = {
    url: "chrome-extension://arxiph-test/popup.html",
  };

  it("rejects enabling Standalone Mode without a valid passphrase and refuses zero-auth unlock", async () => {
    const { service, standalone, dbSecrets, seenSealKeys } = createStandaloneHarness();

    // 1. Enabling without passphrase or with a weak/short passphrase fails closed.
    for (const badPass of ["", "   ", "short7"]) {
      const enableDenied = (await service.handleMessage(
        { type: "POPUP_ENABLE_STANDALONE", passphrase: badPass },
        popupSender,
      )) as PopupActionReply;
      assert.equal(enableDenied.ok, false);
      assert.equal(standalone.isEnabled(), false);
      assert.equal(standalone.isLocked(), true);
    }

    // 2. Calling unlock() before Standalone Mode is enabled fails closed (never auto-enables).
    await assert.rejects(() => standalone.unlock("Correct-Horse-Battery-Staple!"));
    assert.equal(standalone.isEnabled(), false);

    // 3. Enable with a valid passphrase and save a login item.
    const passphrase = "Correct-Horse-Battery-Staple!";
    const enabled = (await service.handleMessage(
      { type: "POPUP_ENABLE_STANDALONE", passphrase, vaultName: "Browser Vault" },
      popupSender,
    )) as PopupActionReply;
    assert.equal(enabled.ok, true);
    assert.equal(standalone.isEnabled(), true);
    assert.equal(standalone.isLocked(), false);

    const saved = (await service.handleMessage(
      {
        type: "POPUP_SAVE_LOGIN",
        draft: {
          title: "Acme Banking",
          username: "alice@acme.example",
          password: "Standalone-Secret#2027",
          uri: "https://login.acme.example/signin",
        },
      },
      popupSender,
    )) as PopupActionReply;
    assert.equal(saved.ok, true);
    const savedId = saved.savedItem?.itemId;
    if (savedId === undefined) {
      assert.fail("Expected saved item ID from POPUP_SAVE_LOGIN");
    }

    // Verify persisted `vault_meta.vault_item_key` is a PBKDF2-SHA256 + AES-GCM envelope,
    // NEVER the raw 64-char hex VaultItemKey.
    const persistedKeyRecord = dbSecrets.get("vault_meta.vault_item_key");
    if (persistedKeyRecord === undefined) {
      assert.fail("Expected persisted wrapped key envelope in vault_meta.vault_item_key");
    }
    assert.notEqual(persistedKeyRecord, seenSealKeys[0]);
    const envelope = JSON.parse(persistedKeyRecord) as StandaloneWrappedKeyEnvelope;
    assert.equal(envelope.v, 1);
    assert.equal(envelope.kdf, "pbkdf2-sha256");
    assert.ok(envelope.iterations >= STANDALONE_PBKDF2_ITERATIONS);

    // 4. Lock the vault -> secrets inaccessible and zero-auth / wrong-passphrase unlock FAILS CLOSED.
    const locked = (await service.handleMessage({ type: "POPUP_LOCK" }, popupSender)) as PopupActionReply;
    assert.equal(locked.ok, true);
    assert.equal(standalone.isLocked(), true);
    assert.equal(standalone.queryCandidates().length, 0);
    assert.throws(() => standalone.openLoginDraft(savedId), /locked/i);

    for (const badAttempt of [
      { type: "POPUP_UNLOCK", method: "biometric" } as const,
      { type: "POPUP_UNLOCK", method: "interactive" } as const,
      { type: "POPUP_UNLOCK", method: "passphrase", passphrase: "" } as const,
      { type: "POPUP_UNLOCK", method: "passphrase", passphrase: "Wrong-Passphrase-2027!" } as const,
    ]) {
      const reply = (await service.handleMessage(badAttempt, popupSender)) as PopupActionReply;
      assert.equal(reply.ok, false);
      assert.equal(standalone.isLocked(), true);
      assert.throws(() => standalone.openLoginDraft(savedId), /locked/i);
    }

    await assert.rejects(() => standalone.unlock(""));
    await assert.rejects(() => standalone.unlock("Wrong-Passphrase-2027!"));
    assert.equal(standalone.isLocked(), true);

    // 5. Unlocking with the correct passphrase succeeds and restores the exact same VaultItemKey.
    const unlocked = (await service.handleMessage(
      { type: "POPUP_UNLOCK", method: "passphrase", passphrase },
      popupSender,
    )) as PopupActionReply;
    assert.equal(unlocked.ok, true);
    assert.equal(standalone.isLocked(), false);

    const reopened = standalone.openLoginDraft(savedId);
    assert.equal(reopened.username, "alice@acme.example");
    assert.equal(reopened.password, "Standalone-Secret#2027");
  });

  it("fails closed on AAD vaultId mismatch, tampered ciphertext, KDF downgrade, and raw hex envelopes", async () => {
    const vaultId = "11111111-1111-4111-8111-111111111111";
    const otherVaultId = "22222222-2222-4222-8222-222222222222";
    const rawKeyHex = "a".repeat(64);
    const passphrase = "Strong-Standalone-Passphrase!";

    const wrappedJson = await wrapVaultItemKeyWithPassphrase(vaultId, rawKeyHex, passphrase);
    const unwrapped = await unwrapVaultItemKeyWithPassphrase(vaultId, wrappedJson, passphrase);
    assert.equal(unwrapped, rawKeyHex);

    // Wrong vaultId (AAD mismatch) -> rejected.
    await assert.rejects(() =>
      unwrapVaultItemKeyWithPassphrase(otherVaultId, wrappedJson, passphrase),
    );

    // Tampered ciphertext -> rejected.
    const parsed = JSON.parse(wrappedJson) as StandaloneWrappedKeyEnvelope;
    const rawCt = atob(parsed.ctB64);
    const tamperedBytes = Uint8Array.from(rawCt, (ch) => ch.charCodeAt(0));
    tamperedBytes[0] = (tamperedBytes[0] ?? 0) ^ 0xff;
    let tamperedBin = "";
    for (let i = 0; i < tamperedBytes.byteLength; i += 1) {
      tamperedBin += String.fromCharCode(tamperedBytes[i] ?? 0);
    }
    const tamperedJson = JSON.stringify({ ...parsed, ctB64: btoa(tamperedBin) });
    await assert.rejects(() =>
      unwrapVaultItemKeyWithPassphrase(vaultId, tamperedJson, passphrase),
    );

    // Downgraded PBKDF2 iteration count -> rejected.
    const downgradedJson = JSON.stringify({ ...parsed, iterations: 10_000 });
    await assert.rejects(() =>
      unwrapVaultItemKeyWithPassphrase(vaultId, downgradedJson, passphrase),
    );

    // Legacy raw plaintext hex (non-envelope) -> rejected.
    await assert.rejects(() =>
      unwrapVaultItemKeyWithPassphrase(vaultId, rawKeyHex, passphrase),
    );
  });
});
