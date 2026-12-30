// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

/**
 * Opt-in Browser Standalone Mode Vault Controller (`extension/src/background/standalone.ts`).
 *
 * Uses Private Base's `privatebase-wasm` browser exports re-exported from `cipharx-wasm`
 * (`--features standalone-sync`):
 *   - `init_opfs_pool`, `BrowserDatabase`, `BrowserBlobs`, `BrowserLiveConnection`,
 *     `sync_browser_with_relay_peer`
 *   - `standalone_schema_ddl_json`, `standalone_seal_item_json`, `standalone_open_item_json`
 *
 * Security & architecture invariants:
 *   - NEVER calls `connect_virtual_device` (`E1008` on `wasm32`); browser sync runs over
 *     `BrowserLiveConnection` / `sync_browser_with_relay_peer` via WebSocket relay.
 *   - NEVER persists decrypted item secrets in `chrome.storage` / `browser.storage`.
 *   - All vault item payloads are encrypted via `standalone_seal_item_json` (per-item 256-bit
 *     `ItemKey` wrapped under `VaultItemKey` + XChaCha20-Poly1305 AEAD with canonical CiphArx AAD).
 *   - Fails honestly when `cipharx-wasm` was compiled in Paired Mode (without `standalone-sync`).
 */

import type { MatchCandidate, PopupLoginDraft } from "../shared/messages.ts";
import type {
  BrowserSqlValue,
  PrivateBaseBrowserDatabaseHandle,
  StandaloneWasmExports,
  WasmCryptoBridge,
} from "../wasm/loader.ts";

function sqlText(value: string): BrowserSqlValue {
  return { kind: "Text", textValue: value };
}

function sqlInt(value: number): BrowserSqlValue {
  return { kind: "Integer", integerValue: Math.trunc(value) };
}

function sqlNullableText(value: string | null | undefined): BrowserSqlValue {
  return value === null || value === undefined ? { kind: "Null" } : sqlText(value);
}

interface StandaloneSchemaDescriptor {
  readonly schema_version: number;
  readonly ddl: readonly string[];
  readonly synced_tables: readonly string[];
  readonly secret_columns: readonly [string, string][];
  readonly column_history_depths: readonly {
    readonly table: string;
    readonly column: string;
    readonly max_versions: number;
  }[];
  readonly blob_columns: readonly [string, string][];
}

interface StandaloneItemMetadata {
  readonly id: string;
  readonly vault_id: string;
  readonly item_type: "login";
  readonly title: string;
  readonly subtitle?: string | null;
  readonly favorite?: boolean;
  readonly reprompt?: boolean;
  readonly tags?: readonly string[];
  readonly primary_domain?: string | null;
  readonly uris?: readonly { readonly uri: string; readonly match_mode?: string }[];
  readonly created_at_ms: number;
  readonly updated_at_ms: number;
  readonly rev: number;
  readonly key_version: number;
}

interface StandaloneSealedRow {
  readonly metadata: StandaloneItemMetadata;
  readonly has_totp: boolean;
  readonly has_passkey: boolean;
  readonly wrapped_item_key: unknown;
  readonly wrapped_item_key_b64: string;
  readonly sealed_payload: unknown;
  readonly sealed_payload_b64: string;
  readonly key_version: number;
  readonly rev: number;
}

interface StandaloneOpenedLoginData {
  readonly username?: string | null;
  readonly password?: string | null;
  readonly uris?: readonly { readonly uri: string }[];
}

interface StandaloneOpenedItem {
  readonly metadata: StandaloneItemMetadata;
  readonly payload: {
    readonly schema_version: number;
    readonly content: {
      readonly type?: string;
      readonly data?: StandaloneOpenedLoginData;
      readonly login?: StandaloneOpenedLoginData;
      readonly username?: string | null;
      readonly password?: string | null;
      readonly uris?: readonly { readonly uri: string }[];
    };
    readonly notes?: string | null;
  };
}

interface StoredSealedRecord {
  readonly metadata: StandaloneItemMetadata;
  readonly hasTotp: boolean;
  readonly hasPasskey: boolean;
  readonly wrappedRowJson: string;
}

export interface StandaloneStatusSnapshot {
  readonly available: boolean;
  readonly enabled: boolean;
  readonly locked: boolean;
  readonly vaultName: string;
  readonly syncStatus: string;
}

function randomHex(bytes: number): string {
  const buf = new Uint8Array(bytes);
  globalThis.crypto.getRandomValues(buf);
  return Array.from(buf, (b) => b.toString(16).padStart(2, "0")).join("");
}

function randomUuidV4(): string {
  if (typeof globalThis.crypto.randomUUID === "function") {
    return globalThis.crypto.randomUUID();
  }
  const b = new Uint8Array(16);
  globalThis.crypto.getRandomValues(b);
  b[6] = ((b[6] ?? 0) & 0x0f) | 0x40;
  b[8] = ((b[8] ?? 0) & 0x3f) | 0x80;
  const h = Array.from(b, (v) => v.toString(16).padStart(2, "0")).join("");
  return `${h.slice(0, 8)}-${h.slice(8, 12)}-${h.slice(12, 16)}-${h.slice(16, 20)}-${h.slice(20)}`;
}

/**
 * Browser Standalone Mode controller wrapping `privatebase-wasm` OPFS database + CiphArx
 * per-item AEAD sealing.
 */
export class StandaloneVaultController {
  private readonly wasm: WasmCryptoBridge;
  private enabled = false;
  private locked = true;
  private vaultId: string = randomUuidV4();
  private vaultName = "CiphArx Browser Vault";
  private relayUrl: string | null = null;
  private syncStatus = "Local OPFS (relay not configured)";

  /** Ephemeral in-RAM 32-byte hex `VaultItemKey` (cleared on lock/disable). */
  private vaultItemKeyHex: string | null = null;

  /**
   * Non-extractable WebCrypto AES-GCM wrapped fallback for environments without an OPFS
   * `Database` handle (e.g. unit tests) so lock/unlock preserves the same `VaultItemKey`
   * without leaving plaintext key hex in JS state while locked (`BL-30`).
   */
  private memoryWrappingKey: CryptoKey | null = null;
  private wrappedVaultKeyCiphertext: { readonly iv: Uint8Array; readonly ct: Uint8Array } | null =
    null;

  /** Active `privatebase-wasm` OPFS `Database` handle when available in browser worker. */
  private browserDb: PrivateBaseBrowserDatabaseHandle | null = null;

  /** In-memory encrypted row index mirrored from/to OPFS `BrowserDatabase` (stores ciphertext only). */
  private readonly sealedRows = new Map<string, StoredSealedRecord>();

  constructor(wasm: WasmCryptoBridge) {
    this.wasm = wasm;
  }

  /** Returns true iff the loaded `cipharx-wasm` artifact was compiled with `standalone-sync`. */
  isAvailable(): boolean {
    return this.wasm.standaloneExports() !== null;
  }

  isEnabled(): boolean {
    return this.enabled;
  }

  isLocked(): boolean {
    return this.locked;
  }

  status(): StandaloneStatusSnapshot {
    return {
      available: this.isAvailable(),
      enabled: this.enabled,
      locked: this.locked,
      vaultName: this.vaultName,
      syncStatus: this.syncStatus,
    };
  }

  /**
   * Enable Standalone Mode, initialize the OPFS SQLite pool and CiphArx 14-table CRDT schema
   * via `privatebase-wasm`, and unlock the standalone vault session in worker RAM.
   */
  async enable(
    options: {
      readonly vaultName?: string;
      readonly relayUrl?: string;
      readonly credentialsJson?: string;
    } = {},
  ): Promise<void> {
    const exports = this.requireExports();
    if (options.vaultName && options.vaultName.trim().length > 0) {
      this.vaultName = options.vaultName.trim();
    }
    if (options.relayUrl && options.relayUrl.trim().length > 0) {
      this.relayUrl = options.relayUrl.trim();
      this.syncStatus = `Relay configured (${this.relayUrl})`;
    }

    const schema = JSON.parse(exports.standalone_schema_ddl_json()) as StandaloneSchemaDescriptor;

    // Initialize Private Base OPFS SQLite worker pool when running in a real browser context.
    if (typeof exports.initOpfsPool === "function") {
      try {
        await exports.initOpfsPool({});
      } catch {
        // Pool may already be initialized in this worker lifetime.
      }
    }

    if (
      this.browserDb === null &&
      exports.Database !== undefined &&
      typeof exports.Database.open === "function"
    ) {
      const credentialsJson =
        options.credentialsJson && options.credentialsJson.trim().length > 0
          ? options.credentialsJson
          : typeof exports.createNewAccount === "function"
            ? exports.createNewAccount(this.vaultName)
            : "";
      if (credentialsJson.length > 0) {
        const db = await exports.Database.open(credentialsJson, {
          path: "cipharx-standalone.db",
          databaseName: "cipharx-standalone",
          encryptionMode: "Encrypted",
        });
        if (typeof db.execute === "function") {
          for (const ddl of schema.ddl) {
            await db.execute(ddl, []);
          }
        }
        if (typeof db.syncTable === "function") {
          for (const table of schema.synced_tables) {
            await db.syncTable(table, {});
          }
        }
        if (typeof db.declareSecretColumn === "function") {
          for (const [table, col] of schema.secret_columns) {
            await db.declareSecretColumn(table, col);
          }
        }
        this.browserDb = db;
      }
    }

    await this.restoreOrCreateVaultItemKey();
    this.enabled = true;
    this.locked = false;
  }

  /** Lock Standalone Mode and drop the in-RAM `VaultItemKey`. */
  lock(): void {
    this.locked = true;
    this.vaultItemKeyHex = null;
  }

  /** Unlock Standalone Mode and restore the persisted `VaultItemKey` (never regenerating a new one). */
  async unlock(): Promise<void> {
    this.requireExports();
    if (!this.enabled) {
      await this.enable();
      return;
    }
    if (this.vaultItemKeyHex === null) {
      const restored = await this.unwrapPersistedVaultItemKey();
      if (restored === null) {
        throw new Error(
          "Standalone Mode vault key is unavailable; re-enable Standalone Mode to re-open the OPFS database.",
        );
      }
      this.vaultItemKeyHex = restored;
    }
    this.locked = false;
  }

  /** Disable Standalone Mode and clear ephemeral key material from worker RAM. */
  disable(): void {
    this.enabled = false;
    this.locked = true;
    this.vaultItemKeyHex = null;
    this.memoryWrappingKey = null;
    this.wrappedVaultKeyCiphertext = null;
    this.browserDb = null;
    this.sealedRows.clear();
  }

  private async restoreOrCreateVaultItemKey(): Promise<void> {
    if (this.vaultItemKeyHex !== null) {
      return;
    }
    const existing = await this.unwrapPersistedVaultItemKey();
    if (existing !== null) {
      this.vaultItemKeyHex = existing;
      return;
    }
    const freshKeyHex = randomHex(32);
    await this.persistVaultItemKey(freshKeyHex);
    this.vaultItemKeyHex = freshKeyHex;
  }

  private async persistVaultItemKey(keyHex: string): Promise<void> {
    const db = this.browserDb;
    if (
      db !== null &&
      typeof db.execute === "function" &&
      typeof db.setSecretText === "function"
    ) {
      const nowMs = Date.now();
      await db.execute(
        `INSERT OR IGNORE INTO vault_meta (id, name, created_at_ms, updated_at_ms, schema_version)
         VALUES (?1, ?2, ?3, ?4, 1)`,
        [sqlText(this.vaultId), sqlText(this.vaultName), sqlInt(nowMs), sqlInt(nowMs)],
      );
      db.setSecretText("vault_meta", [sqlText(this.vaultId)], "vault_item_key", keyHex);
      return;
    }

    // Fallback for test environments without an OPFS `Database`: wrap under a non-extractable
    // WebCrypto AES-GCM key so lock() drops plaintext hex while unlock() restores the same key.
    if (globalThis.crypto?.subtle) {
      const wrappingKey =
        this.memoryWrappingKey ??
        (await globalThis.crypto.subtle.generateKey({ name: "AES-GCM", length: 256 }, false, [
          "encrypt",
          "decrypt",
        ]));
      this.memoryWrappingKey = wrappingKey;
      const iv = new Uint8Array(12);
      globalThis.crypto.getRandomValues(iv);
      const plaintext = new TextEncoder().encode(keyHex);
      const encrypted = await globalThis.crypto.subtle.encrypt(
        { name: "AES-GCM", iv },
        wrappingKey,
        plaintext,
      );
      plaintext.fill(0);
      this.wrappedVaultKeyCiphertext = { iv, ct: new Uint8Array(encrypted) };
    }
  }

  private async unwrapPersistedVaultItemKey(): Promise<string | null> {
    const db = this.browserDb;
    if (
      db !== null &&
      typeof db.getSecret === "function" &&
      typeof db.revealSecretText === "function"
    ) {
      const handle = db.getSecret("vault_meta", [sqlText(this.vaultId)], "vault_item_key");
      if (handle !== null && handle.token.length > 0) {
        try {
          const revealed = db.revealSecretText(handle.token);
          if (revealed.length === 64) {
            return revealed;
          }
        } finally {
          db.closeSecretHandle?.(handle.token);
        }
      }
    }

    if (
      this.memoryWrappingKey !== null &&
      this.wrappedVaultKeyCiphertext !== null &&
      globalThis.crypto?.subtle
    ) {
      const iv = new Uint8Array(this.wrappedVaultKeyCiphertext.iv);
      const ct = new Uint8Array(this.wrappedVaultKeyCiphertext.ct);
      const decrypted = await globalThis.crypto.subtle.decrypt(
        { name: "AES-GCM", iv },
        this.memoryWrappingKey,
        ct,
      );
      return new TextDecoder().decode(new Uint8Array(decrypted));
    }

    return null;
  }

  /** Query non-secret metadata candidates matching optional URI and/or text search. */
  queryCandidates(query?: string, targetUrl?: string): MatchCandidate[] {
    if (!this.enabled || this.locked) {
      return [];
    }
    const q = query?.trim().toLowerCase() ?? "";
    const out: MatchCandidate[] = [];
    for (const record of this.sealedRows.values()) {
      const meta = record.metadata;
      if (targetUrl && targetUrl.trim().length > 0) {
        const uris = meta.uris ?? [];
        const matched = uris.some((u) => {
          try {
            return (
              this.wasm.matchUri(u.uri, targetUrl, "exact") ||
              this.wasm.matchUri(u.uri, targetUrl, "host") ||
              this.wasm.matchUri(u.uri, targetUrl, "domain")
            );
          } catch {
            return false;
          }
        });
        if (!matched) {
          continue;
        }
      }
      if (q.length > 0) {
        const hay = `${meta.title} ${meta.subtitle ?? ""} ${meta.primary_domain ?? ""}`.toLowerCase();
        if (!hay.includes(q)) {
          continue;
        }
      }
      out.push({
        vaultId: meta.vault_id,
        itemId: meta.id,
        itemType: meta.item_type,
        title: meta.title,
        subtitle: meta.subtitle ?? null,
        hasTotp: record.hasTotp,
        hasPasskey: record.hasPasskey,
      });
    }
    out.sort((a, b) => a.title.localeCompare(b.title));
    return out;
  }

  /** Seal and persist (create or update) a Login item inside Standalone Mode. */
  async saveLogin(draft: PopupLoginDraft): Promise<MatchCandidate> {
    const exports = this.requireUnlockedExports();
    const nowMs = Date.now();
    const itemId = draft.itemId && draft.itemId.trim().length > 0 ? draft.itemId.trim() : randomUuidV4();
    const existing = this.sealedRows.get(itemId);
    const nextRev = (existing?.metadata.rev ?? 0) + 1;
    const cleanTitle = draft.title.trim() || "Untitled Login";
    const cleanUri = draft.uri.trim();

    const itemPayloadInput = {
      metadata: {
        id: itemId,
        vault_id: this.vaultId,
        item_type: "login",
        title: cleanTitle,
        subtitle: draft.username.trim() || null,
        favorite: existing?.metadata.favorite ?? false,
        reprompt: false,
        tags: existing?.metadata.tags ?? [],
        uris: cleanUri.length > 0 ? [{ uri: cleanUri }] : [],
        attachments: [],
        created_at_ms: existing?.metadata.created_at_ms ?? nowMs,
        updated_at_ms: nowMs,
        rev: nextRev,
        key_version: 1,
      },
      payload: {
        schema_version: 1,
        content: {
          type: "login",
          data: {
            username: draft.username.trim() || null,
            password: draft.password.length > 0 ? draft.password : null,
            uris: cleanUri.length > 0 ? [{ uri: cleanUri }] : [],
            totp: null,
            passkeys: [],
            password_history: [],
          },
        },
        notes: draft.notes && draft.notes.trim().length > 0 ? draft.notes : null,
        custom_fields: [],
      },
    };

    const sealedJson = exports.standalone_seal_item_json(
      this.vaultItemKeyHex as string,
      JSON.stringify(itemPayloadInput),
    );
    const sealed = JSON.parse(sealedJson) as StandaloneSealedRow;

    // Persist sealed ciphertext row to OPFS `Database` using `BrowserSqlValue[]` params (`BL-30`).
    const db = this.browserDb;
    if (db !== null && typeof db.execute === "function") {
      await db.execute(
        `INSERT OR REPLACE INTO vault_items
          (id, item_type, title, subtitle, has_totp, wrapped_item_key, key_version, rev, payload_secret, created_at_ms, updated_at_ms)
         VALUES (?1, 1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)`,
        [
          sqlText(sealed.metadata.id),
          sqlText(sealed.metadata.title),
          sqlNullableText(sealed.metadata.subtitle),
          sqlInt(sealed.has_totp ? 1 : 0),
          sqlText(sealed.wrapped_item_key_b64),
          sqlInt(sealed.key_version),
          sqlInt(sealed.rev),
          sqlText(sealed.sealed_payload_b64),
          sqlInt(sealed.metadata.created_at_ms),
          sqlInt(sealed.metadata.updated_at_ms),
        ],
      );
    }

    const wrappedRowJson = JSON.stringify({
      metadata: sealed.metadata,
      wrapped_item_key: sealed.wrapped_item_key,
      sealed_payload: sealed.sealed_payload,
    });
    this.sealedRows.set(sealed.metadata.id, {
      metadata: sealed.metadata,
      hasTotp: sealed.has_totp,
      hasPasskey: sealed.has_passkey,
      wrappedRowJson,
    });

    return {
      vaultId: sealed.metadata.vault_id,
      itemId: sealed.metadata.id,
      itemType: sealed.metadata.item_type,
      title: sealed.metadata.title,
      subtitle: sealed.metadata.subtitle ?? null,
      hasTotp: sealed.has_totp,
      hasPasskey: sealed.has_passkey,
    };
  }

  /** Transiently decrypt one Standalone Mode login item for single-use autofill or popup editing. */
  openLoginDraft(itemId: string): PopupLoginDraft {
    const exports = this.requireUnlockedExports();
    const record = this.sealedRows.get(itemId);
    if (record === undefined) {
      throw new Error("Item not found in Standalone Mode vault.");
    }

    const openedJson = exports.standalone_open_item_json(
      this.vaultItemKeyHex as string,
      record.wrappedRowJson,
    );
    const opened = JSON.parse(openedJson) as StandaloneOpenedItem;
    const content = opened.payload.content;
    const login = content.data ?? content.login ?? content;
    const uri = login.uris?.[0]?.uri ?? opened.metadata.uris?.[0]?.uri ?? "";

    const draft: {
      vaultId: string;
      itemId: string;
      title: string;
      username: string;
      password: string;
      uri: string;
      notes?: string;
    } = {
      vaultId: opened.metadata.vault_id,
      itemId: opened.metadata.id,
      title: opened.metadata.title,
      username: login.username ?? "",
      password: login.password ?? "",
      uri,
    };
    if (opened.payload.notes) {
      draft.notes = opened.payload.notes;
    }
    return draft;
  }

  /**
   * Trigger a one-shot WebSocket relay sync cycle using Private Base's
   * `sync_browser_with_relay_peer` (never calling `connect_virtual_device`, which returns E1008
   * on `wasm32`).
   */
  async syncWithRelay(relayUrl?: string, peerAccountId?: string): Promise<string> {
    const exports = this.requireUnlockedExports();
    const effectiveRelay = relayUrl?.trim() || this.relayUrl;
    if (!effectiveRelay) {
      throw new Error("Configure a Private Base relay WebSocket URL before syncing Standalone Mode.");
    }
    this.relayUrl = effectiveRelay;

    if (typeof exports.syncBrowserWithRelayPeer !== "function" || this.browserDb === null) {
      this.syncStatus = "Relay configured (awaiting OPFS database)";
      return this.syncStatus;
    }

    await exports.syncBrowserWithRelayPeer(
      this.browserDb,
      effectiveRelay,
      peerAccountId ?? "",
    );
    this.syncStatus = `Synced via relay at ${new Date().toISOString()}`;
    return this.syncStatus;
  }

  private requireExports(): StandaloneWasmExports {
    const exports = this.wasm.standaloneExports();
    if (exports === null) {
      throw new Error(
        "Standalone Mode requires cipharx-wasm built with `--features standalone-sync` (`npm run build:wasm:standalone`).",
      );
    }
    return exports;
  }

  private requireUnlockedExports(): StandaloneWasmExports {
    const exports = this.requireExports();
    if (!this.enabled || this.locked || this.vaultItemKeyHex === null) {
      throw new Error("Standalone Mode vault is locked.");
    }
    return exports;
  }
}
