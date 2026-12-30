<!--
SPDX-FileCopyrightText: 2026 BaseDatum
SPDX-License-Identifier: Apache-2.0 OR MIT
-->

# BasePass Local IPC Protocol (`v1`)

This document specifies the authenticated local IPC protocol between the BasePass desktop
application (server) and local clients (`bp` CLI, `basepass-native-host` WebExtension
bridge, OpenSSH agent bridge, and OS passkey plugins such as `basepass-win-plugin`).

The wire protocol is implemented sans-I/O in `crates/basepass-ipc` (`#![forbid(unsafe_code)]`,
`wasm32`-clean). OS transport, socket/pipe permissions, and peer credential verification are
implemented in `crates/basepass-platform::ipc`.

---

## 1. Security Model & Layers of Defense

Every vault RPC is protected by three independent security layers:

1. **OS Endpoint Access Control** (`basepass-platform::ipc`):
   - **Linux:** Unix domain socket at `$XDG_RUNTIME_DIR/basepass/ipc.sock` (fallback
     `$XDG_STATE_HOME/basepass/ipc.sock` or `$HOME/.local/state/basepass/ipc.sock`), parent
     directory owned by the current UID with mode `0700`, socket file created with mode
     `0600` (`fchmod` prior to `bind` via `interprocess::os::unix::local_socket::ListenerOptionsExt::mode`,
     plus post-bind `0600`).
   - **macOS:** Unix domain socket inside the App Group container
     `~/Library/Group Containers/group.io.basepass.vault/ipc.sock` when present (or
     `~/Library/Application Support/BasePass/ipc.sock` for unsigned dev builds, with a
     length guard for macOS's 104-byte `sun_path` limit), parent directory mode `0700`,
     socket mode `0600`.
   - **Windows:** Named pipe `\\.\pipe\basepass-ipc-<CURRENT_USER_SID>` created with a
     protected DACL `D:P(A;;GA;;;<CURRENT_USER_SID>)` granting Generic All exclusively to
     the current user SID.

2. **OS Peer Credential Verification** (`basepass-platform::ipc::peer`):
   - Verified on **both** accept (server) and connect (client) before any wire byte is read
     or written:
     - **Linux:** `SO_PEERCRED` (`euid`, `egid`, `pid`) — must match `geteuid()`.
     - **macOS:** `LOCAL_PEERCRED` (`xucred`: `euid`, `egid`) + `LOCAL_PEERPID` (`pid`) —
       must match `geteuid()`.
     - **Windows:** `GetNamedPipeClientProcessId` -> `OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION)`
       -> `OpenProcessToken(TOKEN_QUERY)` -> `GetTokenInformation(TokenUser)` -> `EqualSid`
       against the current process's `TokenUser` SID.
   - Any mismatch closes the socket immediately with `PeerCredentialMismatch`.

3. **Post-Quantum Mutual Authentication & Session Encryption** (`basepass-ipc`):
   - **Key Agreement:** Hybrid post-quantum **X-Wing** (`X25519 + ML-KEM-768`,
     `draft-connolly-cfrg-xwing-kem-09`, rejecting non-contributory X25519 points via
     `x_wing::DecapsulationKeyRejectNonContrib`). Never bare X25519.
   - **Symmetric Encryption:** **XChaCha20-Poly1305** (256-bit directional keys, 192-bit
     counter+salt nonces, strict monotonic sequence numbers).
   - **KDF / MAC / Transcripts:** **BLAKE3** (`derive_key` and `keyed_hash`, 256-bit).
   - **Algorithm Agility:** Every KEM message carries `alg_id: u8` (`0x01` = X-Wing v1) and
     every encrypted frame carries `aead_id: u8` (`0x01` = XChaCha20-Poly1305 v1).
   - **Zeroization:** All ephemeral X-Wing decapsulation keys, KEM shared secrets, derived
     session keys, nonce salts, and temporary plaintext JSON buffers zeroize on drop (and on
     explicit `Session::close()`).

---

## 2. Wire Framing

Every frame on the stream consists of:

```text
+---------------------------+----------------------------------------+
| length: u32 (big-endian)  | UTF-8 JSON object (length bytes)       |
+---------------------------+----------------------------------------+
```

- `length` MUST be in `1..=1_048_576` (`MAX_FRAME_BYTES = 1 MiB`).
- Zero-length or oversized length prefixes MUST be rejected before allocating the body.
- Every outer JSON object MUST contain `"v": 1` (`PROTOCOL_VERSION`) and `"op": "<snake_case>"`.
- Binary fields in JSON are encoded as **unpadded standard Base64** (RFC 4648 `STANDARD_NO_PAD`).
- All vault, item, folder, and client IDs travel as hyphenated RFC 9562 UUID strings.

---

## 3. Pairing Ceremony (One-Time Code Confirmed in Desktop App)

Before a client can invoke any vault RPC, it must be paired once with the BasePass desktop
app. Pairing establishes a long-term 256-bit per-client `pairing_key` pinned in the vault
under `client_id` and pins the server's X-Wing public key fingerprint on the client.

### 3.1 Message Sequence

```text
Client                                                    Desktop App (Server)
  |                                                                |
  | (c_pair_dk, c_pair_ek) <- XWing.KeyGen()                       |
  | client_nonce <- RNG(32)                                        |
  | ---- PairStart { alg_id=1, client_id, client_label,            |
  |                  client_ek, client_nonce } ------------------> |
  |                                                                | (kem_ct, ss) <- XWing.Encap(client_ek)
  |                                                                | server_nonce <- RNG(32)
  |                                                                | transcript   <- H_pair(...)
  |                                                                | (pairing_key, sas_code) <- KDF(ss, transcript)
  |                                                                | server_mac   <- MAC(pairing_key, "server", transcript)
  |                                                                | Display modal: "Pair <label>? Code: NNN-NNN" (TTL 120s)
  | <--- PairChallenge { alg_id=1, server_ek, server_nonce,        |
  |                      kem_ct, server_mac } -------------------- |
  |                                                                |
  | ss <- XWing.DecapRejectNonContrib(c_pair_dk, kem_ct)           |
  | drop & zeroize c_pair_dk                                       |
  | transcript <- H_pair(...)                                      |
  | (pairing_key, sas_code) <- KDF(ss, transcript)                 |
  | verify ct_eq(server_mac, MAC(pairing_key, "server", ...))      |
  | display sas_code (NNN-NNN) to user                             |
  | client_mac <- MAC(pairing_key, "client", transcript)           |
  | ---- PairConfirm { client_id, client_mac } ------------------> |
  |                                                                | Wait for user click "Confirm" within TTL (120s)
  |                                                                | verify approved == true && now <= expires_at
  |                                                                | verify ct_eq(client_mac, expected_client_mac)
  |                                                                | Pin PairedClientRecord in vault
  | <--- PairComplete { client_id, server_ek_fingerprint } ------- |
  |                                                                |
  | verify client_id && ct_eq(server_ek_fingerprint, expected)     |
  | Persist ClientCredentials locally                              |
```

### 3.2 Pairing Transcript & Key Derivation

All variable-length inputs are length-prefixed with a 4-byte big-endian `u32` (`len_be || bytes`):

- `transcript = BLAKE3_derive_key("BasePass 2026 IPC pair transcript v1", v_be(2) || alg_id(1) || client_id(16) || lp(client_label) || lp(client_ek) || client_nonce(32) || lp(server_ek) || server_nonce(32) || lp(kem_ct))`
- `ikm = ss(32) || transcript(32)` (zeroized immediately after derivation)
- `pairing_key = BLAKE3_derive_key("BasePass 2026 IPC pairing key v1", ikm)` (32 bytes)
- `sas_bytes   = BLAKE3_derive_key("BasePass 2026 IPC pairing sas v1", ikm)` (32 bytes)
- `sas_code    = u32::from_be_bytes(sas_bytes[0..4]) % 1_000_000` (displayed as `NNN-NNN`)
- `server_mac  = BLAKE3_keyed_hash(pairing_key, "BasePass 2026 IPC pair server_mac v1" || transcript)`
- `client_mac  = BLAKE3_keyed_hash(pairing_key, "BasePass 2026 IPC pair client_mac v1" || transcript)`
- `server_ek_fingerprint = BLAKE3_derive_key("BasePass 2026 IPC server ek fingerprint v1", alg_id(1) || server_ek)`

### 3.3 Approval Gate & Revocation

- A `ServerPairing` instance **never** releases `PairedClientRecord` unless `approve(now_unix_secs)`
  has been explicitly called by the desktop app UI before `expires_at_unix_secs`.
- Revoking a client deletes its `PairedClientRecord` from the vault; any future `ClientHello`
  for that `client_id` immediately fails with `IpcErrorCode::NotPaired`.

---

## 4. Authenticated Session Handshake (Per Connection)

Every connection establishes fresh forward-secret post-quantum session keys bound to the
pinned `pairing_key`. Unpaired clients are rejected at message 1 before any vault command
can execute.

### 4.1 Message Sequence

```text
Client                                                    Desktop App (Server)
  |                                                                |
  | (c_eph_dk, c_eph_ek) <- XWing.KeyGen()                         |
  | client_nonce <- RNG(32)                                        |
  | hello_mac <- MAC(pairing_key, "client_hello" || v || alg_id    |
  |                  || client_id || client_nonce || c_eph_ek)     |
  | ---- ClientHello { alg_id=1, client_id, client_nonce,          |
  |                    client_eph_ek, hello_mac } ---------------> |
  |                                                                | Lookup client_id in PairedClientStore
  |                                                                | If missing -> send Error(not_paired) & close!
  |                                                                | Verify ct_eq(hello_mac, expected) -> else close!
  |                                                                | (kem_ct, ss_eph) <- XWing.Encap(client_eph_ek)
  |                                                                | server_nonce <- RNG(32)
  |                                                                | transcript <- H_sess(...)
  |                                                                | Derive (c2s_key, s2c_key, c2s_salt, s2c_salt,
  |                                                                |         server_finish_mac, client_finish_mac)
  |                                                                | Zeroize ss_eph & ikm
  | <--- ServerHello { alg_id=1, server_nonce, kem_ct,             |
  |                    server_finish_mac } ----------------------- |
  |                                                                |
  | ss_eph <- XWing.DecapRejectNonContrib(c_eph_dk, kem_ct)        |
  | Drop & zeroize c_eph_dk                                        |
  | Derive identical session keys & finish MACs; zeroize ss_eph    |
  | Verify ct_eq(server_finish_mac, expected)                      |
  | ---- ClientFinish { client_finish_mac } ---------------------> |
  |                                                                | Verify ct_eq(client_finish_mac, expected)
  | ==================== Encrypted Session ======================= |
```

### 4.2 Session Key Schedule

- `transcript = BLAKE3_derive_key("BasePass 2026 IPC session transcript v1", v_be(2) || alg_id(1) || client_id(16) || client_nonce(32) || lp(client_eph_ek) || server_nonce(32) || lp(kem_ct))`
- `ikm = pairing_key(32) || ss_eph(32) || transcript(32)` (96 bytes, zeroized immediately)
- `c2s_key        = BLAKE3_derive_key("BasePass 2026 IPC c2s key v1", ikm)` (32 bytes)
- `s2c_key        = BLAKE3_derive_key("BasePass 2026 IPC s2c key v1", ikm)` (32 bytes)
- `c2s_nonce_salt = BLAKE3_derive_key("BasePass 2026 IPC c2s nonce v1", ikm)[0..16]` (16 bytes)
- `s2c_nonce_salt = BLAKE3_derive_key("BasePass 2026 IPC s2c nonce v1", ikm)[0..16]` (16 bytes)
- `server_finish_mac = BLAKE3_keyed_hash(s2c_key, "BasePass 2026 IPC server_finish v1" || transcript)`
- `client_finish_mac = BLAKE3_keyed_hash(c2s_key, "BasePass 2026 IPC client_finish v1" || transcript)`

---

## 5. Encrypted Frame Format & Nonce Construction

Once the handshake finishes, all RPC requests and responses travel inside:

```json
{"v":1,"op":"encrypted","aead_id":1,"seq":0,"ct":"<base64>"}
```

- **Cipher:** `XChaCha20-Poly1305` (256-bit key, 192-bit nonce, 128-bit Poly1305 tag).
- **Nonce (24 bytes):** `nonce_salt[0..16] || seq.to_be_bytes()[0..8]`.
- **Sequence Counter:** Starts at `0` independently per direction (`c2s` and `s2c`), increments
  by exactly `1` per frame. Receivers reject any frame where `seq != expected_recv_seq`
  (`ReplayOrOutOfOrder`), preventing replay and reordering. Reaching `u64::MAX` returns
  `CounterExhausted` and requires a new handshake.
- **AAD (36 bytes):**
  ```text
  b"BP-IPC-V1" (9) || v.to_be_bytes() (2) || dir_byte (1) || seq.to_be_bytes() (8) || client_id (16)
  ```
  where `dir_byte = 0x01` for client-to-server and `0x02` for server-to-client.
- **Plaintext inside `ct`:** UTF-8 JSON of `RpcRequestEnvelope` / `RpcResponseEnvelope`:
  ```json
  {"v":1,"id":42,"payload":{"op":"ping"}}
  ```
  Serialized into a `Zeroizing<Vec<u8>>` before encryption and decrypted into a
  `Zeroizing<Vec<u8>>` before deserialization.

---

## 6. RPC Operations (`IpcRequest` / `IpcResponse`)

Both `IpcRequest` and `IpcResponse` are internally tagged with `#[serde(tag = "op", rename_all = "snake_case")]`:

| Request `op` | Response `op` | Notes |
|---|---|---|
| `ping` | `pong` | Liveness + `protocol_version` |
| `status` | `status` | Lock state, unlocked vault UUIDs, app version |
| `unlock` | `unlocked` | Biometric, passphrase (`SecretString`), or interactive |
| `lock` | `locked` | Lock one vault or all vaults |
| `item_query` | `item_query_result` | Non-secret `ItemSummary` search (URI/text/type/folder) |
| `item_get` | `item_detail` | Metadata + optional decrypted secrets (`SecretString`) |
| `totp_code` | `totp_code` | Current TOTP code (`SecretString`), remaining/period secs |
| `passkey_create` | `passkey_created` | WebAuthn `MakeCredential` (+ optional PRF output) |
| `passkey_get` | `passkey_assertion` | WebAuthn `GetAssertion` (+ optional PRF outputs) |
| `clipboard_copy` | `clipboard_copied` | Concealed copy (`SecretString`) + auto-clear timer |
| `ssh_sign` | `ssh_signed` | SSH auth / Git commit signing after desktop approval |
| *(any)* | `error` | `{ "op": "error", "code": "<IpcErrorCode>", "message": "..." }` |

---

## 7. Algorithm Registry

| Field | ID | Algorithm | Status |
|---|---|---|---|
| `alg_id` (KEM) | `0x01` | X-Wing (`X25519 + ML-KEM-768`, `draft-connolly-cfrg-xwing-kem-09`, non-contributory X25519 rejected) | Current |
| `aead_id` (AEAD) | `0x01` | XChaCha20-Poly1305 (256-bit key, 192-bit salt+counter nonce) | Current |
| KDF / MAC | `0x01` | BLAKE3 `derive_key` / `keyed_hash` (256-bit) | Current |

Unknown `v`, `alg_id`, or `aead_id` values MUST be rejected immediately with
`UnsupportedVersion` / `UnsupportedAlgorithm`.
