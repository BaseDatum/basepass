// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

import ArxiphFFI
import Foundation

/// Live `ArxiphVaultClient` backed directly by UniFFI `ArxiphFFI.FfiVaultHandle`.
///
/// Blocking synchronous FFI calls (19 MiB Argon2id KDF, Keychain biometric unseal, Passkey PRF
/// ceremonies) are dispatched on detached utility/userInitiated tasks so they never block the
/// cooperative main actor.
public final class LiveFfiVaultClient: ArxiphVaultClient, @unchecked Sendable {
    private let handle: FfiVaultHandle

    public init(handle: FfiVaultHandle) {
        self.handle = handle
    }

    public static func openMobile(
        dbPath: String,
        vaultName: String = ArxiphAppGroupConfig.defaultVaultName
    ) async throws -> LiveFfiVaultClient {
        do {
            let handle = try await FfiVaultHandle.openMobile(dbPath: dbPath, vaultName: vaultName)
            ArxiphAppGroupConfig.excludeSensitiveSidecarsFromBackup(
                vaultURL: URL(fileURLWithPath: dbPath)
            )
            return LiveFfiVaultClient(handle: handle)
        } catch {
            throw ArxiphError.map(error)
        }
    }

    public static func openMobileSynced(
        dbPath: String,
        vaultName: String = ArxiphAppGroupConfig.defaultVaultName,
        config: FfiClientConfig = ArxiphBootstrap.clientConfig()
    ) async throws -> LiveFfiVaultClient {
        do {
            let handle = try await FfiVaultHandle.openMobileSynced(
                dbPath: dbPath,
                vaultName: vaultName,
                config: config
            )
            ArxiphAppGroupConfig.excludeSensitiveSidecarsFromBackup(
                vaultURL: URL(fileURLWithPath: dbPath)
            )
            return LiveFfiVaultClient(handle: handle)
        } catch {
            throw ArxiphError.map(error)
        }
    }

    public static func joinMobile(
        dbPath: String,
        vaultName: String = ArxiphAppGroupConfig.defaultVaultName,
        invite: String,
        config: FfiClientConfig = ArxiphBootstrap.clientConfig()
    ) async throws -> LiveFfiVaultClient {
        do {
            let handle = try await FfiVaultHandle.joinMobile(
                dbPath: dbPath,
                vaultName: vaultName,
                invite: invite,
                config: config
            )
            ArxiphAppGroupConfig.excludeSensitiveSidecarsFromBackup(
                vaultURL: URL(fileURLWithPath: dbPath)
            )
            return LiveFfiVaultClient(handle: handle)
        } catch {
            throw ArxiphError.map(error)
        }
    }

    public func isLocked() async -> Bool {
        handle.isLocked()
    }

    public func lock() async throws {
        do {
            try handle.lock()
        } catch {
            throw ArxiphError.map(error)
        }
    }

    public func configureMasterPasswordMobile(_ password: String) async throws {
        let vault = handle
        try await Task.detached(priority: .userInitiated) {
            do {
                try vault.configureMasterPasswordMobile(password: password)
            } catch {
                throw ArxiphError.map(error)
            }
        }.value
    }

    public func unlockWithPassword(_ password: String) async throws {
        let vault = handle
        try await Task.detached(priority: .userInitiated) {
            do {
                try vault.unlockWithPassword(password: password)
            } catch {
                throw ArxiphError.map(error)
            }
        }.value
    }

    public func configureBiometricMobile(
        currentPassword: String,
        prompt: String,
        provider: any FfiBiometricProvider
    ) async throws {
        let vault = handle
        try await Task.detached(priority: .userInitiated) {
            do {
                try vault.configureBiometricMobile(
                    currentPassword: currentPassword,
                    prompt: prompt,
                    provider: provider
                )
            } catch {
                throw ArxiphError.map(error)
            }
        }.value
    }

    public func unlockWithBiometric(
        prompt: String,
        provider: any FfiBiometricProvider
    ) async throws {
        let vault = handle
        try await Task.detached(priority: .userInitiated) {
            do {
                try vault.unlockWithBiometric(prompt: prompt, provider: provider)
            } catch {
                throw ArxiphError.map(error)
            }
        }.value
    }

    public func enrollPasskeyPrf(
        gateId: String,
        displayName: String,
        rpId: String,
        authenticator: any FfiPasskeyAuthenticator,
        currentPassword: String?
    ) async throws {
        let vault = handle
        try await Task.detached(priority: .userInitiated) {
            do {
                try vault.enrollPasskeyPrf(
                    gateId: gateId,
                    displayName: displayName,
                    rpId: rpId,
                    authenticator: authenticator,
                    currentPassword: currentPassword
                )
            } catch {
                throw ArxiphError.map(error)
            }
        }.value
    }

    public func unlockWithPasskeyPrf(
        gateId: String,
        displayName: String,
        rpId: String,
        authenticator: any FfiPasskeyAuthenticator
    ) async throws {
        let vault = handle
        try await Task.detached(priority: .userInitiated) {
            do {
                try vault.unlockWithPasskeyPrf(
                    gateId: gateId,
                    displayName: displayName,
                    rpId: rpId,
                    authenticator: authenticator
                )
            } catch {
                throw ArxiphError.map(error)
            }
        }.value
    }

    public func lookupForUri(_ uri: String) async throws -> [CredentialCandidate] {
        do {
            let matches = try await handle.lookupForUri(uri: uri)
            return matches.map(CredentialCandidate.init(ffi:))
        } catch {
            throw ArxiphError.map(error)
        }
    }

    public func revealCredential(
        itemId: String,
        nowUnixSecs: UInt64
    ) async throws -> RevealedCredential {
        do {
            let secret = try await handle.revealCredential(
                itemId: itemId,
                nowUnixSecs: nowUnixSecs
            )
            return RevealedCredential(ffi: secret)
        } catch {
            throw ArxiphError.map(error)
        }
    }

    public func generateTotp(itemId: String, nowUnixSecs: UInt64) async throws -> GeneratedTotp {
        do {
            let totp = try await handle.generateTotp(itemId: itemId, nowUnixSecs: nowUnixSecs)
            return GeneratedTotp(ffi: totp)
        } catch {
            throw ArxiphError.map(error)
        }
    }

    public func passkeyMakeCredential(
        _ request: PasskeyCreateInput,
        nowMs: Int64
    ) async throws -> PasskeyCreateOutput {
        do {
            let response = try await handle.passkeyMakeCredential(
                req: request.toFfi(),
                nowMs: nowMs
            )
            return PasskeyCreateOutput(ffi: response)
        } catch {
            throw ArxiphError.map(error)
        }
    }

    public func passkeyGetAssertion(
        _ request: PasskeyAssertionInput
    ) async throws -> PasskeyAssertionOutput {
        do {
            let response = try await handle.passkeyGetAssertion(req: request.toFfi())
            return PasskeyAssertionOutput(ffi: response)
        } catch {
            throw ArxiphError.map(error)
        }
    }

    public func passkeyMakeCredentialWithClientDataHash(
        _ request: PasskeyCreateWithHashInput,
        nowMs: Int64
    ) async throws -> PasskeyCreateOutput {
        do {
            let response = try await handle.passkeyMakeCredentialWithClientDataHash(
                req: request.toFfi(),
                nowMs: nowMs
            )
            return PasskeyCreateOutput(ffi: response)
        } catch {
            throw ArxiphError.map(error)
        }
    }

    public func passkeyGetAssertionWithClientDataHash(
        _ request: PasskeyAssertionWithHashInput
    ) async throws -> PasskeyAssertionOutput {
        do {
            let response = try await handle.passkeyGetAssertionWithClientDataHash(
                req: request.toFfi()
            )
            return PasskeyAssertionOutput(ffi: response)
        } catch {
            throw ArxiphError.map(error)
        }
    }

    public func changeMasterPasswordMobile(
        currentPassword: String,
        newPassword: String
    ) async throws {
        let vault = handle
        try await Task.detached(priority: .userInitiated) {
            do {
                try vault.changeMasterPasswordMobile(
                    currentPassword: currentPassword,
                    newPassword: newPassword
                )
            } catch {
                throw ArxiphError.map(error)
            }
        }.value
    }

    public func removeBiometricMobile(provider: any FfiBiometricProvider) async throws {
        let vault = handle
        try await Task.detached(priority: .userInitiated) {
            do {
                try vault.removeBiometricMobile(provider: provider)
            } catch {
                throw ArxiphError.map(error)
            }
        }.value
    }

    public func listItems(includeTrashed: Bool = false) async throws -> [VaultItemSummary] {
        do {
            let items = try await handle.listItems(includeTrashed: includeTrashed)
            return items.map(VaultItemSummary.init(ffi:))
        } catch {
            throw ArxiphError.map(error)
        }
    }

    public func searchItems(query: String, limit: UInt32 = 100) async throws -> [VaultItemSummary] {
        do {
            let items = try await handle.searchItems(query: query, limit: limit)
            return items.map(VaultItemSummary.init(ffi:))
        } catch {
            throw ArxiphError.map(error)
        }
    }

    public func getItemDraft(itemId: String) async throws -> VaultItemDraft {
        do {
            let draft = try await handle.getItemDraft(itemId: itemId)
            return VaultItemDraft(ffi: draft)
        } catch {
            throw ArxiphError.map(error)
        }
    }

    public func putItemDraft(_ draft: VaultItemDraft, nowMs: UInt64) async throws -> VaultItemSummary {
        do {
            let saved = try await handle.putItemDraft(draft: draft.toFfi(), nowMs: nowMs)
            return VaultItemSummary(ffi: saved)
        } catch {
            throw ArxiphError.map(error)
        }
    }

    public func saveLogin(
        uri: String,
        username: String,
        password: String,
        title: String?,
        nowMs: UInt64
    ) async throws -> SavedLogin {
        do {
            let saved = try await handle.saveLogin(
                uri: uri,
                username: username,
                password: password,
                title: title,
                nowMs: nowMs
            )
            return SavedLogin(ffi: saved)
        } catch {
            throw ArxiphError.map(error)
        }
    }

    public func saveLoginOrQueue(
        uri: String,
        username: String,
        password: String,
        title: String?,
        nowMs: UInt64
    ) async throws -> SavedLogin {
        do {
            let saved = try await handle.saveLoginOrQueue(
                uri: uri,
                username: username,
                password: password,
                title: title,
                nowMs: nowMs
            )
            return SavedLogin(ffi: saved)
        } catch {
            throw ArxiphError.map(error)
        }
    }

    public func drainPendingSaves() async throws -> UInt32 {
        do {
            return try await handle.drainPendingSaves()
        } catch {
            throw ArxiphError.map(error)
        }
    }

    public func deleteItem(itemId: String, permanent: Bool, nowMs: UInt64) async throws {
        do {
            try await handle.deleteItem(itemId: itemId, permanent: permanent, nowMs: nowMs)
        } catch {
            throw ArxiphError.map(error)
        }
    }

    public func generatePasswordMobile(length: UInt32 = 24, symbols: Bool = true) throws -> String {
        do {
            return try handle.generatePasswordMobile(length: length, symbols: symbols)
        } catch {
            throw ArxiphError.map(error)
        }
    }

    public func createDeviceInvite() throws -> String {
        do {
            return try handle.createDeviceInvite()
        } catch {
            throw ArxiphError.map(error)
        }
    }

    public func syncStatus() throws -> VaultSyncStatus {
        do {
            return VaultSyncStatus(ffi: try handle.syncStatus())
        } catch {
            throw ArxiphError.map(error)
        }
    }

    public func startSync() async throws {
        do {
            try await handle.startSync()
        } catch {
            throw ArxiphError.map(error)
        }
    }

    public func stopSync() async throws {
        do {
            try await handle.stopSync()
        } catch {
            throw ArxiphError.map(error)
        }
    }

    public func syncForAtMostMs(_ maxMs: UInt64) async throws -> VaultSyncWindowReport {
        do {
            return VaultSyncWindowReport(ffi: try await handle.syncForAtMostMs(maxMs: maxMs))
        } catch {
            throw ArxiphError.map(error)
        }
    }

    public func configurePushWake(_ config: VaultWakeConfig) throws {
        do {
            try handle.configurePushWake(cfg: config.toFfi())
        } catch {
            throw ArxiphError.map(error)
        }
    }

    public func handlePushWakeJson(_ payloadJson: String) async throws -> Bool {
        do {
            return try await handle.handlePushWakeJson(payloadJson: payloadJson)
        } catch {
            throw ArxiphError.map(error)
        }
    }

    public func parkStatusCount() throws -> UInt64 {
        do {
            return try handle.parkStatusCount()
        } catch {
            throw ArxiphError.map(error)
        }
    }

    public func close() async {
        await handle.close()
    }
}

/// Actor coordinating safe concurrent access to an open mobile vault (`FfiVaultHandle` or mock
/// `ArxiphVaultClient` in unit tests).
public actor VaultCoordinator: ArxiphVaultClient {
    private var client: (any ArxiphVaultClient)?
    private var liveClient: LiveFfiVaultClient?

    public init(client: any ArxiphVaultClient) {
        self.client = client
        self.liveClient = client as? LiveFfiVaultClient
    }

    public init(handle: FfiVaultHandle) {
        let live = LiveFfiVaultClient(handle: handle)
        self.client = live
        self.liveClient = live
    }

    /// Open a mobile-profile vault at an explicit SQLite path.
    public static func openMobile(
        dbPath: String,
        vaultName: String = ArxiphAppGroupConfig.defaultVaultName
    ) async throws -> VaultCoordinator {
        let live = try await LiveFfiVaultClient.openMobile(dbPath: dbPath, vaultName: vaultName)
        return VaultCoordinator(client: live)
    }

    /// Open the shared App Group vault (with graceful Application Support fallback when unsigned).
    public static func openSharedVault(
        vaultName: String = ArxiphAppGroupConfig.defaultVaultName,
        fileManager: FileManager = .default
    ) async throws -> VaultCoordinator {
        let dbURL = try ArxiphAppGroupConfig.ensureVaultDatabaseURL(
            vaultName: vaultName,
            fileManager: fileManager
        )
        return try await openMobile(dbPath: dbURL.path, vaultName: vaultName)
    }

    /// Open the shared App Group vault with background Private Base sync enabled (main app).
    public static func openSharedSyncedVault(
        vaultName: String = ArxiphAppGroupConfig.defaultVaultName,
        config: FfiClientConfig = ArxiphBootstrap.clientConfig(),
        fileManager: FileManager = .default
    ) async throws -> VaultCoordinator {
        let dbURL = try ArxiphAppGroupConfig.ensureVaultDatabaseURL(
            vaultName: vaultName,
            fileManager: fileManager
        )
        let live = try await LiveFfiVaultClient.openMobileSynced(
            dbPath: dbURL.path,
            vaultName: vaultName,
            config: config
        )
        return VaultCoordinator(client: live)
    }

    /// Join an existing Private Base account with a single-use device invite into the shared vault.
    public static func joinSharedVault(
        invite: String,
        vaultName: String = ArxiphAppGroupConfig.defaultVaultName,
        config: FfiClientConfig = ArxiphBootstrap.clientConfig(),
        fileManager: FileManager = .default
    ) async throws -> VaultCoordinator {
        let dbURL = try ArxiphAppGroupConfig.ensureVaultDatabaseURL(
            vaultName: vaultName,
            fileManager: fileManager
        )
        let live = try await LiveFfiVaultClient.joinMobile(
            dbPath: dbURL.path,
            vaultName: vaultName,
            invite: invite,
            config: config
        )
        return VaultCoordinator(client: live)
    }

    public func isLocked() async -> Bool {
        guard let client else { return true }
        return await client.isLocked()
    }

    public func lock() async throws {
        guard let client else { throw ArxiphError.vaultNotOpen }
        try await client.lock()
    }

    public func configureMasterPasswordMobile(_ password: String) async throws {
        guard let liveClient else {
            throw ArxiphError.platform("configureMasterPasswordMobile requires a live FfiVaultHandle")
        }
        try await liveClient.configureMasterPasswordMobile(password)
    }

    public func unlockWithPassword(_ password: String) async throws {
        guard let client else { throw ArxiphError.vaultNotOpen }
        try await client.unlockWithPassword(password)
    }

    public func configureBiometricMobile(
        currentPassword: String,
        prompt: String,
        provider: any FfiBiometricProvider
    ) async throws {
        guard let liveClient else {
            throw ArxiphError.platform("configureBiometricMobile requires a live FfiVaultHandle")
        }
        try await liveClient.configureBiometricMobile(
            currentPassword: currentPassword,
            prompt: prompt,
            provider: provider
        )
    }

    public func unlockWithBiometric(
        prompt: String,
        provider: any FfiBiometricProvider
    ) async throws {
        guard let liveClient else {
            throw ArxiphError.platform("unlockWithBiometric requires a live FfiVaultHandle")
        }
        try await liveClient.unlockWithBiometric(prompt: prompt, provider: provider)
    }

    public func enrollPasskeyPrf(
        gateId: String,
        displayName: String,
        rpId: String,
        authenticator: any FfiPasskeyAuthenticator,
        currentPassword: String?
    ) async throws {
        guard let liveClient else {
            throw ArxiphError.platform("enrollPasskeyPrf requires a live FfiVaultHandle")
        }
        try await liveClient.enrollPasskeyPrf(
            gateId: gateId,
            displayName: displayName,
            rpId: rpId,
            authenticator: authenticator,
            currentPassword: currentPassword
        )
    }

    public func unlockWithPasskeyPrf(
        gateId: String,
        displayName: String,
        rpId: String,
        authenticator: any FfiPasskeyAuthenticator
    ) async throws {
        guard let liveClient else {
            throw ArxiphError.platform("unlockWithPasskeyPrf requires a live FfiVaultHandle")
        }
        try await liveClient.unlockWithPasskeyPrf(
            gateId: gateId,
            displayName: displayName,
            rpId: rpId,
            authenticator: authenticator
        )
    }

    public func lookupForUri(_ uri: String) async throws -> [CredentialCandidate] {
        guard let client else { throw ArxiphError.vaultNotOpen }
        return try await client.lookupForUri(uri)
    }

    public func revealCredential(
        itemId: String,
        nowUnixSecs: UInt64 = UInt64(max(0, Int64(Date().timeIntervalSince1970)))
    ) async throws -> RevealedCredential {
        guard let client else { throw ArxiphError.vaultNotOpen }
        return try await client.revealCredential(itemId: itemId, nowUnixSecs: nowUnixSecs)
    }

    public func generateTotp(
        itemId: String,
        nowUnixSecs: UInt64 = UInt64(max(0, Int64(Date().timeIntervalSince1970)))
    ) async throws -> GeneratedTotp {
        guard let client else { throw ArxiphError.vaultNotOpen }
        return try await client.generateTotp(itemId: itemId, nowUnixSecs: nowUnixSecs)
    }

    public func passkeyMakeCredential(
        _ request: PasskeyCreateInput,
        nowMs: Int64 = Int64(Date().timeIntervalSince1970 * 1_000)
    ) async throws -> PasskeyCreateOutput {
        guard let client else { throw ArxiphError.vaultNotOpen }
        return try await client.passkeyMakeCredential(request, nowMs: nowMs)
    }

    public func passkeyGetAssertion(
        _ request: PasskeyAssertionInput
    ) async throws -> PasskeyAssertionOutput {
        guard let client else { throw ArxiphError.vaultNotOpen }
        return try await client.passkeyGetAssertion(request)
    }

    public func passkeyMakeCredentialWithClientDataHash(
        _ request: PasskeyCreateWithHashInput,
        nowMs: Int64 = Int64(Date().timeIntervalSince1970 * 1_000)
    ) async throws -> PasskeyCreateOutput {
        guard let client else { throw ArxiphError.vaultNotOpen }
        return try await client.passkeyMakeCredentialWithClientDataHash(request, nowMs: nowMs)
    }

    public func passkeyGetAssertionWithClientDataHash(
        _ request: PasskeyAssertionWithHashInput
    ) async throws -> PasskeyAssertionOutput {
        guard let client else { throw ArxiphError.vaultNotOpen }
        return try await client.passkeyGetAssertionWithClientDataHash(request)
    }

    public func changeMasterPasswordMobile(
        currentPassword: String,
        newPassword: String
    ) async throws {
        guard let liveClient else {
            throw ArxiphError.platform("changeMasterPasswordMobile requires a live FfiVaultHandle")
        }
        try await liveClient.changeMasterPasswordMobile(
            currentPassword: currentPassword,
            newPassword: newPassword
        )
    }

    public func removeBiometricMobile(provider: any FfiBiometricProvider) async throws {
        guard let liveClient else {
            throw ArxiphError.platform("removeBiometricMobile requires a live FfiVaultHandle")
        }
        try await liveClient.removeBiometricMobile(provider: provider)
    }

    public func listItems(includeTrashed: Bool = false) async throws -> [VaultItemSummary] {
        guard let liveClient else {
            throw ArxiphError.platform("listItems requires a live FfiVaultHandle")
        }
        return try await liveClient.listItems(includeTrashed: includeTrashed)
    }

    public func searchItems(query: String, limit: UInt32 = 100) async throws -> [VaultItemSummary] {
        guard let liveClient else {
            throw ArxiphError.platform("searchItems requires a live FfiVaultHandle")
        }
        return try await liveClient.searchItems(query: query, limit: limit)
    }

    public func getItemDraft(itemId: String) async throws -> VaultItemDraft {
        guard let liveClient else {
            throw ArxiphError.platform("getItemDraft requires a live FfiVaultHandle")
        }
        return try await liveClient.getItemDraft(itemId: itemId)
    }

    public func putItemDraft(
        _ draft: VaultItemDraft,
        nowMs: UInt64 = UInt64(max(0, Int64(Date().timeIntervalSince1970 * 1_000)))
    ) async throws -> VaultItemSummary {
        guard let liveClient else {
            throw ArxiphError.platform("putItemDraft requires a live FfiVaultHandle")
        }
        return try await liveClient.putItemDraft(draft, nowMs: nowMs)
    }

    /// Save a login from the AutoFill save-password prompt: updates the password of an existing
    /// login for the same site and username (keeping the old one in its history) or creates one.
    public func saveLogin(
        uri: String,
        username: String,
        password: String,
        title: String?,
        nowMs: UInt64 = UInt64(max(0, Int64(Date().timeIntervalSince1970 * 1_000)))
    ) async throws -> SavedLogin {
        guard let liveClient else {
            throw ArxiphError.platform("saveLogin requires a live FfiVaultHandle")
        }
        return try await liveClient.saveLogin(
            uri: uri,
            username: username,
            password: password,
            title: title,
            nowMs: nowMs
        )
    }

    /// Save a login immediately when unlocked, or seal and queue it durably when locked.
    public func saveLoginOrQueue(
        uri: String,
        username: String,
        password: String,
        title: String?,
        nowMs: UInt64 = UInt64(max(0, Int64(Date().timeIntervalSince1970 * 1_000)))
    ) async throws -> SavedLogin {
        guard let liveClient else {
            throw ArxiphError.platform("saveLoginOrQueue requires a live FfiVaultHandle")
        }
        return try await liveClient.saveLoginOrQueue(
            uri: uri,
            username: username,
            password: password,
            title: title,
            nowMs: nowMs
        )
    }

    /// Publish the vault's pending-save public key (once) and ingest any sealed logins queued while
    /// locked. Call from a background task *after* unlock returns.
    @discardableResult
    public func drainPendingSaves() async throws -> UInt32 {
        guard let liveClient else {
            throw ArxiphError.platform("drainPendingSaves requires a live FfiVaultHandle")
        }
        return try await liveClient.drainPendingSaves()
    }

    /// Fast check for whether the shared App Group vault has published its post-quantum public
    /// sealing key (`<db_path>.arxiph-save-pk`) so locked saves can be queued without unlocking.
    public static func canQueueSealedLoginSaveToSharedVault(
        vaultName: String = ArxiphAppGroupConfig.defaultVaultName,
        fileManager: FileManager = .default
    ) -> Bool {
        guard let dbPath = ArxiphAppGroupConfig.vaultDatabasePath(
            name: vaultName,
            fileManager: fileManager
        ) else {
            return false
        }
        return hasPendingSaveSealingKey(dbPath: dbPath)
    }

    /// Seal a login captured while locked and enqueue it durably in the shared App Group container
    /// without opening SQLite, touching Keychain, or running Argon2id.
    public static func queueSealedLoginSaveToSharedVault(
        uri: String,
        username: String,
        password: String,
        title: String?,
        vaultName: String = ArxiphAppGroupConfig.defaultVaultName,
        nowMs: UInt64 = UInt64(max(0, Int64(Date().timeIntervalSince1970 * 1_000))),
        fileManager: FileManager = .default
    ) async throws -> SavedLogin {
        let dbURL = try ArxiphAppGroupConfig.ensureVaultDatabaseURL(
            vaultName: vaultName,
            fileManager: fileManager
        )
        do {
            let queued = try await queueSealedLoginSave(
                dbPath: dbURL.path,
                uri: uri,
                username: username,
                password: password,
                title: title,
                nowMs: nowMs
            )
            ArxiphAppGroupConfig.excludeSensitiveSidecarsFromBackup(
                vaultURL: dbURL,
                fileManager: fileManager
            )
            return SavedLogin(ffi: queued)
        } catch {
            throw ArxiphError.map(error)
        }
    }

    public func deleteItem(
        itemId: String,
        permanent: Bool = false,
        nowMs: UInt64 = UInt64(max(0, Int64(Date().timeIntervalSince1970 * 1_000)))
    ) async throws {
        guard let liveClient else {
            throw ArxiphError.platform("deleteItem requires a live FfiVaultHandle")
        }
        try await liveClient.deleteItem(itemId: itemId, permanent: permanent, nowMs: nowMs)
    }

    public func generatePasswordMobile(length: UInt32 = 24, symbols: Bool = true) async throws -> String {
        guard let liveClient else {
            throw ArxiphError.platform("generatePasswordMobile requires a live FfiVaultHandle")
        }
        return try liveClient.generatePasswordMobile(length: length, symbols: symbols)
    }

    public func createDeviceInvite() async throws -> String {
        guard let liveClient else {
            throw ArxiphError.platform("createDeviceInvite requires a live FfiVaultHandle")
        }
        return try liveClient.createDeviceInvite()
    }

    public func syncStatus() async throws -> VaultSyncStatus {
        guard let liveClient else {
            throw ArxiphError.platform("syncStatus requires a live FfiVaultHandle")
        }
        return try liveClient.syncStatus()
    }

    public func startSync() async throws {
        guard let liveClient else {
            throw ArxiphError.platform("startSync requires a live FfiVaultHandle")
        }
        try await liveClient.startSync()
    }

    public func stopSync() async throws {
        guard let liveClient else {
            throw ArxiphError.platform("stopSync requires a live FfiVaultHandle")
        }
        try await liveClient.stopSync()
    }

    public func syncForAtMostMs(_ maxMs: UInt64) async throws -> VaultSyncWindowReport {
        guard let liveClient else {
            throw ArxiphError.platform("syncForAtMostMs requires a live FfiVaultHandle")
        }
        return try await liveClient.syncForAtMostMs(maxMs)
    }

    public func configurePushWake(_ config: VaultWakeConfig) async throws {
        guard let liveClient else {
            throw ArxiphError.platform("configurePushWake requires a live FfiVaultHandle")
        }
        try liveClient.configurePushWake(config)
    }

    public func handlePushWakeJson(_ payloadJson: String) async throws -> Bool {
        guard let liveClient else {
            throw ArxiphError.platform("handlePushWakeJson requires a live FfiVaultHandle")
        }
        return try await liveClient.handlePushWakeJson(payloadJson)
    }

    public func parkStatusCount() async throws -> UInt64 {
        guard let liveClient else {
            throw ArxiphError.platform("parkStatusCount requires a live FfiVaultHandle")
        }
        return try liveClient.parkStatusCount()
    }

    public func close() async {
        let active = client
        client = nil
        liveClient = nil
        await active?.close()
    }
}
