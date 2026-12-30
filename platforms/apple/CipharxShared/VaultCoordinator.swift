// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

import CipharxFFI
import Foundation

/// Live `CipharxVaultClient` backed directly by UniFFI `CipharxFFI.FfiVaultHandle`.
///
/// Blocking synchronous FFI calls (19 MiB Argon2id KDF, Keychain biometric unseal, Passkey PRF
/// ceremonies) are dispatched on detached utility/userInitiated tasks so they never block the
/// cooperative main actor.
public final class LiveFfiVaultClient: CipharxVaultClient, @unchecked Sendable {
    private let handle: FfiVaultHandle

    public init(handle: FfiVaultHandle) {
        self.handle = handle
    }

    public static func openMobile(
        dbPath: String,
        vaultName: String = CipharxAppGroupConfig.defaultVaultName
    ) async throws -> LiveFfiVaultClient {
        do {
            let handle = try await FfiVaultHandle.openMobile(dbPath: dbPath, vaultName: vaultName)
            CipharxAppGroupConfig.excludeSensitiveSidecarsFromBackup(
                vaultURL: URL(fileURLWithPath: dbPath)
            )
            return LiveFfiVaultClient(handle: handle)
        } catch {
            throw CipharxError.map(error)
        }
    }

    public static func openMobileSynced(
        dbPath: String,
        vaultName: String = CipharxAppGroupConfig.defaultVaultName,
        config: FfiClientConfig = CipharxBootstrap.clientConfig()
    ) async throws -> LiveFfiVaultClient {
        do {
            let handle = try await FfiVaultHandle.openMobileSynced(
                dbPath: dbPath,
                vaultName: vaultName,
                config: config
            )
            CipharxAppGroupConfig.excludeSensitiveSidecarsFromBackup(
                vaultURL: URL(fileURLWithPath: dbPath)
            )
            return LiveFfiVaultClient(handle: handle)
        } catch {
            throw CipharxError.map(error)
        }
    }

    public static func joinMobile(
        dbPath: String,
        vaultName: String = CipharxAppGroupConfig.defaultVaultName,
        invite: String,
        config: FfiClientConfig = CipharxBootstrap.clientConfig()
    ) async throws -> LiveFfiVaultClient {
        do {
            let handle = try await FfiVaultHandle.joinMobile(
                dbPath: dbPath,
                vaultName: vaultName,
                invite: invite,
                config: config
            )
            CipharxAppGroupConfig.excludeSensitiveSidecarsFromBackup(
                vaultURL: URL(fileURLWithPath: dbPath)
            )
            return LiveFfiVaultClient(handle: handle)
        } catch {
            throw CipharxError.map(error)
        }
    }

    public func isLocked() async -> Bool {
        handle.isLocked()
    }

    public func lock() async throws {
        do {
            try handle.lock()
        } catch {
            throw CipharxError.map(error)
        }
    }

    public func configureMasterPasswordMobile(_ password: String) async throws {
        let vault = handle
        try await Task.detached(priority: .userInitiated) {
            do {
                try vault.configureMasterPasswordMobile(password: password)
            } catch {
                throw CipharxError.map(error)
            }
        }.value
    }

    public func unlockWithPassword(_ password: String) async throws {
        let vault = handle
        try await Task.detached(priority: .userInitiated) {
            do {
                try vault.unlockWithPassword(password: password)
            } catch {
                throw CipharxError.map(error)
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
                throw CipharxError.map(error)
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
                throw CipharxError.map(error)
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
                throw CipharxError.map(error)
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
                throw CipharxError.map(error)
            }
        }.value
    }

    public func lookupForUri(_ uri: String) async throws -> [CredentialCandidate] {
        do {
            let matches = try await handle.lookupForUri(uri: uri)
            return matches.map(CredentialCandidate.init(ffi:))
        } catch {
            throw CipharxError.map(error)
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
            throw CipharxError.map(error)
        }
    }

    public func generateTotp(itemId: String, nowUnixSecs: UInt64) async throws -> GeneratedTotp {
        do {
            let totp = try await handle.generateTotp(itemId: itemId, nowUnixSecs: nowUnixSecs)
            return GeneratedTotp(ffi: totp)
        } catch {
            throw CipharxError.map(error)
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
            throw CipharxError.map(error)
        }
    }

    public func passkeyGetAssertion(
        _ request: PasskeyAssertionInput
    ) async throws -> PasskeyAssertionOutput {
        do {
            let response = try await handle.passkeyGetAssertion(req: request.toFfi())
            return PasskeyAssertionOutput(ffi: response)
        } catch {
            throw CipharxError.map(error)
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
            throw CipharxError.map(error)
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
            throw CipharxError.map(error)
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
                throw CipharxError.map(error)
            }
        }.value
    }

    public func removeBiometricMobile(provider: any FfiBiometricProvider) async throws {
        let vault = handle
        try await Task.detached(priority: .userInitiated) {
            do {
                try vault.removeBiometricMobile(provider: provider)
            } catch {
                throw CipharxError.map(error)
            }
        }.value
    }

    public func listItems(includeTrashed: Bool = false) async throws -> [VaultItemSummary] {
        do {
            let items = try await handle.listItems(includeTrashed: includeTrashed)
            return items.map(VaultItemSummary.init(ffi:))
        } catch {
            throw CipharxError.map(error)
        }
    }

    public func searchItems(query: String, limit: UInt32 = 100) async throws -> [VaultItemSummary] {
        do {
            let items = try await handle.searchItems(query: query, limit: limit)
            return items.map(VaultItemSummary.init(ffi:))
        } catch {
            throw CipharxError.map(error)
        }
    }

    public func getItemDraft(itemId: String) async throws -> VaultItemDraft {
        do {
            let draft = try await handle.getItemDraft(itemId: itemId)
            return VaultItemDraft(ffi: draft)
        } catch {
            throw CipharxError.map(error)
        }
    }

    public func putItemDraft(_ draft: VaultItemDraft, nowMs: UInt64) async throws -> VaultItemSummary {
        do {
            let saved = try await handle.putItemDraft(draft: draft.toFfi(), nowMs: nowMs)
            return VaultItemSummary(ffi: saved)
        } catch {
            throw CipharxError.map(error)
        }
    }

    public func deleteItem(itemId: String, permanent: Bool, nowMs: UInt64) async throws {
        do {
            try await handle.deleteItem(itemId: itemId, permanent: permanent, nowMs: nowMs)
        } catch {
            throw CipharxError.map(error)
        }
    }

    public func generatePasswordMobile(length: UInt32 = 24, symbols: Bool = true) throws -> String {
        do {
            return try handle.generatePasswordMobile(length: length, symbols: symbols)
        } catch {
            throw CipharxError.map(error)
        }
    }

    public func createDeviceInvite() throws -> String {
        do {
            return try handle.createDeviceInvite()
        } catch {
            throw CipharxError.map(error)
        }
    }

    public func syncStatus() throws -> VaultSyncStatus {
        do {
            return VaultSyncStatus(ffi: try handle.syncStatus())
        } catch {
            throw CipharxError.map(error)
        }
    }

    public func startSync() async throws {
        do {
            try await handle.startSync()
        } catch {
            throw CipharxError.map(error)
        }
    }

    public func stopSync() async throws {
        do {
            try await handle.stopSync()
        } catch {
            throw CipharxError.map(error)
        }
    }

    public func syncForAtMostMs(_ maxMs: UInt64) async throws -> VaultSyncWindowReport {
        do {
            return VaultSyncWindowReport(ffi: try await handle.syncForAtMostMs(maxMs: maxMs))
        } catch {
            throw CipharxError.map(error)
        }
    }

    public func configurePushWake(_ config: VaultWakeConfig) throws {
        do {
            try handle.configurePushWake(cfg: config.toFfi())
        } catch {
            throw CipharxError.map(error)
        }
    }

    public func handlePushWakeJson(_ payloadJson: String) async throws -> Bool {
        do {
            return try await handle.handlePushWakeJson(payloadJson: payloadJson)
        } catch {
            throw CipharxError.map(error)
        }
    }

    public func parkStatusCount() throws -> UInt64 {
        do {
            return try handle.parkStatusCount()
        } catch {
            throw CipharxError.map(error)
        }
    }

    public func close() async {
        await handle.close()
    }
}

/// Actor coordinating safe concurrent access to an open mobile vault (`FfiVaultHandle` or mock
/// `CipharxVaultClient` in unit tests).
public actor VaultCoordinator: CipharxVaultClient {
    private var client: (any CipharxVaultClient)?
    private var liveClient: LiveFfiVaultClient?

    public init(client: any CipharxVaultClient) {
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
        vaultName: String = CipharxAppGroupConfig.defaultVaultName
    ) async throws -> VaultCoordinator {
        let live = try await LiveFfiVaultClient.openMobile(dbPath: dbPath, vaultName: vaultName)
        return VaultCoordinator(client: live)
    }

    /// Open the shared App Group vault (with graceful Application Support fallback when unsigned).
    public static func openSharedVault(
        vaultName: String = CipharxAppGroupConfig.defaultVaultName,
        fileManager: FileManager = .default
    ) async throws -> VaultCoordinator {
        let dbURL = try CipharxAppGroupConfig.ensureVaultDatabaseURL(
            vaultName: vaultName,
            fileManager: fileManager
        )
        return try await openMobile(dbPath: dbURL.path, vaultName: vaultName)
    }

    /// Open the shared App Group vault with background Private Base sync enabled (main app).
    public static func openSharedSyncedVault(
        vaultName: String = CipharxAppGroupConfig.defaultVaultName,
        config: FfiClientConfig = CipharxBootstrap.clientConfig(),
        fileManager: FileManager = .default
    ) async throws -> VaultCoordinator {
        let dbURL = try CipharxAppGroupConfig.ensureVaultDatabaseURL(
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
        vaultName: String = CipharxAppGroupConfig.defaultVaultName,
        config: FfiClientConfig = CipharxBootstrap.clientConfig(),
        fileManager: FileManager = .default
    ) async throws -> VaultCoordinator {
        let dbURL = try CipharxAppGroupConfig.ensureVaultDatabaseURL(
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
        guard let client else { throw CipharxError.vaultNotOpen }
        try await client.lock()
    }

    public func configureMasterPasswordMobile(_ password: String) async throws {
        guard let liveClient else {
            throw CipharxError.platform("configureMasterPasswordMobile requires a live FfiVaultHandle")
        }
        try await liveClient.configureMasterPasswordMobile(password)
    }

    public func unlockWithPassword(_ password: String) async throws {
        guard let client else { throw CipharxError.vaultNotOpen }
        try await client.unlockWithPassword(password)
    }

    public func configureBiometricMobile(
        currentPassword: String,
        prompt: String,
        provider: any FfiBiometricProvider
    ) async throws {
        guard let liveClient else {
            throw CipharxError.platform("configureBiometricMobile requires a live FfiVaultHandle")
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
            throw CipharxError.platform("unlockWithBiometric requires a live FfiVaultHandle")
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
            throw CipharxError.platform("enrollPasskeyPrf requires a live FfiVaultHandle")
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
            throw CipharxError.platform("unlockWithPasskeyPrf requires a live FfiVaultHandle")
        }
        try await liveClient.unlockWithPasskeyPrf(
            gateId: gateId,
            displayName: displayName,
            rpId: rpId,
            authenticator: authenticator
        )
    }

    public func lookupForUri(_ uri: String) async throws -> [CredentialCandidate] {
        guard let client else { throw CipharxError.vaultNotOpen }
        return try await client.lookupForUri(uri)
    }

    public func revealCredential(
        itemId: String,
        nowUnixSecs: UInt64 = UInt64(max(0, Int64(Date().timeIntervalSince1970)))
    ) async throws -> RevealedCredential {
        guard let client else { throw CipharxError.vaultNotOpen }
        return try await client.revealCredential(itemId: itemId, nowUnixSecs: nowUnixSecs)
    }

    public func generateTotp(
        itemId: String,
        nowUnixSecs: UInt64 = UInt64(max(0, Int64(Date().timeIntervalSince1970)))
    ) async throws -> GeneratedTotp {
        guard let client else { throw CipharxError.vaultNotOpen }
        return try await client.generateTotp(itemId: itemId, nowUnixSecs: nowUnixSecs)
    }

    public func passkeyMakeCredential(
        _ request: PasskeyCreateInput,
        nowMs: Int64 = Int64(Date().timeIntervalSince1970 * 1_000)
    ) async throws -> PasskeyCreateOutput {
        guard let client else { throw CipharxError.vaultNotOpen }
        return try await client.passkeyMakeCredential(request, nowMs: nowMs)
    }

    public func passkeyGetAssertion(
        _ request: PasskeyAssertionInput
    ) async throws -> PasskeyAssertionOutput {
        guard let client else { throw CipharxError.vaultNotOpen }
        return try await client.passkeyGetAssertion(request)
    }

    public func passkeyMakeCredentialWithClientDataHash(
        _ request: PasskeyCreateWithHashInput,
        nowMs: Int64 = Int64(Date().timeIntervalSince1970 * 1_000)
    ) async throws -> PasskeyCreateOutput {
        guard let client else { throw CipharxError.vaultNotOpen }
        return try await client.passkeyMakeCredentialWithClientDataHash(request, nowMs: nowMs)
    }

    public func passkeyGetAssertionWithClientDataHash(
        _ request: PasskeyAssertionWithHashInput
    ) async throws -> PasskeyAssertionOutput {
        guard let client else { throw CipharxError.vaultNotOpen }
        return try await client.passkeyGetAssertionWithClientDataHash(request)
    }

    public func changeMasterPasswordMobile(
        currentPassword: String,
        newPassword: String
    ) async throws {
        guard let liveClient else {
            throw CipharxError.platform("changeMasterPasswordMobile requires a live FfiVaultHandle")
        }
        try await liveClient.changeMasterPasswordMobile(
            currentPassword: currentPassword,
            newPassword: newPassword
        )
    }

    public func removeBiometricMobile(provider: any FfiBiometricProvider) async throws {
        guard let liveClient else {
            throw CipharxError.platform("removeBiometricMobile requires a live FfiVaultHandle")
        }
        try await liveClient.removeBiometricMobile(provider: provider)
    }

    public func listItems(includeTrashed: Bool = false) async throws -> [VaultItemSummary] {
        guard let liveClient else {
            throw CipharxError.platform("listItems requires a live FfiVaultHandle")
        }
        return try await liveClient.listItems(includeTrashed: includeTrashed)
    }

    public func searchItems(query: String, limit: UInt32 = 100) async throws -> [VaultItemSummary] {
        guard let liveClient else {
            throw CipharxError.platform("searchItems requires a live FfiVaultHandle")
        }
        return try await liveClient.searchItems(query: query, limit: limit)
    }

    public func getItemDraft(itemId: String) async throws -> VaultItemDraft {
        guard let liveClient else {
            throw CipharxError.platform("getItemDraft requires a live FfiVaultHandle")
        }
        return try await liveClient.getItemDraft(itemId: itemId)
    }

    public func putItemDraft(
        _ draft: VaultItemDraft,
        nowMs: UInt64 = UInt64(max(0, Int64(Date().timeIntervalSince1970 * 1_000)))
    ) async throws -> VaultItemSummary {
        guard let liveClient else {
            throw CipharxError.platform("putItemDraft requires a live FfiVaultHandle")
        }
        return try await liveClient.putItemDraft(draft, nowMs: nowMs)
    }

    public func deleteItem(
        itemId: String,
        permanent: Bool = false,
        nowMs: UInt64 = UInt64(max(0, Int64(Date().timeIntervalSince1970 * 1_000)))
    ) async throws {
        guard let liveClient else {
            throw CipharxError.platform("deleteItem requires a live FfiVaultHandle")
        }
        try await liveClient.deleteItem(itemId: itemId, permanent: permanent, nowMs: nowMs)
    }

    public func generatePasswordMobile(length: UInt32 = 24, symbols: Bool = true) async throws -> String {
        guard let liveClient else {
            throw CipharxError.platform("generatePasswordMobile requires a live FfiVaultHandle")
        }
        return try liveClient.generatePasswordMobile(length: length, symbols: symbols)
    }

    public func createDeviceInvite() async throws -> String {
        guard let liveClient else {
            throw CipharxError.platform("createDeviceInvite requires a live FfiVaultHandle")
        }
        return try liveClient.createDeviceInvite()
    }

    public func syncStatus() async throws -> VaultSyncStatus {
        guard let liveClient else {
            throw CipharxError.platform("syncStatus requires a live FfiVaultHandle")
        }
        return try liveClient.syncStatus()
    }

    public func startSync() async throws {
        guard let liveClient else {
            throw CipharxError.platform("startSync requires a live FfiVaultHandle")
        }
        try await liveClient.startSync()
    }

    public func stopSync() async throws {
        guard let liveClient else {
            throw CipharxError.platform("stopSync requires a live FfiVaultHandle")
        }
        try await liveClient.stopSync()
    }

    public func syncForAtMostMs(_ maxMs: UInt64) async throws -> VaultSyncWindowReport {
        guard let liveClient else {
            throw CipharxError.platform("syncForAtMostMs requires a live FfiVaultHandle")
        }
        return try await liveClient.syncForAtMostMs(maxMs)
    }

    public func configurePushWake(_ config: VaultWakeConfig) async throws {
        guard let liveClient else {
            throw CipharxError.platform("configurePushWake requires a live FfiVaultHandle")
        }
        try liveClient.configurePushWake(config)
    }

    public func handlePushWakeJson(_ payloadJson: String) async throws -> Bool {
        guard let liveClient else {
            throw CipharxError.platform("handlePushWakeJson requires a live FfiVaultHandle")
        }
        return try await liveClient.handlePushWakeJson(payloadJson)
    }

    public func parkStatusCount() async throws -> UInt64 {
        guard let liveClient else {
            throw CipharxError.platform("parkStatusCount requires a live FfiVaultHandle")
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
