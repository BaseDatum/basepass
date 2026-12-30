// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

import BasePassFFI
import Foundation

/// Live `BasePassVaultClient` backed directly by UniFFI `BasePassFFI.FfiVaultHandle`.
///
/// Blocking synchronous FFI calls (19 MiB Argon2id KDF, Keychain biometric unseal, Passkey PRF
/// ceremonies) are dispatched on detached utility/userInitiated tasks so they never block the
/// cooperative main actor.
public final class LiveFfiVaultClient: BasePassVaultClient, @unchecked Sendable {
    private let handle: FfiVaultHandle

    public init(handle: FfiVaultHandle) {
        self.handle = handle
    }

    public static func openMobile(
        dbPath: String,
        vaultName: String = BasePassAppGroupConfig.defaultVaultName
    ) async throws -> LiveFfiVaultClient {
        do {
            let handle = try await FfiVaultHandle.openMobile(dbPath: dbPath, vaultName: vaultName)
            BasePassAppGroupConfig.excludeSensitiveSidecarsFromBackup(
                vaultURL: URL(fileURLWithPath: dbPath)
            )
            return LiveFfiVaultClient(handle: handle)
        } catch {
            throw BasePassError.map(error)
        }
    }

    public func isLocked() async -> Bool {
        handle.isLocked()
    }

    public func lock() async throws {
        do {
            try handle.lock()
        } catch {
            throw BasePassError.map(error)
        }
    }

    public func configureMasterPasswordMobile(_ password: String) async throws {
        let vault = handle
        try await Task.detached(priority: .userInitiated) {
            do {
                try vault.configureMasterPasswordMobile(password: password)
            } catch {
                throw BasePassError.map(error)
            }
        }.value
    }

    public func unlockWithPassword(_ password: String) async throws {
        let vault = handle
        try await Task.detached(priority: .userInitiated) {
            do {
                try vault.unlockWithPassword(password: password)
            } catch {
                throw BasePassError.map(error)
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
                throw BasePassError.map(error)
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
                throw BasePassError.map(error)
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
                throw BasePassError.map(error)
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
                throw BasePassError.map(error)
            }
        }.value
    }

    public func lookupForUri(_ uri: String) async throws -> [CredentialCandidate] {
        do {
            let matches = try await handle.lookupForUri(uri: uri)
            return matches.map(CredentialCandidate.init(ffi:))
        } catch {
            throw BasePassError.map(error)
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
            throw BasePassError.map(error)
        }
    }

    public func generateTotp(itemId: String, nowUnixSecs: UInt64) async throws -> GeneratedTotp {
        do {
            let totp = try await handle.generateTotp(itemId: itemId, nowUnixSecs: nowUnixSecs)
            return GeneratedTotp(ffi: totp)
        } catch {
            throw BasePassError.map(error)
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
            throw BasePassError.map(error)
        }
    }

    public func passkeyGetAssertion(
        _ request: PasskeyAssertionInput
    ) async throws -> PasskeyAssertionOutput {
        do {
            let response = try await handle.passkeyGetAssertion(req: request.toFfi())
            return PasskeyAssertionOutput(ffi: response)
        } catch {
            throw BasePassError.map(error)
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
            throw BasePassError.map(error)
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
            throw BasePassError.map(error)
        }
    }

    public func close() async {
        await handle.close()
    }
}

/// Actor coordinating safe concurrent access to an open mobile vault (`FfiVaultHandle` or mock
/// `BasePassVaultClient` in unit tests).
public actor VaultCoordinator: BasePassVaultClient {
    private var client: (any BasePassVaultClient)?
    private var liveClient: LiveFfiVaultClient?

    public init(client: any BasePassVaultClient) {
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
        vaultName: String = BasePassAppGroupConfig.defaultVaultName
    ) async throws -> VaultCoordinator {
        let live = try await LiveFfiVaultClient.openMobile(dbPath: dbPath, vaultName: vaultName)
        return VaultCoordinator(client: live)
    }

    /// Open the shared App Group vault (with graceful Application Support fallback when unsigned).
    public static func openSharedVault(
        vaultName: String = BasePassAppGroupConfig.defaultVaultName,
        fileManager: FileManager = .default
    ) async throws -> VaultCoordinator {
        let dbURL = try BasePassAppGroupConfig.ensureVaultDatabaseURL(
            vaultName: vaultName,
            fileManager: fileManager
        )
        return try await openMobile(dbPath: dbURL.path, vaultName: vaultName)
    }

    public func isLocked() async -> Bool {
        guard let client else { return true }
        return await client.isLocked()
    }

    public func lock() async throws {
        guard let client else { throw BasePassError.vaultNotOpen }
        try await client.lock()
    }

    public func configureMasterPasswordMobile(_ password: String) async throws {
        guard let liveClient else {
            throw BasePassError.platform("configureMasterPasswordMobile requires a live FfiVaultHandle")
        }
        try await liveClient.configureMasterPasswordMobile(password)
    }

    public func unlockWithPassword(_ password: String) async throws {
        guard let client else { throw BasePassError.vaultNotOpen }
        try await client.unlockWithPassword(password)
    }

    public func configureBiometricMobile(
        currentPassword: String,
        prompt: String,
        provider: any FfiBiometricProvider
    ) async throws {
        guard let liveClient else {
            throw BasePassError.platform("configureBiometricMobile requires a live FfiVaultHandle")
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
            throw BasePassError.platform("unlockWithBiometric requires a live FfiVaultHandle")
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
            throw BasePassError.platform("enrollPasskeyPrf requires a live FfiVaultHandle")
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
            throw BasePassError.platform("unlockWithPasskeyPrf requires a live FfiVaultHandle")
        }
        try await liveClient.unlockWithPasskeyPrf(
            gateId: gateId,
            displayName: displayName,
            rpId: rpId,
            authenticator: authenticator
        )
    }

    public func lookupForUri(_ uri: String) async throws -> [CredentialCandidate] {
        guard let client else { throw BasePassError.vaultNotOpen }
        return try await client.lookupForUri(uri)
    }

    public func revealCredential(
        itemId: String,
        nowUnixSecs: UInt64 = UInt64(max(0, Int64(Date().timeIntervalSince1970)))
    ) async throws -> RevealedCredential {
        guard let client else { throw BasePassError.vaultNotOpen }
        return try await client.revealCredential(itemId: itemId, nowUnixSecs: nowUnixSecs)
    }

    public func generateTotp(
        itemId: String,
        nowUnixSecs: UInt64 = UInt64(max(0, Int64(Date().timeIntervalSince1970)))
    ) async throws -> GeneratedTotp {
        guard let client else { throw BasePassError.vaultNotOpen }
        return try await client.generateTotp(itemId: itemId, nowUnixSecs: nowUnixSecs)
    }

    public func passkeyMakeCredential(
        _ request: PasskeyCreateInput,
        nowMs: Int64 = Int64(Date().timeIntervalSince1970 * 1_000)
    ) async throws -> PasskeyCreateOutput {
        guard let client else { throw BasePassError.vaultNotOpen }
        return try await client.passkeyMakeCredential(request, nowMs: nowMs)
    }

    public func passkeyGetAssertion(
        _ request: PasskeyAssertionInput
    ) async throws -> PasskeyAssertionOutput {
        guard let client else { throw BasePassError.vaultNotOpen }
        return try await client.passkeyGetAssertion(request)
    }

    public func passkeyMakeCredentialWithClientDataHash(
        _ request: PasskeyCreateWithHashInput,
        nowMs: Int64 = Int64(Date().timeIntervalSince1970 * 1_000)
    ) async throws -> PasskeyCreateOutput {
        guard let client else { throw BasePassError.vaultNotOpen }
        return try await client.passkeyMakeCredentialWithClientDataHash(request, nowMs: nowMs)
    }

    public func passkeyGetAssertionWithClientDataHash(
        _ request: PasskeyAssertionWithHashInput
    ) async throws -> PasskeyAssertionOutput {
        guard let client else { throw BasePassError.vaultNotOpen }
        return try await client.passkeyGetAssertionWithClientDataHash(request)
    }

    public func close() async {
        let active = client
        client = nil
        liveClient = nil
        await active?.close()
    }
}
