// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

import AuthenticationServices
import ArxiphFFI
import ArxiphShared
import Foundation
import os

#if os(iOS)
import UIKit
#elseif os(macOS)
import AppKit
#endif

/// Observable session state driving the Arxiph iOS 17+ / macOS 14+ host app (`G07`).
///
/// Consumes the full Wave 10 §4.7 FFI surface (full vault list/search/CRUD, password generator,
/// TOTP live view, biometric enrollment & removal, passkey PRF unlock, master password change,
/// Private Base sync status, bounded background sync, APNs silent push wake, device linking,
/// and full-vault `ASCredentialIdentityStore` AutoFill sync). Never logs secrets.
@MainActor
public final class AppSessionModel: ObservableObject {
    private static let logger = Logger(subsystem: "com.arxiph.ios", category: "app-session")
    private static let defaultPasskeyGateId = "arxiph.apple.passkey.prf.v1"
    private static let defaultPasskeyRpId = "arxiph.com"

    @Published public private(set) var isLocked = true
    @Published public private(set) var isVaultOpen = false
    @Published public private(set) var isBusy = false
    @Published public private(set) var statusMessage: String?
    @Published public private(set) var errorMessage: String?

    @Published public var searchQuery = ""
    @Published public private(set) var items: [VaultItemSummary] = []
    @Published public private(set) var candidates: [CredentialCandidate] = []
    @Published public var selectedCandidateId: String?
    @Published public private(set) var revealedSecret: RevealedCredential?
    @Published public var isPasswordVisible = false
    @Published public private(set) var activeTotp: GeneratedTotp?

    @Published public private(set) var syncStatus: VaultSyncStatus?
    @Published public private(set) var parkedBatchCount: UInt64 = 0
    @Published public private(set) var pendingDeviceInvite: String?

    public let appGroupConfig: ArxiphAppGroupConfig
    public let clientConfig: FfiClientConfig
    public let ffiVersion: String

    private var coordinator: VaultCoordinator?
    private let biometricProvider: ArxiphAppleBiometricProvider
    private let passkeyAuthenticator: ArxiphApplePasskeyAuthenticator
    private var pendingApnsTokenHex: String?
    private var pendingApnsSandbox = false

    public init(
        appGroupConfig: ArxiphAppGroupConfig,
        coordinator: VaultCoordinator? = nil
    ) {
        self.appGroupConfig = appGroupConfig
        self.clientConfig = ArxiphBootstrap.clientConfig()
        self.ffiVersion = ArxiphBootstrap.ffiVersion()
        self.coordinator = coordinator
        self.biometricProvider = ArxiphAppleBiometricProvider(
            accessGroup: appGroupConfig.keychainAccessGroup
        )
        self.passkeyAuthenticator = ArxiphApplePasskeyAuthenticator {
            Self.activePresentationAnchor()
        }
    }

    public var isBiometricAvailable: Bool {
        biometricProvider.isAvailable()
    }

    public var supportsPasskeyPrf: Bool {
        passkeyAuthenticator.supportsPrf()
    }

    public var selectedCandidate: CredentialCandidate? {
        guard let selectedCandidateId else { return nil }
        return candidates.first { $0.itemId == selectedCandidateId }
    }

    public var selectedItemSummary: VaultItemSummary? {
        guard let selectedCandidateId else { return nil }
        return items.first { $0.itemId == selectedCandidateId }
    }

    // MARK: - Vault Lifecycle & Unlock

    public func bootstrapVaultIfNeeded() async {
        guard coordinator == nil else {
            await refreshLockState()
            return
        }
        isBusy = true
        defer { isBusy = false }

        do {
            let opened = try await VaultCoordinator.openSharedSyncedVault(config: clientConfig)
            coordinator = opened
            isVaultOpen = true
            isLocked = await opened.isLocked()
            errorMessage = nil
            await applyPendingApnsRegistrationIfReady()
            await refreshSyncStatus()
            if !isLocked {
                await loadAllItems()
                scheduleBackgroundPendingSaveDrain()
            }
        } catch {
            let mapped = ArxiphError.map(error)
            errorMessage = mapped.localizedDescription
            Self.logger.error("Failed to open shared vault: \(mapped.localizedDescription, privacy: .public)")
        }
    }

    public func refreshLockState() async {
        guard let coordinator else {
            isLocked = true
            return
        }
        isLocked = await coordinator.isLocked()
        if isLocked {
            clearTransientSecrets()
        }
        await refreshParkStatus()
    }

    public func configureMasterPassword(_ password: String) async {
        guard let coordinator else {
            errorMessage = ArxiphError.vaultNotOpen.localizedDescription
            return
        }
        isBusy = true
        errorMessage = nil
        defer { isBusy = false }

        do {
            try await coordinator.configureMasterPasswordMobile(password)
            isLocked = await coordinator.isLocked()
            statusMessage = "Master password configured (19 MiB Argon2id mobile profile)."
            if !isLocked {
                await loadAllItems()
            }
        } catch {
            errorMessage = ArxiphError.map(error).localizedDescription
        }
    }

    public func changeMasterPassword(currentPassword: String, newPassword: String) async {
        guard let coordinator, !isLocked else {
            errorMessage = ArxiphError.locked.localizedDescription
            return
        }
        isBusy = true
        errorMessage = nil
        defer { isBusy = false }

        do {
            try await coordinator.changeMasterPasswordMobile(
                currentPassword: currentPassword,
                newPassword: newPassword
            )
            statusMessage = "Master password updated."
        } catch {
            errorMessage = ArxiphError.map(error).localizedDescription
        }
    }

    public func unlockWithPassword(_ password: String) async {
        guard let coordinator else {
            errorMessage = ArxiphError.vaultNotOpen.localizedDescription
            return
        }
        isBusy = true
        errorMessage = nil
        defer { isBusy = false }

        do {
            try await coordinator.unlockWithPassword(password)
            isLocked = await coordinator.isLocked()
            statusMessage = "Vault unlocked."
            if !isLocked {
                await loadAllItems()
                await refreshSyncStatus()
                scheduleBackgroundPendingSaveDrain()
            }
        } catch {
            errorMessage = ArxiphError.map(error).localizedDescription
        }
    }

    public func enrollBiometric(currentPassword: String) async {
        guard let coordinator, !isLocked else {
            errorMessage = ArxiphError.locked.localizedDescription
            return
        }
        isBusy = true
        errorMessage = nil
        defer { isBusy = false }

        do {
            try await coordinator.configureBiometricMobile(
                currentPassword: currentPassword,
                prompt: "Enable biometric unlock for Arxiph",
                provider: biometricProvider
            )
            statusMessage = "Biometric unlock enabled."
        } catch {
            errorMessage = ArxiphError.map(error).localizedDescription
        }
    }

    public func removeBiometric() async {
        guard let coordinator, !isLocked else {
            errorMessage = ArxiphError.locked.localizedDescription
            return
        }
        isBusy = true
        errorMessage = nil
        defer { isBusy = false }

        do {
            try await coordinator.removeBiometricMobile(provider: biometricProvider)
            statusMessage = "Biometric unlock removed."
        } catch {
            errorMessage = ArxiphError.map(error).localizedDescription
        }
    }

    public func unlockWithBiometric() async {
        guard let coordinator else {
            errorMessage = ArxiphError.vaultNotOpen.localizedDescription
            return
        }
        isBusy = true
        errorMessage = nil
        defer { isBusy = false }

        do {
            try await coordinator.unlockWithBiometric(
                prompt: "Authenticate to unlock Arxiph",
                provider: biometricProvider
            )
            isLocked = await coordinator.isLocked()
            statusMessage = "Vault unlocked with biometrics."
            if !isLocked {
                await loadAllItems()
                await refreshSyncStatus()
                scheduleBackgroundPendingSaveDrain()
            }
        } catch {
            errorMessage = ArxiphError.map(error).localizedDescription
        }
    }

    public func enrollPasskeyPrf(currentPassword: String?) async {
        guard let coordinator, !isLocked else {
            errorMessage = ArxiphError.locked.localizedDescription
            return
        }
        isBusy = true
        errorMessage = nil
        defer { isBusy = false }

        do {
            try await coordinator.enrollPasskeyPrf(
                gateId: Self.defaultPasskeyGateId,
                displayName: "Apple Passkey (PRF)",
                rpId: Self.defaultPasskeyRpId,
                authenticator: passkeyAuthenticator,
                currentPassword: currentPassword?.isEmpty == true ? nil : currentPassword
            )
            statusMessage = "Passkey PRF unlock enrolled."
        } catch {
            errorMessage = ArxiphError.map(error).localizedDescription
        }
    }

    public func unlockWithPasskeyPrf() async {
        guard let coordinator else {
            errorMessage = ArxiphError.vaultNotOpen.localizedDescription
            return
        }
        isBusy = true
        errorMessage = nil
        defer { isBusy = false }

        do {
            try await coordinator.unlockWithPasskeyPrf(
                gateId: Self.defaultPasskeyGateId,
                displayName: "Apple Passkey (PRF)",
                rpId: Self.defaultPasskeyRpId,
                authenticator: passkeyAuthenticator
            )
            isLocked = await coordinator.isLocked()
            statusMessage = "Vault unlocked with Passkey PRF."
            if !isLocked {
                await loadAllItems()
                await refreshSyncStatus()
                scheduleBackgroundPendingSaveDrain()
            }
        } catch {
            errorMessage = ArxiphError.map(error).localizedDescription
        }
    }

    /// Ingest any post-quantum sealed logins queued by the AutoFill extension while locked,
    /// strictly on a background task after unlock has returned so unlock latency is unaffected.
    private func scheduleBackgroundPendingSaveDrain() {
        guard let activeCoordinator = coordinator else { return }
        Task.detached(priority: .utility) { [weak self] in
            do {
                let ingested = try await activeCoordinator.drainPendingSaves()
                if ingested > 0 {
                    await MainActor.run { [weak self] in
                        guard let self, !self.isLocked else { return }
                        Task { @MainActor [weak self] in
                            await self?.loadAllItems()
                            await self?.syncAutoFillIdentities()
                        }
                    }
                }
            } catch {
                Self.logger.notice("Background pending-save drain skipped: \(error.localizedDescription, privacy: .public)")
            }
        }
    }

    public func lockVault() async {
        clearTransientSecrets()
        items = []
        candidates = []
        selectedCandidateId = nil
        pendingDeviceInvite = nil

        guard let coordinator else {
            isLocked = true
            return
        }
        do {
            try await coordinator.lock()
            isLocked = true
            statusMessage = "Vault locked."
            await refreshParkStatus()
        } catch {
            isLocked = true
            errorMessage = ArxiphError.map(error).localizedDescription
        }
    }

    public func clearTransientSecrets() {
        revealedSecret = nil
        activeTotp = nil
        isPasswordVisible = false
    }

    // MARK: - Vault Browse, Search & Full CRUD (§4.7)

    public func loadAllItems(includeTrashed: Bool = false) async {
        guard let coordinator, !isLocked else { return }
        isBusy = true
        errorMessage = nil
        defer { isBusy = false }

        do {
            let loaded = try await coordinator.listItems(includeTrashed: includeTrashed)
            items = loaded
            candidates = loaded.map { $0.asCredentialCandidate() }
            if let currentId = selectedCandidateId, !candidates.contains(where: { $0.itemId == currentId }) {
                selectedCandidateId = candidates.first?.itemId
                clearTransientSecrets()
            } else if selectedCandidateId == nil {
                selectedCandidateId = candidates.first?.itemId
            }
        } catch {
            errorMessage = ArxiphError.map(error).localizedDescription
        }
    }

    public func searchByDomainOrURI() async {
        guard let coordinator, !isLocked else {
            errorMessage = ArxiphError.locked.localizedDescription
            return
        }
        let query = searchQuery.trimmingCharacters(in: .whitespacesAndNewlines)
        if query.isEmpty {
            await loadAllItems()
            return
        }

        isBusy = true
        errorMessage = nil
        defer { isBusy = false }

        do {
            let matched = try await coordinator.searchItems(query: query, limit: 100)
            items = matched
            candidates = matched.map { $0.asCredentialCandidate() }
            selectedCandidateId = candidates.first?.itemId
            clearTransientSecrets()
            statusMessage = matched.isEmpty
                ? "No matching items found."
                : "Found \(matched.count) matching item(s)."
        } catch {
            errorMessage = ArxiphError.map(error).localizedDescription
        }
    }

    public func loadItemDraft(itemId: String) async -> VaultItemDraft? {
        guard let coordinator, !isLocked else {
            errorMessage = ArxiphError.locked.localizedDescription
            return nil
        }
        isBusy = true
        errorMessage = nil
        defer { isBusy = false }

        do {
            return try await coordinator.getItemDraft(itemId: itemId)
        } catch {
            errorMessage = ArxiphError.map(error).localizedDescription
            return nil
        }
    }

    public func saveItemDraft(_ draft: VaultItemDraft) async -> Bool {
        guard let coordinator, !isLocked else {
            errorMessage = ArxiphError.locked.localizedDescription
            return false
        }
        isBusy = true
        errorMessage = nil
        defer { isBusy = false }

        do {
            let saved = try await coordinator.putItemDraft(draft)
            await loadAllItems()
            selectedCandidateId = saved.itemId
            clearTransientSecrets()
            statusMessage = "Saved \"\(saved.title)\"."
            await syncAutoFillIdentities()
            return true
        } catch {
            errorMessage = ArxiphError.map(error).localizedDescription
            return false
        }
    }

    public func deleteSelectedItem(permanent: Bool = false) async {
        guard let itemId = selectedCandidateId else { return }
        await deleteItem(itemId: itemId, permanent: permanent)
    }

    public func deleteItem(itemId: String, permanent: Bool = false) async {
        guard let coordinator, !isLocked else {
            errorMessage = ArxiphError.locked.localizedDescription
            return
        }
        isBusy = true
        errorMessage = nil
        defer { isBusy = false }

        do {
            try await coordinator.deleteItem(itemId: itemId, permanent: permanent)
            clearTransientSecrets()
            await loadAllItems()
            statusMessage = permanent ? "Item permanently deleted." : "Item moved to Trash."
            await syncAutoFillIdentities()
        } catch {
            errorMessage = ArxiphError.map(error).localizedDescription
        }
    }

    public func generatePassword(length: UInt32 = 24, symbols: Bool = true) async -> String? {
        guard let coordinator else {
            errorMessage = ArxiphError.vaultNotOpen.localizedDescription
            return nil
        }
        do {
            return try await coordinator.generatePasswordMobile(length: length, symbols: symbols)
        } catch {
            errorMessage = ArxiphError.map(error).localizedDescription
            return nil
        }
    }

    public func revealSelectedCredential() async {
        guard let coordinator, !isLocked, let itemId = selectedCandidateId else { return }
        isBusy = true
        errorMessage = nil
        defer { isBusy = false }

        do {
            let now = UInt64(max(0, Int64(Date().timeIntervalSince1970)))
            let secret = try await coordinator.revealCredential(itemId: itemId, nowUnixSecs: now)
            revealedSecret = secret
            if let totpCode = secret.totpCode, let remaining = secret.totpRemainingSecs {
                activeTotp = GeneratedTotp(code: totpCode, remainingSecs: remaining)
            } else {
                activeTotp = nil
            }
        } catch {
            errorMessage = ArxiphError.map(error).localizedDescription
        }
    }

    public func refreshSelectedTotp() async {
        guard let coordinator, !isLocked, let itemId = selectedCandidateId else { return }
        do {
            let now = UInt64(max(0, Int64(Date().timeIntervalSince1970)))
            activeTotp = try await coordinator.generateTotp(itemId: itemId, nowUnixSecs: now)
        } catch {
            errorMessage = ArxiphError.map(error).localizedDescription
        }
    }

    public func copyConcealedSecret(_ value: String, label: String) {
        ArxiphPasteboardHelper.copyConcealed(value)
        statusMessage = "\(label) copied (concealed, expires in 30s)."
    }

    // MARK: - Sync, Device Linking, Push Wake & Full-Vault AutoFill

    public func refreshSyncStatus() async {
        guard let coordinator else { return }
        if let status = try? await coordinator.syncStatus() {
            syncStatus = status
        }
        await refreshParkStatus()
    }

    public func refreshParkStatus() async {
        guard let coordinator else { return }
        if let count = try? await coordinator.parkStatusCount() {
            parkedBatchCount = count
        }
    }

    @discardableResult
    public func runBoundedSync(maxMs: UInt64 = 25_000) async -> VaultSyncWindowReport? {
        guard let coordinator else { return nil }
        do {
            let report = try await coordinator.syncForAtMostMs(maxMs)
            await refreshSyncStatus()
            if !isLocked {
                await loadAllItems()
            }
            if report.completed {
                statusMessage = "Sync complete (received \(report.recordsReceived), sent \(report.recordsSent))."
            } else if report.budgetExhausted {
                statusMessage = "Sync paused at background budget (resumes automatically)."
            }
            return report
        } catch {
            errorMessage = ArxiphError.map(error).localizedDescription
            return nil
        }
    }

    public func createDeviceInvite() async {
        guard let coordinator, !isLocked else {
            errorMessage = ArxiphError.locked.localizedDescription
            return
        }
        isBusy = true
        errorMessage = nil
        defer { isBusy = false }

        do {
            pendingDeviceInvite = try await coordinator.createDeviceInvite()
            statusMessage = "Single-use device invite created."
        } catch {
            errorMessage = ArxiphError.map(error).localizedDescription
        }
    }

    public func joinWithDeviceInvite(_ invite: String) async {
        let trimmed = invite.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else {
            errorMessage = "Paste a device invite token to link this device."
            return
        }
        isBusy = true
        errorMessage = nil
        defer { isBusy = false }

        if let existing = coordinator {
            await existing.close()
            coordinator = nil
        }

        do {
            let joined = try await VaultCoordinator.joinSharedVault(
                invite: trimmed,
                config: clientConfig
            )
            coordinator = joined
            isVaultOpen = true
            isLocked = await joined.isLocked()
            await applyPendingApnsRegistrationIfReady()
            await refreshSyncStatus()
            if !isLocked {
                await loadAllItems()
                scheduleBackgroundPendingSaveDrain()
            }
            statusMessage = "Device linked to existing Arxiph vault."
        } catch {
            errorMessage = ArxiphError.map(error).localizedDescription
        }
    }

    public func registerApnsToken(_ tokenData: Data, sandbox: Bool) async {
        let hex = tokenData.map { String(format: "%02x", $0) }.joined()
        pendingApnsTokenHex = hex
        pendingApnsSandbox = sandbox
        await applyPendingApnsRegistrationIfReady()
    }

    private func applyPendingApnsRegistrationIfReady() async {
        guard let coordinator, let tokenHex = pendingApnsTokenHex, !tokenHex.isEmpty else { return }
        let bundleId = Bundle.main.bundleIdentifier ?? "com.arxiph.ios"
        let cfg = VaultWakeConfig(
            channel: "apns",
            token: tokenHex,
            bundleOrPackage: bundleId,
            apnsSandbox: pendingApnsSandbox
        )
        do {
            try await coordinator.configurePushWake(cfg)
        } catch {
            Self.logger.error("APNs push wake registration failed: \(error.localizedDescription, privacy: .public)")
        }
    }

    public func handleSilentPush(userInfo: [AnyHashable: Any]) async -> Bool {
        guard let jsonData = try? JSONSerialization.data(withJSONObject: userInfo, options: []),
              let jsonString = String(data: jsonData, encoding: .utf8)
        else {
            return false
        }
        if coordinator == nil {
            await bootstrapVaultIfNeeded()
        }
        guard let coordinator else { return false }
        do {
            let synced = try await coordinator.handlePushWakeJson(jsonString)
            await refreshSyncStatus()
            if synced, !isLocked {
                await loadAllItems()
            }
            return synced
        } catch {
            Self.logger.error("Silent push wake failed: \(error.localizedDescription, privacy: .public)")
            return false
        }
    }

    public func syncAutoFillIdentities() async {
        guard let coordinator, !isLocked else {
            errorMessage = ArxiphError.locked.localizedDescription
            return
        }
        do {
            let allItems = try await coordinator.listItems(includeTrashed: false)
            let allCandidates = allItems.map { $0.asCredentialCandidate() }
            try await CredentialIdentitySync.replaceIdentities(passwords: allCandidates)
            statusMessage = "Synced \(allCandidates.count) AutoFill identity entry(s)."
        } catch {
            errorMessage = error.localizedDescription
        }
    }

    private nonisolated static func activePresentationAnchor() -> ASPresentationAnchor? {
        #if os(iOS)
        if Thread.isMainThread {
            return MainActor.assumeIsolated {
                UIApplication.shared.connectedScenes
                    .compactMap { $0 as? UIWindowScene }
                    .flatMap(\.windows)
                    .first(where: \.isKeyWindow)
            }
        }
        return nil
        #elseif os(macOS)
        if Thread.isMainThread {
            return MainActor.assumeIsolated {
                NSApplication.shared.keyWindow ?? NSApplication.shared.windows.first
            }
        }
        return nil
        #else
        return nil
        #endif
    }
}
