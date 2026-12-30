// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

import AuthenticationServices
import BasePassFFI
import BasePassShared
import Foundation
import os

#if os(iOS)
import UIKit
#elseif os(macOS)
import AppKit
#endif

/// Observable session state driving the BasePass iOS/macOS host shell.
///
/// Never logs master passwords, revealed item passwords, or TOTP codes. All transient decrypted
/// fields are cleared immediately on lock or backgrounding.
@MainActor
public final class AppSessionModel: ObservableObject {
    private static let logger = Logger(subsystem: "io.basepass", category: "app-session")

    @Published public private(set) var isLocked = true
    @Published public private(set) var isVaultOpen = false
    @Published public private(set) var isBusy = false
    @Published public private(set) var statusMessage: String?
    @Published public private(set) var errorMessage: String?
    @Published public var searchQuery = ""
    @Published public private(set) var candidates: [CredentialCandidate] = []
    @Published public var selectedCandidateId: String?
    @Published public private(set) var revealedSecret: RevealedCredential?
    @Published public var isPasswordVisible = false
    @Published public private(set) var activeTotp: GeneratedTotp?

    public let appGroupConfig: BasePassAppGroupConfig
    public let clientConfig: FfiClientConfig
    public let ffiVersion: String

    private var coordinator: VaultCoordinator?
    private let biometricProvider: BasePassAppleBiometricProvider
    private let passkeyAuthenticator: BasePassApplePasskeyAuthenticator

    public init(
        appGroupConfig: BasePassAppGroupConfig,
        coordinator: VaultCoordinator? = nil
    ) {
        self.appGroupConfig = appGroupConfig
        self.clientConfig = BasePassBootstrap.clientConfig()
        self.ffiVersion = BasePassBootstrap.ffiVersion()
        self.coordinator = coordinator
        self.biometricProvider = BasePassAppleBiometricProvider(
            accessGroup: appGroupConfig.keychainAccessGroup
        )
        self.passkeyAuthenticator = BasePassApplePasskeyAuthenticator {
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

    public func bootstrapVaultIfNeeded() async {
        guard coordinator == nil else {
            await refreshLockState()
            return
        }
        isBusy = true
        defer { isBusy = false }

        do {
            let opened = try await VaultCoordinator.openSharedVault()
            coordinator = opened
            isVaultOpen = true
            isLocked = await opened.isLocked()
            errorMessage = nil
        } catch {
            let mapped = BasePassError.map(error)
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
    }

    public func configureMasterPassword(_ password: String) async {
        guard let coordinator else {
            errorMessage = BasePassError.vaultNotOpen.localizedDescription
            return
        }
        isBusy = true
        errorMessage = nil
        defer { isBusy = false }

        do {
            try await coordinator.configureMasterPasswordMobile(password)
            isLocked = await coordinator.isLocked()
            statusMessage = "Master password configured (19 MiB Argon2id mobile profile)."
        } catch {
            errorMessage = BasePassError.map(error).localizedDescription
        }
    }

    public func unlockWithPassword(_ password: String) async {
        guard let coordinator else {
            errorMessage = BasePassError.vaultNotOpen.localizedDescription
            return
        }
        isBusy = true
        errorMessage = nil
        defer { isBusy = false }

        do {
            try await coordinator.unlockWithPassword(password)
            isLocked = await coordinator.isLocked()
            statusMessage = "Vault unlocked."
        } catch {
            errorMessage = BasePassError.map(error).localizedDescription
        }
    }

    public func unlockWithBiometric() async {
        guard let coordinator else {
            errorMessage = BasePassError.vaultNotOpen.localizedDescription
            return
        }
        isBusy = true
        errorMessage = nil
        defer { isBusy = false }

        do {
            try await coordinator.unlockWithBiometric(
                prompt: "Authenticate to unlock BasePass",
                provider: biometricProvider
            )
            isLocked = await coordinator.isLocked()
            statusMessage = "Vault unlocked with biometrics."
        } catch {
            errorMessage = BasePassError.map(error).localizedDescription
        }
    }

    public func lockVault() async {
        clearTransientSecrets()
        candidates = []
        selectedCandidateId = nil

        guard let coordinator else {
            isLocked = true
            return
        }
        do {
            try await coordinator.lock()
            isLocked = true
            statusMessage = "Vault locked."
        } catch {
            isLocked = true
            errorMessage = BasePassError.map(error).localizedDescription
        }
    }

    public func clearTransientSecrets() {
        revealedSecret = nil
        activeTotp = nil
        isPasswordVisible = false
    }

    public func searchByDomainOrURI() async {
        guard let coordinator, !isLocked else {
            errorMessage = BasePassError.locked.localizedDescription
            return
        }
        let query = searchQuery.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !query.isEmpty else {
            candidates = []
            return
        }
        guard let uri = CredentialServiceMapper.uriForServiceIdentifier(
            identifier: query,
            isDomain: !query.contains("://")
        ) else {
            errorMessage = "Enter a valid domain or HTTPS URL (for example example.com)."
            return
        }

        isBusy = true
        errorMessage = nil
        defer { isBusy = false }

        do {
            let matches = try await coordinator.lookupForUri(uri)
            candidates = matches
            selectedCandidateId = matches.first?.itemId
            clearTransientSecrets()
            statusMessage = matches.isEmpty
                ? "No matching credentials found."
                : "Found \(matches.count) matching credential(s)."
        } catch {
            errorMessage = BasePassError.map(error).localizedDescription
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
            }
        } catch {
            errorMessage = BasePassError.map(error).localizedDescription
        }
    }

    public func refreshSelectedTotp() async {
        guard let coordinator, !isLocked, let itemId = selectedCandidateId else { return }
        do {
            let now = UInt64(max(0, Int64(Date().timeIntervalSince1970)))
            activeTotp = try await coordinator.generateTotp(itemId: itemId, nowUnixSecs: now)
        } catch {
            errorMessage = BasePassError.map(error).localizedDescription
        }
    }

    public func copyConcealedSecret(_ value: String, label: String) {
        #if os(iOS)
        let expiry = Date().addingTimeInterval(30)
        UIPasteboard.general.setItems(
            [[UIPasteboard.typeAutomatic: value]],
            options: [
                .localOnly: true,
                .expirationDate: expiry,
            ]
        )
        #elseif os(macOS)
        let pb = NSPasteboard.general
        pb.clearContents()
        let item = NSPasteboardItem()
        item.setString(value, forType: .string)
        item.setData(Data(), forType: NSPasteboard.PasteboardType("org.nspasteboard.ConcealedType"))
        item.setData(Data(), forType: NSPasteboard.PasteboardType("org.nspasteboard.TransientType"))
        pb.writeObjects([item])
        #endif
        statusMessage = "\(label) copied (concealed, expires in 30s)."
    }

    public func syncAutoFillIdentities() async {
        guard !isLocked else {
            errorMessage = BasePassError.locked.localizedDescription
            return
        }
        do {
            try await CredentialIdentitySync.saveIdentities(passwords: candidates)
            statusMessage = "Synced \(candidates.count) AutoFill identity entry(s)."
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
