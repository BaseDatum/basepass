// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

import AuthenticationServices
import BasePassFFI
import BasePassShared
import Foundation
import SwiftUI
import os

#if os(iOS)
import UIKit
#elseif os(macOS)
import AppKit
#endif

/// AutoFill & Passkey Credential Provider extension (`ASCredentialProviderViewController`).
///
/// Links ONLY `BasePassShared` + `BasePassFFI` + `BasePassTokens` (zero `rune` dependencies)
/// and configures Apple Keychain sharing in `.reader` mode to stay well below iOS AutoFill
/// memory limits (`< 25-30 MiB` RSS). Never logs passwords, TOTP codes, or passkey private keys.
public final class CredentialProviderViewController: ASCredentialProviderViewController {
    private static let logger = Logger(subsystem: "io.basepass", category: "credential-provider")

    private let viewModel = CredentialProviderViewModel()
    private var appGroupConfig: BasePassAppGroupConfig?
    private var coordinator: VaultCoordinator?
    private var biometricProvider: BasePassAppleBiometricProvider?

    private var pendingServiceIdentifiers: [ASCredentialServiceIdentifier] = []
    private var pendingPasskeyParameters: ASPasskeyCredentialRequestParameters?
    private var pendingOneTimeCodeOnly = false
    private var pendingCredentialRequest: (any ASCredentialRequest)?
    private var pendingRegistrationRequest: ASPasskeyCredentialRequest?

    #if os(iOS)
    private var hostingController: UIHostingController<CredentialProviderSheetView>?
    #elseif os(macOS)
    private var hostingController: NSHostingController<CredentialProviderSheetView>?
    #endif

    // MARK: - Lifecycle

    #if os(macOS)
    public override func loadView() {
        self.view = NSView(frame: NSRect(x: 0, y: 0, width: 420, height: 520))
    }
    #endif

    public override func viewDidLoad() {
        super.viewDidLoad()
        ensureExtensionBootstrapped()
        embedSheetView()
    }

    #if os(iOS)
    public override func didReceiveMemoryWarning() {
        super.didReceiveMemoryWarning()
        Self.logger.notice(
            "Received iOS memory warning in CredentialProviderViewController; locking vault and dropping cached candidates"
        )
        // Immediately drop transient candidate arrays and mark the sheet locked so no stale
        // credential metadata stays resident under iOS Jetsam pressure.
        viewModel.candidates.removeAll(keepingCapacity: false)
        viewModel.isLocked = true

        let activeCoordinator = coordinator
        Task { @MainActor [weak self] in
            guard let activeCoordinator else { return }
            try? await activeCoordinator.lock()
            self?.viewModel.isLocked = true
        }
    }
    #endif

    // MARK: - ASCredentialProviderViewController Overrides

    public override func prepareCredentialList(
        for serviceIdentifiers: [ASCredentialServiceIdentifier]
    ) {
        ensureExtensionBootstrapped()
        pendingServiceIdentifiers = serviceIdentifiers
        pendingPasskeyParameters = nil
        pendingOneTimeCodeOnly = false
        pendingCredentialRequest = nil
        pendingRegistrationRequest = nil

        viewModel.mode = .credentialPicker
        viewModel.serviceSummary = summarizeServices(serviceIdentifiers)
        beginInteractiveUnlockAndLoad()
    }

    @available(iOS 17.0, macOS 14.0, *)
    public override func prepareCredentialList(
        for serviceIdentifiers: [ASCredentialServiceIdentifier],
        requestParameters: ASPasskeyCredentialRequestParameters
    ) {
        ensureExtensionBootstrapped()
        pendingServiceIdentifiers = serviceIdentifiers
        pendingPasskeyParameters = requestParameters
        pendingOneTimeCodeOnly = false
        pendingCredentialRequest = nil
        pendingRegistrationRequest = nil

        viewModel.mode = .credentialPicker
        viewModel.serviceSummary = requestParameters.relyingPartyIdentifier
        beginInteractiveUnlockAndLoad()
    }

    @available(iOS 18.0, macOS 15.0, *)
    public override func prepareOneTimeCodeCredentialList(
        for serviceIdentifiers: [ASCredentialServiceIdentifier]
    ) {
        ensureExtensionBootstrapped()
        pendingServiceIdentifiers = serviceIdentifiers
        pendingPasskeyParameters = nil
        pendingOneTimeCodeOnly = true
        pendingCredentialRequest = nil
        pendingRegistrationRequest = nil

        viewModel.mode = .credentialPicker
        viewModel.serviceSummary = summarizeServices(serviceIdentifiers)
        beginInteractiveUnlockAndLoad()
    }

    @available(iOS 17.0, macOS 14.0, *)
    public override func provideCredentialWithoutUserInteraction(
        for credentialRequest: any ASCredentialRequest
    ) {
        ensureExtensionBootstrapped()
        Task { @MainActor [weak self] in
            guard let self else { return }
            do {
                let vault = try await self.ensureVaultOpen()
                if await vault.isLocked() {
                    self.cancelWithExtensionError(.userInteractionRequired)
                    return
                }
                try await self.fulfillRequest(credentialRequest, using: vault)
            } catch BasePassError.locked {
                self.cancelWithExtensionError(.userInteractionRequired)
            } catch BasePassError.notFound {
                self.cancelWithExtensionError(.credentialIdentityNotFound)
            } catch {
                Self.logger.error("Non-interactive AutoFill failed: \(error.localizedDescription, privacy: .public)")
                self.cancelWithExtensionError(.failed)
            }
        }
    }

    @available(iOS 17.0, macOS 14.0, *)
    public override func prepareInterfaceToProvideCredential(
        for credentialRequest: any ASCredentialRequest
    ) {
        ensureExtensionBootstrapped()
        pendingCredentialRequest = credentialRequest
        pendingRegistrationRequest = nil
        pendingPasskeyParameters = nil
        pendingServiceIdentifiers = []
        pendingOneTimeCodeOnly = false

        viewModel.mode = .unlockForRequest
        viewModel.serviceSummary = credentialRequest.credentialIdentity.serviceIdentifier.identifier
        beginInteractiveUnlockAndLoad()
    }

    @available(iOS 17.0, macOS 14.0, *)
    public override func prepareInterface(
        forPasskeyRegistration registrationRequest: any ASCredentialRequest
    ) {
        ensureExtensionBootstrapped()
        guard let passkeyRequest = registrationRequest as? ASPasskeyCredentialRequest,
              let identity = passkeyRequest.credentialIdentity as? ASPasskeyCredentialIdentity
        else {
            cancelWithExtensionError(.failed)
            return
        }

        pendingRegistrationRequest = passkeyRequest
        pendingCredentialRequest = nil
        pendingPasskeyParameters = nil
        pendingServiceIdentifiers = []
        pendingOneTimeCodeOnly = false

        viewModel.mode = .passkeyRegistration(
            relyingParty: identity.relyingPartyIdentifier,
            userName: identity.userName
        )
        viewModel.serviceSummary = identity.relyingPartyIdentifier
        beginInteractiveUnlockAndLoad()
    }

    public override func prepareInterfaceForExtensionConfiguration() {
        ensureExtensionBootstrapped()
        viewModel.mode = .configuration(
            appGroup: appGroupConfig?.appGroupIdentifier ?? BasePassAppGroupConfig.appGroupIdentifier,
            keychainGroupConfigured: appGroupConfig?.keychainAccessGroup != nil
        )
        viewModel.isLocked = false
    }

    // MARK: - Bootstrap & UI Embedding

    private func ensureExtensionBootstrapped() {
        guard appGroupConfig == nil else { return }
        // Read-only extension role: reads shared Keychain items and never mutates them.
        let config = BasePassBootstrap.configureProcess(
            role: .reader,
            registerRecoveryKeyStore: false
        )
        appGroupConfig = config
        let bio = BasePassAppleBiometricProvider(accessGroup: config.keychainAccessGroup)
        biometricProvider = bio
        viewModel.isBiometricAvailable = bio.isAvailable()
    }

    private func embedSheetView() {
        guard hostingController == nil else { return }
        let rootView = CredentialProviderSheetView(
            viewModel: viewModel,
            onUnlockWithPassword: { [weak self] password in
                self?.handleMasterPasswordUnlock(password)
            },
            onUnlockWithBiometric: { [weak self] in
                self?.handleBiometricUnlock()
            },
            onSelectCandidate: { [weak self] candidate in
                self?.handleCandidateSelection(candidate)
            },
            onConfirmPasskeyRegistration: { [weak self] in
                self?.handleConfirmPasskeyRegistration()
            },
            onCompleteConfiguration: { [weak self] in
                self?.completeConfiguration()
            },
            onCancel: { [weak self] in
                self?.cancelAndClose(.userCanceled)
            }
        )

        #if os(iOS)
        let host = UIHostingController(rootView: rootView)
        addChild(host)
        host.view.translatesAutoresizingMaskIntoConstraints = false
        view.addSubview(host.view)
        NSLayoutConstraint.activate([
            host.view.leadingAnchor.constraint(equalTo: view.leadingAnchor),
            host.view.trailingAnchor.constraint(equalTo: view.trailingAnchor),
            host.view.topAnchor.constraint(equalTo: view.topAnchor),
            host.view.bottomAnchor.constraint(equalTo: view.bottomAnchor),
        ])
        host.didMove(toParent: self)
        hostingController = host
        #elseif os(macOS)
        let host = NSHostingController(rootView: rootView)
        addChild(host)
        host.view.translatesAutoresizingMaskIntoConstraints = false
        view.addSubview(host.view)
        NSLayoutConstraint.activate([
            host.view.leadingAnchor.constraint(equalTo: view.leadingAnchor),
            host.view.trailingAnchor.constraint(equalTo: view.trailingAnchor),
            host.view.topAnchor.constraint(equalTo: view.topAnchor),
            host.view.bottomAnchor.constraint(equalTo: view.bottomAnchor),
        ])
        hostingController = host
        #endif
    }

    // MARK: - Vault Lifecycle & Interactive Auth

    private func ensureVaultOpen() async throws -> VaultCoordinator {
        if let existing = coordinator {
            return existing
        }
        let opened = try await VaultCoordinator.openSharedVault()
        coordinator = opened
        return opened
    }

    private func beginInteractiveUnlockAndLoad() {
        Task { @MainActor [weak self] in
            guard let self else { return }
            self.viewModel.isBusy = true
            self.viewModel.errorMessage = nil
            defer { self.viewModel.isBusy = false }

            do {
                let vault = try await self.ensureVaultOpen()
                if await vault.isLocked() {
                    self.viewModel.isLocked = true
                    if let bio = self.biometricProvider, bio.isAvailable() {
                        do {
                            try await vault.unlockWithBiometric(
                                prompt: "Unlock BasePass for AutoFill",
                                provider: bio
                            )
                            self.viewModel.isLocked = await vault.isLocked()
                        } catch {
                            // Fall back cleanly to the Master Password sheet inside the extension.
                            self.viewModel.isLocked = true
                        }
                    }
                } else {
                    self.viewModel.isLocked = false
                }

                if !self.viewModel.isLocked {
                    try await self.continueAfterUnlock(using: vault)
                }
            } catch {
                self.viewModel.errorMessage = BasePassError.map(error).localizedDescription
            }
        }
    }

    private func handleMasterPasswordUnlock(_ password: String) {
        Task { @MainActor [weak self] in
            guard let self else { return }
            self.viewModel.isBusy = true
            self.viewModel.errorMessage = nil
            defer { self.viewModel.isBusy = false }

            do {
                let vault = try await self.ensureVaultOpen()
                try await vault.unlockWithPassword(password)
                self.viewModel.isLocked = await vault.isLocked()
                if !self.viewModel.isLocked {
                    try await self.continueAfterUnlock(using: vault)
                }
            } catch {
                self.viewModel.errorMessage = BasePassError.map(error).localizedDescription
            }
        }
    }

    private func handleBiometricUnlock() {
        guard let bio = biometricProvider, bio.isAvailable() else {
            viewModel.errorMessage = "Biometrics are unavailable on this device."
            return
        }
        Task { @MainActor [weak self] in
            guard let self else { return }
            self.viewModel.isBusy = true
            self.viewModel.errorMessage = nil
            defer { self.viewModel.isBusy = false }

            do {
                let vault = try await self.ensureVaultOpen()
                try await vault.unlockWithBiometric(
                    prompt: "Unlock BasePass for AutoFill",
                    provider: bio
                )
                self.viewModel.isLocked = await vault.isLocked()
                if !self.viewModel.isLocked {
                    try await self.continueAfterUnlock(using: vault)
                }
            } catch {
                self.viewModel.errorMessage = BasePassError.map(error).localizedDescription
            }
        }
    }

    private func continueAfterUnlock(using vault: VaultCoordinator) async throws {
        if let pendingRequest = pendingCredentialRequest {
            try await fulfillRequest(pendingRequest, using: vault)
            return
        }
        if pendingRegistrationRequest != nil {
            // Stay on the registration confirmation screen until the user explicitly confirms.
            return
        }

        let engine = CredentialProviderEngine(client: vault)
        var pairs = pendingServiceIdentifiers.map { (identifier: $0.identifier, isDomain: $0.type == .domain) }
        if let rpId = pendingPasskeyParameters?.relyingPartyIdentifier, !rpId.isEmpty {
            pairs.insert((identifier: rpId, isDomain: true), at: 0)
        }
        let matches = try await engine.lookupCandidates(serviceIdentifiers: pairs)
        viewModel.candidates = pendingOneTimeCodeOnly ? matches.filter(\.hasTotp) : matches
    }

    // MARK: - Selection & Fulfillment

    private func handleCandidateSelection(_ candidate: CredentialCandidate) {
        Task { @MainActor [weak self] in
            guard let self else { return }
            self.viewModel.isBusy = true
            self.viewModel.errorMessage = nil
            defer { self.viewModel.isBusy = false }

            do {
                let vault = try await self.ensureVaultOpen()
                let engine = CredentialProviderEngine(client: vault)

                if self.pendingOneTimeCodeOnly {
                    if #available(iOS 18.0, macOS 15.0, *) {
                        let totp = try await engine.fulfillOneTimeCode(itemId: candidate.itemId)
                        let credential = ASOneTimeCodeCredential(code: totp.code)
                        await self.closeVaultHandle()
                        self.extensionContext.completeOneTimeCodeRequest(
                            using: credential,
                            completionHandler: nil
                        )
                        return
                    }
                }

                if candidate.hasPasskey, let params = self.pendingPasskeyParameters {
                    let assertion = try await engine.fulfillPasskeyAssertion(
                        relyingParty: params.relyingPartyIdentifier,
                        clientDataHash: params.clientDataHash,
                        allowCredentialIds: params.allowedCredentials,
                        userVerificationRequired: params.userVerificationPreference == .required
                    )
                    let credential = ASPasskeyAssertionCredential(
                        userHandle: assertion.userHandle ?? Data(),
                        relyingParty: params.relyingPartyIdentifier,
                        signature: assertion.signature,
                        clientDataHash: params.clientDataHash,
                        authenticatorData: assertion.authenticatorData,
                        credentialID: assertion.credentialId
                    )
                    await self.closeVaultHandle()
                    self.extensionContext.completeAssertionRequest(
                        using: credential,
                        completionHandler: nil
                    )
                    return
                }

                let payload = try await engine.fulfillPasswordFill(itemId: candidate.itemId)
                if let totpCode = payload.totpCode {
                    self.copyConcealedTotpToPasteboard(totpCode)
                }
                let passwordCredential = ASPasswordCredential(
                    user: payload.username,
                    password: payload.password
                )
                await self.closeVaultHandle()
                self.extensionContext.completeRequest(
                    withSelectedCredential: passwordCredential,
                    completionHandler: nil
                )
            } catch {
                self.viewModel.errorMessage = BasePassError.map(error).localizedDescription
            }
        }
    }

    private func handleConfirmPasskeyRegistration() {
        guard let registrationRequest = pendingRegistrationRequest,
              let identity = registrationRequest.credentialIdentity as? ASPasskeyCredentialIdentity
        else {
            cancelAndClose(.failed)
            return
        }

        Task { @MainActor [weak self] in
            guard let self else { return }
            self.viewModel.isBusy = true
            self.viewModel.errorMessage = nil
            defer { self.viewModel.isBusy = false }

            do {
                let vault = try await self.ensureVaultOpen()
                let engine = CredentialProviderEngine(client: vault)
                let algorithms = registrationRequest.supportedAlgorithms.map {
                    Int32(truncatingIfNeeded: $0.rawValue)
                }
                let created = try await engine.fulfillPasskeyRegistration(
                    relyingParty: identity.relyingPartyIdentifier,
                    userName: identity.userName,
                    userDisplayName: identity.userName,
                    userHandle: identity.userHandle,
                    clientDataHash: registrationRequest.clientDataHash,
                    supportedAlgorithms: algorithms,
                    userVerificationRequired: registrationRequest.userVerificationPreference == .required
                )

                let descriptor = PasskeyIdentityDescriptor(
                    relyingPartyIdentifier: identity.relyingPartyIdentifier,
                    userName: identity.userName,
                    credentialID: created.credentialId,
                    userHandle: identity.userHandle,
                    recordIdentifier: identity.recordIdentifier
                )
                try? await CredentialIdentitySync.saveIdentities(passwords: [], passkeys: [descriptor])

                let responseCredential = ASPasskeyRegistrationCredential(
                    relyingParty: identity.relyingPartyIdentifier,
                    clientDataHash: registrationRequest.clientDataHash,
                    credentialID: created.credentialId,
                    attestationObject: created.attestationObject
                )
                await self.closeVaultHandle()
                self.extensionContext.completeRegistrationRequest(
                    using: responseCredential,
                    completionHandler: nil
                )
            } catch {
                self.viewModel.errorMessage = BasePassError.map(error).localizedDescription
            }
        }
    }

    @available(iOS 17.0, macOS 14.0, *)
    private func fulfillRequest(
        _ credentialRequest: any ASCredentialRequest,
        using vault: VaultCoordinator
    ) async throws {
        let engine = CredentialProviderEngine(client: vault)

        if let passwordRequest = credentialRequest as? ASPasswordCredentialRequest,
           let identity = passwordRequest.credentialIdentity as? ASPasswordCredentialIdentity
        {
            guard let itemId = identity.recordIdentifier, !itemId.isEmpty else {
                throw BasePassError.notFound("Credential identity missing recordIdentifier")
            }
            let payload = try await engine.fulfillPasswordFill(itemId: itemId)
            if let totpCode = payload.totpCode {
                copyConcealedTotpToPasteboard(totpCode)
            }
            let credential = ASPasswordCredential(user: payload.username, password: payload.password)
            await closeVaultHandle()
            extensionContext.completeRequest(withSelectedCredential: credential, completionHandler: nil)
            return
        }

        if let passkeyRequest = credentialRequest as? ASPasskeyCredentialRequest,
           let identity = passkeyRequest.credentialIdentity as? ASPasskeyCredentialIdentity
        {
            let allowList = identity.credentialID.isEmpty ? [] : [identity.credentialID]
            let assertion = try await engine.fulfillPasskeyAssertion(
                relyingParty: identity.relyingPartyIdentifier,
                clientDataHash: passkeyRequest.clientDataHash,
                allowCredentialIds: allowList,
                userVerificationRequired: passkeyRequest.userVerificationPreference == .required
            )
            let credential = ASPasskeyAssertionCredential(
                userHandle: assertion.userHandle ?? identity.userHandle,
                relyingParty: identity.relyingPartyIdentifier,
                signature: assertion.signature,
                clientDataHash: passkeyRequest.clientDataHash,
                authenticatorData: assertion.authenticatorData,
                credentialID: assertion.credentialId
            )
            await closeVaultHandle()
            extensionContext.completeAssertionRequest(using: credential, completionHandler: nil)
            return
        }

        if #available(iOS 18.0, macOS 15.0, *),
           let otpRequest = credentialRequest as? ASOneTimeCodeCredentialRequest,
           let identity = otpRequest.credentialIdentity as? ASOneTimeCodeCredentialIdentity
        {
            guard let itemId = identity.recordIdentifier, !itemId.isEmpty else {
                throw BasePassError.notFound("One-time code identity missing recordIdentifier")
            }
            let totp = try await engine.fulfillOneTimeCode(itemId: itemId)
            let credential = ASOneTimeCodeCredential(code: totp.code)
            await closeVaultHandle()
            extensionContext.completeOneTimeCodeRequest(using: credential, completionHandler: nil)
            return
        }

        throw BasePassError.platform("Unsupported ASCredentialRequest type")
    }

    private func completeConfiguration() {
        Task { @MainActor [weak self] in
            guard let self else { return }
            await self.closeVaultHandle()
            self.extensionContext.completeExtensionConfigurationRequest()
        }
    }

    private func cancelAndClose(_ code: ASExtensionError.Code) {
        Task { @MainActor [weak self] in
            guard let self else { return }
            await self.closeVaultHandle()
            self.cancelWithExtensionError(code)
        }
    }

    private func cancelWithExtensionError(_ code: ASExtensionError.Code) {
        let error = NSError(domain: ASExtensionErrorDomain, code: code.rawValue)
        extensionContext.cancelRequest(withError: error)
    }

    private func closeVaultHandle() async {
        let active = coordinator
        coordinator = nil
        await active?.close()
    }

    private func summarizeServices(_ identifiers: [ASCredentialServiceIdentifier]) -> String {
        identifiers.first?.identifier ?? "BasePass Vault"
    }

    private func copyConcealedTotpToPasteboard(_ code: String) {
        #if os(iOS)
        UIPasteboard.general.setItems(
            [[UIPasteboard.typeAutomatic: code]],
            options: [
                .localOnly: true,
                .expirationDate: Date().addingTimeInterval(30),
            ]
        )
        #elseif os(macOS)
        let pb = NSPasteboard.general
        pb.clearContents()
        let item = NSPasteboardItem()
        item.setString(code, forType: .string)
        item.setData(Data(), forType: NSPasteboard.PasteboardType("org.nspasteboard.ConcealedType"))
        item.setData(Data(), forType: NSPasteboard.PasteboardType("org.nspasteboard.TransientType"))
        pb.writeObjects([item])
        #endif
    }
}
