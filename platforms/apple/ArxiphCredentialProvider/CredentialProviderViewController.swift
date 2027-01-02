// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

import AuthenticationServices
import ArxiphFFI
import ArxiphShared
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
/// Links ONLY `ArxiphShared` + `ArxiphFFI` + `ArxiphTokens` (zero `rune` dependencies)
/// and configures Apple Keychain sharing in `.reader` mode to stay well below iOS AutoFill
/// memory limits (`< 25-30 MiB` RSS). Never logs passwords, TOTP codes, or passkey private keys.
public final class CredentialProviderViewController: ASCredentialProviderViewController {
    private static let logger = Logger(subsystem: "com.arxiph.ios.autofill", category: "credential-provider")

    /// `true` only after the user unlocked the vault interactively (master password or opted-in
    /// biometric) inside this extension process. Non-interactive AutoFill never returns a
    /// credential otherwise, even if a vault handle happens to report unlocked.
    private static let unlockState = InteractiveUnlockState()

    private let viewModel = CredentialProviderViewModel()
    private var appGroupConfig: ArxiphAppGroupConfig?
    private var coordinator: VaultCoordinator?
    private var biometricProvider: ArxiphAppleBiometricProvider?

    private var pendingServiceIdentifiers: [ASCredentialServiceIdentifier] = []
    private var pendingPasskeyParameters: ASPasskeyCredentialRequestParameters?
    private var pendingOneTimeCodeOnly = false
    private var pendingCredentialRequest: (any ASCredentialRequest)?
    private var pendingRegistrationRequest: ASPasskeyCredentialRequest?
    /// Login captured by an iOS 26.2+ save-password request, held until the user confirms.
    private var pendingSave: PendingSavePassword?

    #if os(iOS)
    private var hostingController: UIHostingController<CredentialProviderSheetView>?
    #elseif os(macOS)
    private var hostingController: NSHostingController<CredentialProviderSheetView>?
    #endif

    // MARK: - Lifecycle

    public override init(nibName nibNameOrNil: String?, bundle nibBundleOrNil: Bundle?) {
        Self.installSavePasswordHandlers()
        super.init(nibName: nibNameOrNil, bundle: nibBundleOrNil)
    }

    public required init?(coder: NSCoder) {
        Self.installSavePasswordHandlers()
        super.init(coder: coder)
    }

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
        Self.unlockState.reset()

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
        pendingSave = nil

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
        pendingSave = nil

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
        pendingSave = nil

        viewModel.mode = .credentialPicker
        viewModel.serviceSummary = summarizeServices(serviceIdentifiers)
        beginInteractiveUnlockAndLoad()
    }

    @available(iOS 17.0, macOS 14.0, *)
    public override func provideCredentialWithoutUserInteraction(
        for credentialRequest: any ASCredentialRequest
    ) {
        ensureExtensionBootstrapped()
        // Never hand out a credential without user interaction unless this process unlocked the
        // vault interactively; a vault that merely opened (e.g. without an unlock method) is
        // never trusted.
        guard Self.unlockState.isUnlockedInThisProcess else {
            cancelWithExtensionError(.userInteractionRequired)
            return
        }
        Task { @MainActor [weak self] in
            guard let self else { return }
            do {
                let vault = try await self.ensureVaultOpen()
                if await vault.isLocked() {
                    Self.unlockState.reset()
                    self.cancelWithExtensionError(.userInteractionRequired)
                    return
                }
                try await self.fulfillRequest(credentialRequest, using: vault)
            } catch ArxiphError.locked {
                Self.unlockState.reset()
                self.cancelWithExtensionError(.userInteractionRequired)
            } catch ArxiphError.unlockMethodNotConfigured {
                Self.unlockState.reset()
                self.cancelWithExtensionError(.userInteractionRequired)
            } catch ArxiphError.notFound {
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
        pendingSave = nil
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
        pendingSave = nil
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

    // MARK: - Save Password (iOS 26.2+)

    /// Registers the iOS 26.2 save-password entry points on this class.
    ///
    /// `prepareInterfaceForSavePasswordRequest:` and
    /// `performSavePasswordRequestWithoutUserInteractionIfPossible:` (`ASSavePasswordRequest`)
    /// only exist in the iOS 26.2+ SDK. They are added through the Objective-C runtime so the
    /// extension builds with older SDKs, and so a newer SDK's typed superclass declarations never
    /// clash with a Swift method carrying the same selector. Older systems never send them.
    private static func installSavePasswordHandlers() {
        #if os(iOS)
        _ = savePasswordHandlersInstalled
        #endif
    }

    #if os(iOS)
    private static let savePasswordHandlersInstalled: Void = {
        let prepare: @convention(block) (CredentialProviderViewController, NSObject) -> Void = { controller, request in
            MainActor.assumeIsolated {
                controller.prepareInterfaceForSavePassword(request)
            }
        }
        let performSilently: @convention(block) (CredentialProviderViewController, NSObject) -> Void = { controller, _ in
            MainActor.assumeIsolated {
                // Saving always shows the confirmation sheet (and the unlock it may need).
                controller.cancelWithExtensionError(.userInteractionRequired)
            }
        }
        class_addMethod(
            CredentialProviderViewController.self,
            NSSelectorFromString("prepareInterfaceForSavePasswordRequest:"),
            imp_implementationWithBlock(unsafeBitCast(prepare, to: AnyObject.self)),
            "v@:@"
        )
        class_addMethod(
            CredentialProviderViewController.self,
            NSSelectorFromString("performSavePasswordRequestWithoutUserInteractionIfPossible:"),
            imp_implementationWithBlock(unsafeBitCast(performSilently, to: AnyObject.self)),
            "v@:@"
        )
    }()
    #endif

    private func prepareInterfaceForSavePassword(_ request: NSObject) {
        ensureExtensionBootstrapped()
        guard let save = PendingSavePassword(request: request) else {
            Self.logger.error("Save-password request missing service identifier, credential, or URI")
            cancelWithExtensionError(.failed)
            return
        }

        pendingSave = save
        pendingCredentialRequest = nil
        pendingRegistrationRequest = nil
        pendingPasskeyParameters = nil
        pendingServiceIdentifiers = []
        pendingOneTimeCodeOnly = false

        viewModel.mode = .savePassword(service: save.serviceIdentifier, userName: save.username)
        viewModel.serviceSummary = save.title ?? save.serviceIdentifier
        beginInteractiveUnlockAndLoad()
    }

    private func handleConfirmSavePassword() {
        guard let save = pendingSave else {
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
                guard !(await vault.isLocked()) else { throw ArxiphError.locked }
                let saved = try await vault.saveLogin(
                    uri: save.uri,
                    username: save.username,
                    password: save.password,
                    title: save.title
                )
                self.pendingSave = nil
                if saved.action != .unchanged {
                    try? await CredentialIdentitySync.saveIdentities(passwords: [saved.candidate])
                }
                await self.closeVaultHandle()
                self.completeSavePasswordRequest()
            } catch {
                self.viewModel.errorMessage = ArxiphError.map(error).localizedDescription
            }
        }
    }

    /// `ASCredentialProviderExtensionContext.completeSavePasswordRequest(completionHandler:)`
    /// (iOS 26.2+), sent by selector for the same SDK reason as `installSavePasswordHandlers`.
    private func completeSavePasswordRequest() {
        let selector = NSSelectorFromString("completeSavePasswordRequestWithCompletionHandler:")
        guard extensionContext.responds(to: selector) else {
            cancelWithExtensionError(.failed)
            return
        }
        _ = extensionContext.perform(selector, with: nil)
    }

    public override func prepareInterfaceForExtensionConfiguration() {
        ensureExtensionBootstrapped()
        viewModel.mode = .configuration(
            appGroup: appGroupConfig?.appGroupIdentifier ?? ArxiphAppGroupConfig.appGroupIdentifier,
            keychainGroupConfigured: appGroupConfig?.keychainAccessGroup != nil
        )
        viewModel.isLocked = false
    }

    // MARK: - Bootstrap & UI Embedding

    private func ensureExtensionBootstrapped() {
        guard appGroupConfig == nil else { return }
        // Read-only extension role: reads shared Keychain items and never mutates them.
        let config = ArxiphBootstrap.configureProcess(
            role: .reader,
            registerRecoveryKeyStore: false
        )
        appGroupConfig = config
        let bio = ArxiphAppleBiometricProvider(accessGroup: config.keychainAccessGroup)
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
            onConfirmSavePassword: { [weak self] in
                self?.handleConfirmSavePassword()
            },
            onCompleteConfiguration: { [weak self] in
                self?.completeConfiguration()
            },
            onCancel: { [weak self] in
                self?.pendingSave = nil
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

    private var freshlyVerifiedUser: Bool = false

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
                                prompt: "Unlock Arxiph for AutoFill",
                                provider: bio
                            )
                            self.viewModel.isLocked = await vault.isLocked()
                            if !self.viewModel.isLocked {
                                self.freshlyVerifiedUser = true
                                Self.unlockState.markUnlocked()
                            }
                        } catch {
                            // Fall back cleanly to the Master Password sheet inside the extension.
                            self.viewModel.isLocked = true
                        }
                    }
                } else {
                    // An already-unlocked handle only counts when this process unlocked it.
                    self.viewModel.isLocked = !Self.unlockState.isUnlockedInThisProcess
                }

                if !self.viewModel.isLocked {
                    try await self.continueAfterUnlock(using: vault)
                }
            } catch {
                self.viewModel.errorMessage = ArxiphError.map(error).localizedDescription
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
                    self.freshlyVerifiedUser = true
                    Self.unlockState.markUnlocked()
                    try await self.continueAfterUnlock(using: vault)
                }
            } catch {
                self.viewModel.errorMessage = ArxiphError.map(error).localizedDescription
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
                    prompt: "Unlock Arxiph for AutoFill",
                    provider: bio
                )
                self.viewModel.isLocked = await vault.isLocked()
                if !self.viewModel.isLocked {
                    self.freshlyVerifiedUser = true
                    Self.unlockState.markUnlocked()
                    try await self.continueAfterUnlock(using: vault)
                }
            } catch {
                self.viewModel.errorMessage = ArxiphError.map(error).localizedDescription
            }
        }
    }

    private func continueAfterUnlock(using vault: VaultCoordinator) async throws {
        if let pendingRequest = pendingCredentialRequest {
            try await fulfillRequest(pendingRequest, using: vault)
            return
        }
        if pendingRegistrationRequest != nil || pendingSave != nil {
            // Stay on the registration / save confirmation screen until the user confirms.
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
                        userVerificationRequired: params.userVerificationPreference == .required,
                        userVerified: self.freshlyVerifiedUser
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
                self.viewModel.errorMessage = ArxiphError.map(error).localizedDescription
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
                    userVerificationRequired: registrationRequest.userVerificationPreference == .required,
                    userVerified: self.freshlyVerifiedUser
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
                self.viewModel.errorMessage = ArxiphError.map(error).localizedDescription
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
                throw ArxiphError.notFound("Credential identity missing recordIdentifier")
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
                userVerificationRequired: passkeyRequest.userVerificationPreference == .required,
                userVerified: self.freshlyVerifiedUser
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
                throw ArxiphError.notFound("One-time code identity missing recordIdentifier")
            }
            let totp = try await engine.fulfillOneTimeCode(itemId: itemId)
            let credential = ASOneTimeCodeCredential(code: totp.code)
            await closeVaultHandle()
            extensionContext.completeOneTimeCodeRequest(using: credential, completionHandler: nil)
            return
        }

        throw ArxiphError.platform("Unsupported ASCredentialRequest type")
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
        identifiers.first?.identifier ?? "Arxiph Vault"
    }

    private func copyConcealedTotpToPasteboard(_ code: String) {
        ArxiphPasteboardHelper.copyConcealed(code)
    }
}

/// Fields of an iOS 26.2 `ASSavePasswordRequest`, read through Objective-C key-value coding
/// (`serviceIdentifier`, `credential`, `title`) because the installed SDK may predate the class.
private struct PendingSavePassword {
    let serviceIdentifier: String
    let uri: String
    let username: String
    let password: String
    let title: String?

    init?(request: NSObject) {
        guard let service = request.value(forKey: "serviceIdentifier") as? ASCredentialServiceIdentifier,
              let credential = request.value(forKey: "credential") as? ASPasswordCredential,
              !credential.password.isEmpty,
              let uri = CredentialServiceMapper.uri(for: service)
        else {
            return nil
        }
        serviceIdentifier = service.identifier
        self.uri = uri
        username = credential.user
        password = credential.password
        let rawTitle = (request.value(forKey: "title") as? String)?
            .trimmingCharacters(in: .whitespacesAndNewlines)
        title = rawTitle?.isEmpty == false ? rawTitle : nil
    }
}

/// Process-wide record of an interactive unlock inside this AutoFill extension process.
private final class InteractiveUnlockState: @unchecked Sendable {
    private let lock = NSLock()
    private var unlocked = false

    var isUnlockedInThisProcess: Bool {
        lock.lock()
        defer { lock.unlock() }
        return unlocked
    }

    func markUnlocked() {
        lock.lock()
        unlocked = true
        lock.unlock()
    }

    func reset() {
        lock.lock()
        unlocked = false
        lock.unlock()
    }
}
