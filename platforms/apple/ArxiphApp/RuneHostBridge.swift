// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

import ArxiphShared
import Foundation
import os
import SwiftUI

#if os(iOS)
import ArxiphRuneHost
import AuthenticationServices
import LocalAuthentication
import UIKit
#endif

/// Host bridge seam embedding Anomaly Rune's `RuneHostView` (`ArxiphRuneHost.xcframework`)
/// inside `ArxiphApp` while keeping `ArxiphShared`, `ArxiphFFI`, and `ArxiphCredentialProvider`
/// 100% Rune-free.
public protocol ArxiphRuneHostBridge: Sendable {
    /// Returns `true` when the embedded `RuneView` Metal surface is linked and available.
    var isRuneSurfaceAvailable: Bool { get }
}

/// Default production host bridge: mounts the real Rune `arxiph-app` surface on iOS.
public struct DefaultRuneHostBridge: ArxiphRuneHostBridge {
    public init() {}

    public var isRuneSurfaceAvailable: Bool {
        #if os(iOS)
        return true
        #else
        return false
        #endif
    }
}

#if os(iOS)
private struct AutoFillSyncRowDTO: Decodable {
    let item_id: String
    let username: String
    let domain: String
}

/// Process-wide bridge wiring iOS native capabilities (App Group vault storage, shared Keychain
/// access group, Face ID / Touch ID `LAContext`, Apple Passkey PRF `ASAuthorizationController`,
/// iCloud backup exclusion, and `ASCredentialIdentityStore` AutoFill sync) into `arxiph-ios-host`.
public final class ArxiphRuneNativeBridge: @unchecked Sendable {
    public static let shared = ArxiphRuneNativeBridge()

    private static let logger = Logger(subsystem: "com.arxiph.ios", category: "rune-host")

    private let lock = NSLock()
    private var configured = false
    private var mounted = false
    private var biometricProvider = ArxiphAppleBiometricProvider()
    private var passkeyAuthenticator = ArxiphApplePasskeyAuthenticator {
        ArxiphRuneNativeBridge.activePresentationAnchor()
    }
    private var pendingApnsTokenHex: String?
    private var pendingApnsSandbox = false

    public let viewHandle = RuneViewHandle()
    private weak var activeScanner: InviteScannerViewController?

    private init() {}

    public var isMounted: Bool {
        lock.lock()
        defer { lock.unlock() }
        return mounted
    }

    public func configure(appGroupConfig: ArxiphAppGroupConfig) {
        lock.lock()
        if configured {
            lock.unlock()
            return
        }
        configured = true
        let bioProvider = ArxiphAppleBiometricProvider(accessGroup: appGroupConfig.keychainAccessGroup)
        biometricProvider = bioProvider
        passkeyAuthenticator = ArxiphApplePasskeyAuthenticator {
            ArxiphRuneNativeBridge.activePresentationAnchor()
        }
        lock.unlock()

        let vaultPath: String
        do {
            let vaultURL = try ArxiphAppGroupConfig.ensureVaultDatabaseURL()
            ArxiphAppGroupConfig.excludeSensitiveSidecarsFromBackup(vaultURL: vaultURL)
            vaultPath = vaultURL.path
        } catch {
            Self.logger.error("Failed to prepare App Group vault URL: \(error.localizedDescription, privacy: .public)")
            vaultPath = ArxiphAppGroupConfig.vaultDatabasePath() ?? ""
        }

        let dataDirPath = ArxiphAppGroupConfig.resolveContainerURL()?.path ?? ""
        let keychainGroup = appGroupConfig.keychainAccessGroup
        let bioLabel = Self.detectBiometricLabel()

        vaultPath.withCString { vaultC in
            dataDirPath.withCString { dataDirC in
                bioLabel.withCString { bioLabelC in
                    let registerWithGroup: (UnsafePointer<CChar>?) -> Void = { groupC in
                        var callbacks = ArxiphIosNativeCallbacks(
                            vault_db_path_utf8: vaultC,
                            app_data_dir_utf8: dataDirC,
                            keychain_access_group_utf8: groupC,
                            biometric_label_utf8: bioLabelC,
                            biometric_is_available: {
                                ArxiphRuneNativeBridge.shared.biometricIsAvailable()
                            },
                            biometric_seal: { slot, prompt, secretPtr, secretLen, outPtr, outLen, outErr in
                                ArxiphRuneNativeBridge.shared.biometricSeal(
                                    slot: slot,
                                    prompt: prompt,
                                    secretPtr: secretPtr,
                                    secretLen: secretLen,
                                    outPtr: outPtr,
                                    outLen: outLen,
                                    outErr: outErr
                                )
                            },
                            biometric_unseal: { slot, prompt, sealedPtr, sealedLen, outPtr, outLen, outErr in
                                ArxiphRuneNativeBridge.shared.biometricUnseal(
                                    slot: slot,
                                    prompt: prompt,
                                    sealedPtr: sealedPtr,
                                    sealedLen: sealedLen,
                                    outPtr: outPtr,
                                    outLen: outLen,
                                    outErr: outErr
                                )
                            },
                            biometric_delete: { slot, outErr in
                                ArxiphRuneNativeBridge.shared.biometricDelete(slot: slot, outErr: outErr)
                            },
                            passkey_supports_prf: {
                                ArxiphRuneNativeBridge.shared.passkeySupportsPrf()
                            },
                            passkey_create_json: { req, outJson, outErr in
                                ArxiphRuneNativeBridge.shared.passkeyCreateJson(
                                    req: req,
                                    outJson: outJson,
                                    outErr: outErr
                                )
                            },
                            passkey_get_json: { req, outJson, outErr in
                                ArxiphRuneNativeBridge.shared.passkeyGetJson(
                                    req: req,
                                    outJson: outJson,
                                    outErr: outErr
                                )
                            },
                            on_backup_exclude: { pathC in
                                guard let pathC else { return }
                                let path = String(cString: pathC)
                                ArxiphAppGroupConfig.excludeSensitiveSidecarsFromBackup(
                                    vaultURL: URL(fileURLWithPath: path)
                                )
                            },
                            on_autofill_sync: { jsonC in
                                guard let jsonC else { return }
                                let json = String(cString: jsonC)
                                ArxiphRuneNativeBridge.handleAutoFillSync(json: json)
                            },
                            free_bytes: { ptr, _ in
                                if let ptr {
                                    free(ptr)
                                }
                            },
                            free_cstr: { ptr in
                                if let ptr {
                                    free(ptr)
                                }
                            },
                            open_invite_scanner: {
                                ArxiphRuneNativeBridge.shared.presentInviteScanner()
                            },
                            on_invite_scan_status: { recovered, total, phase, link, textC in
                                let text = textC.map { String(cString: $0) } ?? ""
                                ArxiphRuneNativeBridge.shared.updateInviteScan(
                                    InviteScanOverlayStatus(
                                        recovered: recovered,
                                        total: total,
                                        phase: InviteScanOverlayStatus.Phase(rawValue: phase) ?? .scanning,
                                        link: InviteScanOverlayStatus.Link(rawValue: link) ?? .connecting,
                                        text: text
                                    )
                                )
                            }
                        )
                        arxiph_ios_rune_configure(&callbacks)
                    }

                    if let keychainGroup {
                        keychainGroup.withCString { groupC in
                            registerWithGroup(groupC)
                        }
                    } else {
                        registerWithGroup(nil)
                    }
                }
            }
        }
    }

    @MainActor
    public func createView() -> UnsafeMutableRawPointer? {
        let raw = arxiph_ios_rune_create_view()
        if raw != nil {
            lock.lock()
            mounted = true
            let tokenHex = pendingApnsTokenHex
            let sandbox = pendingApnsSandbox
            lock.unlock()

            if let tokenHex, !tokenHex.isEmpty {
                _ = sendApnsTokenToWorker(tokenHex: tokenHex, sandbox: sandbox)
            }
            #if DEBUG
            presentInviteScannerPreviewIfRequested()
            #endif
        }
        return raw
    }

    // MARK: - Invite Scanner

    /// Present the native camera scanner above the Rune surface (Step 2b "Scan Invite").
    fileprivate func presentInviteScanner(previewStatus: InviteScanOverlayStatus? = nil) {
        DispatchQueue.main.async { [self] in
            guard activeScanner == nil, let presenter = Self.topViewController() else { return }
            let scanner = InviteScannerViewController(previewStatus: previewStatus)
            scanner.onClose = { [weak self] in
                self?.activeScanner = nil
                self?.viewHandle.wake()
            }
            activeScanner = scanner
            presenter.present(scanner, animated: true)
        }
    }

    /// Mirror the Rust scan status into the scanner overlay (called on the vault worker thread).
    fileprivate func updateInviteScan(_ status: InviteScanOverlayStatus) {
        DispatchQueue.main.async { [self] in
            activeScanner?.apply(status)
            viewHandle.wake()
        }
    }

    #if DEBUG
    /// Simulator snapshot hook (`-ArxiphInviteScannerPreview`): show the scanner overlay with a
    /// fixed progress state over a placeholder instead of the camera.
    public func presentInviteScannerPreviewIfRequested() {
        guard ProcessInfo.processInfo.arguments.contains("-ArxiphInviteScannerPreview") else { return }
        presentInviteScanner(
            previewStatus: InviteScanOverlayStatus(
                recovered: 23,
                total: 54,
                phase: .scanning,
                link: .connected,
                text: ""
            )
        )
    }
    #endif

    @MainActor
    private static func topViewController() -> UIViewController? {
        let window = UIApplication.shared.connectedScenes
            .compactMap { $0 as? UIWindowScene }
            .flatMap(\.windows)
            .first(where: \.isKeyWindow)
        var top = window?.rootViewController
        while let presented = top?.presentedViewController {
            top = presented
        }
        return top
    }

    @discardableResult
    public func lockVault() -> Bool {
        let ok = arxiph_ios_rune_lock()
        if ok {
            viewHandle.wake()
        }
        return ok
    }

    /// Lock the vault, stop all sync, and close its SQLite database so iOS can suspend the app
    /// without terminating it for a file lock held in the App Group container (`0xdead10cc`).
    /// Blocks until the Rust worker acknowledges (max 20 s): never call on the main thread.
    @discardableResult
    public func suspendVault() -> Bool {
        dispatchPrecondition(condition: .notOnQueue(.main))
        let closed = arxiph_ios_rune_suspend()
        if !closed {
            Self.logger.error("vault database did not close before suspension")
        }
        viewHandle.wake()
        return closed
    }

    /// Reopen the vault closed by `suspendVault()` (it reopens sealed, so the lock screen
    /// shows). Blocks until acknowledged: never call on the main thread.
    @discardableResult
    public func resumeVault() -> Bool {
        dispatchPrecondition(condition: .notOnQueue(.main))
        let reopened = arxiph_ios_rune_resume()
        viewHandle.wake()
        return reopened
    }

    @discardableResult
    public func registerApnsToken(_ tokenData: Data, sandbox: Bool) -> Bool {
        let hex = tokenData.map { String(format: "%02x", $0) }.joined()
        lock.lock()
        pendingApnsTokenHex = hex
        pendingApnsSandbox = sandbox
        lock.unlock()
        return sendApnsTokenToWorker(tokenHex: hex, sandbox: sandbox)
    }

    /// Deliver a silent push to the Rust worker and block until it is handled (a suspended vault
    /// is reopened locked and closed again). Never call on the main thread.
    @discardableResult
    public func handleSilentPush(userInfo: [AnyHashable: Any]) -> Bool {
        dispatchPrecondition(condition: .notOnQueue(.main))
        guard let jsonData = try? JSONSerialization.data(withJSONObject: userInfo, options: []),
              let jsonString = String(data: jsonData, encoding: .utf8)
        else {
            return false
        }
        let ok = jsonString.withCString { cstr in
            arxiph_ios_rune_handle_push_wake(cstr)
        }
        if ok {
            viewHandle.wake()
        }
        return ok
    }

    /// Run a bounded catch-up sync and block until it finishes (a suspended vault is reopened
    /// locked and closed again). Never call on the main thread.
    @discardableResult
    public func runBoundedSync(maxMs: UInt64 = 25_000) -> Bool {
        dispatchPrecondition(condition: .notOnQueue(.main))
        let ok = arxiph_ios_rune_run_bounded_sync(maxMs)
        if ok {
            viewHandle.wake()
        }
        return ok
    }

    private func sendApnsTokenToWorker(tokenHex: String, sandbox: Bool) -> Bool {
        let bundleId = Bundle.main.bundleIdentifier ?? "com.arxiph.ios"
        return tokenHex.withCString { tokenC in
            bundleId.withCString { bundleC in
                arxiph_ios_rune_register_apns(tokenC, bundleC, sandbox)
            }
        }
    }

    // MARK: - Native Biometric & Passkey Callbacks

    private func biometricIsAvailable() -> Bool {
        lock.lock()
        let provider = biometricProvider
        lock.unlock()
        return provider.isAvailable()
    }

    private func biometricSeal(
        slot: UnsafePointer<CChar>?,
        prompt: UnsafePointer<CChar>?,
        secretPtr: UnsafePointer<UInt8>?,
        secretLen: Int,
        outPtr: UnsafeMutablePointer<UnsafeMutablePointer<UInt8>?>?,
        outLen: UnsafeMutablePointer<Int>?,
        outErr: UnsafeMutablePointer<UnsafeMutablePointer<CChar>?>?
    ) -> Bool {
        guard let slot, let prompt, let secretPtr, secretLen > 0 else {
            Self.writeCString("Invalid biometric seal arguments", to: outErr)
            return false
        }
        lock.lock()
        let provider = biometricProvider
        lock.unlock()
        do {
            let sealed = try provider.sealSecret(
                label: String(cString: slot),
                prompt: String(cString: prompt),
                secret: Data(bytes: secretPtr, count: secretLen)
            )
            Self.writeBytes(sealed, to: outPtr, len: outLen)
            return true
        } catch {
            Self.writeCString(Self.describe(error), to: outErr)
            return false
        }
    }

    private func biometricUnseal(
        slot: UnsafePointer<CChar>?,
        prompt: UnsafePointer<CChar>?,
        sealedPtr: UnsafePointer<UInt8>?,
        sealedLen: Int,
        outPtr: UnsafeMutablePointer<UnsafeMutablePointer<UInt8>?>?,
        outLen: UnsafeMutablePointer<Int>?,
        outErr: UnsafeMutablePointer<UnsafeMutablePointer<CChar>?>?
    ) -> Bool {
        guard let slot, let prompt, let sealedPtr, sealedLen > 0 else {
            Self.writeCString("Invalid biometric unseal arguments", to: outErr)
            return false
        }
        lock.lock()
        let provider = biometricProvider
        lock.unlock()
        do {
            let secret = try provider.unsealSecret(
                label: String(cString: slot),
                prompt: String(cString: prompt),
                sealed: Data(bytes: sealedPtr, count: sealedLen)
            )
            Self.writeBytes(secret, to: outPtr, len: outLen)
            return true
        } catch {
            Self.writeCString(Self.describe(error), to: outErr)
            return false
        }
    }

    private func biometricDelete(
        slot: UnsafePointer<CChar>?,
        outErr: UnsafeMutablePointer<UnsafeMutablePointer<CChar>?>?
    ) -> Bool {
        guard let slot else { return true }
        lock.lock()
        let provider = biometricProvider
        lock.unlock()
        do {
            try provider.deleteSecret(label: String(cString: slot))
            return true
        } catch {
            Self.writeCString(Self.describe(error), to: outErr)
            return false
        }
    }

    private func passkeySupportsPrf() -> Bool {
        lock.lock()
        let auth = passkeyAuthenticator
        lock.unlock()
        return auth.supportsPrf()
    }

    private func passkeyCreateJson(
        req: UnsafePointer<CChar>?,
        outJson: UnsafeMutablePointer<UnsafeMutablePointer<CChar>?>?,
        outErr: UnsafeMutablePointer<UnsafeMutablePointer<CChar>?>?
    ) -> Bool {
        guard let req else {
            Self.writeCString("Missing passkey creation JSON", to: outErr)
            return false
        }
        lock.lock()
        let auth = passkeyAuthenticator
        lock.unlock()
        do {
            let response = try auth.createCredentialJson(requestJson: String(cString: req))
            Self.writeCString(response, to: outJson)
            return true
        } catch {
            Self.writeCString(error.localizedDescription, to: outErr)
            return false
        }
    }

    private func passkeyGetJson(
        req: UnsafePointer<CChar>?,
        outJson: UnsafeMutablePointer<UnsafeMutablePointer<CChar>?>?,
        outErr: UnsafeMutablePointer<UnsafeMutablePointer<CChar>?>?
    ) -> Bool {
        guard let req else {
            Self.writeCString("Missing passkey assertion JSON", to: outErr)
            return false
        }
        lock.lock()
        let auth = passkeyAuthenticator
        lock.unlock()
        do {
            let response = try auth.getAssertionJson(requestJson: String(cString: req))
            Self.writeCString(response, to: outJson)
            return true
        } catch {
            Self.writeCString(error.localizedDescription, to: outErr)
            return false
        }
    }

    private static func handleAutoFillSync(json: String) {
        guard let data = json.data(using: .utf8),
              let rows = try? JSONDecoder().decode([AutoFillSyncRowDTO].self, from: data)
        else {
            return
        }
        let candidates = rows.map { row in
            CredentialCandidate(
                itemId: row.item_id,
                title: row.domain.isEmpty ? row.username : row.domain,
                username: row.username.isEmpty ? nil : row.username,
                primaryDomain: row.domain.isEmpty ? nil : row.domain,
                hasTotp: false,
                hasPasskey: false
            )
        }
        Task.detached(priority: .utility) {
            do {
                try await CredentialIdentitySync.replaceIdentities(passwords: candidates)
            } catch {
                Self.logger.notice("AutoFill identity store sync skipped/failed: \(error.localizedDescription, privacy: .public)")
            }
        }
    }

    private static func detectBiometricLabel() -> String {
        let context = LAContext()
        var error: NSError?
        _ = context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &error)
        switch context.biometryType {
        case .faceID:
            return "Face ID"
        case .touchID:
            return "Touch ID"
        case .opticID:
            return "Optic ID"
        default:
            return "Face ID"
        }
    }

    /// Error text forwarded to Rust: keeps `FfiError` associated details (e.g. "cancelled by
    /// user") that a generic `localizedDescription` would drop.
    private static func describe(_ error: Error) -> String {
        if let localized = error as? LocalizedError, let text = localized.errorDescription, !text.isEmpty {
            return text
        }
        return String(describing: error)
    }

    private static func writeCString(
        _ value: String,
        to dest: UnsafeMutablePointer<UnsafeMutablePointer<CChar>?>?
    ) {
        guard let dest else { return }
        dest.pointee = value.withCString { strdup($0) }
    }

    private static func writeBytes(
        _ data: Data,
        to destPtr: UnsafeMutablePointer<UnsafeMutablePointer<UInt8>?>?,
        len destLen: UnsafeMutablePointer<Int>?
    ) {
        guard let destPtr, let destLen else { return }
        let count = data.count
        destLen.pointee = count
        guard count > 0, let raw = malloc(count) else {
            destPtr.pointee = nil
            return
        }
        data.copyBytes(to: raw.assumingMemoryBound(to: UInt8.self), count: count)
        destPtr.pointee = raw.assumingMemoryBound(to: UInt8.self)
    }

    private nonisolated static func activePresentationAnchor() -> ASPresentationAnchor? {
        if Thread.isMainThread {
            return MainActor.assumeIsolated {
                UIApplication.shared.connectedScenes
                    .compactMap { $0 as? UIWindowScene }
                    .flatMap(\.windows)
                    .first(where: \.isKeyWindow)
            }
        }
        return DispatchQueue.main.sync {
            UIApplication.shared.connectedScenes
                .compactMap { $0 as? UIWindowScene }
                .flatMap(\.windows)
                .first(where: \.isKeyWindow)
        }
    }
}
#endif

/// Container view mounting the real embedded `RuneHostView` (`crates/arxiph-app`) on iOS,
/// falling back to `fallback` ONLY if the Rune surface is unavailable or fails to initialize.
public struct RuneHostContainerView<Fallback: View>: View {
    private let bridge: any ArxiphRuneHostBridge
    private let fallback: () -> Fallback
    @State private var runeInitFailed = false

    public init(
        bridge: any ArxiphRuneHostBridge,
        @ViewBuilder fallback: @escaping () -> Fallback
    ) {
        self.bridge = bridge
        self.fallback = fallback
    }

    public var body: some View {
        #if os(iOS)
        if bridge.isRuneSurfaceAvailable && !runeInitFailed {
            RuneHostView(
                factory: { ArxiphRuneNativeBridge.shared.createView() },
                handle: ArxiphRuneNativeBridge.shared.viewHandle,
                onFactoryFailure: {
                    runeInitFailed = true
                }
            )
            .ignoresSafeArea()
        } else {
            fallback()
        }
        #else
        fallback()
        #endif
    }
}
