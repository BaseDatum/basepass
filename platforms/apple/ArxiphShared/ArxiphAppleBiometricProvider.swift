// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

import ArxiphFFI
import Foundation
import os

#if canImport(Security) && canImport(LocalAuthentication)
import LocalAuthentication
import Security
#endif

/// Native Apple Keychain (`SecAccessControlCreateWithFlags`) + `LocalAuthentication` (`LAContext`)
/// biometric provider conforming to `ArxiphFFI.FfiBiometricProvider`.
///
/// Keychain items are protected with `kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly` and
/// `.biometryCurrentSet` (so Face ID / Touch ID enrollment changes invalidate stored slots),
/// scoped to the resolved shared `kSecAttrAccessGroup` when signed. Secret bytes are never logged.
public final class ArxiphAppleBiometricProvider: FfiBiometricProvider, @unchecked Sendable {
    private static let blobMagic = Data([0x42, 0x50, 0x41, 0x4B]) // "BPAK"
    private static let blobVersion: UInt8 = 0x01
    private static let expectedSecretLength = 32

    private static let logger = Logger(subsystem: "com.arxiph.ios", category: "biometric")

    private let serviceName: String
    private let accessGroup: String?

    public init(
        serviceName: String = "com.arxiph.biometric",
        accessGroup: String? = nil
    ) {
        self.serviceName = serviceName
        if let accessGroup, ArxiphAppGroupConfig.validateResolvedAccessGroup(accessGroup) {
            self.accessGroup = accessGroup
        } else {
            self.accessGroup = nil
        }
    }

    public func isAvailable() -> Bool {
        #if canImport(Security) && canImport(LocalAuthentication)
        let context = LAContext()
        var authError: NSError?
        if context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &authError) {
            return true
        }
        guard let nsError = authError, nsError.domain == LAErrorDomain else {
            return false
        }
        // Biometry lockout still indicates enrolled hardware (passcode clears lockout).
        return LAError.Code(rawValue: nsError.code) == .biometryLockout
        #else
        return false
        #endif
    }

    public func sealSecret(label: String, prompt: String, secret: Data) throws -> Data {
        guard !label.isEmpty else {
            throw FfiError.InvalidCredentials(detail: "biometric slot label must not be empty")
        }
        guard secret.count == Self.expectedSecretLength else {
            throw FfiError.InvalidCredentials(detail: "biometric unlock secret must be exactly 32 bytes")
        }

        #if canImport(Security) && canImport(LocalAuthentication)
        guard isAvailable() else {
            throw FfiError.Platform(detail: "biometric hardware is unavailable or not enrolled on this Apple device")
        }

        // Enrollment must be confirmed by a real Face ID / Touch ID scan before any key is
        // stored. The first evaluation also shows the system Face ID permission prompt
        // (`NSFaceIDUsageDescription`). A failed or cancelled scan throws, so Private Base never
        // writes the biometric slot and nothing is saved in the Keychain.
        try confirmBiometricScan(prompt: prompt)

        var cfError: Unmanaged<CFError>?
        guard let accessControl = SecAccessControlCreateWithFlags(
            kCFAllocatorDefault,
            kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly,
            .biometryCurrentSet,
            &cfError
        ) else {
            let reason = cfError?.takeRetainedValue().localizedDescription
                ?? "failed to create SecAccessControl"
            throw FfiError.Platform(detail: reason)
        }

        // Remove any prior item in this slot before inserting the freshly sealed secret.
        try deleteSecret(label: label)

        var query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: serviceName,
            kSecAttrAccount as String: label,
            kSecAttrAccessControl as String: accessControl,
            kSecAttrSynchronizable as String: kCFBooleanFalse as Any,
            kSecValueData as String: secret,
        ]
        if let accessGroup {
            query[kSecAttrAccessGroup as String] = accessGroup
        }

        let status = SecItemAdd(query as CFDictionary, nil)
        guard status == errSecSuccess else {
            Self.logger.error("Apple Keychain biometric seal failed (OSStatus \(status, privacy: .public))")
            throw mapSecurityStatus(status, operation: "seal")
        }

        // Persist only a non-secret slot marker in `.privatebase-lock`; the 32-byte key stays
        // exclusively in the biometric-protected Keychain item.
        var marker = Data()
        marker.append(Self.blobMagic)
        marker.append(Self.blobVersion)
        marker.append(Data(label.utf8))
        return marker
        #else
        throw FfiError.Platform(detail: "Apple Security / LocalAuthentication unavailable on this platform")
        #endif
    }

    #if canImport(Security) && canImport(LocalAuthentication)
    /// Run `LAContext.evaluatePolicy(.deviceOwnerAuthenticationWithBiometrics)` and block until
    /// the user finishes the scan. Called from the Rust vault worker thread, never the main thread.
    private func confirmBiometricScan(prompt: String) throws {
        let context = LAContext()
        // Biometrics only: no device-passcode fallback button during enrollment.
        context.localizedFallbackTitle = ""
        let trimmed = prompt.trimmingCharacters(in: .whitespacesAndNewlines)
        let reason = trimmed.isEmpty ? "Confirm to turn on biometric unlock for Arxiph" : trimmed

        let done = DispatchSemaphore(value: 0)
        var scanError: Error?
        var succeeded = false
        context.evaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, localizedReason: reason) { ok, error in
            succeeded = ok
            scanError = error
            done.signal()
        }
        done.wait()
        guard succeeded else {
            throw Self.mapScanError(scanError)
        }
    }

    private static func mapScanError(_ error: Error?) -> FfiError {
        guard let laError = error as? LAError else {
            return .InvalidCredentials(detail: "biometric authentication failed")
        }
        switch laError.code {
        case .userCancel, .systemCancel, .appCancel, .userFallback:
            return .InvalidCredentials(detail: "biometric authentication cancelled by user")
        case .authenticationFailed:
            return .InvalidCredentials(detail: "biometric authentication failed: not recognized")
        case .biometryNotAvailable, .biometryNotEnrolled, .passcodeNotSet:
            return .Platform(detail: "biometric unlock unavailable: not set up on this device")
        case .biometryLockout:
            return .Platform(detail: "biometric unlock unavailable: locked out, unlock the device with its passcode first")
        default:
            return .InvalidCredentials(detail: "biometric authentication failed (LAError \(laError.code.rawValue))")
        }
    }
    #endif

    public func unsealSecret(label: String, prompt: String, sealed: Data) throws -> Data {
        guard !label.isEmpty else {
            throw FfiError.InvalidCredentials(detail: "biometric slot label must not be empty")
        }
        guard sealed.count >= 5,
              sealed.prefix(4) == Self.blobMagic,
              sealed[sealed.startIndex + 4] == Self.blobVersion
        else {
            throw FfiError.InvalidCredentials(detail: "invalid Apple biometric slot marker")
        }
        let storedLabel = String(decoding: sealed.dropFirst(5), as: UTF8.self)
        guard storedLabel == label else {
            throw FfiError.InvalidCredentials(detail: "biometric slot marker does not match requested label")
        }

        #if canImport(Security) && canImport(LocalAuthentication)
        let context = LAContext()
        let trimmedPrompt = prompt.trimmingCharacters(in: .whitespacesAndNewlines)
        context.localizedReason = trimmedPrompt.isEmpty
            ? "Authenticate to unlock Arxiph vault"
            : trimmedPrompt
        // Disallow silent device-passcode downgrade; vault has its own master password fallback.
        context.localizedFallbackTitle = ""

        var query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: serviceName,
            kSecAttrAccount as String: label,
            kSecAttrSynchronizable as String: kCFBooleanFalse as Any,
            kSecReturnData as String: kCFBooleanTrue as Any,
            kSecMatchLimit as String: kSecMatchLimitOne,
            kSecUseAuthenticationContext as String: context,
        ]
        if let accessGroup {
            query[kSecAttrAccessGroup as String] = accessGroup
        }

        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        guard status == errSecSuccess else {
            Self.logger.notice("Apple Keychain biometric unseal failed (OSStatus \(status, privacy: .public))")
            throw mapSecurityStatus(status, operation: "unseal")
        }
        guard let data = item as? Data, data.count == Self.expectedSecretLength else {
            throw FfiError.InvalidCredentials(detail: "Keychain returned unexpected biometric secret length")
        }
        return data
        #else
        throw FfiError.Platform(detail: "Apple Security / LocalAuthentication unavailable on this platform")
        #endif
    }

    public func deleteSecret(label: String) throws {
        guard !label.isEmpty else { return }
        #if canImport(Security) && canImport(LocalAuthentication)
        var query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: serviceName,
            kSecAttrAccount as String: label,
            kSecAttrSynchronizable as String: kCFBooleanFalse as Any,
        ]
        if let accessGroup {
            query[kSecAttrAccessGroup as String] = accessGroup
        }
        let status = SecItemDelete(query as CFDictionary)
        if status != errSecSuccess && status != errSecItemNotFound {
            throw mapSecurityStatus(status, operation: "delete")
        }
        #endif
    }

    #if canImport(Security) && canImport(LocalAuthentication)
    private func mapSecurityStatus(_ status: OSStatus, operation: String) -> FfiError {
        if status == errSecMissingEntitlement, let accessGroup {
            return .Platform(
                detail: "Apple Keychain biometric \(operation) denied for access group '\(accessGroup)' (missing entitlement or unsigned build)"
            )
        }
        switch status {
        case errSecUserCanceled:
            return .InvalidCredentials(detail: "biometric authentication cancelled by user")
        case errSecAuthFailed, errSecInteractionNotAllowed:
            return .InvalidCredentials(detail: "biometric authentication failed (OSStatus \(status))")
        case errSecItemNotFound:
            return .InvalidCredentials(detail: "biometric key missing or invalidated by enrollment change")
        case errSecNotAvailable:
            return .Platform(detail: "Apple Keychain biometric services unavailable (OSStatus \(status))")
        default:
            let detail = SecCopyErrorMessageString(status, nil) as String? ?? "OSStatus \(status)"
            return .Platform(detail: "Apple Keychain biometric \(operation) failed: \(detail)")
        }
    }
    #endif
}
