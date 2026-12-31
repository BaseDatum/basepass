// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

import ArxiphFFI
import Foundation

/// Swift error surface wrapping `ArxiphFFI.FfiError` and host-side Apple container/adapter errors.
///
/// Error descriptions never embed passwords, TOTP codes, private keys, or raw credential payloads.
public enum ArxiphError: Error, Equatable, Hashable, LocalizedError, Sendable {
    /// Vault is locked or its secret handles were invalidated (`E7200`/`E7201`).
    case locked
    /// Vault has no unlock method yet; the owner app must create a master password first.
    case unlockMethodNotConfigured
    /// Master password, biometric, or unlock credentials were rejected.
    case invalidCredentials(String)
    /// Requested vault item, TOTP secret, or passkey credential does not exist.
    case notFound(String)
    /// Host OS Keychain, App Group container, biometric availability, or I/O failure.
    case platform(String)
    /// WebAuthn / CTAP2 passkey validation, registration, assertion, or PRF failure.
    case passkey(String)
    /// Unexpected internal, schema, or Private Base engine failure.
    case internalError(String)
    /// Coordinator has no open vault handle attached.
    case vaultNotOpen

    public init(ffiError: FfiError) {
        switch ffiError {
        case .Locked:
            self = .locked
        case .UnlockMethodNotConfigured:
            self = .unlockMethodNotConfigured
        case let .InvalidCredentials(detail):
            self = .invalidCredentials(detail)
        case let .NotFound(detail):
            self = .notFound(detail)
        case let .Platform(detail):
            self = .platform(detail)
        case let .Passkey(detail):
            self = .passkey(detail)
        case let .Internal(detail):
            self = .internalError(detail)
        }
    }

    public static func map(_ error: Error) -> ArxiphError {
        if let arxiphError = error as? ArxiphError {
            return arxiphError
        }
        if let ffiError = error as? FfiError {
            return ArxiphError(ffiError: ffiError)
        }
        return .internalError(error.localizedDescription)
    }

    public var errorDescription: String? {
        switch self {
        case .locked:
            return "Vault is locked. Authenticate to access credentials."
        case .unlockMethodNotConfigured:
            return "This vault has no master password yet. Open Arxiph to create one before using AutoFill."
        case let .invalidCredentials(detail):
            return detail.isEmpty ? "Authentication failed." : detail
        case let .notFound(detail):
            return detail.isEmpty ? "Requested credential was not found." : detail
        case let .platform(detail):
            return detail.isEmpty ? "Apple platform security operation failed." : detail
        case let .passkey(detail):
            return detail.isEmpty ? "Passkey ceremony failed." : detail
        case let .internalError(detail):
            return detail.isEmpty ? "Internal vault error." : detail
        case .vaultNotOpen:
            return "Vault is not open."
        }
    }
}
