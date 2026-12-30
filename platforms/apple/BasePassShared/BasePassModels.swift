// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

import BasePassFFI
import Foundation

/// Redaction sentinel matching `basepass_crypto::secret::REDACTED`.
public let basePassRedactedPlaceholder = "[REDACTED]"

/// Non-secret credential candidate returned by `lookupForUri`.
public struct CredentialCandidate: Identifiable, Equatable, Hashable, Sendable {
    public let itemId: String
    public let vaultId: String
    public let title: String
    public let username: String?
    public let primaryDomain: String?
    public let hasTotp: Bool
    public let hasPasskey: Bool

    public var id: String { itemId }

    public init(
        itemId: String,
        vaultId: String = "",
        title: String,
        username: String? = nil,
        primaryDomain: String? = nil,
        hasTotp: Bool = false,
        hasPasskey: Bool = false
    ) {
        self.itemId = itemId
        self.vaultId = vaultId
        self.title = title
        self.username = username
        self.primaryDomain = primaryDomain
        self.hasTotp = hasTotp
        self.hasPasskey = hasPasskey
    }

    public init(ffi: FfiCredentialMatch) {
        self.itemId = ffi.itemId
        self.vaultId = ffi.vaultId
        self.title = ffi.title
        self.username = ffi.username
        self.primaryDomain = ffi.primaryDomain
        self.hasTotp = ffi.hasTotp
        self.hasPasskey = ffi.hasPasskey
    }
}

/// Revealed autofill credential payload returned by `revealCredential`.
///
/// `description` and `debugDescription` strictly redact `password` and `totpCode`.
public struct RevealedCredential: Equatable, Hashable, Sendable, CustomStringConvertible, CustomDebugStringConvertible {
    public let itemId: String
    public let username: String?
    public let password: String?
    public let totpCode: String?
    public let totpRemainingSecs: UInt32?

    public init(
        itemId: String,
        username: String? = nil,
        password: String? = nil,
        totpCode: String? = nil,
        totpRemainingSecs: UInt32? = nil
    ) {
        self.itemId = itemId
        self.username = username
        self.password = password
        self.totpCode = totpCode
        self.totpRemainingSecs = totpRemainingSecs
    }

    public init(ffi: FfiCredentialSecret) {
        self.itemId = ffi.itemId
        self.username = ffi.username
        self.password = ffi.password
        self.totpCode = ffi.totpCode
        self.totpRemainingSecs = ffi.totpRemainingSecs
    }

    public var description: String {
        debugDescription
    }

    public var debugDescription: String {
        let pwMarker = password == nil ? "nil" : basePassRedactedPlaceholder
        let totpMarker = totpCode == nil ? "nil" : basePassRedactedPlaceholder
        return "RevealedCredential(itemId: \(itemId), username: \(username ?? "nil"), password: \(pwMarker), totpCode: \(totpMarker), totpRemainingSecs: \(totpRemainingSecs.map(String.init) ?? "nil"))"
    }
}

/// Generated TOTP code returned by `generateTotp`.
///
/// `description` and `debugDescription` strictly redact `code`.
public struct GeneratedTotp: Equatable, Hashable, Sendable, CustomStringConvertible, CustomDebugStringConvertible {
    public let code: String
    public let remainingSecs: UInt32
    public let periodSecs: UInt32

    public init(code: String, remainingSecs: UInt32, periodSecs: UInt32 = 30) {
        self.code = code
        self.remainingSecs = remainingSecs
        self.periodSecs = periodSecs
    }

    public init(ffi: FfiTotpCode) {
        self.code = ffi.code
        self.remainingSecs = ffi.remainingSecs
        self.periodSecs = ffi.periodSecs
    }

    public var description: String {
        debugDescription
    }

    public var debugDescription: String {
        "GeneratedTotp(code: \(basePassRedactedPlaceholder), remainingSecs: \(remainingSecs), periodSecs: \(periodSecs))"
    }
}

/// WebAuthn credential creation input forwarded to `FfiVaultHandle.passkeyMakeCredential`.
public struct PasskeyCreateInput: Equatable, Hashable, Sendable {
    public let origin: String
    public let rpId: String
    public let rpName: String?
    public let userId: Data
    public let userName: String
    public let userDisplayName: String
    public let challenge: Data
    public let pubKeyCredParams: [Int32]
    public let userVerificationRequired: Bool

    public init(
        origin: String,
        rpId: String,
        rpName: String? = nil,
        userId: Data,
        userName: String,
        userDisplayName: String,
        challenge: Data,
        pubKeyCredParams: [Int32] = [],
        userVerificationRequired: Bool = true
    ) {
        self.origin = origin
        self.rpId = rpId
        self.rpName = rpName
        self.userId = userId
        self.userName = userName
        self.userDisplayName = userDisplayName
        self.challenge = challenge
        self.pubKeyCredParams = pubKeyCredParams
        self.userVerificationRequired = userVerificationRequired
    }

    public func toFfi() -> FfiPasskeyCreateRequest {
        FfiPasskeyCreateRequest(
            origin: origin,
            rpId: rpId,
            rpName: rpName,
            userId: userId,
            userName: userName,
            userDisplayName: userDisplayName,
            challenge: challenge,
            pubKeyCredParams: pubKeyCredParams,
            userVerificationRequired: userVerificationRequired
        )
    }
}

/// WebAuthn credential creation output returned by `FfiVaultHandle.passkeyMakeCredential`.
public struct PasskeyCreateOutput: Equatable, Hashable, Sendable {
    public let credentialId: Data
    public let attestationObject: Data
    public let clientDataJson: Data
    public let algorithm: Int32

    public init(
        credentialId: Data,
        attestationObject: Data,
        clientDataJson: Data,
        algorithm: Int32
    ) {
        self.credentialId = credentialId
        self.attestationObject = attestationObject
        self.clientDataJson = clientDataJson
        self.algorithm = algorithm
    }

    public init(ffi: FfiPasskeyCreateResponse) {
        self.credentialId = ffi.credentialId
        self.attestationObject = ffi.attestationObject
        self.clientDataJson = ffi.clientDataJson
        self.algorithm = ffi.algorithm
    }
}

/// WebAuthn assertion input forwarded to `FfiVaultHandle.passkeyGetAssertion`.
public struct PasskeyAssertionInput: Equatable, Hashable, Sendable {
    public let origin: String
    public let rpId: String
    public let challenge: Data
    public let allowCredentialIds: [Data]
    public let userVerificationRequired: Bool

    public init(
        origin: String,
        rpId: String,
        challenge: Data,
        allowCredentialIds: [Data] = [],
        userVerificationRequired: Bool = true
    ) {
        self.origin = origin
        self.rpId = rpId
        self.challenge = challenge
        self.allowCredentialIds = allowCredentialIds
        self.userVerificationRequired = userVerificationRequired
    }

    public func toFfi() -> FfiPasskeyAssertionRequest {
        FfiPasskeyAssertionRequest(
            origin: origin,
            rpId: rpId,
            challenge: challenge,
            allowCredentialIds: allowCredentialIds,
            userVerificationRequired: userVerificationRequired
        )
    }
}

/// WebAuthn assertion output returned by `FfiVaultHandle.passkeyGetAssertion`.
public struct PasskeyAssertionOutput: Equatable, Hashable, Sendable {
    public let credentialId: Data
    public let authenticatorData: Data
    public let clientDataJson: Data
    public let signature: Data
    public let userHandle: Data?

    public init(
        credentialId: Data,
        authenticatorData: Data,
        clientDataJson: Data,
        signature: Data,
        userHandle: Data? = nil
    ) {
        self.credentialId = credentialId
        self.authenticatorData = authenticatorData
        self.clientDataJson = clientDataJson
        self.signature = signature
        self.userHandle = userHandle
    }

    public init(ffi: FfiPasskeyAssertionResponse) {
        self.credentialId = ffi.credentialId
        self.authenticatorData = ffi.authenticatorData
        self.clientDataJson = ffi.clientDataJson
        self.signature = ffi.signature
        self.userHandle = ffi.userHandle
    }
}

/// WebAuthn credential creation input using a pre-hashed 32-byte SHA-256 `clientDataHash`
/// (Apple AutoFill / `ASPasskeyCredentialRequest`).
public struct PasskeyCreateWithHashInput: Equatable, Hashable, Sendable {
    public let origin: String
    public let rpId: String
    public let rpName: String?
    public let userId: Data
    public let userName: String
    public let userDisplayName: String
    public let clientDataHash: Data
    public let pubKeyCredParams: [Int32]
    public let userVerificationRequired: Bool

    public init(
        origin: String,
        rpId: String,
        rpName: String? = nil,
        userId: Data,
        userName: String,
        userDisplayName: String,
        clientDataHash: Data,
        pubKeyCredParams: [Int32] = [],
        userVerificationRequired: Bool = true
    ) {
        self.origin = origin
        self.rpId = rpId
        self.rpName = rpName
        self.userId = userId
        self.userName = userName
        self.userDisplayName = userDisplayName
        self.clientDataHash = clientDataHash
        self.pubKeyCredParams = pubKeyCredParams
        self.userVerificationRequired = userVerificationRequired
    }

    public func toFfi() -> FfiPasskeyCreateWithHashRequest {
        FfiPasskeyCreateWithHashRequest(
            origin: origin,
            rpId: rpId,
            rpName: rpName,
            userId: userId,
            userName: userName,
            userDisplayName: userDisplayName,
            clientDataHash: clientDataHash,
            pubKeyCredParams: pubKeyCredParams,
            userVerificationRequired: userVerificationRequired
        )
    }
}

/// WebAuthn assertion input using a pre-hashed 32-byte SHA-256 `clientDataHash`
/// (Apple AutoFill / `ASPasskeyCredentialRequest`).
public struct PasskeyAssertionWithHashInput: Equatable, Hashable, Sendable {
    public let origin: String
    public let rpId: String
    public let clientDataHash: Data
    public let allowCredentialIds: [Data]
    public let userVerificationRequired: Bool

    public init(
        origin: String,
        rpId: String,
        clientDataHash: Data,
        allowCredentialIds: [Data] = [],
        userVerificationRequired: Bool = true
    ) {
        self.origin = origin
        self.rpId = rpId
        self.clientDataHash = clientDataHash
        self.allowCredentialIds = allowCredentialIds
        self.userVerificationRequired = userVerificationRequired
    }

    public func toFfi() -> FfiPasskeyAssertionWithHashRequest {
        FfiPasskeyAssertionWithHashRequest(
            origin: origin,
            rpId: rpId,
            clientDataHash: clientDataHash,
            allowCredentialIds: allowCredentialIds,
            userVerificationRequired: userVerificationRequired
        )
    }
}

/// Frozen Seam W5-S1 vault client protocol enabling both live `FfiVaultHandle` execution
/// and deterministic mock-backed XCTest coverage in `BasePassUnitTests`.
public protocol BasePassVaultClient: Sendable {
    func isLocked() async -> Bool
    func lock() async throws
    func unlockWithPassword(_ password: String) async throws
    func lookupForUri(_ uri: String) async throws -> [CredentialCandidate]
    func revealCredential(itemId: String, nowUnixSecs: UInt64) async throws -> RevealedCredential
    func generateTotp(itemId: String, nowUnixSecs: UInt64) async throws -> GeneratedTotp
    func passkeyMakeCredential(_ request: PasskeyCreateInput, nowMs: Int64) async throws -> PasskeyCreateOutput
    func passkeyGetAssertion(_ request: PasskeyAssertionInput) async throws -> PasskeyAssertionOutput
    func passkeyMakeCredentialWithClientDataHash(_ request: PasskeyCreateWithHashInput, nowMs: Int64) async throws -> PasskeyCreateOutput
    func passkeyGetAssertionWithClientDataHash(_ request: PasskeyAssertionWithHashInput) async throws -> PasskeyAssertionOutput
    func close() async
}
