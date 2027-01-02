// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

import ArxiphFFI
import Foundation

/// Redaction sentinel matching `arxiph_crypto::secret::REDACTED`.
public let arxiphRedactedPlaceholder = "[REDACTED]"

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
        let pwMarker = password == nil ? "nil" : arxiphRedactedPlaceholder
        let totpMarker = totpCode == nil ? "nil" : arxiphRedactedPlaceholder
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
        "GeneratedTotp(code: \(arxiphRedactedPlaceholder), remainingSecs: \(remainingSecs), periodSecs: \(periodSecs))"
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
    public let userVerified: Bool

    public init(
        origin: String,
        rpId: String,
        rpName: String? = nil,
        userId: Data,
        userName: String,
        userDisplayName: String,
        challenge: Data,
        pubKeyCredParams: [Int32] = [],
        userVerificationRequired: Bool = true,
        userVerified: Bool = false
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
        self.userVerified = userVerified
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
            userVerificationRequired: userVerificationRequired,
            userVerified: userVerified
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
    public let userVerified: Bool

    public init(
        origin: String,
        rpId: String,
        challenge: Data,
        allowCredentialIds: [Data] = [],
        userVerificationRequired: Bool = true,
        userVerified: Bool = false
    ) {
        self.origin = origin
        self.rpId = rpId
        self.challenge = challenge
        self.allowCredentialIds = allowCredentialIds
        self.userVerificationRequired = userVerificationRequired
        self.userVerified = userVerified
    }

    public func toFfi() -> FfiPasskeyAssertionRequest {
        FfiPasskeyAssertionRequest(
            origin: origin,
            rpId: rpId,
            challenge: challenge,
            allowCredentialIds: allowCredentialIds,
            userVerificationRequired: userVerificationRequired,
            userVerified: userVerified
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
    public let userVerified: Bool

    public init(
        origin: String,
        rpId: String,
        rpName: String? = nil,
        userId: Data,
        userName: String,
        userDisplayName: String,
        clientDataHash: Data,
        pubKeyCredParams: [Int32] = [],
        userVerificationRequired: Bool = true,
        userVerified: Bool = false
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
        self.userVerified = userVerified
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
            userVerificationRequired: userVerificationRequired,
            userVerified: userVerified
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
    public let userVerified: Bool

    public init(
        origin: String,
        rpId: String,
        clientDataHash: Data,
        allowCredentialIds: [Data] = [],
        userVerificationRequired: Bool = true,
        userVerified: Bool = false
    ) {
        self.origin = origin
        self.rpId = rpId
        self.clientDataHash = clientDataHash
        self.allowCredentialIds = allowCredentialIds
        self.userVerificationRequired = userVerificationRequired
        self.userVerified = userVerified
    }

    public func toFfi() -> FfiPasskeyAssertionWithHashRequest {
        FfiPasskeyAssertionWithHashRequest(
            origin: origin,
            rpId: rpId,
            clientDataHash: clientDataHash,
            allowCredentialIds: allowCredentialIds,
            userVerificationRequired: userVerificationRequired,
            userVerified: userVerified
        )
    }
}

/// Non-secret result of saving a login from the AutoFill save-password prompt (`saveLogin`).
public struct SavedLogin: Equatable, Hashable, Sendable {
    public enum Action: Equatable, Hashable, Sendable {
        /// A new login item was created.
        case created
        /// An existing login for the same site and username got the new password.
        case updated
        /// An existing login for the same site and username already had this password.
        case unchanged
        /// The vault was locked; the login was sealed under the vault's post-quantum public key
        /// and queued for background ingestion after the next unlock.
        case queued
    }

    public let action: Action
    /// The saved login as an AutoFill candidate (for `ASCredentialIdentityStore`).
    public let candidate: CredentialCandidate

    public init(ffi: FfiSaveLoginResult) {
        switch ffi.action {
        case .created: self.action = .created
        case .updated: self.action = .updated
        case .unchanged: self.action = .unchanged
        case .queued: self.action = .queued
        }
        self.candidate = CredentialCandidate(
            itemId: ffi.itemId,
            title: ffi.title,
            username: ffi.username,
            primaryDomain: ffi.primaryDomain
        )
    }
}

/// Non-secret vault item list/search summary returned by `listItems` and `searchItems` (Seam §4.7).
public struct VaultItemSummary: Identifiable, Equatable, Hashable, Sendable {
    public let itemId: String
    public let vaultId: String
    public let itemType: String
    public let title: String
    public let subtitle: String?
    public let primaryDomain: String?
    public let favorite: Bool
    public let hasTotp: Bool
    public let hasPasskey: Bool
    public let updatedAtMs: UInt64
    public let deletedAtMs: UInt64?

    public var id: String { itemId }

    public init(ffi: FfiItemSummary) {
        self.itemId = ffi.itemId
        self.vaultId = ffi.vaultId
        self.itemType = ffi.itemType
        self.title = ffi.title
        self.subtitle = ffi.subtitle
        self.primaryDomain = ffi.primaryDomain
        self.favorite = ffi.favorite
        self.hasTotp = ffi.hasTotp
        self.hasPasskey = ffi.hasPasskey
        self.updatedAtMs = ffi.updatedAtMs
        self.deletedAtMs = ffi.deletedAtMs
    }

    public func asCredentialCandidate() -> CredentialCandidate {
        CredentialCandidate(
            itemId: itemId,
            vaultId: vaultId,
            title: title,
            username: subtitle,
            primaryDomain: primaryDomain,
            hasTotp: hasTotp,
            hasPasskey: hasPasskey
        )
    }
}

/// Editable vault item draft for mobile create/read/update flows (Seam §4.7).
///
/// `description` and `debugDescription` strictly redact `password`, `totpUri`, and `notes`.
public struct VaultItemDraft: Equatable, Hashable, Sendable, CustomStringConvertible, CustomDebugStringConvertible {
    public var itemId: String?
    public var itemType: String
    public var title: String
    public var username: String?
    public var password: String?
    public var urls: [String]
    public var totpUri: String?
    public var notes: String?
    public var tags: [String]
    public var favorite: Bool

    public init(
        itemId: String? = nil,
        itemType: String = "login",
        title: String = "",
        username: String? = nil,
        password: String? = nil,
        urls: [String] = [],
        totpUri: String? = nil,
        notes: String? = nil,
        tags: [String] = [],
        favorite: Bool = false
    ) {
        self.itemId = itemId
        self.itemType = itemType
        self.title = title
        self.username = username
        self.password = password
        self.urls = urls
        self.totpUri = totpUri
        self.notes = notes
        self.tags = tags
        self.favorite = favorite
    }

    public init(ffi: FfiItemDraft) {
        self.itemId = ffi.itemId
        self.itemType = ffi.itemType
        self.title = ffi.title
        self.username = ffi.username
        self.password = ffi.password
        self.urls = ffi.urls
        self.totpUri = ffi.totpUri
        self.notes = ffi.notes
        self.tags = ffi.tags
        self.favorite = ffi.favorite
    }

    public func toFfi() -> FfiItemDraft {
        FfiItemDraft(
            itemId: itemId,
            itemType: itemType,
            title: title,
            username: username,
            password: password,
            urls: urls,
            totpUri: totpUri,
            notes: notes,
            tags: tags,
            favorite: favorite
        )
    }

    public var description: String { debugDescription }

    public var debugDescription: String {
        let pw = password == nil ? "nil" : arxiphRedactedPlaceholder
        let totp = totpUri == nil ? "nil" : arxiphRedactedPlaceholder
        let note = notes == nil ? "nil" : arxiphRedactedPlaceholder
        return "VaultItemDraft(itemId: \(itemId ?? "nil"), itemType: \(itemType), title: \(title), username: \(username ?? "nil"), password: \(pw), totpUri: \(totp), notes: \(note))"
    }
}

/// Point-in-time sync observability snapshot (Seam §4.7).
public struct VaultSyncStatus: Equatable, Hashable, Sendable {
    public let connectedPeers: UInt32
    public let isStuck: Bool
    public let fullySynced: Bool
    public let parkedChanges: UInt64
    public let activeConditions: UInt32

    public init(ffi: FfiSyncStatus) {
        self.connectedPeers = ffi.connectedPeers
        self.isStuck = ffi.isStuck
        self.fullySynced = ffi.fullySynced
        self.parkedChanges = ffi.parkedChanges
        self.activeConditions = ffi.activeConditions
    }
}

/// Summary returned by bounded catch-up (`syncForAtMostMs`; Seam §4.7).
public struct VaultSyncWindowReport: Equatable, Hashable, Sendable {
    public let completed: Bool
    public let budgetExhausted: Bool
    public let resumed: Bool
    public let recordsSent: UInt64
    public let recordsReceived: UInt64
    public let elapsedMs: UInt64
    public let lastError: String?

    public init(ffi: FfiSyncWindowReport) {
        self.completed = ffi.completed
        self.budgetExhausted = ffi.budgetExhausted
        self.resumed = ffi.resumed
        self.recordsSent = ffi.recordsSent
        self.recordsReceived = ffi.recordsReceived
        self.elapsedMs = ffi.elapsedMs
        self.lastError = ffi.lastError
    }
}

/// Push wake registration payload (`apns`, `fcm`, `unified_push`, `off`; Seam §4.7).
public struct VaultWakeConfig: Equatable, Hashable, Sendable, CustomStringConvertible, CustomDebugStringConvertible {
    public let channel: String
    public let token: String
    public let bundleOrPackage: String
    public let apnsSandbox: Bool

    public init(channel: String, token: String, bundleOrPackage: String, apnsSandbox: Bool) {
        self.channel = channel
        self.token = token
        self.bundleOrPackage = bundleOrPackage
        self.apnsSandbox = apnsSandbox
    }

    public func toFfi() -> FfiWakeConfig {
        FfiWakeConfig(
            channel: channel,
            token: token,
            bundleOrPackage: bundleOrPackage,
            apnsSandbox: apnsSandbox
        )
    }

    public var description: String { debugDescription }

    public var debugDescription: String {
        "VaultWakeConfig(channel: \(channel), token: \(arxiphRedactedPlaceholder), bundleOrPackage: \(bundleOrPackage), apnsSandbox: \(apnsSandbox))"
    }
}

/// Frozen Seam W5-S1 vault client protocol enabling both live `FfiVaultHandle` execution
/// and deterministic mock-backed XCTest coverage in `ArxiphUnitTests`.
public protocol ArxiphVaultClient: Sendable {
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
