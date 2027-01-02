// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

import Foundation
import os
#if canImport(AuthenticationServices)
import AuthenticationServices
#endif

/// Non-secret passkey identity descriptor used to register discoverable passkeys in Apple's
/// `ASCredentialIdentityStore` QuickType bar.
public struct PasskeyIdentityDescriptor: Equatable, Hashable, Sendable {
    public let relyingPartyIdentifier: String
    public let userName: String
    public let credentialID: Data
    public let userHandle: Data
    public let recordIdentifier: String?

    public init(
        relyingPartyIdentifier: String,
        userName: String,
        credentialID: Data,
        userHandle: Data,
        recordIdentifier: String? = nil
    ) {
        self.relyingPartyIdentifier = relyingPartyIdentifier
        self.userName = userName
        self.credentialID = credentialID
        self.userHandle = userHandle
        self.recordIdentifier = recordIdentifier
    }
}

/// Helper managing Apple `ASCredentialIdentityStore` population for passwords, passkeys, and
/// (on iOS 18+ / macOS 15+) one-time codes.
///
/// Operates exclusively on non-secret metadata (`CredentialCandidate` / `PasskeyIdentityDescriptor`);
/// plaintext passwords, TOTP secrets, and passkey private keys never enter `ASCredentialIdentityStore`.
public enum CredentialIdentitySync {
    private static let logger = Logger(subsystem: "com.arxiph.ios.autofill", category: "identity-sync")

    #if canImport(AuthenticationServices)
    /// Convert non-secret `CredentialCandidate` entries into `ASPasswordCredentialIdentity` records.
    public static func passwordIdentities(
        from candidates: [CredentialCandidate]
    ) -> [ASPasswordCredentialIdentity] {
        candidates.compactMap { candidate in
            guard let domain = candidate.primaryDomain,
                  !domain.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
            else {
                return nil
            }
            let service = ASCredentialServiceIdentifier(identifier: domain, type: .domain)
            let user = candidate.username ?? candidate.title
            return ASPasswordCredentialIdentity(
                serviceIdentifier: service,
                user: user,
                recordIdentifier: candidate.itemId
            )
        }
    }

    /// Convert passkey identity descriptors into `ASPasskeyCredentialIdentity` records (iOS 17+ / macOS 14+).
    @available(iOS 17.0, macOS 14.0, *)
    public static func passkeyIdentities(
        from descriptors: [PasskeyIdentityDescriptor]
    ) -> [ASPasskeyCredentialIdentity] {
        descriptors.map { descriptor in
            ASPasskeyCredentialIdentity(
                relyingPartyIdentifier: descriptor.relyingPartyIdentifier,
                userName: descriptor.userName,
                credentialID: descriptor.credentialID,
                userHandle: descriptor.userHandle,
                recordIdentifier: descriptor.recordIdentifier
            )
        }
    }

    /// Convert TOTP-capable candidates into `ASOneTimeCodeCredentialIdentity` records (iOS 18+ / macOS 15+).
    @available(iOS 18.0, macOS 15.0, *)
    public static func oneTimeCodeIdentities(
        from candidates: [CredentialCandidate]
    ) -> [ASOneTimeCodeCredentialIdentity] {
        candidates.compactMap { candidate in
            guard candidate.hasTotp,
                  let domain = candidate.primaryDomain,
                  !domain.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
            else {
                return nil
            }
            let service = ASCredentialServiceIdentifier(identifier: domain, type: .domain)
            let label = candidate.username ?? candidate.title
            return ASOneTimeCodeCredentialIdentity(
                serviceIdentifier: service,
                label: label,
                recordIdentifier: candidate.itemId
            )
        }
    }

    /// Replace all entries in `ASCredentialIdentityStore.shared` when the user has enabled
    /// Arxiph in system AutoFill settings.
    @available(iOS 17.0, macOS 14.0, *)
    public static func replaceIdentities(
        passwords: [CredentialCandidate],
        passkeys: [PasskeyIdentityDescriptor] = []
    ) async throws {
        let store = ASCredentialIdentityStore.shared
        let state = await store.state()
        guard state.isEnabled else {
            logger.debug("ASCredentialIdentityStore is disabled; skipping identity replace")
            return
        }

        var entries: [any ASCredentialIdentity] = passwordIdentities(from: passwords)
        entries.append(contentsOf: passkeyIdentities(from: passkeys))
        if #available(iOS 18.0, macOS 15.0, *) {
            entries.append(contentsOf: oneTimeCodeIdentities(from: passwords))
        }
        try await store.replaceCredentialIdentities(entries)
    }

    /// Incrementally save newly created or updated credential identities when supported by the store.
    @available(iOS 17.0, macOS 14.0, *)
    public static func saveIdentities(
        passwords: [CredentialCandidate],
        passkeys: [PasskeyIdentityDescriptor] = []
    ) async throws {
        let store = ASCredentialIdentityStore.shared
        let state = await store.state()
        guard state.isEnabled else { return }

        var entries: [any ASCredentialIdentity] = passwordIdentities(from: passwords)
        entries.append(contentsOf: passkeyIdentities(from: passkeys))
        if #available(iOS 18.0, macOS 15.0, *) {
            entries.append(contentsOf: oneTimeCodeIdentities(from: passwords))
        }
        guard !entries.isEmpty else { return }

        if state.supportsIncrementalUpdates {
            try await store.saveCredentialIdentities(entries)
        } else {
            try await store.replaceCredentialIdentities(entries)
        }
    }

    /// Clear all Arxiph entries from `ASCredentialIdentityStore.shared` (for example on sign-out).
    public static func removeAllIdentities() async throws {
        let store = ASCredentialIdentityStore.shared
        let state = await store.state()
        guard state.isEnabled else { return }
        try await store.removeAllCredentialIdentities()
    }
    #endif
}

/// Password/TOTP fill result produced by `CredentialProviderEngine` without leaking secrets in logs.
public struct PasswordFillPayload: Equatable, Hashable, Sendable, CustomStringConvertible, CustomDebugStringConvertible {
    public let username: String
    public let password: String
    public let totpCode: String?
    public let totpRemainingSecs: UInt32?

    public init(
        username: String,
        password: String,
        totpCode: String? = nil,
        totpRemainingSecs: UInt32? = nil
    ) {
        self.username = username
        self.password = password
        self.totpCode = totpCode
        self.totpRemainingSecs = totpRemainingSecs
    }

    public var description: String { debugDescription }

    public var debugDescription: String {
        let totpMarker = totpCode == nil ? "nil" : arxiphRedactedPlaceholder
        return "PasswordFillPayload(username: \(username), password: \(arxiphRedactedPlaceholder), totpCode: \(totpMarker))"
    }
}

/// Testable AutoFill & Passkey Credential Provider orchestration layer shared between
/// `ArxiphCredentialProvider` (`.appex`) and `ArxiphUnitTests`.
///
/// Enforces fail-closed locked-vault behavior on every password, TOTP, and passkey ceremony.
public struct CredentialProviderEngine: Sendable {
    private let client: any ArxiphVaultClient

    public init(client: any ArxiphVaultClient) {
        self.client = client
    }

    /// Resolve deduplicated candidate items matching one or more service identifier pairs.
    public func lookupCandidates(
        serviceIdentifiers: [(identifier: String, isDomain: Bool)]
    ) async throws -> [CredentialCandidate] {
        guard await !client.isLocked() else {
            throw ArxiphError.locked
        }

        var seenIds = Set<String>()
        var ordered: [CredentialCandidate] = []
        for entry in serviceIdentifiers {
            guard let uri = CredentialServiceMapper.uriForServiceIdentifier(
                identifier: entry.identifier,
                isDomain: entry.isDomain
            ) else {
                continue
            }
            let matches = try await client.lookupForUri(uri)
            for match in matches where seenIds.insert(match.itemId).inserted {
                ordered.append(match)
            }
        }
        return ordered
    }

    /// Reveal username, password, and optional live TOTP for a password AutoFill request.
    ///
    /// Strictly fails closed with `ArxiphError.locked` when the vault is locked.
    public func fulfillPasswordFill(
        itemId: String,
        nowUnixSecs: UInt64 = UInt64(max(0, Int64(Date().timeIntervalSince1970)))
    ) async throws -> PasswordFillPayload {
        guard await !client.isLocked() else {
            throw ArxiphError.locked
        }
        let revealed = try await client.revealCredential(itemId: itemId, nowUnixSecs: nowUnixSecs)
        guard let password = revealed.password else {
            throw ArxiphError.notFound("Item does not contain a password for AutoFill")
        }
        return PasswordFillPayload(
            username: revealed.username ?? "",
            password: password,
            totpCode: revealed.totpCode,
            totpRemainingSecs: revealed.totpRemainingSecs
        )
    }

    /// Generate a live TOTP code for a one-time-code AutoFill request.
    ///
    /// Strictly fails closed with `ArxiphError.locked` when the vault is locked.
    public func fulfillOneTimeCode(
        itemId: String,
        nowUnixSecs: UInt64 = UInt64(max(0, Int64(Date().timeIntervalSince1970)))
    ) async throws -> GeneratedTotp {
        guard await !client.isLocked() else {
            throw ArxiphError.locked
        }
        return try await client.generateTotp(itemId: itemId, nowUnixSecs: nowUnixSecs)
    }

    /// Fulfill a WebAuthn passkey assertion request via `FfiVaultHandle.passkeyGetAssertionWithClientDataHash`,
    /// signing directly over Safari/OS's pre-hashed 32-byte SHA-256 `clientDataHash`.
    ///
    /// Strictly fails closed with `ArxiphError.locked` when the vault is locked.
    public func fulfillPasskeyAssertion(
        relyingParty: String,
        clientDataHash: Data,
        allowCredentialIds: [Data] = [],
        userVerificationRequired: Bool = true,
        userVerified: Bool = false
    ) async throws -> PasskeyAssertionOutput {
        guard await !client.isLocked() else {
            throw ArxiphError.locked
        }
        guard clientDataHash.count == 32 else {
            throw ArxiphError.passkey("Invalid clientDataHash length: expected 32 bytes, got \(clientDataHash.count)")
        }
        guard let origin = CredentialServiceMapper.originForRelyingParty(relyingParty) else {
            throw ArxiphError.passkey("Invalid relying party identifier")
        }
        let input = PasskeyAssertionWithHashInput(
            origin: origin,
            rpId: relyingParty,
            clientDataHash: clientDataHash,
            allowCredentialIds: allowCredentialIds,
            userVerificationRequired: userVerificationRequired,
            userVerified: userVerified
        )
        return try await client.passkeyGetAssertionWithClientDataHash(input)
    }

    /// Fulfill a WebAuthn passkey registration request via `FfiVaultHandle.passkeyMakeCredentialWithClientDataHash`,
    /// signing directly over Safari/OS's pre-hashed 32-byte SHA-256 `clientDataHash`.
    ///
    /// Prefers post-quantum FIPS 204 ML-DSA (`-49`/`-48`) whenever advertised in
    /// `supportedAlgorithms` (or when empty, delegating to `arxiph-core`'s PQ default order),
    /// falling back to classical algorithms only when requested by the Relying Party.
    public func fulfillPasskeyRegistration(
        relyingParty: String,
        userName: String,
        userDisplayName: String? = nil,
        userHandle: Data,
        clientDataHash: Data,
        supportedAlgorithms: [Int32] = [],
        userVerificationRequired: Bool = true,
        userVerified: Bool = false,
        nowMs: Int64 = Int64(Date().timeIntervalSince1970 * 1_000)
    ) async throws -> PasskeyCreateOutput {
        guard await !client.isLocked() else {
            throw ArxiphError.locked
        }
        guard clientDataHash.count == 32 else {
            throw ArxiphError.passkey("Invalid clientDataHash length: expected 32 bytes, got \(clientDataHash.count)")
        }
        guard let origin = CredentialServiceMapper.originForRelyingParty(relyingParty) else {
            throw ArxiphError.passkey("Invalid relying party identifier")
        }
        let input = PasskeyCreateWithHashInput(
            origin: origin,
            rpId: relyingParty,
            rpName: relyingParty,
            userId: userHandle,
            userName: userName,
            userDisplayName: userDisplayName ?? userName,
            clientDataHash: clientDataHash,
            pubKeyCredParams: supportedAlgorithms,
            userVerificationRequired: userVerificationRequired,
            userVerified: userVerified
        )
        return try await client.passkeyMakeCredentialWithClientDataHash(input, nowMs: nowMs)
    }
}
