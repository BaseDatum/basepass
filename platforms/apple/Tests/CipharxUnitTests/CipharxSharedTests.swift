// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

import Foundation
import XCTest
import CipharxTokens
#if canImport(CipharxShared)
@testable import CipharxShared
#elseif canImport(CipharxApp)
@testable import CipharxApp
#endif

/// Hermetic mock error matching `CipharxVaultClient` failure semantics without logging secrets.
enum MockVaultClientError: Error, Equatable {
    case locked
    case invalidCredentials
    case notFound
    case passkeyRejected(String)
}

/// Thread-safe Swift 6 mock conforming to frozen Seam W5-S1 `CipharxVaultClient`.
actor MockCipharxVaultClient: CipharxVaultClient {
    private var locked: Bool
    private var closed: Bool = false
    private let validPassword: String
    private var candidatesByDomain: [String: [CredentialCandidate]]
    private var secretsByItemId: [String: RevealedCredential]
    private var totpByItemId: [String: GeneratedTotp]
    private var passkeys: [Data: (rpId: String, userHandle: Data, algorithm: Int32, signCount: UInt32)] = [:]
    private var lastPreHashedCreateHash: Data?
    private var lastPreHashedAssertionHash: Data?

    init(
        locked: Bool = false,
        validPassword: String = "correct-mobile-pass-2026!",
        candidatesByDomain: [String: [CredentialCandidate]] = [:],
        secretsByItemId: [String: RevealedCredential] = [:],
        totpByItemId: [String: GeneratedTotp] = [:]
    ) {
        self.locked = locked
        self.validPassword = validPassword
        self.candidatesByDomain = candidatesByDomain
        self.secretsByItemId = secretsByItemId
        self.totpByItemId = totpByItemId
    }

    func isLocked() async -> Bool {
        locked || closed
    }

    func lock() async throws {
        locked = true
    }

    func unlockWithPassword(_ password: String) async throws {
        guard !closed else {
            throw MockVaultClientError.locked
        }
        guard !password.isEmpty, password == validPassword else {
            throw MockVaultClientError.invalidCredentials
        }
        locked = false
    }

    func lookupForUri(_ uri: String) async throws -> [CredentialCandidate] {
        guard !locked, !closed else {
            throw MockVaultClientError.locked
        }
        guard let host = URL(string: uri)?.host?.lowercased() else {
            return []
        }
        return candidatesByDomain.reduce(into: []) { partialResult, entry in
            if host == entry.key || host.hasSuffix("." + entry.key) {
                partialResult.append(contentsOf: entry.value)
            }
        }
    }

    func revealCredential(itemId: String, nowUnixSecs: UInt64) async throws -> RevealedCredential {
        guard !locked, !closed else {
            throw MockVaultClientError.locked
        }
        guard let secret = secretsByItemId[itemId] else {
            throw MockVaultClientError.notFound
        }
        _ = nowUnixSecs
        return secret
    }

    func generateTotp(itemId: String, nowUnixSecs: UInt64) async throws -> GeneratedTotp {
        guard !locked, !closed else {
            throw MockVaultClientError.locked
        }
        guard let totp = totpByItemId[itemId] else {
            throw MockVaultClientError.notFound
        }
        _ = nowUnixSecs
        return totp
    }

    func passkeyMakeCredential(
        _ request: PasskeyCreateInput,
        nowMs: Int64
    ) async throws -> PasskeyCreateOutput {
        guard !locked, !closed else {
            throw MockVaultClientError.locked
        }
        guard !request.challenge.isEmpty, !request.userId.isEmpty, request.userId.count <= 64 else {
            throw MockVaultClientError.passkeyRejected("invalid passkey creation input")
        }
        let chosenAlg: Int32
        if request.pubKeyCredParams.isEmpty || request.pubKeyCredParams.contains(-49) {
            chosenAlg = -49 // ML-DSA-65 preferred whenever offered
        } else if request.pubKeyCredParams.contains(-48) {
            chosenAlg = -48 // ML-DSA-44
        } else if request.pubKeyCredParams.contains(-7) {
            chosenAlg = -7 // Classical ES256 fallback
        } else {
            throw MockVaultClientError.passkeyRejected("unsupported COSE algorithm")
        }

        let credId = Data("cred-\(request.rpId)-\(nowMs)".utf8)
        passkeys[credId] = (
            rpId: request.rpId,
            userHandle: request.userId,
            algorithm: chosenAlg,
            signCount: 0
        )
        let clientData = Data("{\"type\":\"webauthn.create\",\"origin\":\"\(request.origin)\"}".utf8)
        let attestation = Data([0xA1, 0x63, 0x66, 0x6D, 0x74]) // minimal CBOR stub for mock
        return PasskeyCreateOutput(
            credentialId: credId,
            attestationObject: attestation,
            clientDataJson: clientData,
            algorithm: chosenAlg
        )
    }

    func passkeyGetAssertion(_ request: PasskeyAssertionInput) async throws -> PasskeyAssertionOutput {
        guard !locked, !closed else {
            throw MockVaultClientError.locked
        }
        guard !request.challenge.isEmpty else {
            throw MockVaultClientError.passkeyRejected("empty challenge")
        }
        let matchingId: Data?
        if request.allowCredentialIds.isEmpty {
            matchingId = passkeys.first(where: { $0.value.rpId == request.rpId })?.key
        } else {
            matchingId = request.allowCredentialIds.first(where: { id in
                passkeys[id]?.rpId == request.rpId
            })
        }
        guard let credentialId = matchingId, var record = passkeys[credentialId] else {
            throw MockVaultClientError.notFound
        }
        record.signCount += 1
        passkeys[credentialId] = record

        var authData = Data(repeating: 0x11, count: 32)
        authData.append(0x1D) // UP | UV | BE | BS
        var beCount = record.signCount.bigEndian
        authData.append(Data(bytes: &beCount, count: 4))

        let clientData = Data("{\"type\":\"webauthn.get\",\"origin\":\"\(request.origin)\"}".utf8)
        let signature = Data("sig-\(record.algorithm)-\(record.signCount)".utf8)
        return PasskeyAssertionOutput(
            credentialId: credentialId,
            authenticatorData: authData,
            clientDataJson: clientData,
            signature: signature,
            userHandle: record.userHandle
        )
    }

    func passkeyMakeCredentialWithClientDataHash(
        _ request: PasskeyCreateWithHashInput,
        nowMs: Int64
    ) async throws -> PasskeyCreateOutput {
        guard !locked, !closed else {
            throw MockVaultClientError.locked
        }
        guard request.clientDataHash.count == 32, !request.userId.isEmpty, request.userId.count <= 64 else {
            throw MockVaultClientError.passkeyRejected("invalid clientDataHash passkey creation input")
        }
        lastPreHashedCreateHash = request.clientDataHash
        let chosenAlg: Int32
        if request.pubKeyCredParams.isEmpty || request.pubKeyCredParams.contains(-49) {
            chosenAlg = -49
        } else if request.pubKeyCredParams.contains(-48) {
            chosenAlg = -48
        } else if request.pubKeyCredParams.contains(-7) {
            chosenAlg = -7
        } else {
            throw MockVaultClientError.passkeyRejected("unsupported COSE algorithm")
        }
        let credId = Data("cred-hash-\(request.rpId)-\(nowMs)".utf8)
        passkeys[credId] = (
            rpId: request.rpId,
            userHandle: request.userId,
            algorithm: chosenAlg,
            signCount: 0
        )
        let attestation = Data([0xA1, 0x63, 0x66, 0x6D, 0x74])
        return PasskeyCreateOutput(
            credentialId: credId,
            attestationObject: attestation,
            clientDataJson: Data(),
            algorithm: chosenAlg
        )
    }

    func passkeyGetAssertionWithClientDataHash(
        _ request: PasskeyAssertionWithHashInput
    ) async throws -> PasskeyAssertionOutput {
        guard !locked, !closed else {
            throw MockVaultClientError.locked
        }
        guard request.clientDataHash.count == 32 else {
            throw MockVaultClientError.passkeyRejected("invalid clientDataHash length")
        }
        lastPreHashedAssertionHash = request.clientDataHash
        let matchingId: Data?
        if request.allowCredentialIds.isEmpty {
            matchingId = passkeys.first(where: { $0.value.rpId == request.rpId })?.key
        } else {
            matchingId = request.allowCredentialIds.first(where: { id in
                passkeys[id]?.rpId == request.rpId
            })
        }
        guard let credentialId = matchingId, var record = passkeys[credentialId] else {
            throw MockVaultClientError.notFound
        }
        record.signCount += 1
        passkeys[credentialId] = record

        var authData = Data(repeating: 0x11, count: 32)
        authData.append(0x1D)
        var beCount = record.signCount.bigEndian
        authData.append(Data(bytes: &beCount, count: 4))

        let signature = Data("sig-hash-\(record.algorithm)-\(record.signCount)".utf8)
        return PasskeyAssertionOutput(
            credentialId: credentialId,
            authenticatorData: authData,
            clientDataJson: Data(),
            signature: signature,
            userHandle: record.userHandle
        )
    }

    func close() async {
        locked = true
        closed = true
    }

    func recordedSignCount(for credentialId: Data) -> UInt32? {
        passkeys[credentialId]?.signCount
    }

    func recordedPreHashedCreateHash() -> Data? {
        lastPreHashedCreateHash
    }

    func recordedPreHashedAssertionHash() -> Data? {
        lastPreHashedAssertionHash
    }
}

/// Unit tests covering frozen Seam W5-S1 `CipharxAppGroupConfig`, `CredentialServiceMapper`,
/// `CipharxTokens`, and `CipharxVaultClient` lifecycle invariants.
final class CipharxSharedTests: XCTestCase {
    func testAppGroupAndKeychainConstantsMatchContract() {
        XCTAssertEqual(CipharxAppGroupConfig.appGroupIdentifier, "group.com.basedatum.cipharx.vault")
        XCTAssertEqual(CipharxAppGroupConfig.keychainAccessGroupSuffix, "com.basedatum.cipharx.shared")
    }

    func testValidateResolvedAccessGroupRejectsPlaceholdersAndMalformedIdentifiers() {
        let invalidCandidates = [
            "",
            "   ",
            "$(AppIdentifierPrefix)com.basedatum.cipharx.shared",
            "$(TEAM_ID).com.basedatum.cipharx.shared",
            "nodot",
            ".leading.dot",
            "trailing.dot.",
            "double..dot",
            "ABCDE12345.com.basedatum.cipharx shared",
            "*.com.basedatum.cipharx.shared",
        ]
        for candidate in invalidCandidates {
            XCTAssertFalse(
                CipharxAppGroupConfig.validateResolvedAccessGroup(candidate),
                "Expected access group '\(candidate)' to be rejected"
            )
        }

        XCTAssertTrue(
            CipharxAppGroupConfig.validateResolvedAccessGroup("ABCDE12345.com.basedatum.cipharx.shared")
        )
    }

    func testVaultDatabaseURLStaysWithinBaseDirectory() throws {
        let tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("cipharx-unit-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tempDir) }

        let personalURL = CipharxAppGroupConfig.vaultDatabaseURL(
            vaultName: "Personal",
            baseDirectory: tempDir
        )
        XCTAssertTrue(
            personalURL.standardizedFileURL.path.hasPrefix(tempDir.standardizedFileURL.path),
            "Vault database URL must reside inside baseDirectory"
        )
        XCTAssertFalse(personalURL.lastPathComponent.isEmpty)

        // Path traversal input must not escape baseDirectory.
        let traversalURL = CipharxAppGroupConfig.vaultDatabaseURL(
            vaultName: "../../etc/passwd",
            baseDirectory: tempDir
        )
        XCTAssertTrue(
            traversalURL.standardizedFileURL.path.hasPrefix(tempDir.standardizedFileURL.path),
            "Sanitized vault database URL must not escape baseDirectory"
        )

        // Resolving container URL on unsigned simulators must not crash.
        _ = CipharxAppGroupConfig.resolveContainerURL(fileManager: .default)
    }

    func testCredentialServiceMapperNormalizesDomainsAndUrlsSafely() {
        let domainUri = CredentialServiceMapper.uriForServiceIdentifier(
            identifier: "example.com",
            isDomain: true
        )
        XCTAssertEqual(domainUri, "https://example.com")

        let trimmedDomain = CredentialServiceMapper.uriForServiceIdentifier(
            identifier: "  Accounts.BBC.CO.UK  ",
            isDomain: true
        )
        XCTAssertNotNil(trimmedDomain)
        XCTAssertTrue(trimmedDomain?.lowercased().hasPrefix("https://") ?? false)
        XCTAssertTrue(trimmedDomain?.lowercased().contains("accounts.bbc.co.uk") ?? false)

        let urlUri = CredentialServiceMapper.uriForServiceIdentifier(
            identifier: "https://login.example.com/signin",
            isDomain: false
        )
        XCTAssertNotNil(urlUri)
        XCTAssertTrue(urlUri?.hasPrefix("https://login.example.com") ?? false)

        // Reject empty and non-web schemes.
        XCTAssertNil(CredentialServiceMapper.uriForServiceIdentifier(identifier: "", isDomain: true))
        XCTAssertNil(CredentialServiceMapper.uriForServiceIdentifier(identifier: "   ", isDomain: false))
        XCTAssertNil(
            CredentialServiceMapper.uriForServiceIdentifier(
                identifier: "javascript:alert(1)",
                isDomain: false
            )
        )
        XCTAssertNil(
            CredentialServiceMapper.uriForServiceIdentifier(
                identifier: "file:///etc/passwd",
                isDomain: false
            )
        )
    }

    func testCipharxTokensPaletteParityAndMetrics() {
        // Canonical Faience turquoise, Dark Ink, Obsidian Ink, and Bone tokens.
        XCTAssertEqual(CipharxTokens.dark.primary.hex, "#44c4c0")
        XCTAssertEqual(CipharxTokens.dark.bg.hex, "#12100e")
        XCTAssertEqual(CipharxTokens.dark.surface.hex, "#1a1612")
        XCTAssertEqual(CipharxTokens.dark.text.hex, "#e8dcc8")

        XCTAssertEqual(CipharxTokens.light.primary.hex, "#0b5d63")
        XCTAssertEqual(CipharxTokens.light.bg.hex, "#e8dcc8")
        XCTAssertEqual(CipharxTokens.light.surface.hex, "#f2eadb")
        XCTAssertEqual(CipharxTokens.light.text.hex, "#1a1612")

        XCTAssertEqual(CipharxTokens.darkContrast.primary.hex, "#58d4d0")
        XCTAssertEqual(CipharxTokens.lightContrast.primary.hex, "#064449")

        XCTAssertEqual(
            CipharxTokens.palette(dark: false, increasedContrast: false),
            CipharxTokens.light
        )
        XCTAssertEqual(
            CipharxTokens.palette(dark: true, increasedContrast: false),
            CipharxTokens.dark
        )
        XCTAssertEqual(
            CipharxTokens.palette(dark: false, increasedContrast: true),
            CipharxTokens.lightContrast
        )
        XCTAssertEqual(
            CipharxTokens.palette(dark: true, increasedContrast: true),
            CipharxTokens.darkContrast
        )

        // Minimum Apple HIG / WCAG touch target metric.
        XCTAssertEqual(CipharxTokens.Metrics.touchTargetMin, 44.0)
        XCTAssertNotEqual(CipharxTokens.dark.primary.hex.lowercased(), "#c84b31")
        XCTAssertNotEqual(CipharxTokens.light.primary.hex.lowercased(), "#c84b31")
    }

    func testSecretBearingModelsRedactPasswordsAndTotpInDescription() {
        let revealed = RevealedCredential(
            itemId: "01940000-0000-7000-8000-000000000042",
            username: "alice@example.com",
            password: "apple-super-secret-2026!",
            totpCode: "94287082",
            totpRemainingSecs: 14
        )
        XCTAssertTrue(revealed.description.contains("[REDACTED]"))
        XCTAssertFalse(revealed.description.contains("apple-super-secret-2026!"))
        XCTAssertFalse(revealed.description.contains("94287082"))
        XCTAssertFalse(revealed.debugDescription.contains("apple-super-secret-2026!"))
        XCTAssertFalse(revealed.debugDescription.contains("94287082"))

        let totp = GeneratedTotp(code: "46119246", remainingSecs: 19, periodSecs: 30)
        XCTAssertTrue(totp.description.contains("[REDACTED]"))
        XCTAssertFalse(totp.description.contains("46119246"))
        XCTAssertFalse(totp.debugDescription.contains("46119246"))
    }

    func testVaultClientLockUnlockLookupRevealTotpAndPasskeyCeremonies() async throws {
        let itemId = "01940000-0000-7000-8000-000000000042"
        let vaultId = "01940000-0000-7000-8000-000000000001"
        let candidate = CredentialCandidate(
            itemId: itemId,
            vaultId: vaultId,
            title: "Example Cloud",
            username: "alice@example.com",
            primaryDomain: "example.com",
            hasTotp: true,
            hasPasskey: true
        )
        let revealed = RevealedCredential(
            itemId: itemId,
            username: "alice@example.com",
            password: "mock-vault-password-2026!",
            totpCode: "94287082",
            totpRemainingSecs: 14
        )
        let totp = GeneratedTotp(code: "94287082", remainingSecs: 14, periodSecs: 30)

        let mock = MockCipharxVaultClient(
            locked: true,
            candidatesByDomain: ["example.com": [candidate]],
            secretsByItemId: [itemId: revealed],
            totpByItemId: [itemId: totp]
        )
        let client: any CipharxVaultClient = mock

        // Locked vault must fail closed.
        let initiallyLocked = await client.isLocked()
        XCTAssertTrue(initiallyLocked)
        do {
            _ = try await client.lookupForUri("https://login.example.com")
            XCTFail("Expected locked vault to throw on lookupForUri")
        } catch let error as MockVaultClientError {
            XCTAssertEqual(error, .locked)
        }

        // Wrong password keeps vault locked.
        do {
            try await client.unlockWithPassword("wrong-password")
            XCTFail("Expected wrong password to throw")
        } catch let error as MockVaultClientError {
            XCTAssertEqual(error, .invalidCredentials)
        }
        let stillLocked = await client.isLocked()
        XCTAssertTrue(stillLocked)

        // Valid password unlocks vault.
        try await client.unlockWithPassword("correct-mobile-pass-2026!")
        let unlocked = await client.isLocked()
        XCTAssertFalse(unlocked)

        // Subdomain lookup, reveal, and TOTP generation succeed while unlocked.
        let matches = try await client.lookupForUri("https://portal.example.com/auth")
        XCTAssertEqual(matches.count, 1)
        XCTAssertEqual(matches.first?.itemId, itemId)
        XCTAssertEqual(matches.first?.hasTotp, true)

        let secret = try await client.revealCredential(itemId: itemId, nowUnixSecs: 59)
        XCTAssertEqual(secret.username, "alice@example.com")
        XCTAssertEqual(secret.password, "mock-vault-password-2026!")
        XCTAssertEqual(secret.totpCode, "94287082")

        let code = try await client.generateTotp(itemId: itemId, nowUnixSecs: 59)
        XCTAssertEqual(code.code, "94287082")
        XCTAssertEqual(code.periodSecs, 30)

        // PQ ML-DSA-65 (-49) passkey creation & monotone assertion counter.
        let created = try await client.passkeyMakeCredential(
            PasskeyCreateInput(
                origin: "https://login.example.com",
                rpId: "example.com",
                rpName: "Example Cloud",
                userId: Data("user-42".utf8),
                userName: "alice@example.com",
                userDisplayName: "Alice",
                challenge: Data("chal-create-01".utf8),
                pubKeyCredParams: [-49, -7],
                userVerificationRequired: true
            ),
            nowMs: 1_767_052_800_000
        )
        XCTAssertEqual(created.algorithm, -49)
        XCTAssertFalse(created.credentialId.isEmpty)

        let assertion1 = try await client.passkeyGetAssertion(
            PasskeyAssertionInput(
                origin: "https://login.example.com",
                rpId: "example.com",
                challenge: Data("chal-assert-01".utf8),
                allowCredentialIds: [],
                userVerificationRequired: true
            )
        )
        let assertion2 = try await client.passkeyGetAssertion(
            PasskeyAssertionInput(
                origin: "https://login.example.com",
                rpId: "example.com",
                challenge: Data("chal-assert-02".utf8),
                allowCredentialIds: [created.credentialId],
                userVerificationRequired: true
            )
        )
        XCTAssertEqual(assertion1.credentialId, created.credentialId)
        XCTAssertEqual(assertion2.credentialId, created.credentialId)
        let finalSignCount = await mock.recordedSignCount(for: created.credentialId)
        XCTAssertEqual(finalSignCount, 2)

        // Explicit lock & close leave vault locked.
        try await client.lock()
        let lockedAgain = await client.isLocked()
        XCTAssertTrue(lockedAgain)

        await client.close()
        let lockedAfterClose = await client.isLocked()
        XCTAssertTrue(lockedAfterClose)
    }

    func testCredentialProviderEngineRoutesPreHashedClientDataHashWithoutDoubleHashing() async throws {
        let mock = MockCipharxVaultClient(locked: false)
        let engine = CredentialProviderEngine(client: mock)
        let createHash = Data(repeating: 0xA5, count: 32)
        let assertHash = Data(repeating: 0x5A, count: 32)

        let created = try await engine.fulfillPasskeyRegistration(
            relyingParty: "example.com",
            userName: "alice@example.com",
            userHandle: Data("user-42".utf8),
            clientDataHash: createHash,
            supportedAlgorithms: [-49, -7],
            nowMs: 1_767_052_820_000
        )
        XCTAssertEqual(created.algorithm, -49)
        XCTAssertTrue(created.clientDataJson.isEmpty)
        let recordedCreateHash = await mock.recordedPreHashedCreateHash()
        XCTAssertEqual(recordedCreateHash, createHash)

        let asserted = try await engine.fulfillPasskeyAssertion(
            relyingParty: "example.com",
            clientDataHash: assertHash,
            allowCredentialIds: [created.credentialId]
        )
        XCTAssertEqual(asserted.credentialId, created.credentialId)
        XCTAssertTrue(asserted.clientDataJson.isEmpty)
        let recordedAssertHash = await mock.recordedPreHashedAssertionHash()
        XCTAssertEqual(recordedAssertHash, assertHash)
    }

    func testCredentialProviderEnginePrefersPostQuantumRegardlessOfRPOrderAndRejectsBadHashes() async throws {
        let mock = MockCipharxVaultClient(locked: false)
        let engine = CredentialProviderEngine(client: mock)
        let validHash = Data(repeating: 0xC3, count: 32)

        // RP lists ES256 (-7) before ML-DSA-65 (-49): CiphArx must still select PQ -49.
        let pq65 = try await engine.fulfillPasskeyRegistration(
            relyingParty: "pq-first.example",
            userName: "alice@pq-first.example",
            userHandle: Data("user-pq65".utf8),
            clientDataHash: validHash,
            supportedAlgorithms: [-7, -49],
            nowMs: 1_767_052_910_000
        )
        XCTAssertEqual(pq65.algorithm, -49)

        // RP lists ES256 (-7) before ML-DSA-44 (-48): CiphArx must select PQ -48.
        let pq44 = try await engine.fulfillPasskeyRegistration(
            relyingParty: "pq44.example",
            userName: "bob@pq44.example",
            userHandle: Data("user-pq44".utf8),
            clientDataHash: validHash,
            supportedAlgorithms: [-7, -48],
            nowMs: 1_767_052_911_000
        )
        XCTAssertEqual(pq44.algorithm, -48)

        // Invalid clientDataHash lengths (31 and 33 bytes) must be rejected before FFI.
        for badLength in [0, 31, 33] {
            do {
                _ = try await engine.fulfillPasskeyRegistration(
                    relyingParty: "pq-first.example",
                    userName: "bad@pq-first.example",
                    userHandle: Data("u".utf8),
                    clientDataHash: Data(repeating: 0x01, count: badLength),
                    supportedAlgorithms: [-49]
                )
                XCTFail("Expected invalid clientDataHash length \(badLength) to fail")
            } catch CipharxError.passkey {
                // Expected.
            }

            do {
                _ = try await engine.fulfillPasskeyAssertion(
                    relyingParty: "pq-first.example",
                    clientDataHash: Data(repeating: 0x02, count: badLength)
                )
                XCTFail("Expected invalid assertion clientDataHash length \(badLength) to fail")
            } catch CipharxError.passkey {
                // Expected.
            }
        }
    }

    func testPasswordFillPayloadRedactsSecretsInDescriptions() {
        let payload = PasswordFillPayload(
            username: "alice@example.com",
            password: "ultra-secret-password-sentinel-99!",
            totpCode: "849201",
            totpRemainingSecs: 14
        )
        XCTAssertFalse(payload.description.contains("ultra-secret-password-sentinel-99!"))
        XCTAssertFalse(payload.description.contains("849201"))
        XCTAssertFalse(payload.debugDescription.contains("ultra-secret-password-sentinel-99!"))
        XCTAssertFalse(payload.debugDescription.contains("849201"))
        XCTAssertTrue(payload.debugDescription.contains(cipharxRedactedPlaceholder))
    }
}
