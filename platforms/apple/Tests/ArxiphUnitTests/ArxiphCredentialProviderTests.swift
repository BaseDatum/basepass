// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

import Foundation
import XCTest
#if canImport(AuthenticationServices)
import AuthenticationServices
#endif
#if canImport(ArxiphShared)
@testable import ArxiphShared
#elseif canImport(ArxiphApp)
@testable import ArxiphApp
#endif

/// Unit tests exercising AutoFill password, TOTP, and passkey fill journeys (and fail-closed
/// locked-vault enforcement) across the Apple Credential Provider boundary.
final class ArxiphCredentialProviderTests: XCTestCase {
    private let loginItemId = "01940000-0000-7000-8000-000000000101"
    private let vaultId = "01940000-0000-7000-8000-000000000001"

    private func makeFixtureClient(locked: Bool) -> MockArxiphVaultClient {
        let candidate = CredentialCandidate(
            itemId: loginItemId,
            vaultId: vaultId,
            title: "GitHub",
            username: "octocat@example.com",
            primaryDomain: "github.com",
            hasTotp: true,
            hasPasskey: true
        )
        let revealed = RevealedCredential(
            itemId: loginItemId,
            username: "octocat@example.com",
            password: "autofill-secret-password-2026!",
            totpCode: "46119246",
            totpRemainingSecs: 21
        )
        let totp = GeneratedTotp(code: "46119246", remainingSecs: 21, periodSecs: 30)

        return MockArxiphVaultClient(
            locked: locked,
            candidatesByDomain: ["github.com": [candidate]],
            secretsByItemId: [loginItemId: revealed],
            totpByItemId: [loginItemId: totp]
        )
    }

    func testServiceIdentifierPasswordAndTotpAutoFillFlow() async throws {
        let client: any ArxiphVaultClient = makeFixtureClient(locked: false)

        #if canImport(AuthenticationServices)
        let domainIdentifier = ASCredentialServiceIdentifier(
            identifier: "github.com",
            type: .domain
        )
        let mappedDomainUri = CredentialServiceMapper.uriForServiceIdentifier(
            identifier: domainIdentifier.identifier,
            isDomain: domainIdentifier.type == .domain
        )
        XCTAssertEqual(mappedDomainUri, "https://github.com")

        let urlIdentifier = ASCredentialServiceIdentifier(
            identifier: "https://gist.github.com/login",
            type: .URL
        )
        let mappedUrlUri = CredentialServiceMapper.uriForServiceIdentifier(
            identifier: urlIdentifier.identifier,
            isDomain: urlIdentifier.type == .domain
        )
        XCTAssertNotNil(mappedUrlUri)
        #else
        let mappedDomainUri = CredentialServiceMapper.uriForServiceIdentifier(
            identifier: "github.com",
            isDomain: true
        )
        #endif

        let lookupUri = try XCTUnwrap(mappedDomainUri)
        let candidates = try await client.lookupForUri(lookupUri)
        XCTAssertEqual(candidates.count, 1)
        let chosen = try XCTUnwrap(candidates.first)
        XCTAssertEqual(chosen.itemId, loginItemId)
        XCTAssertEqual(chosen.username, "octocat@example.com")
        XCTAssertTrue(chosen.hasTotp)

        let secret = try await client.revealCredential(itemId: chosen.itemId, nowUnixSecs: 59)
        XCTAssertEqual(secret.username, "octocat@example.com")
        XCTAssertEqual(secret.password, "autofill-secret-password-2026!")
        XCTAssertEqual(secret.totpCode, "46119246")

        let totp = try await client.generateTotp(itemId: chosen.itemId, nowUnixSecs: 59)
        XCTAssertEqual(totp.code, "46119246")
        XCTAssertGreaterThan(totp.remainingSecs, 0)
        XCTAssertLessThanOrEqual(totp.remainingSecs, totp.periodSecs)
    }

    func testLockedExtensionFailsClosedAcrossAllCredentialProviderOperations() async {
        let client: any ArxiphVaultClient = makeFixtureClient(locked: true)
        let isLocked = await client.isLocked()
        XCTAssertTrue(isLocked)

        do {
            _ = try await client.lookupForUri("https://github.com")
            XCTFail("Locked extension must not return credential candidates")
        } catch let error as MockVaultClientError {
            XCTAssertEqual(error, .locked)
        } catch {
            XCTFail("Unexpected error: \(error)")
        }

        do {
            _ = try await client.revealCredential(itemId: loginItemId, nowUnixSecs: 59)
            XCTFail("Locked extension must not reveal password")
        } catch let error as MockVaultClientError {
            XCTAssertEqual(error, .locked)
        } catch {
            XCTFail("Unexpected error: \(error)")
        }

        do {
            _ = try await client.generateTotp(itemId: loginItemId, nowUnixSecs: 59)
            XCTFail("Locked extension must not generate TOTP")
        } catch let error as MockVaultClientError {
            XCTAssertEqual(error, .locked)
        } catch {
            XCTFail("Unexpected error: \(error)")
        }

        do {
            _ = try await client.passkeyMakeCredential(
                PasskeyCreateInput(
                    origin: "https://github.com",
                    rpId: "github.com",
                    rpName: "GitHub",
                    userId: Data("u1".utf8),
                    userName: "octocat@example.com",
                    userDisplayName: "Octocat",
                    challenge: Data("locked-chal".utf8),
                    pubKeyCredParams: [-49, -7],
                    userVerificationRequired: true,
                    userVerified: true
                ),
                nowMs: 1_767_052_800_000
            )
            XCTFail("Locked extension must not register passkeys")
        } catch let error as MockVaultClientError {
            XCTAssertEqual(error, .locked)
        } catch {
            XCTFail("Unexpected error: \(error)")
        }

        do {
            _ = try await client.passkeyGetAssertion(
                PasskeyAssertionInput(
                    origin: "https://github.com",
                    rpId: "github.com",
                    challenge: Data("locked-assert".utf8),
                    allowCredentialIds: [],
                    userVerificationRequired: true,
                    userVerified: true
                )
            )
            XCTFail("Locked extension must not sign passkey assertions")
        } catch let error as MockVaultClientError {
            XCTAssertEqual(error, .locked)
        } catch {
            XCTFail("Unexpected error: \(error)")
        }
    }

    func testPasskeyRegistrationPrefersPostQuantumAndFallsBackToClassical() async throws {
        let client: any ArxiphVaultClient = makeFixtureClient(locked: false)

        // RP offering ML-DSA-65 (-49) alongside ES256 (-7) gets PQ ML-DSA-65.
        let pqCreate = try await client.passkeyMakeCredential(
            PasskeyCreateInput(
                origin: "https://auth.pq.example",
                rpId: "pq.example",
                rpName: "PQ Example",
                userId: Data("pq-user".utf8),
                userName: "alice@pq.example",
                userDisplayName: "Alice",
                challenge: Data("pq-reg-challenge".utf8),
                pubKeyCredParams: [-49, -7],
                userVerificationRequired: true,
                    userVerified: true
            ),
            nowMs: 1_767_052_900_000
        )
        XCTAssertEqual(pqCreate.algorithm, -49)
        XCTAssertFalse(pqCreate.attestationObject.isEmpty)
        XCTAssertFalse(pqCreate.clientDataJson.isEmpty)

        // Legacy RP offering only ES256 (-7) gets classical ES256 fallback.
        let classicalCreate = try await client.passkeyMakeCredential(
            PasskeyCreateInput(
                origin: "https://login.legacy.example",
                rpId: "legacy.example",
                rpName: "Legacy Example",
                userId: Data("legacy-user".utf8),
                userName: "bob@legacy.example",
                userDisplayName: "Bob",
                challenge: Data("legacy-reg-challenge".utf8),
                pubKeyCredParams: [-7],
                userVerificationRequired: true,
                    userVerified: true
            ),
            nowMs: 1_767_052_901_000
        )
        XCTAssertEqual(classicalCreate.algorithm, -7)

        // Assertion against the registered PQ passkey returns signature + userHandle.
        let assertion = try await client.passkeyGetAssertion(
            PasskeyAssertionInput(
                origin: "https://auth.pq.example",
                rpId: "pq.example",
                challenge: Data("pq-assert-challenge".utf8),
                allowCredentialIds: [pqCreate.credentialId],
                userVerificationRequired: true,
                    userVerified: true
            )
        )
        XCTAssertEqual(assertion.credentialId, pqCreate.credentialId)
        XCTAssertEqual(assertion.userHandle, Data("pq-user".utf8))
        XCTAssertFalse(assertion.authenticatorData.isEmpty)
        XCTAssertFalse(assertion.signature.isEmpty)
    }

    func testUnrelatedDomainDoesNotLeakCredentials() async throws {
        let client: any ArxiphVaultClient = makeFixtureClient(locked: false)
        let uri = try XCTUnwrap(
            CredentialServiceMapper.uriForServiceIdentifier(
                identifier: "notgithub.com",
                isDomain: true
            )
        )
        let matches = try await client.lookupForUri(uri)
        XCTAssertTrue(
            matches.isEmpty,
            "AutoFill lookup must not match lookalike domain 'notgithub.com' to 'github.com'"
        )
    }

    func testCredentialProviderEngineFailsClosedWhenLockedAcrossAllOperations() async {
        let engine = CredentialProviderEngine(client: makeFixtureClient(locked: true))
        let hash = Data(repeating: 0xAA, count: 32)

        do {
            _ = try await engine.lookupCandidates(serviceIdentifiers: [("github.com", true)])
            XCTFail("Locked engine must throw ArxiphError.locked on lookup")
        } catch ArxiphError.locked {
            // Expected.
        } catch {
            XCTFail("Unexpected error: \(error)")
        }

        do {
            _ = try await engine.fulfillPasswordFill(itemId: loginItemId, nowUnixSecs: 59)
            XCTFail("Locked engine must throw ArxiphError.locked on password fill")
        } catch ArxiphError.locked {
            // Expected.
        } catch {
            XCTFail("Unexpected error: \(error)")
        }

        do {
            _ = try await engine.fulfillOneTimeCode(itemId: loginItemId, nowUnixSecs: 59)
            XCTFail("Locked engine must throw ArxiphError.locked on TOTP fill")
        } catch ArxiphError.locked {
            // Expected.
        } catch {
            XCTFail("Unexpected error: \(error)")
        }

        do {
            _ = try await engine.fulfillPasskeyRegistration(
                relyingParty: "github.com",
                userName: "octocat@example.com",
                userHandle: Data("octo".utf8),
                clientDataHash: hash,
                supportedAlgorithms: [-7, -49]
            )
            XCTFail("Locked engine must throw ArxiphError.locked on passkey registration")
        } catch ArxiphError.locked {
            // Expected.
        } catch {
            XCTFail("Unexpected error: \(error)")
        }

        do {
            _ = try await engine.fulfillPasskeyAssertion(
                relyingParty: "github.com",
                clientDataHash: hash
            )
            XCTFail("Locked engine must throw ArxiphError.locked on passkey assertion")
        } catch ArxiphError.locked {
            // Expected.
        } catch {
            XCTFail("Unexpected error: \(error)")
        }
    }

    func testSavePasswordSelectorsMatchAppleIOS262ObjCABI() {
        XCTAssertEqual(
            SavePasswordSelectors.prepareInterface,
            "prepareInterfaceForSavePasswordRequest:"
        )
        XCTAssertEqual(
            SavePasswordSelectors.performWithoutUserInteraction,
            "performWithoutUserInteractionIfPossibleWithSavePasswordRequest:"
        )
        XCTAssertEqual(
            SavePasswordSelectors.completeRequest,
            "completeSavePasswordRequestWithCompletionHandler:"
        )
    }

    func testPendingSaveSidecarsAreExcludedFromBackup() {
        XCTAssertTrue(ArxiphAppGroupConfig.backupExcludedSidecarSuffixes.contains(".arxiph-save-pk"))
        XCTAssertTrue(ArxiphAppGroupConfig.backupExcludedSidecarSuffixes.contains(".arxiph-pending-saves"))
    }

    #if canImport(AuthenticationServices)
    func testSavePasswordRequestPayloadExtractionAndMissingOptionalKeysDoNotCrash() throws {
        final class MockSaveRequestWithTitle: NSObject {
            @objc let serviceIdentifier: ASCredentialServiceIdentifier
            @objc let credential: ASPasswordCredential
            @objc let title: String?

            init(service: ASCredentialServiceIdentifier, credential: ASPasswordCredential, title: String?) {
                self.serviceIdentifier = service
                self.credential = credential
                self.title = title
            }
        }

        final class MockSaveRequestWithoutTitle: NSObject {
            @objc let serviceIdentifier: ASCredentialServiceIdentifier
            @objc let credential: ASPasswordCredential

            init(service: ASCredentialServiceIdentifier, credential: ASPasswordCredential) {
                self.serviceIdentifier = service
                self.credential = credential
            }
        }

        let service = ASCredentialServiceIdentifier(identifier: "example.com", type: .domain)
        let credential = ASPasswordCredential(user: "owner@example.com", password: "secret-save-password!")

        let withTitle = MockSaveRequestWithTitle(
            service: service,
            credential: credential,
            title: "  Example Account  "
        )
        let parsedWithTitle = try XCTUnwrap(SavePasswordRequestPayload(request: withTitle))
        XCTAssertEqual(parsedWithTitle.serviceIdentifier, "example.com")
        XCTAssertEqual(parsedWithTitle.uri, "https://example.com")
        XCTAssertEqual(parsedWithTitle.username, "owner@example.com")
        XCTAssertEqual(parsedWithTitle.password, "secret-save-password!")
        XCTAssertEqual(parsedWithTitle.title, "Example Account")
        XCTAssertFalse(parsedWithTitle.debugDescription.contains("secret-save-password!"))
        XCTAssertTrue(parsedWithTitle.debugDescription.contains(arxiphRedactedPlaceholder))

        // Must NOT throw NSUndefinedKeyException when `title` selector is absent.
        let withoutTitle = MockSaveRequestWithoutTitle(service: service, credential: credential)
        let parsedWithoutTitle = try XCTUnwrap(SavePasswordRequestPayload(request: withoutTitle))
        XCTAssertNil(parsedWithoutTitle.title)
        XCTAssertEqual(parsedWithoutTitle.uri, "https://example.com")

        // Empty password or unrelated NSObject fails closed returning nil.
        let emptyPassword = MockSaveRequestWithoutTitle(
            service: service,
            credential: ASPasswordCredential(user: "owner@example.com", password: "")
        )
        XCTAssertNil(SavePasswordRequestPayload(request: emptyPassword))
        XCTAssertNil(SavePasswordRequestPayload(request: NSObject()))
    }

    func testSavePasswordCompletionInvokesVoidSelectorSafely() {
        final class MockSaveExtensionContext: NSObject {
            var completedCount = 0

            @objc(completeSavePasswordRequestWithCompletionHandler:)
            func completeSavePasswordRequest(completionHandler: ((Bool) -> Void)?) {
                completedCount += 1
                completionHandler?(false)
            }
        }

        let context = MockSaveExtensionContext()
        var handlerCalled = false
        let invoked = SavePasswordRequestPayload.completeSavePasswordRequest(on: context) { expired in
            XCTAssertFalse(expired)
            handlerCalled = true
        }
        XCTAssertTrue(invoked)
        XCTAssertEqual(context.completedCount, 1)
        XCTAssertTrue(handlerCalled)

        // Unsupported context returns false instead of crashing.
        XCTAssertFalse(SavePasswordRequestPayload.completeSavePasswordRequest(on: NSObject()))
    }
    #endif
}
