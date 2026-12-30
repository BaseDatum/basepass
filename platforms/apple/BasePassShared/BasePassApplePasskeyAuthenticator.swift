// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

import BasePassFFI
import Foundation

#if canImport(AuthenticationServices)
import AuthenticationServices
#if canImport(CryptoKit)
import CryptoKit
#endif
#endif

private let passkeyCeremonyTimeoutSeconds = 300

/// Apple `ASAuthorizationPlatformPublicKeyCredentialProvider` adapter conforming to
/// `BasePassFFI.FfiPasskeyAuthenticator` for Private Base Passkey PRF unlock/recovery ceremonies.
///
/// Extension-safe (`APPLICATION_EXTENSION_API_ONLY = YES`): callers in `BasePassApp` inject an
/// active window anchor closure (`ASPresentationAnchor`); `BasePassShared` never references
/// `UIApplication.shared` or `NSApplication.shared` directly.
public final class BasePassApplePasskeyAuthenticator: NSObject, FfiPasskeyAuthenticator, @unchecked Sendable {
    #if canImport(AuthenticationServices)
    private let anchorProvider: (@Sendable () -> ASPresentationAnchor?)?

    public init(anchor: (@Sendable () -> ASPresentationAnchor?)? = nil) {
        self.anchorProvider = anchor
        super.init()
    }
    #else
    public override init() {
        super.init()
    }
    #endif

    /// Advertises WebAuthn PRF support on iOS 18+ / macOS 15+ (runtime-gated).
    public func supportsPrf() -> Bool {
        #if os(iOS) || os(macOS) || os(visionOS)
        if #available(iOS 18.0, macOS 15.0, visionOS 2.0, *) {
            return true
        }
        return false
        #else
        return false
        #endif
    }

    /// Execute a WebAuthn registration ceremony from `PublicKeyCredentialCreationOptionsJSON`
    /// and return `RegistrationResponseJSON`. Must be invoked off the main thread.
    public func createCredentialJson(requestJson: String) throws -> String {
        guard !Thread.isMainThread else {
            throw FfiError.Passkey(detail: "Passkey registration cannot block the main thread")
        }
        #if canImport(AuthenticationServices) && (os(iOS) || os(macOS) || os(visionOS))
        let options = try parseOptionsObject(requestJson)
        guard let rp = options["rp"] as? [String: Any],
              let rpId = rp["id"] as? String,
              !rpId.isEmpty,
              let user = options["user"] as? [String: Any],
              let userIdStr = user["id"] as? String,
              let userId = base64UrlDecode(userIdStr),
              let challengeStr = options["challenge"] as? String,
              let challenge = base64UrlDecode(challengeStr)
        else {
            throw FfiError.Passkey(detail: "Invalid WebAuthn creation options JSON")
        }

        let userName = (user["name"] as? String)
            ?? (user["displayName"] as? String)
            ?? "BasePass user"
        let provider = ASAuthorizationPlatformPublicKeyCredentialProvider(relyingPartyIdentifier: rpId)
        let request = provider.createCredentialRegistrationRequest(
            challenge: challenge,
            name: userName,
            userID: userId
        )

        if let sel = options["authenticatorSelection"] as? [String: Any],
           let uv = sel["userVerification"] as? String
        {
            request.userVerificationPreference = parseUserVerification(uv)
        }
        if let attestation = options["attestation"] as? String {
            request.attestationPreference = parseAttestation(attestation)
        }
        if #available(iOS 17.4, macOS 14.4, visionOS 1.1, *) {
            let excluded = parseCredentialDescriptors(options["excludeCredentials"])
            if !excluded.isEmpty {
                request.excludedCredentials = excluded
            }
        }
        if #available(iOS 18.0, macOS 15.0, visionOS 2.0, *) {
            if let salts = extractPrfEvalSalts(from: options) {
                request.prf = .inputValues(
                    ASAuthorizationPublicKeyCredentialPRFRegistrationInput.InputValues(
                        saltInput1: salts.first,
                        saltInput2: salts.second
                    )
                )
            } else if hasPrfExtension(in: options) {
                request.prf = .checkForSupport
            }
        }

        let authorization = try performOnMainThread(request: request)
        guard let registration = authorization.credential as? ASAuthorizationPlatformPublicKeyCredentialRegistration else {
            throw FfiError.Passkey(detail: "Unexpected credential registration response")
        }
        return try serializeRegistration(registration)
        #else
        throw FfiError.Platform(detail: "Platform passkeys are unsupported on this OS")
        #endif
    }

    /// Execute a WebAuthn assertion ceremony from `PublicKeyCredentialRequestOptionsJSON`
    /// and return `AuthenticationResponseJSON`. Must be invoked off the main thread.
    public func getAssertionJson(requestJson: String) throws -> String {
        guard !Thread.isMainThread else {
            throw FfiError.Passkey(detail: "Passkey assertion cannot block the main thread")
        }
        #if canImport(AuthenticationServices) && (os(iOS) || os(macOS) || os(visionOS))
        let options = try parseOptionsObject(requestJson)
        guard let rpId = options["rpId"] as? String,
              !rpId.isEmpty,
              let challengeStr = options["challenge"] as? String,
              let challenge = base64UrlDecode(challengeStr)
        else {
            throw FfiError.Passkey(detail: "Invalid WebAuthn request options JSON")
        }

        let provider = ASAuthorizationPlatformPublicKeyCredentialProvider(relyingPartyIdentifier: rpId)
        let request = provider.createCredentialAssertionRequest(challenge: challenge)
        if let uv = options["userVerification"] as? String {
            request.userVerificationPreference = parseUserVerification(uv)
        }
        let allowed = parseCredentialDescriptors(options["allowCredentials"])
        if !allowed.isEmpty {
            request.allowedCredentials = allowed
        }
        if #available(iOS 18.0, macOS 15.0, visionOS 2.0, *),
           let salts = extractPrfEvalSalts(from: options)
        {
            let values = ASAuthorizationPublicKeyCredentialPRFAssertionInput.InputValues(
                saltInput1: salts.first,
                saltInput2: salts.second
            )
            request.prf = .inputValues(values, perCredentialInputValues: nil)
        }

        let authorization = try performOnMainThread(request: request)
        guard let assertion = authorization.credential as? ASAuthorizationPlatformPublicKeyCredentialAssertion else {
            throw FfiError.Passkey(detail: "Unexpected credential assertion response")
        }
        return try serializeAssertion(assertion)
        #else
        throw FfiError.Platform(detail: "Platform passkeys are unsupported on this OS")
        #endif
    }

    #if canImport(AuthenticationServices) && (os(iOS) || os(macOS) || os(visionOS))
    private func performOnMainThread(request: ASAuthorizationRequest) throws -> ASAuthorization {
        let semaphore = DispatchSemaphore(value: 0)
        let delegate = PasskeyCeremonyDelegate(anchorProvider: anchorProvider, semaphore: semaphore)
        DispatchQueue.main.async {
            let controller = ASAuthorizationController(authorizationRequests: [request])
            delegate.retainController(controller)
            controller.delegate = delegate
            controller.presentationContextProvider = delegate
            controller.performRequests()
        }

        if semaphore.wait(timeout: .now() + .seconds(passkeyCeremonyTimeoutSeconds)) == .timedOut {
            DispatchQueue.main.async { delegate.cancelIfPossible() }
            throw FfiError.Passkey(detail: "Passkey ceremony timed out")
        }
        return try delegate.takeResult()
    }

    private func serializeRegistration(
        _ registration: ASAuthorizationPlatformPublicKeyCredentialRegistration
    ) throws -> String {
        guard let attestationObject = registration.rawAttestationObject else {
            throw FfiError.Passkey(detail: "Missing attestationObject in registration credential")
        }
        let credentialId = base64UrlEncode(registration.credentialID)
        var extensionResults: [String: Any] = [:]
        if #available(iOS 18.0, macOS 15.0, visionOS 2.0, *), let prfOutput = registration.prf {
            var prfDict: [String: Any] = ["enabled": prfOutput.isSupported]
            #if canImport(CryptoKit)
            if let firstKey = prfOutput.first {
                prfDict["results"] = encodePrfResults(first: firstKey, second: prfOutput.second)
            }
            #endif
            extensionResults["prf"] = prfDict
        }
        return try encodeJsonObject([
            "id": credentialId,
            "rawId": credentialId,
            "type": "public-key",
            "response": [
                "clientDataJSON": base64UrlEncode(registration.rawClientDataJSON),
                "attestationObject": base64UrlEncode(attestationObject),
            ],
            "clientExtensionResults": extensionResults,
        ])
    }

    private func serializeAssertion(
        _ assertion: ASAuthorizationPlatformPublicKeyCredentialAssertion
    ) throws -> String {
        guard let authenticatorData = assertion.rawAuthenticatorData,
              let signature = assertion.signature
        else {
            throw FfiError.Passkey(detail: "Missing authenticatorData or signature in assertion")
        }
        let credentialId = base64UrlEncode(assertion.credentialID)
        var response: [String: Any] = [
            "clientDataJSON": base64UrlEncode(assertion.rawClientDataJSON),
            "authenticatorData": base64UrlEncode(authenticatorData),
            "signature": base64UrlEncode(signature),
        ]
        if let userId = assertion.userID, !userId.isEmpty {
            response["userHandle"] = base64UrlEncode(userId)
        }
        var extensionResults: [String: Any] = [:]
        if #available(iOS 18.0, macOS 15.0, visionOS 2.0, *), let prfOutput = assertion.prf {
            #if canImport(CryptoKit)
            extensionResults["prf"] = [
                "results": encodePrfResults(first: prfOutput.first, second: prfOutput.second),
            ]
            #endif
        }
        return try encodeJsonObject([
            "id": credentialId,
            "rawId": credentialId,
            "type": "public-key",
            "response": response,
            "clientExtensionResults": extensionResults,
        ])
    }
    #endif
}

#if canImport(AuthenticationServices) && (os(iOS) || os(macOS) || os(visionOS))
private final class PasskeyCeremonyDelegate: NSObject,
    ASAuthorizationControllerDelegate,
    ASAuthorizationControllerPresentationContextProviding,
    @unchecked Sendable
{
    private let anchorProvider: (@Sendable () -> ASPresentationAnchor?)?
    private let semaphore: DispatchSemaphore
    private let lock = NSLock()
    private var finished = false
    private var result: Result<ASAuthorization, FfiError>?
    private var controller: ASAuthorizationController?

    init(anchorProvider: (@Sendable () -> ASPresentationAnchor?)?, semaphore: DispatchSemaphore) {
        self.anchorProvider = anchorProvider
        self.semaphore = semaphore
        super.init()
    }

    func retainController(_ controller: ASAuthorizationController) {
        lock.lock()
        self.controller = controller
        lock.unlock()
    }

    func cancelIfPossible() {
        lock.lock()
        let active = controller
        controller = nil
        finished = true
        lock.unlock()
        active?.cancel()
    }

    func takeResult() throws -> ASAuthorization {
        lock.lock()
        let outcome = result
        controller = nil
        lock.unlock()
        switch outcome {
        case let .success(auth):
            return auth
        case let .failure(error):
            throw error
        case .none:
            throw FfiError.Passkey(detail: "Passkey ceremony finished without a result")
        }
    }

    @MainActor
    func authorizationController(
        controller: ASAuthorizationController,
        didCompleteWithAuthorization authorization: ASAuthorization
    ) {
        complete(.success(authorization))
    }

    @MainActor
    func authorizationController(
        controller: ASAuthorizationController,
        didCompleteWithError error: Error
    ) {
        complete(.failure(mapAuthorizationError(error)))
    }

    @MainActor
    func presentationAnchor(for controller: ASAuthorizationController) -> ASPresentationAnchor {
        if let provided = anchorProvider?() {
            return provided
        }
        return ASPresentationAnchor()
    }

    private func complete(_ outcome: Result<ASAuthorization, FfiError>) {
        lock.lock()
        let shouldSignal = !finished
        if shouldSignal {
            finished = true
            result = outcome
            controller = nil
        }
        lock.unlock()
        if shouldSignal {
            semaphore.signal()
        }
    }

    private func mapAuthorizationError(_ error: Error) -> FfiError {
        if let authError = error as? ASAuthorizationError {
            switch authError.code {
            case .canceled:
                // Includes "cancel" so Rust `ForeignPasskeyAuthenticator` maps to `Cancelled`.
                return .Passkey(detail: "User cancelled passkey ceremony")
            case .notHandled, .notInteractive:
                return .Platform(detail: authError.localizedDescription)
            default:
                return .Passkey(detail: authError.localizedDescription)
            }
        }
        let nsError = error as NSError
        if nsError.domain == ASAuthorizationError.errorDomain,
           nsError.code == ASAuthorizationError.canceled.rawValue
        {
            return .Passkey(detail: "User cancelled passkey ceremony")
        }
        return .Passkey(detail: error.localizedDescription)
    }
}

private func parseOptionsObject(_ requestJson: String) throws -> [String: Any] {
    guard let data = requestJson.data(using: .utf8),
          let object = try? JSONSerialization.jsonObject(with: data) as? [String: Any]
    else {
        throw FfiError.Passkey(detail: "Malformed WebAuthn options JSON")
    }
    return (object["publicKey"] as? [String: Any]) ?? object
}

private func parseCredentialDescriptors(
    _ raw: Any?
) -> [ASAuthorizationPlatformPublicKeyCredentialDescriptor] {
    guard let entries = raw as? [[String: Any]] else { return [] }
    return entries.compactMap { entry in
        guard let idStr = entry["id"] as? String,
              let idData = base64UrlDecode(idStr)
        else {
            return nil
        }
        return ASAuthorizationPlatformPublicKeyCredentialDescriptor(credentialID: idData)
    }
}

private func hasPrfExtension(in options: [String: Any]) -> Bool {
    (options["extensions"] as? [String: Any])?["prf"] != nil
}

private func extractPrfEvalSalts(from options: [String: Any]) -> (first: Data, second: Data?)? {
    guard let extensions = options["extensions"] as? [String: Any],
          let prf = extensions["prf"] as? [String: Any],
          let eval = prf["eval"] as? [String: Any],
          let firstStr = eval["first"] as? String,
          let firstData = base64UrlDecode(firstStr)
    else {
        return nil
    }
    let secondData = (eval["second"] as? String).flatMap(base64UrlDecode)
    return (first: firstData, second: secondData)
}

private func parseUserVerification(
    _ raw: String
) -> ASAuthorizationPublicKeyCredentialUserVerificationPreference {
    switch raw {
    case "required": return .required
    case "discouraged": return .discouraged
    default: return .preferred
    }
}

private func parseAttestation(_ raw: String) -> ASAuthorizationPublicKeyCredentialAttestationKind {
    switch raw {
    case "direct": return .direct
    case "indirect": return .indirect
    case "enterprise": return .enterprise
    default: return .none
    }
}

#if canImport(CryptoKit)
private func encodePrfResults(first: SymmetricKey, second: SymmetricKey?) -> [String: String] {
    var results: [String: String] = [
        "first": base64UrlEncode(first.withUnsafeBytes { Data($0) }),
    ]
    if let second {
        results["second"] = base64UrlEncode(second.withUnsafeBytes { Data($0) })
    }
    return results
}
#endif

private func base64UrlEncode(_ data: Data) -> String {
    data.base64EncodedString()
        .replacingOccurrences(of: "+", with: "-")
        .replacingOccurrences(of: "/", with: "_")
        .replacingOccurrences(of: "=", with: "")
}

private func base64UrlDecode(_ string: String) -> Data? {
    var base64 = string
        .replacingOccurrences(of: "-", with: "+")
        .replacingOccurrences(of: "_", with: "/")
    let remainder = base64.count % 4
    if remainder != 0 {
        base64.append(String(repeating: "=", count: 4 - remainder))
    }
    return Data(base64Encoded: base64)
}

private func encodeJsonObject(_ dict: [String: Any]) throws -> String {
    guard let data = try? JSONSerialization.data(withJSONObject: dict),
          let text = String(data: data, encoding: .utf8)
    else {
        throw FfiError.Passkey(detail: "Failed to serialize WebAuthn response JSON")
    }
    return text
}
#endif
