// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

import Foundation
#if canImport(AuthenticationServices)
import AuthenticationServices
#endif

/// Normalizes Apple AutoFill `ASCredentialServiceIdentifier` values into canonical HTTPS/HTTP
/// URIs suitable for `FfiVaultHandle.lookupForUri` (Frozen Seam W5-S1).
public enum CredentialServiceMapper {
    /// Normalize an Apple domain or URL service identifier into an HTTPS URI for `lookup_for_uri`.
    ///
    /// - Parameters:
    ///   - identifier: Raw string from `ASCredentialServiceIdentifier.identifier`.
    ///   - isDomain: `true` for `.domain` identifiers, `false` for `.URL` identifiers.
    /// - Returns: Normalized URI string, or `nil` if the input is empty, malformed, or uses a
    ///   disallowed scheme (such as `javascript:`, `file:`, or `data:`).
    public static func uriForServiceIdentifier(identifier: String, isDomain: Bool) -> String? {
        let trimmed = identifier.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else {
            return nil
        }
        guard trimmed.rangeOfCharacter(from: .whitespacesAndNewlines) == nil,
              trimmed.rangeOfCharacter(from: .controlCharacters) == nil
        else {
            return nil
        }

        if isDomain {
            return normalizeDomainIdentifier(trimmed)
        } else {
            return normalizeURLIdentifier(trimmed)
        }
    }

    /// Construct a canonical HTTPS origin (`https://<rpId>`) for a WebAuthn Relying Party ID.
    public static func originForRelyingParty(_ rpId: String) -> String? {
        uriForServiceIdentifier(identifier: rpId, isDomain: true)
    }

    #if canImport(AuthenticationServices)
    /// Convenience overload normalizing an `ASCredentialServiceIdentifier`.
    public static func uri(for serviceIdentifier: ASCredentialServiceIdentifier) -> String? {
        uriForServiceIdentifier(
            identifier: serviceIdentifier.identifier,
            isDomain: serviceIdentifier.type == .domain
        )
    }
    #endif

    // MARK: - Private helpers

    private static func normalizeDomainIdentifier(_ raw: String) -> String? {
        if raw.contains("://") {
            return normalizeURLIdentifier(raw)
        }
        // Reject scheme prefixes like `javascript:alert(1)` passed as a domain.
        if raw.contains(":") && !isBracketedIPv6(raw) {
            return nil
        }
        let cleanedHost = raw
            .trimmingCharacters(in: CharacterSet(charactersIn: "."))
            .lowercased()
        guard isValidHost(cleanedHost) else {
            return nil
        }
        var components = URLComponents()
        components.scheme = "https"
        components.host = cleanedHost
        return components.string
    }

    private static func normalizeURLIdentifier(_ raw: String) -> String? {
        let candidate: String
        if raw.contains("://") {
            candidate = raw
        } else if let colonIdx = raw.firstIndex(of: ":"),
                  let slashIdx = raw.firstIndex(of: "/") {
            // If `:` precedes `/` without `://`, treat as a non-HTTP scheme (e.g., `javascript:...`)
            // unless it looks like `host:port/path`.
            let prefix = String(raw[..<colonIdx])
            let afterColon = raw[raw.index(after: colonIdx)..<slashIdx]
            if !afterColon.isEmpty && afterColon.allSatisfy(\.isNumber) && isValidHost(prefix) {
                candidate = "https://\(raw)"
            } else {
                return nil
            }
        } else if raw.contains(":") {
            // Either `host:port` or `javascript:alert(1)`.
            let parts = raw.split(separator: ":", maxSplits: 1, omittingEmptySubsequences: false)
            guard parts.count == 2,
                  !parts[1].isEmpty,
                  parts[1].allSatisfy(\.isNumber),
                  isValidHost(String(parts[0]))
            else {
                return nil
            }
            candidate = "https://\(raw)"
        } else {
            candidate = "https://\(raw)"
        }

        guard var components = URLComponents(string: candidate),
              let scheme = components.scheme?.lowercased(),
              scheme == "https" || scheme == "http",
              let rawHost = components.host
        else {
            return nil
        }

        let normalizedHost = rawHost
            .trimmingCharacters(in: CharacterSet(charactersIn: "."))
            .lowercased()
        guard isValidHost(normalizedHost) else {
            return nil
        }

        // Scrub any embedded credentials, query strings, or `#` fragments before vault lookup.
        components.scheme = scheme
        components.user = nil
        components.password = nil
        components.host = normalizedHost
        components.query = nil
        components.fragment = nil
        return components.string
    }

    private static func isBracketedIPv6(_ value: String) -> Bool {
        value.hasPrefix("[") && value.hasSuffix("]")
    }

    private static func isValidHost(_ host: String) -> Bool {
        guard !host.isEmpty,
              !host.contains("/"),
              !host.contains("?"),
              !host.contains("#"),
              !host.contains("@"),
              !host.contains("..")
        else {
            return false
        }
        if host == "localhost" {
            return true
        }
        // Validate standard DNS hostname labels or IPv4/IPv6 literals.
        let labels = host.split(separator: ".", omittingEmptySubsequences: false)
        guard !labels.isEmpty else { return false }
        for label in labels {
            guard !label.isEmpty,
                  !label.hasPrefix("-"),
                  !label.hasSuffix("-")
            else {
                return false
            }
            for scalar in label.unicodeScalars {
                let valid =
                    (scalar.value >= 0x30 && scalar.value <= 0x39)
                    || (scalar.value >= 0x61 && scalar.value <= 0x7A)
                    || scalar.value == 0x2D
                guard valid else { return false }
            }
        }
        return true
    }
}

/// Canonical Objective-C selectors for iOS 26.2+ `ASCredentialProviderViewController` /
/// `ASCredentialProviderExtensionContext` save-password entry points (`ASSavePasswordRequest`).
public enum SavePasswordSelectors {
    /// `- (void)prepareInterfaceForSavePasswordRequest:(ASSavePasswordRequest *)request`
    /// (`NS_SWIFT_NAME(prepareInterface(for:))`).
    public static let prepareInterface = "prepareInterfaceForSavePasswordRequest:"

    /// `- (void)performWithoutUserInteractionIfPossibleWithSavePasswordRequest:(ASSavePasswordRequest *)request`
    /// (`NS_SWIFT_NAME(performWithoutUserInteractionIfPossible(savePasswordRequest:))`).
    public static let performWithoutUserInteraction =
        "performWithoutUserInteractionIfPossibleWithSavePasswordRequest:"

    /// `- (void)completeSavePasswordRequestWithCompletionHandler:(void (^ _Nullable)(BOOL expired))completionHandler`
    /// (`NS_SWIFT_NAME(completeSavePasswordRequest(completionHandler:))`).
    public static let completeRequest = "completeSavePasswordRequestWithCompletionHandler:"
}

/// Fields extracted safely from an iOS 26.2+ `ASSavePasswordRequest` without assuming SDK headers
/// at compile time. Checks `responds(to:)` before every Objective-C KVC access so missing optional
/// properties never throw `NSUndefinedKeyException`.
public struct SavePasswordRequestPayload: Equatable, Sendable, CustomStringConvertible, CustomDebugStringConvertible {
    public let serviceIdentifier: String
    public let uri: String
    public let username: String
    public let password: String
    public let title: String?

    public init(
        serviceIdentifier: String,
        uri: String,
        username: String,
        password: String,
        title: String?
    ) {
        self.serviceIdentifier = serviceIdentifier
        self.uri = uri
        self.username = username
        self.password = password
        self.title = title
    }

    #if canImport(AuthenticationServices)
    public init?(request: NSObject) {
        let serviceSelector = NSSelectorFromString("serviceIdentifier")
        let credentialSelector = NSSelectorFromString("credential")
        guard request.responds(to: serviceSelector),
              request.responds(to: credentialSelector),
              let service = request.value(forKey: "serviceIdentifier") as? ASCredentialServiceIdentifier,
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
        let titleSelector = NSSelectorFromString("title")
        if request.responds(to: titleSelector),
           let rawTitle = (request.value(forKey: "title") as? String)?
               .trimmingCharacters(in: .whitespacesAndNewlines),
           !rawTitle.isEmpty {
            title = rawTitle
        } else {
            title = nil
        }
    }

    /// Invoke `-[ASCredentialProviderExtensionContext completeSavePasswordRequestWithCompletionHandler:]`
    /// with an ABI-correct `void`-returning C function pointer (avoiding `NSObject.perform(_:with:)`,
    /// which expects an `id` return value).
    @discardableResult
    public static func completeSavePasswordRequest(
        on extensionContext: NSObject,
        completionHandler: (@convention(block) (Bool) -> Void)? = nil
    ) -> Bool {
        let selector = NSSelectorFromString(SavePasswordSelectors.completeRequest)
        guard extensionContext.responds(to: selector),
              let imp = extensionContext.method(for: selector)
        else {
            return false
        }
        typealias CompleteFn = @convention(c) (
            AnyObject,
            Selector,
            (@convention(block) (Bool) -> Void)?
        ) -> Void
        let fn = unsafeBitCast(imp, to: CompleteFn.self)
        fn(extensionContext, selector, completionHandler)
        return true
    }
    #endif

    public var description: String { debugDescription }

    public var debugDescription: String {
        "SavePasswordRequestPayload(serviceIdentifier: \(serviceIdentifier), uri: \(uri), username: \(username), password: \(arxiphRedactedPlaceholder), title: \(title ?? "nil"))"
    }
}
