// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

import CipharxFFI
import Foundation
import os

#if canImport(Security)
import Security
#endif

/// Synchronizable iCloud Keychain adapter conforming to `CipharxFFI.FfiPlatformKeyStore`
/// for restore-only Private Base platform recovery keys (`G06`).
///
/// Uses `kSecAttrSynchronizable = kCFBooleanTrue` and `kSecAttrAccessibleAfterFirstUnlock`
/// under service `com.basedatum.cipharx.recovery.platform-key`. Secret bytes are never logged.
public final class CipharxApplePlatformKeyStore: FfiPlatformKeyStore, @unchecked Sendable {
    public static let defaultService = "com.basedatum.cipharx.recovery.platform-key"
    private static let availabilityProbeAccount = "__cipharx_availability_probe__"
    private static let logger = Logger(subsystem: "com.basedatum.cipharx", category: "platform-keystore")

    private let service: String
    private let accessGroup: String?

    public init(
        service: String = CipharxApplePlatformKeyStore.defaultService,
        accessGroup: String? = nil
    ) {
        self.service = service
        if let accessGroup, CipharxAppGroupConfig.validateResolvedAccessGroup(accessGroup) {
            self.accessGroup = accessGroup
        } else {
            self.accessGroup = nil
        }
    }

    public func kind() -> FfiPlatformKeyKind {
        .appleKeychain
    }

    public func availability() -> FfiPlatformKeyAvailability {
        #if canImport(Security)
        var query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: Self.availabilityProbeAccount,
            kSecAttrSynchronizable as String: kCFBooleanTrue as Any,
            kSecReturnData as String: kCFBooleanFalse as Any,
        ]
        if let accessGroup {
            query[kSecAttrAccessGroup as String] = accessGroup
        }
        let status = SecItemCopyMatching(query as CFDictionary, nil)
        if status == errSecSuccess || status == errSecItemNotFound {
            return .available
        }
        return .unavailable
        #else
        return .unavailable
        #endif
    }

    public func isAvailable() -> Bool {
        availability() == .available
    }

    public func storeItem(label: String, value: Data) throws {
        guard !label.isEmpty else {
            throw FfiError.Platform(detail: "platform key store label must not be empty")
        }
        #if canImport(Security)
        var addQuery: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: label,
            kSecAttrSynchronizable as String: kCFBooleanTrue as Any,
            kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlock,
            kSecValueData as String: value,
        ]
        if let accessGroup {
            addQuery[kSecAttrAccessGroup as String] = accessGroup
        }

        var status = SecItemAdd(addQuery as CFDictionary, nil)
        if status == errSecDuplicateItem {
            var matchQuery: [String: Any] = [
                kSecClass as String: kSecClassGenericPassword,
                kSecAttrService as String: service,
                kSecAttrAccount as String: label,
                kSecAttrSynchronizable as String: kCFBooleanTrue as Any,
            ]
            if let accessGroup {
                matchQuery[kSecAttrAccessGroup as String] = accessGroup
            }
            let updateAttrs: [String: Any] = [
                kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlock,
                kSecValueData as String: value,
            ]
            status = SecItemUpdate(matchQuery as CFDictionary, updateAttrs as CFDictionary)
        }
        guard status == errSecSuccess else {
            Self.logger.error("iCloud Keychain storeItem failed (OSStatus \(status, privacy: .public))")
            throw FfiError.Platform(detail: "Apple Keychain storeItem failed (OSStatus \(status))")
        }
        #else
        throw FfiError.Platform(detail: "Apple Security framework unavailable on this platform")
        #endif
    }

    public func loadItem(label: String) throws -> Data? {
        guard !label.isEmpty else { return nil }
        #if canImport(Security)
        var query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: label,
            kSecAttrSynchronizable as String: kCFBooleanTrue as Any,
            kSecReturnData as String: kCFBooleanTrue as Any,
            kSecMatchLimit as String: kSecMatchLimitOne,
        ]
        if let accessGroup {
            query[kSecAttrAccessGroup as String] = accessGroup
        }
        var result: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        if status == errSecItemNotFound {
            return nil
        }
        guard status == errSecSuccess else {
            Self.logger.error("iCloud Keychain loadItem failed (OSStatus \(status, privacy: .public))")
            throw FfiError.Platform(detail: "Apple Keychain loadItem failed (OSStatus \(status))")
        }
        return result as? Data
        #else
        return nil
        #endif
    }

    public func listLabels() throws -> [String] {
        #if canImport(Security)
        var query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrSynchronizable as String: kCFBooleanTrue as Any,
            kSecReturnAttributes as String: kCFBooleanTrue as Any,
            kSecMatchLimit as String: kSecMatchLimitAll,
        ]
        if let accessGroup {
            query[kSecAttrAccessGroup as String] = accessGroup
        }
        var result: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        if status == errSecItemNotFound {
            return []
        }
        guard status == errSecSuccess else {
            Self.logger.error("iCloud Keychain listLabels failed (OSStatus \(status, privacy: .public))")
            throw FfiError.Platform(detail: "Apple Keychain listLabels failed (OSStatus \(status))")
        }
        let rows: [[String: Any]]
        if let array = result as? [[String: Any]] {
            rows = array
        } else if let single = result as? [String: Any] {
            rows = [single]
        } else {
            return []
        }
        var labels = Set<String>()
        for row in rows {
            if let account = row[kSecAttrAccount as String] as? String,
               !account.isEmpty,
               account != Self.availabilityProbeAccount
            {
                labels.insert(account)
            }
        }
        return labels.sorted()
        #else
        return []
        #endif
    }

    public func deleteItem(label: String) throws {
        guard !label.isEmpty else { return }
        #if canImport(Security)
        var query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: label,
            kSecAttrSynchronizable as String: kCFBooleanTrue as Any,
        ]
        if let accessGroup {
            query[kSecAttrAccessGroup as String] = accessGroup
        }
        let status = SecItemDelete(query as CFDictionary)
        if status == errSecSuccess || status == errSecItemNotFound {
            return
        }
        Self.logger.error("iCloud Keychain deleteItem failed (OSStatus \(status, privacy: .public))")
        throw FfiError.Platform(detail: "Apple Keychain deleteItem failed (OSStatus \(status))")
        #endif
    }

    public func osBackupEligible() -> Bool {
        true
    }
}
