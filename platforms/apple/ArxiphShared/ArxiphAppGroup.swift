// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

import ArxiphFFI
import Foundation
import os
import Security

#if os(iOS)
import UIKit
#elseif os(macOS)
import AppKit
#endif

/// Shared Apple App Group and Keychain Access Group resolution (Frozen Seam W5-S1).
public struct ArxiphAppGroupConfig: Sendable, Equatable {
    /// Canonical Apple App Group identifier shared between `ArxiphApp` and extensions.
    public static let appGroupIdentifier = "group.com.arxiph"

    /// Canonical iOS `BGAppRefreshTask` identifier for bounded background sync (`syncForAtMostMs`).
    public static let backgroundSyncTaskIdentifier = "com.arxiph.ios.sync"

    /// Canonical Keychain Access Group suffix (`$(AppIdentifierPrefix)com.arxiph.shared`).
    public static let keychainAccessGroupSuffix = "com.arxiph.shared"

    /// Info.plist key carrying the resolved Keychain Access Group string.
    public static let infoPlistKeychainAccessGroupKey = "ArxiphKeychainAccessGroup"

    /// Default mobile vault filename stem.
    public static let defaultVaultName = "Personal"

    /// Sidecar suffixes beside the encrypted vault SQLite file excluded from iCloud/Finder backups.
    public static let backupExcludedSidecarSuffixes: [String] = [
        "",
        "-wal",
        "-shm",
        ".privatebase-account.json",
        ".privatebase-kit-pending",
        ".privatebase-lock",
        ".privatebase-auth",
        ".privatebase-auth-seen",
        ".arxiph-save-pk",
        ".arxiph-pending-saves",
    ]

    public let appGroupIdentifier: String
    public let keychainAccessGroup: String?

    public init(
        appGroupIdentifier: String = ArxiphAppGroupConfig.appGroupIdentifier,
        keychainAccessGroup: String? = nil
    ) {
        self.appGroupIdentifier = appGroupIdentifier
        self.keychainAccessGroup = keychainAccessGroup
    }

    /// Validate that a candidate Keychain access group string is a concrete, resolved identifier
    /// (for example `"8H548FVL95.com.arxiph.shared"`) matching Rust `KeychainAccessGroup::new`.
    ///
    /// Rejects empty strings, whitespace, wildcards (`*`), unexpanded Xcode build variables
    /// (`$(AppIdentifierPrefix)...`), missing team prefix dot, leading/trailing dots, and `..`.
    public static func validateResolvedAccessGroup(_ candidate: String) -> Bool {
        let trimmed = candidate.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty, trimmed == candidate else {
            return false
        }
        guard !trimmed.contains("$("), !trimmed.contains("$"), !trimmed.contains("*") else {
            return false
        }
        guard !trimmed.hasPrefix("."), !trimmed.hasSuffix("."), !trimmed.contains("..") else {
            return false
        }

        let segments = trimmed.split(separator: ".", omittingEmptySubsequences: false)
        guard segments.count >= 2 else {
            return false
        }

        for segment in segments {
            guard !segment.isEmpty else { return false }
            for scalar in segment.unicodeScalars {
                let isAsciiAlphaNum =
                    (scalar.value >= 0x30 && scalar.value <= 0x39)
                    || (scalar.value >= 0x41 && scalar.value <= 0x5A)
                    || (scalar.value >= 0x61 && scalar.value <= 0x7A)
                let isAllowedPunct = scalar.value == 0x2D || scalar.value == 0x5F // '-' or '_'
                guard isAsciiAlphaNum || isAllowedPunct else {
                    return false
                }
            }
        }
        return true
    }

    /// Resolve the shared App Group container URL, falling back gracefully to Application Support
    /// in unsigned Simulator / local development builds where the App Group entitlement is absent.
    public static func resolveContainerURL(fileManager: FileManager = .default) -> URL? {
        if let sharedContainer = fileManager.containerURL(
            forSecurityApplicationGroupIdentifier: appGroupIdentifier
        ) {
            return sharedContainer
        }
        guard let appSupport = fileManager.urls(
            for: .applicationSupportDirectory,
            in: .userDomainMask
        ).first else {
            return nil
        }
        return appSupport.appendingPathComponent("Arxiph", isDirectory: true)
    }

    /// Compute the deterministic encrypted SQLite database path for `vaultName` under `baseDirectory`.
    ///
    /// Sanitizes path separators and traversal components so vault names cannot escape `baseDirectory`.
    public static func vaultDatabaseURL(vaultName: String, baseDirectory: URL) -> URL {
        let trimmed = vaultName.trimmingCharacters(in: .whitespacesAndNewlines)
        let candidate = trimmed.isEmpty ? defaultVaultName : trimmed
        let sanitizedScalars = candidate.unicodeScalars.map { scalar -> Character in
            let isSafe =
                (scalar.value >= 0x30 && scalar.value <= 0x39)
                || (scalar.value >= 0x41 && scalar.value <= 0x5A)
                || (scalar.value >= 0x61 && scalar.value <= 0x7A)
                || scalar.value == 0x2D
                || scalar.value == 0x5F
            return isSafe ? Character(scalar) : "_"
        }
        var stem = String(sanitizedScalars)
        while stem.contains("__") {
            stem = stem.replacingOccurrences(of: "__", with: "_")
        }
        stem = stem.trimmingCharacters(in: CharacterSet(charactersIn: "_"))
        if stem.isEmpty || stem == "." || stem == ".." {
            stem = defaultVaultName
        }
        return baseDirectory.appendingPathComponent("\(stem).sqlite3", isDirectory: false)
    }

    /// Convenience helper resolving the vault database path string for `name` inside the shared
    /// App Group container (or Application Support fallback when unsigned).
    public static func vaultDatabasePath(
        name: String = defaultVaultName,
        fileManager: FileManager = .default
    ) -> String? {
        guard let container = resolveContainerURL(fileManager: fileManager) else {
            return nil
        }
        let vaultsDir = container.appendingPathComponent("Vaults", isDirectory: true)
        return vaultDatabaseURL(vaultName: name, baseDirectory: vaultsDir).path
    }

    /// Read and validate the resolved Keychain access group from `bundle`'s `Info.plist`.
    ///
    /// Returns `nil` for unsigned builds where `$(AppIdentifierPrefix)` / `$(DEVELOPMENT_TEAM)`
    /// remains unexpanded or the process lacks the matching `keychain-access-groups` entitlement
    /// (preventing `configureAppleKeychainSharing` from failing startup on unsigned simulators).
    public static func resolveKeychainAccessGroup(bundle: Bundle = .main) -> String? {
        guard let raw = bundle.object(forInfoDictionaryKey: infoPlistKeychainAccessGroupKey) as? String else {
            return nil
        }
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard validateResolvedAccessGroup(trimmed) else {
            return nil
        }
        guard isKeychainAccessGroupEntitled(trimmed) else {
            return nil
        }
        return trimmed
    }

    /// Lightweight non-mutating Keychain entitlement probe to distinguish signed builds that hold
    /// `keychain-access-groups` from unsigned Simulator/local test runs (`errSecMissingEntitlement`).
    private static func isKeychainAccessGroupEntitled(_ accessGroup: String) -> Bool {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: "com.arxiph.entitlement-probe",
            kSecAttrAccount as String: "probe",
            kSecAttrAccessGroup as String: accessGroup,
            kSecReturnAttributes as String: false,
        ]
        let status = SecItemCopyMatching(query as CFDictionary, nil)
        return status != errSecMissingEntitlement
    }

    /// Ensure the vault container directory exists with restrictive permissions (`0700`) and
    /// return the resolved vault SQLite file URL.
    public static func ensureVaultDatabaseURL(
        vaultName: String = defaultVaultName,
        fileManager: FileManager = .default
    ) throws -> URL {
        guard let containerURL = resolveContainerURL(fileManager: fileManager) else {
            throw ArxiphError.platform("Unable to resolve Arxiph App Group or Application Support directory")
        }
        let vaultsDir = containerURL.appendingPathComponent("Vaults", isDirectory: true)
        if !fileManager.fileExists(atPath: vaultsDir.path) {
            try fileManager.createDirectory(
                at: vaultsDir,
                withIntermediateDirectories: true,
                attributes: [.posixPermissions: 0o700]
            )
        }
        return vaultDatabaseURL(vaultName: vaultName, baseDirectory: vaultsDir)
    }

    /// Mark the vault database and Private Base local sidecars as excluded from iCloud/Finder backups.
    public static func excludeSensitiveSidecarsFromBackup(
        vaultURL: URL,
        fileManager: FileManager = .default
    ) {
        let basePath = vaultURL.standardizedFileURL.path
        for suffix in backupExcludedSidecarSuffixes {
            let path = basePath + suffix
            guard fileManager.fileExists(atPath: path) else { continue }
            var fileURL = URL(fileURLWithPath: path)
            var values = URLResourceValues()
            values.isExcludedFromBackup = true
            try? fileURL.setResourceValues(values)
        }
    }
}

/// Process-wide startup bootstrap for `ArxiphApp` (`.owner`) and `ArxiphCredentialProvider` (`.reader`).
public enum ArxiphBootstrap {
    private static let logger = Logger(subsystem: "com.arxiph.ios", category: "bootstrap")
    private static let lock = NSLock()
    private static var configuredRole: FfiKeychainSharingRole?

    /// App Group `UserDefaults` key holding the owner's explicit opt-in for the synchronizable
    /// iCloud Keychain recovery key store (absent = off).
    public static let recoveryPlatformKeyOptInDefaultsKey = "recoveryPlatformKeyOptIn"

    /// Whether the owner explicitly opted in to the iCloud Keychain recovery key store. Off by
    /// default: nothing is registered or auto-restored from a synced platform key otherwise.
    public static func isRecoveryPlatformKeyOptedIn() -> Bool {
        UserDefaults(suiteName: ArxiphAppGroupConfig.appGroupIdentifier)?
            .bool(forKey: recoveryPlatformKeyOptInDefaultsKey) ?? false
    }

    /// Configure Apple Keychain sharing (when signed with a resolved Team ID prefix) and optionally
    /// register the synchronizable iCloud Keychain platform recovery key store.
    ///
    /// Safe to invoke idempotently at app or extension launch before opening any `FfiVaultHandle`.
    @discardableResult
    public static func configureProcess(
        role: FfiKeychainSharingRole,
        registerRecoveryKeyStore: Bool,
        bundle: Bundle = .main
    ) -> ArxiphAppGroupConfig {
        let resolvedGroup = ArxiphAppGroupConfig.resolveKeychainAccessGroup(bundle: bundle)

        lock.lock()
        let alreadyConfigured = configuredRole != nil
        if !alreadyConfigured {
            configuredRole = role
        }
        lock.unlock()

        if !alreadyConfigured {
            if let resolvedGroup {
                do {
                    try configureAppleKeychainSharing(accessGroup: resolvedGroup, role: role)
                    logger.info("Configured Apple Keychain sharing for role \(String(describing: role), privacy: .public)")
                } catch {
                    logger.error("Apple Keychain sharing configuration failed: \(error.localizedDescription, privacy: .public)")
                }
            } else {
                logger.notice("Unsigned or unexpanded Keychain access group; skipping shared Keychain group setup")
            }

            if registerRecoveryKeyStore {
                let keyStore = ArxiphApplePlatformKeyStore(accessGroup: resolvedGroup)
                registerPlatformKeyStore(store: keyStore)
            }
        }

        return ArxiphAppGroupConfig(
            appGroupIdentifier: ArxiphAppGroupConfig.appGroupIdentifier,
            keychainAccessGroup: resolvedGroup
        )
    }

    /// Return the resolved Private Base public client configuration from `arxiph-ffi` (Seam §4.7).
    public static func clientConfig() -> FfiClientConfig {
        resolveClientConfig()
    }

    /// Return the compiled `arxiph-ffi` crate version string.
    public static func ffiVersion() -> String {
        arxiphFfiVersion()
    }
}

/// Concealed pasteboard helper with automatic 30-second expiry on both iOS (`UIPasteboard`
/// `.expirationDate`) and macOS (`NSPasteboard` change-count-guarded timer; `G20`).
public enum ArxiphPasteboardHelper {
    public static let defaultExpirySeconds: TimeInterval = 30

    #if os(macOS)
    private static let lock = NSLock()
    private static var pendingClearWorkItem: DispatchWorkItem?
    #endif

    public static func copyConcealed(
        _ value: String,
        expirySeconds: TimeInterval = defaultExpirySeconds
    ) {
        #if os(iOS)
        let expiry = Date().addingTimeInterval(expirySeconds)
        UIPasteboard.general.setItems(
            [[UIPasteboard.typeAutomatic: value]],
            options: [
                .localOnly: true,
                .expirationDate: expiry,
            ]
        )
        #elseif os(macOS)
        let pb = NSPasteboard.general
        pb.clearContents()
        let item = NSPasteboardItem()
        item.setString(value, forType: .string)
        item.setData(Data(), forType: NSPasteboard.PasteboardType("org.nspasteboard.ConcealedType"))
        item.setData(Data(), forType: NSPasteboard.PasteboardType("org.nspasteboard.TransientType"))
        pb.writeObjects([item])
        let capturedChangeCount = pb.changeCount

        let workItem = DispatchWorkItem {
            let current = NSPasteboard.general
            if current.changeCount == capturedChangeCount {
                current.clearContents()
            }
        }
        lock.lock()
        pendingClearWorkItem?.cancel()
        pendingClearWorkItem = workItem
        lock.unlock()

        DispatchQueue.main.asyncAfter(deadline: .now() + expirySeconds, execute: workItem)
        #endif
    }
}
