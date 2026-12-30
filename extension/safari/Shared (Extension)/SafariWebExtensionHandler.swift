// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

import Foundation
import SafariServices
import os.log

/// Safari Web Extension native messaging bridge for CiphArx (`com.basedatum.cipharx.native_host`).
///
/// Translates `browser.runtime.sendNativeMessage("com.basedatum.cipharx.native_host", envelope)` calls
/// from the Safari Web Extension background service worker toward the local CiphArx desktop
/// IPC socket inside App Group `group.com.basedatum.cipharx.vault` (`ipc.sock`).
///
/// Security invariants:
/// - Never logs passwords, passphrases, TOTP codes, pairing keys, or raw message payloads.
/// - Enforces CiphArx's 1 MiB native messaging frame bound (`maxNativeFrameBytes`).
/// - Fails closed with structured `NativeResponseEnvelope` error objects whenever the
///   request is malformed, oversized, or the App Group IPC endpoint / native X-Wing bridge
///   is unavailable.
final class SafariWebExtensionHandler: NSObject, NSExtensionRequestHandling {
    private static let logger = Logger(
        subsystem: "com.basedatum.cipharx.safari.extension",
        category: "NativeBridge"
    )

    static let nativeHostName = "com.basedatum.cipharx.native_host"
    static let appGroupIdentifier = "group.com.basedatum.cipharx.vault"
    static let defaultSocketFilename = "ipc.sock"
    static let protocolVersion = 1
    static let kemAlgXWingV1 = 0x01
    static let aeadAlgXChaCha20Poly1305V1 = 0x01
    static let maxNativeFrameBytes = 1024 * 1024

    func beginRequest(with context: NSExtensionContext) {
        let requestItem = context.inputItems.first as? NSExtensionItem
        let profileUUID: UUID?
        if #available(iOS 17.0, macOS 14.0, *) {
            profileUUID = requestItem?.userInfo?[SFExtensionProfileKey] as? UUID
        } else {
            profileUUID = nil
        }

        let rawMessage: Any?
        if #available(iOS 15.0, macOS 11.0, *) {
            rawMessage = requestItem?.userInfo?[SFExtensionMessageKey]
        } else {
            rawMessage = requestItem?.userInfo?["message"]
        }

        let responsePayload = handleIncomingMessage(rawMessage, profileUUID: profileUUID)

        let responseItem = NSExtensionItem()
        if #available(iOS 15.0, macOS 11.0, *) {
            responseItem.userInfo = [SFExtensionMessageKey: responsePayload]
        } else {
            responseItem.userInfo = ["message": responsePayload]
        }
        context.completeRequest(returningItems: [responseItem], completionHandler: nil)
    }

    private func handleIncomingMessage(_ rawMessage: Any?, profileUUID: UUID?) -> [String: Any] {
        guard let envelope = rawMessage as? [String: Any],
              let op = envelope["op"] as? String,
              !op.isEmpty else {
            Self.logger.error("Rejected malformed Safari native message envelope")
            return makeErrorEnvelope(
                id: nil,
                code: "invalid_frame",
                message: "Malformed CiphArx native messaging request envelope"
            )
        }

        let requestId = envelope["id"] as? Int

        guard let encoded = try? JSONSerialization.data(withJSONObject: envelope, options: []),
              encoded.count <= Self.maxNativeFrameBytes else {
            Self.logger.error("Rejected oversized Safari native message for op=\(op, privacy: .public)")
            return makeErrorEnvelope(
                id: requestId,
                code: "frame_too_large",
                message: "Native messaging request exceeds 1 MiB limit"
            )
        }

        Self.logger.info(
            "Handling Safari native op=\(op, privacy: .public) profilePresent=\(profileUUID != nil, privacy: .public)"
        )

        let socketURL = resolveAppGroupSocketURL()
        let socketExists = socketURL.map { FileManager.default.fileExists(atPath: $0.path) } ?? false

        if op == "host_info" {
            var reply: [String: Any] = [
                "op": "host_info",
                "host_name": Self.nativeHostName,
                "protocol_version": Self.protocolVersion,
                "kem_alg_id": Self.kemAlgXWingV1,
                "aead_alg_id": Self.aeadAlgXChaCha20Poly1305V1,
                "paired": false,
                "app_group": Self.appGroupIdentifier,
                "desktop_socket_present": socketExists,
            ]
            if let requestId {
                reply["id"] = requestId
            }
            return reply
        }

        guard let resolvedSocket = socketURL else {
            return makeErrorEnvelope(
                id: requestId,
                code: "internal",
                message: "App Group container \(Self.appGroupIdentifier) is unavailable; verify Xcode signing entitlements."
            )
        }

        guard socketExists else {
            return makeErrorEnvelope(
                id: requestId,
                code: "internal",
                message: "CiphArx Desktop IPC socket not found at \(resolvedSocket.lastPathComponent). Open CiphArx Desktop first."
            )
        }

        // Fail closed until the Swift host app links the Rust `cipharx-native-host` /
        // `cipharx-ipc` X-Wing client XCFramework into this extension target.
        // Never send unauthenticated plaintext vault RPCs over `ipc.sock`.
        return makeErrorEnvelope(
            id: requestId,
            code: "pairing_required",
            message: "Safari Web Extension native X-Wing IPC bridge requires linking CiphArx Desktop in the signed macOS/iOS host bundle."
        )
    }

    private func resolveAppGroupSocketURL() -> URL? {
        guard let containerURL = FileManager.default.containerURL(
            forSecurityApplicationGroupIdentifier: Self.appGroupIdentifier
        ) else {
            return nil
        }
        return containerURL.appendingPathComponent(Self.defaultSocketFilename)
    }

    private func makeErrorEnvelope(id: Int?, code: String, message: String) -> [String: Any] {
        var payload: [String: Any] = [
            "op": "error",
            "code": code,
            "message": message,
        ]
        if let id {
            payload["id"] = id
        }
        return payload
    }
}
