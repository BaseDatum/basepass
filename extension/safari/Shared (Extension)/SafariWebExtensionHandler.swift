// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

import Darwin
import Foundation
import SafariServices
import os.log

#if canImport(CipharxSafariBridge)
import CipharxSafariBridge
#endif

/// Safari Web Extension native messaging bridge for CiphArx (`com.basedatum.cipharx.native_host`).
///
/// Translates `browser.runtime.sendNativeMessage("com.basedatum.cipharx.native_host", envelope)` calls
/// from the Safari Web Extension background service worker toward the local CiphArx desktop
/// IPC socket inside App Group `group.com.basedatum.cipharx.vault` (`ipc.sock`).
///
/// Security invariants:
/// - Never logs passwords, passphrases, TOTP codes, pairing keys, or raw message payloads.
/// - Enforces CiphArx's 1 MiB native messaging frame bound (`maxNativeFrameBytes`).
/// - Enforces the browser extension IPC allowlist (rejects `ssh_sign` and
///   `approve_agent_disclosure` with `permission_denied`).
/// - Reads App Group pairing metadata (`native-host-pairing.json`) with POSIX `0600`
///   permission verification so `host_info` reports real pairing state instead of a stub.
/// - Routes X-Wing (`X25519 + ML-KEM-768`) + XChaCha20-Poly1305 IPC sessions through the
///   linked `CipharxSafariBridge` XCFramework (or `cipharx-native-host` helper bundled inside
///   the signed macOS app) over the App Group Unix domain socket; never sends unauthenticated
///   plaintext vault RPCs over `ipc.sock`.
final class SafariWebExtensionHandler: NSObject, NSExtensionRequestHandling {
    private static let logger = Logger(
        subsystem: "com.basedatum.cipharx.safari.extension",
        category: "NativeBridge"
    )

    static let nativeHostName = "com.basedatum.cipharx.native_host"
    static let appGroupIdentifier = "group.com.basedatum.cipharx.vault"
    static let defaultSocketFilename = "ipc.sock"
    static let pairingCredentialsFilename = "native-host-pairing.json"
    static let protocolVersion = 1
    static let kemAlgXWingV1 = 0x01
    static let aeadAlgXChaCha20Poly1305V1 = 0x01
    static let maxNativeFrameBytes = 1024 * 1024

    /// Operations strictly forbidden from browser extensions (`cipharx-native-host` allowlist).
    private static let forbiddenBrowserOps: Set<String> = [
        "ssh_sign",
        "approve_agent_disclosure",
    ]

    /// Non-secret pairing metadata extracted from `native-host-pairing.json`.
    private struct PairingMetadata {
        let clientId: String
        let label: String
    }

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

        if Self.forbiddenBrowserOps.contains(op) {
            Self.logger.error("Blocked privileged IPC op=\(op, privacy: .public) from Safari extension")
            return makeErrorEnvelope(
                id: requestId,
                code: "permission_denied",
                message: "Operation '\(op)' is not permitted from the browser extension"
            )
        }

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

        guard let containerURL = resolveAppGroupContainerURL() else {
            return makeErrorEnvelope(
                id: requestId,
                code: "internal",
                message: "App Group container \(Self.appGroupIdentifier) is unavailable; verify Xcode signing entitlements."
            )
        }

        let socketURL = containerURL.appendingPathComponent(Self.defaultSocketFilename)
        let pairingURL = containerURL.appendingPathComponent(Self.pairingCredentialsFilename)
        let socketReachable = probeUnixSocket(at: socketURL)

        // 1. If the Rust X-Wing IPC XCFramework (`CipharxSafariBridge`) is linked into this
        //    signed Safari extension target, delegate every op (host_info, pair_start,
        //    pair_finish, unpair, and X-Wing encrypted vault RPCs) directly to it.
        #if canImport(CipharxSafariBridge)
        if let bridgedResponse = invokeLinkedRustBridge(
            requestData: encoded,
            socketPath: socketURL.path,
            pairingPath: pairingURL.path,
            requestId: requestId
        ) {
            return bridgedResponse
        }
        #endif

        // 2. On macOS, when the signed host app embeds `cipharx-native-host` inside its
        //    MacOS/Helpers bundle directory, exchange one 4-byte little-endian length-prefixed
        //    Native Messaging JSON frame directly with `cipharx-native-host` configured to use
        //    the App Group socket and pairing file (full X-Wing + XChaCha20-Poly1305 session).
        #if os(macOS)
        if let helperURL = resolveEmbeddedNativeHostHelperURL() {
            return exchangeWithNativeHostHelper(
                helperURL: helperURL,
                requestData: encoded,
                socketURL: socketURL,
                pairingURL: pairingURL,
                requestId: requestId
            )
        }
        #endif

        // 3. Direct App Group metadata handling for `host_info` and `unpair` so the popup
        //    always reflects real pairing state and socket availability.
        let pairingMeta = loadPairingMetadata(from: pairingURL)

        if op == "host_info" {
            var reply: [String: Any] = [
                "op": "host_info",
                "host_name": Self.nativeHostName,
                "protocol_version": Self.protocolVersion,
                "kem_alg_id": Self.kemAlgXWingV1,
                "aead_alg_id": Self.aeadAlgXChaCha20Poly1305V1,
                "paired": pairingMeta != nil,
                "app_group": Self.appGroupIdentifier,
                "desktop_socket_present": socketReachable,
            ]
            if let pairingMeta {
                reply["client_id"] = pairingMeta.clientId
                reply["client_label"] = pairingMeta.label
            }
            if let requestId {
                reply["id"] = requestId
            }
            return reply
        }

        if op == "unpair" {
            if FileManager.default.fileExists(atPath: pairingURL.path) {
                try? FileManager.default.removeItem(at: pairingURL)
            }
            var reply: [String: Any] = ["op": "unpaired"]
            if let requestId {
                reply["id"] = requestId
            }
            return reply
        }

        guard socketReachable else {
            return makeErrorEnvelope(
                id: requestId,
                code: "internal",
                message: "CiphArx Desktop IPC socket is not reachable at \(socketURL.lastPathComponent). Open CiphArx Desktop first."
            )
        }

        // Fail closed when neither `CipharxSafariBridge` nor the embedded `cipharx-native-host`
        // helper is bundled in this target — never send unauthenticated plaintext vault RPCs
        // directly over `ipc.sock`.
        return makeErrorEnvelope(
            id: requestId,
            code: pairingMeta == nil ? "pairing_required" : "handshake_failed",
            message: "CiphArx Safari X-Wing IPC helper is not embedded in this app bundle. Build via the signed CiphArx macOS/iOS host bundle."
        )
    }

    // MARK: - App Group Paths & Pairing State

    private func resolveAppGroupContainerURL() -> URL? {
        FileManager.default.containerURL(
            forSecurityApplicationGroupIdentifier: Self.appGroupIdentifier
        )
    }

    private func loadPairingMetadata(from pairingURL: URL) -> PairingMetadata? {
        let fm = FileManager.default
        guard fm.fileExists(atPath: pairingURL.path) else {
            return nil
        }

        // Enforce strict owner-only permissions (no group/world read/write) before trusting
        // pairing metadata stored in the App Group container.
        if let attrs = try? fm.attributesOfItem(atPath: pairingURL.path),
           let posix = attrs[.posixPermissions] as? NSNumber {
            let mode = posix.uint16Value & 0o077
            if mode != 0 {
                Self.logger.error("Refusing overly permissive pairing credentials file in App Group")
                return nil
            }
        }

        guard let data = try? Data(contentsOf: pairingURL),
              let json = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
              let clientId = json["client_id"] as? String,
              !clientId.isEmpty else {
            return nil
        }

        let label = (json["label"] as? String) ?? "CiphArx Safari Extension"
        return PairingMetadata(clientId: clientId, label: label)
    }

    // MARK: - App Group Unix Socket Reachability Probe

    /// Non-destructively verify that `ipc.sock` exists and accepts a local Unix domain socket
    /// connection (`AF_UNIX`) inside `group.com.basedatum.cipharx.vault`.
    private func probeUnixSocket(at socketURL: URL) -> Bool {
        let path = socketURL.path
        guard FileManager.default.fileExists(atPath: path) else {
            return false
        }

        let fd = socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else {
            return false
        }
        defer { close(fd) }

        var addr = sockaddr_un()
        addr.sun_family = sa_family_t(AF_UNIX)
        let maxPathBytes = MemoryLayout.size(ofValue: addr.sun_path)
        let utf8 = path.utf8CString
        guard utf8.count <= maxPathBytes else {
            return false
        }
        withUnsafeMutableBytes(of: &addr.sun_path) { rawBuf in
            utf8.withUnsafeBytes { srcBuf in
                rawBuf.copyMemory(from: srcBuf)
            }
        }

        let addrLen = socklen_t(MemoryLayout<sockaddr_un>.size)
        let rc = withUnsafePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockPtr in
                Darwin.connect(fd, sockPtr, addrLen)
            }
        }
        return rc == 0
    }

    // MARK: - Linked Rust XCFramework Bridge (`CipharxSafariBridge`)

    #if canImport(CipharxSafariBridge)
    private func invokeLinkedRustBridge(
        requestData: Data,
        socketPath: String,
        pairingPath: String,
        requestId: Int?
    ) -> [String: Any]? {
        guard let requestJson = String(data: requestData, encoding: .utf8) else {
            return makeErrorEnvelope(
                id: requestId,
                code: "invalid_frame",
                message: "Safari native message is not valid UTF-8 JSON"
            )
        }
        let responseJson = CipharxSafariBridge.handleNativeMessage(
            requestJson: requestJson,
            socketPath: socketPath,
            pairingPath: pairingPath
        )
        guard let responseData = responseJson.data(using: .utf8),
              let parsed = try? JSONSerialization.jsonObject(with: responseData) as? [String: Any] else {
            return makeErrorEnvelope(
                id: requestId,
                code: "internal",
                message: "Malformed JSON returned by CipharxSafariBridge"
            )
        }
        return parsed
    }
    #endif

    // MARK: - macOS Embedded `cipharx-native-host` Helper (4-byte LE Native Messaging Framing)

    #if os(macOS)
    private func resolveEmbeddedNativeHostHelperURL() -> URL? {
        let fm = FileManager.default
        let bundleURL = Bundle.main.bundleURL
        // Typical layout: CiphArx.app/Contents/PlugIns/CiphArxSafari.appex ->
        // CiphArx.app/Contents/MacOS/cipharx-native-host or Contents/Helpers/cipharx-native-host
        let appContentsURL = bundleURL
            .deletingLastPathComponent()
            .deletingLastPathComponent()
        let candidates = [
            appContentsURL.appendingPathComponent("Helpers/cipharx-native-host"),
            appContentsURL.appendingPathComponent("MacOS/cipharx-native-host"),
            Bundle.main.url(forAuxiliaryExecutable: "cipharx-native-host"),
        ].compactMap { $0 }

        return candidates.first { fm.isExecutableFile(atPath: $0.path) }
    }

    private func exchangeWithNativeHostHelper(
        helperURL: URL,
        requestData: Data,
        socketURL: URL,
        pairingURL: URL,
        requestId: Int?
    ) -> [String: Any] {
        let proc = Process()
        proc.executableURL = helperURL
        proc.arguments = ["safari"]
        var env = ProcessInfo.processInfo.environment
        env["CIPHARX_IPC_ENDPOINT"] = socketURL.path
        env["CIPHARX_NATIVE_HOST_CREDENTIALS"] = pairingURL.path
        proc.environment = env

        let stdinPipe = Pipe()
        let stdoutPipe = Pipe()
        let stderrPipe = Pipe()
        proc.standardInput = stdinPipe
        proc.standardOutput = stdoutPipe
        proc.standardError = stderrPipe

        // Drain stderr asynchronously so verbose helper diagnostics can never fill the 64 KiB pipe buffer.
        stderrPipe.fileHandleForReading.readabilityHandler = { handle in
            _ = handle.availableData
        }
        defer {
            stderrPipe.fileHandleForReading.readabilityHandler = nil
            try? stderrPipe.fileHandleForReading.close()
        }

        do {
            try proc.run()
        } catch {
            Self.logger.error("Failed to launch embedded cipharx-native-host helper")
            return makeErrorEnvelope(
                id: requestId,
                code: "internal",
                message: "Failed to launch embedded CiphArx native messaging helper"
            )
        }

        // Write 4-byte little-endian length prefix + UTF-8 JSON envelope, then close stdin.
        var lenLE = UInt32(requestData.count).littleEndian
        var frame = Data(bytes: &lenLE, count: 4)
        frame.append(requestData)
        do {
            try stdinPipe.fileHandleForWriting.write(contentsOf: frame)
            try stdinPipe.fileHandleForWriting.close()
        } catch {
            try? stdinPipe.fileHandleForWriting.close()
            proc.terminate()
            return makeErrorEnvelope(
                id: requestId,
                code: "internal",
                message: "Failed to write request frame to embedded CiphArx native messaging helper"
            )
        }

        let outData = stdoutPipe.fileHandleForReading.readDataToEndOfFile()
        proc.waitUntilExit()

        guard outData.count >= 4 else {
            return makeErrorEnvelope(
                id: requestId,
                code: "internal",
                message: "CiphArx native messaging helper returned an empty response"
            )
        }

        let respLen = outData.prefix(4).withUnsafeBytes { ptr -> Int in
            Int(UInt32(littleEndian: ptr.loadUnaligned(as: UInt32.self)))
        }
        guard respLen > 0,
              respLen <= Self.maxNativeFrameBytes,
              outData.count >= 4 + respLen else {
            return makeErrorEnvelope(
                id: requestId,
                code: "invalid_frame",
                message: "CiphArx native messaging helper returned a truncated frame"
            )
        }

        let body = outData.subdata(in: 4..<(4 + respLen))
        guard let parsed = try? JSONSerialization.jsonObject(with: body) as? [String: Any] else {
            return makeErrorEnvelope(
                id: requestId,
                code: "invalid_frame",
                message: "CiphArx native messaging helper returned malformed JSON"
            )
        }
        return parsed
    }
    #endif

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
