// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

import Darwin.Mach
import Foundation
import XCTest
#if canImport(ArxiphShared)
@testable import ArxiphShared
#elseif canImport(ArxiphApp)
@testable import ArxiphApp
#endif

/// In-process Apple Mach `TASK_VM_INFO` (`phys_footprint`) memory-budget verification suite for
/// Arxiph AutoFill & Passkey Credential Provider ceremonies (BP-32 / Seam W6-S4).
///
/// Exercises the live `LiveFfiVaultClient` + `CredentialProviderEngine` unlock (19 MiB Argon2id),
/// URI lookup, password/TOTP fill, and pre-hashed `clientDataHash` WebAuthn registration +
/// assertion flows for BOTH post-quantum `ML-DSA-65` (`-49`) and classical `ES256` (`-7`)
/// passkeys on an ephemeral simulator temp vault without logging any secret material.
///
/// Note on in-process XCTest host baseline: `ArxiphUnitTests` runs hosted inside `ArxiphApp`
/// (`SwiftUI` + `XCTest` runner), so `before.physFootprintBytes` includes the host UI framework.
/// This test enforces the hard 30 MiB (`31_457_280` bytes) ceiling on the AutoFill ceremony's
/// measured `phys_footprint` delta (and full process `phys_footprint` when host baseline is minimal),
/// while the standalone `platforms/apple/Scripts/measure-autofill-rss.sh` harness enforces the
/// Jetsam-accurate process-wide 30.00 MiB `ri_lifetime_max_phys_footprint` ceiling on an isolated
/// Rune-free `.appex`-equivalent simulator process (and reports `ri_resident_size` informationally).
final class AutoFillMemoryBudgetTests: XCTestCase {
    /// Hard iOS AutoFill extension memory budget: 30 MiB (`31,457,280` bytes).
    static let autoFillMemoryBudgetBytes: UInt64 = 31_457_280

    private struct TaskMemorySample {
        let physFootprintBytes: UInt64
        let residentSizeBytes: UInt64
    }

    private func sampleTaskMemory() throws -> TaskMemorySample {
        var info = task_vm_info_data_t()
        var count = mach_msg_type_number_t(
            MemoryLayout<task_vm_info_data_t>.size / MemoryLayout<natural_t>.size
        )
        let status: kern_return_t = withUnsafeMutablePointer(to: &info) { infoPtr in
            infoPtr.withMemoryRebound(to: integer_t.self, capacity: Int(count)) { intPtr in
                task_info(mach_task_self_, task_flavor_t(TASK_VM_INFO), intPtr, &count)
            }
        }
        guard status == KERN_SUCCESS else {
            throw NSError(
                domain: NSPOSIXErrorDomain,
                code: Int(status),
                userInfo: [
                    NSLocalizedDescriptionKey: "task_info(TASK_VM_INFO) failed with kern_return_t \(status)"
                ]
            )
        }
        return TaskMemorySample(
            physFootprintBytes: info.phys_footprint,
            residentSizeBytes: info.resident_size
        )
    }

    func testAutoFillAndPasskeyCeremoniesStayWithin30MiBBudgetAndReleaseOnClose() async throws {
        let tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("arxiph-rss-unit-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tempDir) }

        let dbURL = tempDir.appendingPathComponent("autofill-budget.sqlite3", isDirectory: false)
        let ephemeralPassword = "unit-budget-\(UUID().uuidString)-2026!"

        let before = try sampleTaskMemory()
        var peakPhysFootprint = before.physFootprintBytes
        let recordSample: () throws -> TaskMemorySample = {
            let sample = try self.sampleTaskMemory()
            if sample.physFootprintBytes > peakPhysFootprint {
                peakPhysFootprint = sample.physFootprintBytes
            }
            return sample
        }

        // 1. Open live mobile-profile FFI vault, configure 19 MiB Argon2id, lock, and unlock.
        let client = try await LiveFfiVaultClient.openMobile(
            dbPath: dbURL.path,
            vaultName: "Personal"
        )
        _ = try recordSample()

        try await client.configureMasterPasswordMobile(ephemeralPassword)
        try await client.lock()
        let isLockedAfterSeed = await client.isLocked()
        XCTAssertTrue(isLockedAfterSeed, "Vault must report locked immediately after lock()")

        try await client.unlockWithPassword(ephemeralPassword)
        let isLockedAfterUnlock = await client.isLocked()
        XCTAssertFalse(isLockedAfterUnlock, "Vault must unlock with 19 MiB mobile Argon2id password")
        _ = try recordSample()

        // 2. Drive CredentialProviderEngine across PQ ML-DSA-65 (-49) and classical ES256 (-7)
        //    pre-hashed clientDataHash passkey ceremonies plus live URI lookup.
        let liveEngine = CredentialProviderEngine(client: client)
        let nowMs = Int64(Date().timeIntervalSince1970 * 1_000)

        let pqCreateHash = Data(repeating: 0xA5, count: 32)
        let pqCreated = try await liveEngine.fulfillPasskeyRegistration(
            relyingParty: "pq-budget.example",
            userName: "alice@pq-budget.example",
            userHandle: Data("budget-pq-user".utf8),
            clientDataHash: pqCreateHash,
            supportedAlgorithms: [-49, -7],
            nowMs: nowMs
        )
        XCTAssertEqual(pqCreated.algorithm, -49, "Must select PQ ML-DSA-65 (-49) when offered")
        XCTAssertTrue(pqCreated.clientDataJson.isEmpty, "Pre-hashed ceremony must not synthesize clientDataJSON")
        XCTAssertFalse(pqCreated.credentialId.isEmpty)
        _ = try recordSample()

        let pqAssertHash = Data(repeating: 0x5A, count: 32)
        let pqAsserted = try await liveEngine.fulfillPasskeyAssertion(
            relyingParty: "pq-budget.example",
            clientDataHash: pqAssertHash,
            allowCredentialIds: [pqCreated.credentialId]
        )
        XCTAssertEqual(pqAsserted.credentialId, pqCreated.credentialId)
        XCTAssertFalse(pqAsserted.signature.isEmpty)
        XCTAssertTrue(pqAsserted.clientDataJson.isEmpty)
        _ = try recordSample()

        let classicalCreateHash = Data(repeating: 0xB6, count: 32)
        let classicalCreated = try await liveEngine.fulfillPasskeyRegistration(
            relyingParty: "es256-budget.example",
            userName: "bob@es256-budget.example",
            userHandle: Data("budget-es256-user".utf8),
            clientDataHash: classicalCreateHash,
            supportedAlgorithms: [-7],
            nowMs: nowMs + 1
        )
        XCTAssertEqual(classicalCreated.algorithm, -7, "Must fall back to classical ES256 (-7) when RP only offers -7")
        XCTAssertTrue(classicalCreated.clientDataJson.isEmpty)
        _ = try recordSample()

        let classicalAssertHash = Data(repeating: 0x6B, count: 32)
        let classicalAsserted = try await liveEngine.fulfillPasskeyAssertion(
            relyingParty: "es256-budget.example",
            clientDataHash: classicalAssertHash,
            allowCredentialIds: [classicalCreated.credentialId]
        )
        XCTAssertEqual(classicalAsserted.credentialId, classicalCreated.credentialId)
        XCTAssertFalse(classicalAsserted.signature.isEmpty)
        XCTAssertTrue(classicalAsserted.clientDataJson.isEmpty)
        _ = try recordSample()

        // Verify URI lookup against the live SQLite vault finds the stored passkey domain.
        let liveMatches = try await liveEngine.lookupCandidates(
            serviceIdentifiers: [(identifier: "pq-budget.example", isDomain: true)]
        )
        XCTAssertFalse(liveMatches.isEmpty, "Live vault lookup should return stored PQ passkey entry")
        _ = try recordSample()

        // 3. Exercise password + TOTP AutoFill fill orchestration via CredentialProviderEngine.
        let loginItemId = "01940000-0000-7000-8000-000000000202"
        let mockLoginClient = MockArxiphVaultClient(
            locked: false,
            candidatesByDomain: [
                "example.com": [
                    CredentialCandidate(
                        itemId: loginItemId,
                        vaultId: "01940000-0000-7000-8000-000000000001",
                        title: "Example Cloud",
                        username: "alice@example.com",
                        primaryDomain: "example.com",
                        hasTotp: true,
                        hasPasskey: true
                    )
                ]
            ],
            secretsByItemId: [
                loginItemId: RevealedCredential(
                    itemId: loginItemId,
                    username: "alice@example.com",
                    password: "ephemeral-autofill-fill-password",
                    totpCode: "482910",
                    totpRemainingSecs: 18
                )
            ],
            totpByItemId: [
                loginItemId: GeneratedTotp(code: "482910", remainingSecs: 18, periodSecs: 30)
            ]
        )
        let passwordEngine = CredentialProviderEngine(client: mockLoginClient)
        let passwordMatches = try await passwordEngine.lookupCandidates(
            serviceIdentifiers: [(identifier: "example.com", isDomain: true)]
        )
        XCTAssertEqual(passwordMatches.count, 1)
        let filled = try await passwordEngine.fulfillPasswordFill(itemId: loginItemId, nowUnixSecs: 59)
        XCTAssertEqual(filled.username, "alice@example.com")
        XCTAssertFalse(filled.password.isEmpty)
        let otp = try await passwordEngine.fulfillOneTimeCode(itemId: loginItemId, nowUnixSecs: 59)
        XCTAssertEqual(otp.periodSecs, 30)
        XCTAssertFalse(otp.code.isEmpty)
        await mockLoginClient.close()
        _ = try recordSample()

        // 4. Lock and close the live vault, verifying fail-closed state and clean memory release.
        try await client.lock()
        let lockedBeforeClose = await client.isLocked()
        XCTAssertTrue(lockedBeforeClose)
        let afterLock = try recordSample()

        await client.close()
        let lockedAfterClose = await client.isLocked()
        XCTAssertTrue(lockedAfterClose)
        let afterClose = try sampleTaskMemory()

        let peakDeltaBytes = peakPhysFootprint >= before.physFootprintBytes
            ? (peakPhysFootprint - before.physFootprintBytes)
            : 0
        let postCloseDeltaBytes = afterClose.physFootprintBytes >= before.physFootprintBytes
            ? (afterClose.physFootprintBytes - before.physFootprintBytes)
            : 0

        // Record non-secret diagnostic telemetry in XCTest logs.
        let toMiB: (UInt64) -> String = { bytes in
            String(format: "%.2f MiB", Double(bytes) / (1024.0 * 1024.0))
        }
        print(
            "AutoFillMemoryBudgetTests: baseline=\(toMiB(before.physFootprintBytes)), "
                + "peak=\(toMiB(peakPhysFootprint)), "
                + "peakDelta=\(toMiB(peakDeltaBytes)), "
                + "afterLock=\(toMiB(afterLock.physFootprintBytes)), "
                + "afterClose=\(toMiB(afterClose.physFootprintBytes)), "
                + "budget=\(toMiB(Self.autoFillMemoryBudgetBytes))"
        )

        // Enforce the 30 MiB hard ceiling on the AutoFill ceremony's footprint delta (and total
        // process footprint whenever the test host starts below the 30 MiB ceiling).
        XCTAssertLessThanOrEqual(
            peakDeltaBytes,
            Self.autoFillMemoryBudgetBytes,
            "AutoFill + PQ/classical passkey ceremony footprint delta (\(peakDeltaBytes) B) exceeded 30 MiB (\(Self.autoFillMemoryBudgetBytes) B)"
        )
        if before.physFootprintBytes < Self.autoFillMemoryBudgetBytes / 2 {
            XCTAssertLessThanOrEqual(
                peakPhysFootprint,
                Self.autoFillMemoryBudgetBytes,
                "Total phys_footprint (\(peakPhysFootprint) B) exceeded 30 MiB (\(Self.autoFillMemoryBudgetBytes) B)"
            )
        }

        // Verify memory does not keep climbing after lock() + close().
        let postCloseToleranceBytes: UInt64 = 2 * 1024 * 1024
        XCTAssertLessThanOrEqual(
            postCloseDeltaBytes,
            peakDeltaBytes + postCloseToleranceBytes,
            "phys_footprint grew unexpectedly after lock()/close() (postCloseDelta=\(postCloseDeltaBytes) B, peakDelta=\(peakDeltaBytes) B)"
        )
        XCTAssertLessThanOrEqual(
            postCloseDeltaBytes,
            Self.autoFillMemoryBudgetBytes,
            "Post-close footprint delta (\(postCloseDeltaBytes) B) must remain strictly within 30 MiB budget"
        )
    }

    /// Verifies that repeated `VaultCoordinator` unlock -> lookup -> reveal -> lock -> close cycles
    /// stay strictly below the 30.00 MiB (`31_457_280` B) `phys_footprint` Jetsam budget and that
    /// post-close `phys_footprint` does not leak upward across cycles (Wave 7 Seam W7-S2).
    func testRepeatedVaultCoordinatorCyclesStayWithin30MiBWithoutPostCloseLeak() async throws {
        let budgetBytes: UInt64 = 30 * 1024 * 1024
        XCTAssertEqual(budgetBytes, Self.autoFillMemoryBudgetBytes)

        let tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("arxiph-rss-cycles-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tempDir) }

        let dbURL = tempDir.appendingPathComponent("autofill-cycles.sqlite3", isDirectory: false)
        let ephemeralPassword = "cycle-budget-\(UUID().uuidString)-2026!"

        // Seed one vault with a PQ ML-DSA-65 (-49) passkey, then lock and close cleanly.
        let seedCoordinator = try await VaultCoordinator.openMobile(
            dbPath: dbURL.path,
            vaultName: "Personal"
        )
        try await seedCoordinator.configureMasterPasswordMobile(ephemeralPassword)
        let nowMs = Int64(Date().timeIntervalSince1970 * 1_000)
        let created = try await seedCoordinator.passkeyMakeCredentialWithClientDataHash(
            PasskeyCreateWithHashInput(
                origin: "https://cycle-pq.example",
                rpId: "cycle-pq.example",
                rpName: "Cycle PQ RP",
                userId: Data("cycle-pq-user".utf8),
                userName: "alice@cycle-pq.example",
                userDisplayName: "Alice PQ",
                clientDataHash: Data(repeating: 0xA5, count: 32),
                pubKeyCredParams: [-49, -7],
                userVerificationRequired: true,
                userVerified: true
            ),
            nowMs: nowMs
        )
        XCTAssertEqual(created.algorithm, -49, "Must select PQ ML-DSA-65 (-49) when offered")
        try await seedCoordinator.lock()
        await seedCoordinator.close()

        let baseline = try sampleTaskMemory()
        var peakPhysFootprint = baseline.physFootprintBytes
        var postCloseSamples: [UInt64] = []

        for cycle in 1...3 {
            let coordinator = try await VaultCoordinator.openMobile(
                dbPath: dbURL.path,
                vaultName: "Personal"
            )
            let lockedBeforeUnlock = await coordinator.isLocked()
            XCTAssertTrue(lockedBeforeUnlock, "Cycle \(cycle): seeded vault must open locked")

            try await coordinator.unlockWithPassword(ephemeralPassword)
            let afterUnlock = try sampleTaskMemory()
            peakPhysFootprint = max(peakPhysFootprint, afterUnlock.physFootprintBytes)

            let matches = try await coordinator.lookupForUri("https://cycle-pq.example")
            XCTAssertFalse(matches.isEmpty, "Cycle \(cycle): lookupForUri must find seeded entry")

            let revealed = try await coordinator.revealCredential(itemId: matches[0].itemId)
            XCTAssertEqual(revealed.itemId, matches[0].itemId)
            let afterReveal = try sampleTaskMemory()
            peakPhysFootprint = max(peakPhysFootprint, afterReveal.physFootprintBytes)

            try await coordinator.lock()
            let lockedAfterLock = await coordinator.isLocked()
            XCTAssertTrue(lockedAfterLock, "Cycle \(cycle): vault must be locked after lock()")

            await coordinator.close()
            let afterClose = try sampleTaskMemory()
            peakPhysFootprint = max(peakPhysFootprint, afterClose.physFootprintBytes)
            postCloseSamples.append(afterClose.physFootprintBytes)

            let cyclePostCloseDelta = afterClose.physFootprintBytes >= baseline.physFootprintBytes
                ? (afterClose.physFootprintBytes - baseline.physFootprintBytes)
                : 0
            XCTAssertLessThan(
                cyclePostCloseDelta,
                budgetBytes,
                "Cycle \(cycle): post-close phys_footprint delta (\(cyclePostCloseDelta) B) must stay strictly under 30.00 MiB (\(budgetBytes) B)"
            )
        }

        let peakDeltaBytes = peakPhysFootprint >= baseline.physFootprintBytes
            ? (peakPhysFootprint - baseline.physFootprintBytes)
            : 0
        XCTAssertLessThan(
            peakDeltaBytes,
            budgetBytes,
            "Repeated VaultCoordinator cycles peak phys_footprint delta (\(peakDeltaBytes) B) must stay strictly under 30.00 MiB (\(budgetBytes) B)"
        )
        if baseline.physFootprintBytes < budgetBytes / 2 {
            XCTAssertLessThan(
                peakPhysFootprint,
                budgetBytes,
                "Repeated VaultCoordinator cycles total phys_footprint (\(peakPhysFootprint) B) must stay strictly under 30.00 MiB (\(budgetBytes) B)"
            )
        }

        // Confirm post-close phys_footprint does not leak upward across repeated cycles
        // (allows modest 4 MiB allocator/runtime jitter while catching any retained Argon2id or SQLite leak).
        if let firstPostClose = postCloseSamples.first, let lastPostClose = postCloseSamples.last {
            let growthAcrossCycles = lastPostClose >= firstPostClose ? (lastPostClose - firstPostClose) : 0
            let maxAllowedCycleGrowthBytes: UInt64 = 4 * 1024 * 1024
            XCTAssertLessThanOrEqual(
                growthAcrossCycles,
                maxAllowedCycleGrowthBytes,
                "postClose phys_footprint leaked upward across repeated cycles (cycle1=\(firstPostClose) B, cycle3=\(lastPostClose) B, growth=\(growthAcrossCycles) B)"
            )
        }
    }
}
