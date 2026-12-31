// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

import XCTest

/// Cross-platform iOS Simulator and macOS launch & end-to-end Rune UI test suite for `ArxiphApp`.
@MainActor
final class ArxiphRuneLaunchUITests: XCTestCase {
    override func setUpWithError() throws {
        continueAfterFailure = false
    }

    private func saveSnap(_ name: String) {
        let shot = XCUIScreen.main.screenshot()
        let att = XCTAttachment(screenshot: shot)
        att.name = name
        att.lifetime = .keepAlways
        add(att)

        let dir = ProcessInfo.processInfo.environment["ARXIPH_SNAP_DIR"]
            ?? "/tmp/arxiph-ios-rune-snaps"
        try? FileManager.default.createDirectory(
            atPath: dir,
            withIntermediateDirectories: true
        )
        let url = URL(fileURLWithPath: dir).appendingPathComponent("\(name).png")
        try? shot.pngRepresentation.write(to: url)
    }

    private func dismissKeyboardIfPresent(_ app: XCUIApplication) {
        if app.keyboards.count > 0 {
            let doneBtn = app.keyboards.buttons["Done"]
            if doneBtn.exists && doneBtn.isHittable {
                doneBtn.tap()
                Thread.sleep(forTimeInterval: 0.4)
            } else {
                let returnBtn = app.keyboards.buttons["Return"]
                if returnBtn.exists && returnBtn.isHittable {
                    returnBtn.tap()
                    Thread.sleep(forTimeInterval: 0.4)
                }
            }
        }
    }

    private func tapReliably(_ element: XCUIElement, in app: XCUIApplication) {
        if !element.isHittable {
            dismissKeyboardIfPresent(app)
        }
        // Pressing keyboard Done on the last input may have already submitted the form.
        guard element.exists else { return }
        if !element.isHittable {
            app.swipeUp()
            Thread.sleep(forTimeInterval: 0.3)
        }
        guard element.exists else { return }
        if element.isHittable {
            element.tap()
        } else {
            element.coordinate(withNormalizedOffset: CGVector(dx: 0.5, dy: 0.5)).tap()
        }
    }

    func testLaunchSmokeReachesForegroundWithAccessibleLockOrVaultRoot() {
        let app = XCUIApplication()
        app.launchArguments.append("-ArxiphUITestMode")
        app.launch()

        XCTAssertTrue(
            app.wait(for: .runningForeground, timeout: 15),
            "ArxiphApp must reach .runningForeground within 15 seconds"
        )

        let rootWindow = app.windows.firstMatch
        XCTAssertTrue(
            rootWindow.waitForExistence(timeout: 10),
            "ArxiphApp must present a root window after launch"
        )
        XCTAssertGreaterThan(rootWindow.frame.width, 0)
        XCTAssertGreaterThan(rootWindow.frame.height, 0)

        let hasAccessibleRuneRoot = app.buttons.firstMatch.waitForExistence(timeout: 10)
            || app.staticTexts.firstMatch.waitForExistence(timeout: 5)
            || app.otherElements.firstMatch.waitForExistence(timeout: 5)
        XCTAssertTrue(
            hasAccessibleRuneRoot,
            "Launched Arxiph Rune UI must expose accessible onboarding, lock, or workspace elements"
        )
        XCTAssertFalse(
            app.otherElements["arxiph.rune.error"].exists,
            "ArxiphApp must mount the real Rune surface rather than RuneHostErrorView"
        )
    }

    func testTerminateAndRelaunchRemainsStable() {
        let app = XCUIApplication()
        app.launchArguments.append("-ArxiphUITestMode")
        app.launch()

        XCTAssertTrue(app.wait(for: .runningForeground, timeout: 15))
        XCTAssertTrue(app.windows.firstMatch.waitForExistence(timeout: 10))

        app.terminate()
        XCTAssertTrue(
            app.wait(for: .notRunning, timeout: 10),
            "ArxiphApp should terminate cleanly"
        )

        app.launch()
        XCTAssertTrue(
            app.wait(for: .runningForeground, timeout: 15),
            "ArxiphApp should relaunch cleanly into .runningForeground"
        )
        let relaunchedWindow = app.windows.firstMatch
        XCTAssertTrue(relaunchedWindow.waitForExistence(timeout: 10))
        XCTAssertGreaterThan(relaunchedWindow.frame.width, 0)
        XCTAssertGreaterThan(relaunchedWindow.frame.height, 0)
    }

    #if os(iOS)
    /// Fresh-install E2E test driving the real embedded Rune `arxiph-app` through all Wave-13
    /// onboarding steps, lock -> unlock with chosen password, and phone-width navigation features.
    func testFreshInstallOnboardingLockUnlockAndPhoneNavigation() {
        let app = XCUIApplication()
        app.launch()

        XCTAssertTrue(app.wait(for: .runningForeground, timeout: 15))
        XCTAssertFalse(app.otherElements["arxiph.rune.error"].exists)

        // Step 1: Welcome (fresh install must NEVER open unlocked)
        let getStarted = app.buttons["Get Started"]
        XCTAssertTrue(
            getStarted.waitForExistence(timeout: 15),
            "Fresh install must open on Wave-13 Onboarding Welcome ('Get Started' button), got:\n\(app.debugDescription)"
        )
        XCTAssertFalse(
            app.buttons["Lock vault"].exists,
            "Fresh install must NEVER open straight into an unlocked vault"
        )
        saveSnap("01-onboarding-welcome")
        getStarted.tap()

        // Step 2: Choose Path (Create a new vault / Join from another device)
        let createVaultCard = app.buttons.matching(
            NSPredicate(format: "label BEGINSWITH %@", "Create a new vault")
        ).firstMatch
        XCTAssertTrue(
            createVaultCard.waitForExistence(timeout: 10),
            "Step 2 must offer 'Create a new vault', got:\n\(app.debugDescription)"
        )
        saveSnap("02-onboarding-choose")
        createVaultCard.tap()

        // Step 3: Master Password
        let pwField = app.textViews["Master password"]
        XCTAssertTrue(
            pwField.waitForExistence(timeout: 10),
            "Step 3 must show Master password TextView input, got:\n\(app.debugDescription)"
        )
        let chosenPassword = "Arxiph-iPhone-Test-2026!"
        pwField.tap()
        pwField.typeText(chosenPassword)

        let confirmField = app.textViews["Confirm master password"]
        XCTAssertTrue(confirmField.waitForExistence(timeout: 5))
        confirmField.tap()
        confirmField.typeText(chosenPassword)
        saveSnap("03-onboarding-master-password")

        // Scroll slightly or tap Create Vault & Continue directly (also works via keyboard Done).
        let createBtn = app.buttons["onboarding/create-vault-btn"]
        XCTAssertTrue(createBtn.waitForExistence(timeout: 5))
        tapReliably(createBtn, in: app)

        // Step 4: Mandatory 24-word Recovery Kit + 3-word confirmation
        let confirmKitBtn = app.buttons["onboarding/confirm-kit-btn"]
        XCTAssertTrue(
            confirmKitBtn.waitForExistence(timeout: 20),
            "Step 4 must present mandatory 24-word Recovery Kit, got:\n\(app.debugDescription)"
        )
        saveSnap("04-onboarding-recovery-kit")

        // Parse the 24 numbered words (`"01"`, `"word1"`, ..., `"24"`, `"word24"`) from Rune's
        // exposed VoiceOver accessibility tree.
        let texts = app.staticTexts.allElementsBoundByIndex.map(\.label)
        var wordsByPos: [Int: String] = [:]
        for idx in 0..<(texts.count - 1) {
            let trimmed = texts[idx].trimmingCharacters(in: .whitespacesAndNewlines)
            if trimmed.count == 2, let num = Int(trimmed), (1...24).contains(num) {
                let candidate = texts[idx + 1].trimmingCharacters(in: .whitespacesAndNewlines)
                if !candidate.isEmpty && Int(candidate) == nil {
                    wordsByPos[num] = candidate
                }
            }
        }
        XCTAssertEqual(
            wordsByPos.count,
            24,
            "Recovery Kit must display all 24 numbered BIP-39 words (parsed \(wordsByPos.count))"
        )

        // Scroll down to reveal the 3 confirmation word inputs clearly, then fill each word.
        let wordFieldPredicate = NSPredicate(format: "label BEGINSWITH %@", "Word #")
        let wordInputs = app.textViews.matching(wordFieldPredicate).allElementsBoundByIndex
        var filledCount = 0
        var seenPositions = Set<Int>()
        for input in wordInputs {
            let label = input.label
            guard let hashIdx = label.firstIndex(of: "#"),
                  let pos = Int(label[label.index(after: hashIdx)...].trimmingCharacters(in: .whitespacesAndNewlines)),
                  seenPositions.insert(pos).inserted,
                  let word = wordsByPos[pos]
            else { continue }
            tapReliably(input, in: app)
            input.typeText(word)
            filledCount += 1
            if filledCount == 3 { break }
        }
        XCTAssertEqual(filledCount, 3, "Must fill all 3 Recovery Kit confirmation words")

        tapReliably(confirmKitBtn, in: app)

        // Step 5: Optional Biometrics / Security Key
        let skipBioBtn = app.buttons["onboarding/biometrics-skip-btn"]
        XCTAssertTrue(
            skipBioBtn.waitForExistence(timeout: 15),
            "Step 5 must show optional biometrics/security key step, got:\n\(app.debugDescription)"
        )
        saveSnap("05-onboarding-biometrics")
        tapReliably(skipBioBtn, in: app)

        // Step 6: Optional Generic Import
        let skipImportBtn = app.buttons["onboarding/import-skip-btn"]
        XCTAssertTrue(
            skipImportBtn.waitForExistence(timeout: 10),
            "Step 6 must show optional generic import step, got:\n\(app.debugDescription)"
        )
        saveSnap("06-onboarding-import")
        tapReliably(skipImportBtn, in: app)

        // Step 7: Unlocked Main Vault on phone layout
        let lockBtn = app.buttons["responsive/lock-btn"]
        XCTAssertTrue(
            lockBtn.waitForExistence(timeout: 15),
            "Completing onboarding must open the unlocked phone vault workspace, got:\n\(app.debugDescription)"
        )
        saveSnap("07-vault-main")

        // Lock -> verify Lock Screen -> Unlock with chosen master password!
        tapReliably(lockBtn, in: app)
        let unlockBtn = app.buttons["lock/unlock-btn"]
        XCTAssertTrue(
            unlockBtn.waitForExistence(timeout: 10),
            "Locking must transition to the Faience Eclipse lock screen, got:\n\(app.debugDescription)"
        )
        saveSnap("08-lock-screen")

        let lockPwField = app.textViews["Master password"]
        XCTAssertTrue(lockPwField.waitForExistence(timeout: 5))
        tapReliably(lockPwField, in: app)
        lockPwField.typeText(chosenPassword)
        tapReliably(unlockBtn, in: app)

        XCTAssertTrue(
            lockBtn.waitForExistence(timeout: 15),
            "Unlocking with chosen master password must return to the unlocked vault"
        )
        saveSnap("09-unlocked-after-lock")

        // Navigate phone tabs & features: Settings, Generator, Watchtower, and Navigation Drawer!
        let settingsTab = app.descendants(matching: .any)["responsive/tab/settings"]
        if settingsTab.waitForExistence(timeout: 5) {
            settingsTab.tap()
            Thread.sleep(forTimeInterval: 0.8)
            saveSnap("10-settings")
        }

        let generatorTab = app.descendants(matching: .any)["responsive/tab/generator"]
        if generatorTab.waitForExistence(timeout: 5) {
            generatorTab.tap()
            Thread.sleep(forTimeInterval: 0.8)
            saveSnap("11-generator")
        }

        let watchtowerTab = app.descendants(matching: .any)["responsive/tab/watchtower"]
        if watchtowerTab.waitForExistence(timeout: 5) {
            watchtowerTab.tap()
            Thread.sleep(forTimeInterval: 0.8)
            saveSnap("12-watchtower")
        }

        let vaultTab = app.descendants(matching: .any)["responsive/tab/vault"]
        if vaultTab.waitForExistence(timeout: 5) {
            vaultTab.tap()
            Thread.sleep(forTimeInterval: 0.5)
        }

        let drawerBtn = app.buttons["responsive/nav-drawer-btn"]
        if drawerBtn.waitForExistence(timeout: 5) {
            drawerBtn.tap()
            Thread.sleep(forTimeInterval: 0.8)
            saveSnap("13-nav-drawer")
        }
    }

    /// Drive a fresh install through onboarding (Create vault, master password, Recovery Kit,
    /// skip optional steps) into the unlocked workspace.
    /// Type one character at a time: under heavy host load the simulator drops keystrokes from
    /// a single fast `typeText` burst.
    private func typeSlowly(_ element: XCUIElement, _ text: String) {
        for ch in text {
            element.typeText(String(ch))
            Thread.sleep(forTimeInterval: 0.08)
        }
    }

    private func onboardToUnlockedVault(_ app: XCUIApplication, password: String, snapPrefix: String) {
        let getStarted = app.buttons["Get Started"]
        XCTAssertTrue(getStarted.waitForExistence(timeout: 20), "fresh install must open on Welcome")
        getStarted.tap()
        let createVaultCard = app.buttons.matching(
            NSPredicate(format: "label BEGINSWITH %@", "Create a new vault")
        ).firstMatch
        XCTAssertTrue(createVaultCard.waitForExistence(timeout: 10))
        createVaultCard.tap()
        let pwField = app.textViews["Master password"]
        XCTAssertTrue(pwField.waitForExistence(timeout: 10))
        pwField.tap()
        typeSlowly(pwField, password)
        let confirmField = app.textViews["Confirm master password"]
        XCTAssertTrue(confirmField.waitForExistence(timeout: 5))
        confirmField.tap()
        typeSlowly(confirmField, password)
        // Submit with the keyboard's Return key (the button's press_on_return submit path).
        confirmField.typeText("\n")

        let confirmKitBtn = app.buttons["onboarding/confirm-kit-btn"]
        if !confirmKitBtn.waitForExistence(timeout: 30) {
            saveSnap("\(snapPrefix)-create-vault-stuck")
            XCTFail("Recovery Kit step not reached, got:\n\(app.debugDescription)")
            return
        }
        let texts = app.staticTexts.allElementsBoundByIndex.map(\.label)
        var wordsByPos: [Int: String] = [:]
        for idx in 0..<(texts.count - 1) {
            let trimmed = texts[idx].trimmingCharacters(in: .whitespacesAndNewlines)
            if trimmed.count == 2, let num = Int(trimmed), (1...24).contains(num) {
                let candidate = texts[idx + 1].trimmingCharacters(in: .whitespacesAndNewlines)
                if !candidate.isEmpty && Int(candidate) == nil {
                    wordsByPos[num] = candidate
                }
            }
        }
        let wordInputs = app.textViews.matching(
            NSPredicate(format: "label BEGINSWITH %@", "Word #")
        ).allElementsBoundByIndex
        var filled = 0
        var seen = Set<Int>()
        for input in wordInputs {
            let label = input.label
            guard let hashIdx = label.firstIndex(of: "#"),
                  let pos = Int(label[label.index(after: hashIdx)...].trimmingCharacters(in: .whitespacesAndNewlines)),
                  seen.insert(pos).inserted,
                  let word = wordsByPos[pos]
            else { continue }
            tapReliably(input, in: app)
            typeSlowly(input, word)
            filled += 1
            if filled == 3 { break }
        }
        XCTAssertEqual(filled, 3)
        tapReliably(confirmKitBtn, in: app)
        let skipBioBtn = app.buttons["onboarding/biometrics-skip-btn"]
        XCTAssertTrue(skipBioBtn.waitForExistence(timeout: 15))
        tapReliably(skipBioBtn, in: app)
        let skipImportBtn = app.buttons["onboarding/import-skip-btn"]
        XCTAssertTrue(skipImportBtn.waitForExistence(timeout: 10))
        tapReliably(skipImportBtn, in: app)
        XCTAssertTrue(
            app.buttons["responsive/lock-btn"].waitForExistence(timeout: 15),
            "onboarding must end in the unlocked workspace"
        )
        saveSnap("\(snapPrefix)-unlocked")
    }

    /// Background -> suspended -> foreground: the app must survive (the vault database is closed
    /// while suspended, so iOS has no file lock to kill it for) and return to the lock screen.
    func testBackgroundForegroundClosesVaultAndReturnsLocked() {
        let app = XCUIApplication()
        if ProcessInfo.processInfo.environment["ARXIPH_UITEST_ATTACH"] == "1" {
            // Attach to an instance started with `simctl launch --stdout/--stderr` so the Rust
            // worker's tracing output is captured.
            app.activate()
        } else {
            app.launch()
        }
        XCTAssertTrue(app.wait(for: .runningForeground, timeout: 15))
        let password = "Arxiph-Suspend-Test-2026!"
        onboardToUnlockedVault(app, password: password, snapPrefix: "01")

        for cycle in 1...2 {
            XCUIDevice.shared.press(.home)
            XCTAssertTrue(
                app.wait(for: .runningBackgroundSuspended, timeout: 30)
                    || app.wait(for: .runningBackground, timeout: 5),
                "app must enter the background"
            )
            Thread.sleep(forTimeInterval: 12)
            XCTAssertNotEqual(app.state, .notRunning, "app must not be killed while suspended")
            app.activate()
            XCTAssertTrue(
                app.wait(for: .runningForeground, timeout: 15),
                "app must return to the foreground (cycle \(cycle))"
            )
            let unlockBtn = app.buttons["lock/unlock-btn"]
            XCTAssertTrue(
                unlockBtn.waitForExistence(timeout: 15),
                "after background the vault must be locked (cycle \(cycle)), got:\n\(app.debugDescription)"
            )
            XCTAssertFalse(app.buttons["responsive/lock-btn"].exists, "workspace must not stay visible")
            saveSnap("0\(cycle + 1)-after-background-locked")
        }

        let lockPwField = app.textViews["Master password"]
        XCTAssertTrue(lockPwField.waitForExistence(timeout: 5))
        tapReliably(lockPwField, in: app)
        typeSlowly(lockPwField, password)
        tapReliably(app.buttons["lock/unlock-btn"], in: app)
        XCTAssertTrue(
            app.buttons["responsive/lock-btn"].waitForExistence(timeout: 20),
            "master password unlocks the reopened vault"
        )
        saveSnap("04-unlocked-after-resume")
    }
    #endif
}
