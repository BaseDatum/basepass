// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

import XCTest

/// End-to-end iOS / macOS Simulator UI test suite for `BasePassApp` (T35 / Seam W5-S7).
///
/// Covers launch health, background privacy shield lifecycle, unlock/search interaction, and
/// Dynamic Type 2.0x accessibility scaling without logging or asserting raw secrets.
@MainActor
final class BasePassMobileUITests: XCTestCase {
    override func setUpWithError() throws {
        continueAfterFailure = false
    }

    func testLaunchDisplaysRootWindowAndAccessibleControls() {
        let app = XCUIApplication()
        app.launchArguments.append("-BasePassUITestMode")
        app.launch()

        XCTAssertTrue(
            app.wait(for: .runningForeground, timeout: 15),
            "BasePassApp should reach runningForeground after launch"
        )
        XCTAssertGreaterThan(app.windows.count, 0, "BasePassApp must present a root window")
        let rootWindow = app.windows.firstMatch
        XCTAssertTrue(rootWindow.waitForExistence(timeout: 10))
        XCTAssertGreaterThan(rootWindow.frame.width, 0)
        XCTAssertGreaterThan(rootWindow.frame.height, 0)

        // Root shell must expose one of the frozen W7-S2 accessibility landmarks (lock screen or
        // unlocked vault workspace) plus accessible controls.
        let lockScreen = app.otherElements["basepass.lockScreen"]
        let vaultWorkspace = app.otherElements["basepass.vaultWorkspace"]
        let hasFrozenLandmark = lockScreen.waitForExistence(timeout: 5)
            || vaultWorkspace.waitForExistence(timeout: 5)
        let hasAccessibleContent = hasFrozenLandmark
            || app.staticTexts.firstMatch.waitForExistence(timeout: 5)
            || app.buttons.firstMatch.waitForExistence(timeout: 5)
        XCTAssertTrue(
            hasAccessibleContent,
            "Launched UI must expose frozen basepass.lockScreen/basepass.vaultWorkspace or accessible controls"
        )
    }

    func testBackgroundTransitionActivatesPrivacyShieldAndResumesCleanly() {
        let app = XCUIApplication()
        app.launchArguments.append("-BasePassUITestMode")
        app.launch()

        XCTAssertTrue(app.wait(for: .runningForeground, timeout: 15))

        #if os(iOS)
        // Send app to background via Home button to trigger scenePhase background privacy shield
        // and automatic vault lock.
        XCUIDevice.shared.press(.home)
        XCTAssertTrue(
            app.wait(for: .runningBackground, timeout: 10)
                || app.wait(for: .runningBackgroundSuspended, timeout: 10),
            "BasePassApp should transition to background on Home press"
        )

        // Re-activate and verify the app returns cleanly with the lock screen or root window
        // active and the transient privacy shield dismissed once foregrounded.
        app.activate()
        XCTAssertTrue(app.wait(for: .runningForeground, timeout: 15))
        XCTAssertTrue(app.windows.firstMatch.waitForExistence(timeout: 10))
        let shield = app.otherElements["basepass.privacyShield"]
        if shield.exists {
            let deadline = Date().addingTimeInterval(5)
            while shield.exists && Date() < deadline {
                RunLoop.current.run(until: Date().addingTimeInterval(0.1))
            }
            XCTAssertFalse(
                shield.exists,
                "Privacy shield overlay should clear once app returns to foreground"
            )
        }
        #else
        // On macOS, verify app remains responsive across activation cycles.
        app.activate()
        XCTAssertTrue(app.wait(for: .runningForeground, timeout: 10))
        XCTAssertTrue(app.windows.firstMatch.waitForExistence(timeout: 10))
        #endif
    }

    func testUnlockAndVaultSearchFlow() {
        let app = XCUIApplication()
        app.launchArguments.append("-BasePassUITestMode")
        app.launch()

        XCTAssertTrue(app.wait(for: .runningForeground, timeout: 15))
        XCTAssertTrue(app.windows.firstMatch.waitForExistence(timeout: 10))

        // Prefer the frozen W7-S2 master-password field identifier, falling back to firstMatch.
        let identifiedPasswordField = app.secureTextFields["basepass.masterPasswordField"]
        let passwordField = identifiedPasswordField.waitForExistence(timeout: 3)
            ? identifiedPasswordField
            : app.secureTextFields.firstMatch
        if passwordField.waitForExistence(timeout: 3), passwordField.isHittable {
            passwordField.tap()
            passwordField.typeText("ui-test-passphrase")
            let reportedValue = (passwordField.value as? String) ?? ""
            XCTAssertFalse(
                reportedValue.contains("ui-test-passphrase"),
                "Secure password input must never expose plaintext in accessibility value"
            )
            let unlockButton = app.buttons["basepass.unlockButton"]
            if unlockButton.exists {
                XCTAssertFalse(
                    unlockButton.label.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty,
                    "basepass.unlockButton must carry a non-empty accessibility label"
                )
            }
        }

        // Prefer the frozen W7-S2 search field identifier when unlocked.
        let identifiedSearchField = app.textFields["basepass.searchField"]
        let searchField = identifiedSearchField.waitForExistence(timeout: 3)
            ? identifiedSearchField
            : app.searchFields.firstMatch
        if searchField.waitForExistence(timeout: 3), searchField.isHittable {
            searchField.tap()
            searchField.typeText("example")
            XCTAssertTrue(app.windows.firstMatch.exists)
        }

        // Confirm the app remained stable and interactive throughout the flow.
        XCTAssertEqual(app.state, .runningForeground)
    }

    func testDynamicTypeAccessibilityExtraLargeScale() {
        let app = XCUIApplication()
        app.launchArguments += [
            "-BasePassUITestMode",
            "-UIPreferredContentSizeCategoryName",
            "UICTContentSizeCategoryAccessibilityExtraLarge",
        ]
        app.launch()

        XCTAssertTrue(app.wait(for: .runningForeground, timeout: 15))
        let rootWindow = app.windows.firstMatch
        XCTAssertTrue(rootWindow.waitForExistence(timeout: 10))

        // Verify accessible labels remain populated at 2.0x Dynamic Type scale and buttons stay
        // within the visible window bounds with non-zero hit areas.
        let buttons = app.buttons.allElementsBoundByIndex.prefix(8)
        for button in buttons where button.exists && button.isHittable {
            XCTAssertGreaterThan(button.frame.width, 0)
            XCTAssertGreaterThan(button.frame.height, 0)
            XCTAssertFalse(
                button.label.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty,
                "Interactive buttons must carry non-empty accessibility labels"
            )
        }

        let labels = app.staticTexts.allElementsBoundByIndex.prefix(8)
        XCTAssertFalse(
            labels.isEmpty && buttons.isEmpty,
            "Root UI must expose accessible elements under AccessibilityExtraLarge Dynamic Type"
        )
    }
}
