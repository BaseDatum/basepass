// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

import XCTest

/// Cross-platform iOS Simulator and macOS launch smoke UI test suite for `BasePassApp`
/// (BP-42 / Seam W6-S4).
///
/// Complements `platforms/apple/Scripts/test-rune-launch.sh` (which launches the standalone
/// `basepass-app` macOS binary and `basepass-ios-sim` `RuneIosSceneDelegate` Simulator bundle)
/// by verifying `XCUIApplication().launch()` health, foreground transition, non-zero window
/// geometry, and lock/vault accessibility root presence inside Xcode's `BasePassUITests` target.
@MainActor
final class BasePassRuneLaunchUITests: XCTestCase {
    override func setUpWithError() throws {
        continueAfterFailure = false
    }

    func testLaunchSmokeReachesForegroundWithAccessibleLockOrVaultRoot() {
        let app = XCUIApplication()
        app.launchArguments.append("-BasePassUITestMode")
        app.launch()

        XCTAssertTrue(
            app.wait(for: .runningForeground, timeout: 15),
            "BasePassApp must reach .runningForeground within 15 seconds"
        )

        let rootWindow = app.windows.firstMatch
        XCTAssertTrue(
            rootWindow.waitForExistence(timeout: 10),
            "BasePassApp must present a root window after launch"
        )
        XCTAssertGreaterThan(
            rootWindow.frame.width,
            0,
            "Launched window width must be strictly positive"
        )
        XCTAssertGreaterThan(
            rootWindow.frame.height,
            0,
            "Launched window height must be strictly positive"
        )

        let lockRoot = app.descendants(matching: .any)["basepass.lockScreen"]
        let vaultRoot = app.descendants(matching: .any)["basepass.vaultWorkspace"]
        let unlockButton = app.buttons["basepass.unlockButton"]
        let hasRoot = lockRoot.waitForExistence(timeout: 10)
            || vaultRoot.waitForExistence(timeout: 5)
            || unlockButton.waitForExistence(timeout: 5)
        XCTAssertTrue(
            hasRoot,
            "Launched BasePass UI must expose lock screen ('basepass.lockScreen') or unlocked workspace ('basepass.vaultWorkspace') accessibility root"
        )
    }

    func testTerminateAndRelaunchRemainsStable() {
        let app = XCUIApplication()
        app.launchArguments.append("-BasePassUITestMode")
        app.launch()

        XCTAssertTrue(app.wait(for: .runningForeground, timeout: 15))
        XCTAssertTrue(app.windows.firstMatch.waitForExistence(timeout: 10))

        app.terminate()
        XCTAssertTrue(
            app.wait(for: .notRunning, timeout: 10),
            "BasePassApp should terminate cleanly"
        )

        app.launch()
        XCTAssertTrue(
            app.wait(for: .runningForeground, timeout: 15),
            "BasePassApp should relaunch cleanly into .runningForeground"
        )
        let relaunchedWindow = app.windows.firstMatch
        XCTAssertTrue(relaunchedWindow.waitForExistence(timeout: 10))
        XCTAssertGreaterThan(relaunchedWindow.frame.width, 0)
        XCTAssertGreaterThan(relaunchedWindow.frame.height, 0)
    }
}
