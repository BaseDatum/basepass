// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT
// Adapted from anomalyco/rune ios/RuneView (rev 9f5126a8ce8e92dda7b061b36487900e30b3219a).

/// Pure lifecycle state machine coordinating `RuneViewController` appearance callbacks and SwiftUI
/// `scenePhase` updates so `RuneView` receives deduplicated pause and resume transitions.
internal struct RuneHostLifecycle: Equatable, Sendable {
    internal enum Action: Equatable, Sendable {
        case pause
        case resume
    }

    private(set) var isViewLoaded = false
    private(set) var isAppeared = false
    private(set) var isSceneActive = true
    private(set) var isPaused = false

    mutating func viewDidLoad() -> Action? {
        isViewLoaded = true
        isPaused = false
        if !isSceneActive {
            isPaused = true
            return .pause
        }
        return nil
    }

    mutating func viewWillAppear() -> Action? {
        isAppeared = true
        guard isViewLoaded, isSceneActive, isPaused else { return nil }
        isPaused = false
        return .resume
    }

    mutating func viewDidDisappear() -> Action? {
        isAppeared = false
        guard isViewLoaded, !isPaused else { return nil }
        isPaused = true
        return .pause
    }

    mutating func setSceneActive(_ active: Bool) -> Action? {
        guard isSceneActive != active else { return nil }
        isSceneActive = active
        guard isViewLoaded else { return nil }
        if active {
            guard isAppeared, isPaused else { return nil }
            isPaused = false
            return .resume
        } else {
            guard !isPaused else { return nil }
            isPaused = true
            return .pause
        }
    }

    mutating func dismantle() -> Action? {
        let shouldPause = isViewLoaded && !isPaused
        isViewLoaded = false
        isAppeared = false
        if shouldPause {
            isPaused = true
            return .pause
        }
        return nil
    }
}
