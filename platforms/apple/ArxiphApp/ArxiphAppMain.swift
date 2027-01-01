// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

import ArxiphFFI
import ArxiphShared
import SwiftUI

#if os(iOS)
import BackgroundTasks
import UIKit
#elseif os(macOS)
import AppKit
#endif

#if os(iOS)
/// iOS `UIApplicationDelegate` bridging APNs silent push wake (`handlePushWakeJson`) and
/// `BGTaskScheduler` bounded catch-up (`syncForAtMostMs`) into the active Rune worker (falling
/// back to `AppSessionModel` only if woken headless in background before `RuneView` mounts).
final class ArxiphAppDelegate: NSObject, UIApplicationDelegate {
    weak var session: AppSessionModel?

    /// Serial queue for blocking Rust worker round trips (suspend/resume/background sync), so the
    /// main thread never waits and lifecycle transitions run strictly in order.
    private let vaultLifecycleQueue = DispatchQueue(label: "com.arxiph.ios.vault-lifecycle", qos: .userInitiated)
    private var suspendTask: UIBackgroundTaskIdentifier = .invalid
    /// Suspend round trips queued or running on `vaultLifecycleQueue` (main thread only).
    /// Backgrounding fires both `didEnterBackground` and the `.background` scene phase, so two
    /// suspends are usually in flight; the assertion ends only after the last one returns.
    private var pendingSuspends = 0

    /// Lock, stop sync, and close the vault database before iOS suspends the app. iOS kills a
    /// suspended app that still holds a file lock in the shared App Group container
    /// (`0xdead10cc`), so the close runs inside a background task assertion that is held until
    /// every pending suspend has returned.
    func suspendVaultForBackground(_ application: UIApplication) {
        guard ArxiphRuneNativeBridge.shared.isMounted else { return }
        if suspendTask == .invalid {
            suspendTask = application.beginBackgroundTask(withName: "ArxiphCloseVault") { [weak self] in
                self?.endSuspendTask(application)
            }
        }
        pendingSuspends += 1
        vaultLifecycleQueue.async { [weak self] in
            _ = ArxiphRuneNativeBridge.shared.suspendVault()
            DispatchQueue.main.async {
                guard let self else { return }
                self.pendingSuspends -= 1
                if self.pendingSuspends == 0 {
                    self.endSuspendTask(application)
                }
            }
        }
    }

    /// Reopen the vault (sealed, so the lock screen shows) when the app returns to the foreground.
    func resumeVaultForForeground() {
        guard ArxiphRuneNativeBridge.shared.isMounted else { return }
        vaultLifecycleQueue.async {
            _ = ArxiphRuneNativeBridge.shared.resumeVault()
        }
    }

    private func endSuspendTask(_ application: UIApplication) {
        guard suspendTask != .invalid else { return }
        application.endBackgroundTask(suspendTask)
        suspendTask = .invalid
    }

    func application(
        _ application: UIApplication,
        didFinishLaunchingWithOptions launchOptions: [UIApplication.LaunchOptionsKey: Any]? = nil
    ) -> Bool {
        BGTaskScheduler.shared.register(
            forTaskWithIdentifier: ArxiphAppGroupConfig.backgroundSyncTaskIdentifier,
            using: nil
        ) { [weak self] task in
            guard let refreshTask = task as? BGAppRefreshTask else {
                task.setTaskCompleted(success: false)
                return
            }
            self?.handleBackgroundSyncTask(refreshTask)
        }
        application.registerForRemoteNotifications()
        return true
    }

    func application(
        _ application: UIApplication,
        didRegisterForRemoteNotificationsWithDeviceToken deviceToken: Data
    ) {
        #if DEBUG
        let isSandbox = true
        #else
        let isSandbox = false
        #endif
        _ = ArxiphRuneNativeBridge.shared.registerApnsToken(deviceToken, sandbox: isSandbox)
        Task { @MainActor [weak self] in
            await self?.session?.registerApnsToken(deviceToken, sandbox: isSandbox)
        }
    }

    func application(
        _ application: UIApplication,
        didReceiveRemoteNotification userInfo: [AnyHashable: Any],
        fetchCompletionHandler completionHandler: @escaping (UIBackgroundFetchResult) -> Void
    ) {
        if ArxiphRuneNativeBridge.shared.isMounted {
            // The worker reopens a suspended vault (locked) for the wake and closes it again
            // before acknowledging, so no SQLite lock survives into suspension.
            let payload = userInfo
            vaultLifecycleQueue.async {
                let synced = ArxiphRuneNativeBridge.shared.handleSilentPush(userInfo: payload)
                DispatchQueue.main.async {
                    completionHandler(synced ? .newData : .noData)
                }
            }
            return
        }
        Task { @MainActor [weak self] in
            guard let session = self?.session else {
                completionHandler(.noData)
                return
            }
            let synced = await session.handleSilentPush(userInfo: userInfo)
            completionHandler(synced ? .newData : .noData)
        }
    }

    func scheduleBackgroundSyncRefresh() {
        let request = BGAppRefreshTaskRequest(
            identifier: ArxiphAppGroupConfig.backgroundSyncTaskIdentifier
        )
        request.earliestBeginDate = Date(timeIntervalSinceNow: 15 * 60)
        try? BGTaskScheduler.shared.submit(request)
    }

    private func handleBackgroundSyncTask(_ task: BGAppRefreshTask) {
        scheduleBackgroundSyncRefresh()

        if ArxiphRuneNativeBridge.shared.isMounted {
            // Blocking: the worker reopens a suspended vault (locked), syncs, and closes the
            // database again before the task completes.
            vaultLifecycleQueue.async {
                let ok = ArxiphRuneNativeBridge.shared.runBoundedSync(maxMs: 25_000)
                task.setTaskCompleted(success: ok)
            }
            return
        }

        let syncOperation = Task { @MainActor [weak self] in
            guard let session = self?.session else {
                task.setTaskCompleted(success: false)
                return
            }
            await session.bootstrapVaultIfNeeded()
            let report = await session.runBoundedSync(maxMs: 25_000)
            task.setTaskCompleted(success: report != nil)
        }

        task.expirationHandler = {
            syncOperation.cancel()
        }
    }
}
#endif

@main
struct ArxiphAppMain: App {
    #if os(iOS)
    @UIApplicationDelegateAdaptor(ArxiphAppDelegate.self) private var appDelegate
    #endif

    @Environment(\.scenePhase) private var scenePhase
    @StateObject private var session: AppSessionModel
    @State private var isPrivacyShieldActive = false

    init() {
        // Configure Apple Keychain sharing (.owner) before opening any vault. The synchronizable
        // iCloud Keychain recovery key store is registered only after an explicit owner opt-in.
        let appGroupConfig = ArxiphBootstrap.configureProcess(
            role: .owner,
            registerRecoveryKeyStore: ArxiphBootstrap.isRecoveryPlatformKeyOptedIn()
        )
        #if os(iOS)
        // Wire App Group vault path, shared Keychain access group, Face ID / Touch ID, Apple
        // Passkey PRF, backup exclusion, and AutoFill identity sync into the Rune host BEFORE
        // `RuneHostContainerView` creates the embedded `RuneView`.
        ArxiphRuneNativeBridge.shared.configure(appGroupConfig: appGroupConfig)
        #endif
        let model = AppSessionModel(appGroupConfig: appGroupConfig)
        _session = StateObject(wrappedValue: model)
        #if os(iOS)
        appDelegate.session = model
        #endif
    }

    var body: some Scene {
        WindowGroup {
            ZStack {
                RuneHostContainerView(bridge: DefaultRuneHostBridge()) {
                    RuneHostErrorView()
                }

                if isPrivacyShieldActive {
                    PrivacyShieldOverlay()
                        .transition(.opacity)
                        .zIndex(100)
                }
            }
            .animation(.easeInOut(duration: 0.15), value: isPrivacyShieldActive)
            .task {
                #if os(iOS)
                appDelegate.session = session
                #endif
                // On iOS, the embedded Rune worker owns the single open vault handle (never open
                // a competing VaultCoordinator handle on launch).
            }
            #if os(iOS)
            .onOpenURL { url in
                RuneViewHandle.openURL(url)
            }
            #endif
            .onChange(of: scenePhase) { _, newPhase in
                handleScenePhaseChange(newPhase)
            }
            #if os(iOS)
            .onReceive(NotificationCenter.default.publisher(for: UIApplication.willResignActiveNotification)) { _ in
                engagePrivacyShield(lockImmediately: false)
            }
            .onReceive(NotificationCenter.default.publisher(for: UIApplication.didEnterBackgroundNotification)) { _ in
                appDelegate.scheduleBackgroundSyncRefresh()
                engagePrivacyShield(lockImmediately: true)
                appDelegate.suspendVaultForBackground(UIApplication.shared)
            }
            .onReceive(NotificationCenter.default.publisher(for: UIApplication.willEnterForegroundNotification)) { _ in
                appDelegate.resumeVaultForForeground()
            }
            .onReceive(NotificationCenter.default.publisher(for: UIApplication.didBecomeActiveNotification)) { _ in
                isPrivacyShieldActive = false
            }
            #elseif os(macOS)
            .onReceive(NotificationCenter.default.publisher(for: NSApplication.willResignActiveNotification)) { _ in
                engagePrivacyShield(lockImmediately: false)
            }
            .onReceive(NotificationCenter.default.publisher(for: NSApplication.didBecomeActiveNotification)) { _ in
                isPrivacyShieldActive = false
            }
            #endif
        }
    }

    private func handleScenePhaseChange(_ phase: ScenePhase) {
        switch phase {
        case .active:
            isPrivacyShieldActive = false
        case .inactive:
            engagePrivacyShield(lockImmediately: false)
        case .background:
            #if os(iOS)
            appDelegate.scheduleBackgroundSyncRefresh()
            #endif
            engagePrivacyShield(lockImmediately: true)
            #if os(iOS)
            appDelegate.suspendVaultForBackground(UIApplication.shared)
            #endif
        @unknown default:
            engagePrivacyShield(lockImmediately: true)
        }
    }

    private func engagePrivacyShield(lockImmediately: Bool) {
        isPrivacyShieldActive = true
        session.clearTransientSecrets()
        if lockImmediately {
            #if os(iOS)
            _ = ArxiphRuneNativeBridge.shared.lockVault()
            #endif
            Task {
                await session.lockVault()
            }
        }
    }
}
