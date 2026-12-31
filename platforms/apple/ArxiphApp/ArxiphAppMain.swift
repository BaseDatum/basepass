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
        if ArxiphRuneNativeBridge.shared.isMounted,
           ArxiphRuneNativeBridge.shared.handleSilentPush(userInfo: userInfo)
        {
            completionHandler(.newData)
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
            let queued = ArxiphRuneNativeBridge.shared.runBoundedSync(maxMs: 25_000)
            task.setTaskCompleted(success: queued)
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
        // Configure Apple Keychain sharing (.owner) and register the iCloud Keychain platform
        // recovery key store before opening any vault.
        let appGroupConfig = ArxiphBootstrap.configureProcess(
            role: .owner,
            registerRecoveryKeyStore: true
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
