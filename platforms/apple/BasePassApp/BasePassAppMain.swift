// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

import BasePassFFI
import BasePassShared
import SwiftUI

#if os(iOS)
import UIKit
#elseif os(macOS)
import AppKit
#endif

@main
struct BasePassAppMain: App {
    @Environment(\.scenePhase) private var scenePhase
    @StateObject private var session: AppSessionModel
    @State private var isPrivacyShieldActive = false

    init() {
        // Configure Apple Keychain sharing (.owner) and register the iCloud Keychain platform
        // recovery key store before opening any vault.
        let appGroupConfig = BasePassBootstrap.configureProcess(
            role: .owner,
            registerRecoveryKeyStore: true
        )
        _session = StateObject(wrappedValue: AppSessionModel(appGroupConfig: appGroupConfig))
    }

    var body: some Scene {
        WindowGroup {
            ZStack {
                RuneHostContainerView(bridge: DefaultRuneHostBridge()) {
                    VaultHostView(session: session)
                }

                if isPrivacyShieldActive {
                    PrivacyShieldOverlay()
                        .transition(.opacity)
                        .zIndex(100)
                }
            }
            .animation(.easeInOut(duration: 0.15), value: isPrivacyShieldActive)
            .task {
                await session.bootstrapVaultIfNeeded()
            }
            .onChange(of: scenePhase) { _, newPhase in
                handleScenePhaseChange(newPhase)
            }
            #if os(iOS)
            .onReceive(NotificationCenter.default.publisher(for: UIApplication.willResignActiveNotification)) { _ in
                engagePrivacyShield(lockImmediately: false)
            }
            .onReceive(NotificationCenter.default.publisher(for: UIApplication.didEnterBackgroundNotification)) { _ in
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
            engagePrivacyShield(lockImmediately: true)
        @unknown default:
            engagePrivacyShield(lockImmediately: true)
        }
    }

    private func engagePrivacyShield(lockImmediately: Bool) {
        isPrivacyShieldActive = true
        session.clearTransientSecrets()
        if lockImmediately {
            Task {
                await session.lockVault()
            }
        }
    }
}
