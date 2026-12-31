// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

import SwiftUI

/// Host bridge seam prepared for embedding Anomaly Rune's `RuneHostView` (`ios/RuneView`)
/// inside `ArxiphApp` while keeping `ArxiphShared`, `ArxiphFFI`, and
/// `ArxiphCredentialProvider` 100% Rune-free.
public protocol ArxiphRuneHostBridge: Sendable {
    /// Returns `true` when an embedded `RuneView` Metal surface is linked and available.
    var isRuneSurfaceAvailable: Bool { get }
}

/// Default Wave 5 bridge rendering the native SwiftUI Faience host shell until the mobile
/// `RuneView.xcframework` is attached to `ArxiphApp`.
public struct DefaultRuneHostBridge: ArxiphRuneHostBridge {
    public init() {}

    public var isRuneSurfaceAvailable: Bool {
        false
    }
}

/// Container view selecting between an attached `RuneHostView` surface and the native SwiftUI
/// `VaultHostView` fallback.
public struct RuneHostContainerView<Fallback: View>: View {
    private let bridge: any ArxiphRuneHostBridge
    private let fallback: () -> Fallback

    public init(
        bridge: any ArxiphRuneHostBridge,
        @ViewBuilder fallback: @escaping () -> Fallback
    ) {
        self.bridge = bridge
        self.fallback = fallback
    }

    public var body: some View {
        // When `RuneView` is wired into `ArxiphApp` (never into `ArxiphCredentialProvider`),
        // branch on `bridge.isRuneSurfaceAvailable` here to mount `RuneHostView`.
        fallback()
    }
}
