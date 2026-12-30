// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

import SwiftUI

/// Host bridge seam prepared for embedding Anomaly Rune's `RuneHostView` (`ios/RuneView`)
/// inside `BasePassApp` while keeping `BasePassShared`, `BasePassFFI`, and
/// `BasePassCredentialProvider` 100% Rune-free.
public protocol BasePassRuneHostBridge: Sendable {
    /// Returns `true` when an embedded `RuneView` Metal surface is linked and available.
    var isRuneSurfaceAvailable: Bool { get }
}

/// Default Wave 5 bridge rendering the native SwiftUI Faience host shell until the mobile
/// `RuneView.xcframework` is attached to `BasePassApp`.
public struct DefaultRuneHostBridge: BasePassRuneHostBridge {
    public init() {}

    public var isRuneSurfaceAvailable: Bool {
        false
    }
}

/// Container view selecting between an attached `RuneHostView` surface and the native SwiftUI
/// `VaultHostView` fallback.
public struct RuneHostContainerView<Fallback: View>: View {
    private let bridge: any BasePassRuneHostBridge
    private let fallback: () -> Fallback

    public init(
        bridge: any BasePassRuneHostBridge,
        @ViewBuilder fallback: @escaping () -> Fallback
    ) {
        self.bridge = bridge
        self.fallback = fallback
    }

    public var body: some View {
        // When `RuneView` is wired into `BasePassApp` (never into `BasePassCredentialProvider`),
        // branch on `bridge.isRuneSurfaceAvailable` here to mount `RuneHostView`.
        fallback()
    }
}
