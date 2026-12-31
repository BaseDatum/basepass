// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT
// Adapted from anomalyco/rune ios/RuneView (rev 9f5126a8ce8e92dda7b061b36487900e30b3219a).

#if os(iOS) && canImport(SwiftUI)
import Foundation
import SwiftUI
import UIKit

/// SwiftUI view embedding a `CAMetalLayer`-backed `RuneView` through `RuneViewController`.
public struct RuneHostView: View {
    public typealias ViewFactory = () -> UnsafeMutableRawPointer?

    @Environment(\.scenePhase) private var scenePhase

    private let factory: ViewFactory
    private let handle: RuneViewHandle
    private let onFactoryFailure: (() -> Void)?

    public init(
        factory: @escaping ViewFactory,
        handle: RuneViewHandle = RuneViewHandle(),
        onFactoryFailure: (() -> Void)? = nil
    ) {
        self.factory = factory
        self.handle = handle
        self.onFactoryFailure = onFactoryFailure
    }

    public var body: some View {
        RuneViewRepresentable(
            factory: factory,
            handle: handle,
            isActive: scenePhase != .background,
            onFactoryFailure: onFactoryFailure
        )
    }
}

private struct RuneViewRepresentable: UIViewControllerRepresentable {
    let factory: RuneHostView.ViewFactory
    let handle: RuneViewHandle
    let isActive: Bool
    let onFactoryFailure: (() -> Void)?

    final class Coordinator {
        var lastIsActive: Bool?
    }

    func makeCoordinator() -> Coordinator {
        Coordinator()
    }

    func makeUIViewController(context: Context) -> RuneViewController {
        context.coordinator.lastIsActive = isActive
        let controller = RuneViewController(
            factory: factory,
            handle: handle,
            onFactoryFailure: onFactoryFailure
        )
        controller.setSceneActive(isActive)
        return controller
    }

    func updateUIViewController(_ uiViewController: RuneViewController, context: Context) {
        guard context.coordinator.lastIsActive != isActive else { return }
        context.coordinator.lastIsActive = isActive
        uiViewController.setSceneActive(isActive)
    }

    static func dismantleUIViewController(
        _ uiViewController: RuneViewController,
        coordinator: Coordinator
    ) {
        uiViewController.dismantle()
    }
}
#endif
