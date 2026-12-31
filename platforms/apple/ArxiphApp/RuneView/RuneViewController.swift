// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT
// Adapted from anomalyco/rune ios/RuneView (rev 9f5126a8ce8e92dda7b061b36487900e30b3219a).

#if os(iOS)
import ArxiphRuneHost
import Foundation
import UIKit

/// UIKit view controller hosting a `CAMetalLayer`-backed `RuneView` created by an app-supplied
/// Rust C factory (`arxiph_ios_rune_create_view`).
@MainActor
public final class RuneViewController: UIViewController {
    public typealias ViewFactory = () -> UnsafeMutableRawPointer?

    public let handle: RuneViewHandle

    private let factory: ViewFactory
    private let onFactoryFailure: (() -> Void)?
    private var lifecycle = RuneHostLifecycle()
    private var didAttachRuneView = false
    private var systemChrome = RuneIosSystemChrome(
        orientation_mask: 0,
        has_orientations: false,
        status_bar_hidden: false,
        status_bar_style: 0,
        home_indicator_auto_hidden: false,
        deferred_system_gesture_edges: 0
    )

    public init(
        factory: @escaping ViewFactory,
        handle: RuneViewHandle = RuneViewHandle(),
        onFactoryFailure: (() -> Void)? = nil
    ) {
        self.factory = factory
        self.handle = handle
        self.onFactoryFailure = onFactoryFailure
        super.init(nibName: nil, bundle: nil)
    }

    @available(*, unavailable)
    public required init?(coder: NSCoder) {
        fatalError("RuneViewController must be initialized in code with a Rune view factory")
    }

    public override var supportedInterfaceOrientations: UIInterfaceOrientationMask {
        if systemChrome.has_orientations && systemChrome.orientation_mask != 0 {
            return UIInterfaceOrientationMask(rawValue: UInt(systemChrome.orientation_mask))
        }
        return super.supportedInterfaceOrientations
    }

    public override var prefersStatusBarHidden: Bool {
        systemChrome.status_bar_hidden
    }

    public override var preferredStatusBarStyle: UIStatusBarStyle {
        UIStatusBarStyle(rawValue: Int(systemChrome.status_bar_style)) ?? .default
    }

    public override var prefersHomeIndicatorAutoHidden: Bool {
        systemChrome.home_indicator_auto_hidden
    }

    public override var preferredScreenEdgesDeferringSystemGestures: UIRectEdge {
        UIRectEdge(rawValue: UInt(systemChrome.deferred_system_gesture_edges))
    }

    public override func loadView() {
        guard let raw = factory() else {
            didAttachRuneView = false
            self.view = UIView()
            onFactoryFailure?()
            return
        }
        let runeView = Unmanaged<UIView>.fromOpaque(raw).takeRetainedValue()
        didAttachRuneView = true
        handle.attach(runeView)
        self.view = runeView
        apply(lifecycle.viewDidLoad())
        syncSystemChrome(notifyUIKit: false)
    }

    public override func viewWillAppear(_ animated: Bool) {
        super.viewWillAppear(animated)
        apply(lifecycle.viewWillAppear())
    }

    public override func viewDidDisappear(_ animated: Bool) {
        super.viewDidDisappear(animated)
        apply(lifecycle.viewDidDisappear())
    }

    public override func didReceiveMemoryWarning() {
        super.didReceiveMemoryWarning()
        handle.memoryWarning()
    }

    internal func setSceneActive(_ isActive: Bool) {
        apply(lifecycle.setSceneActive(isActive))
    }

    internal func dismantle() {
        apply(lifecycle.dismantle())
        handle.detach()
    }

    @objc internal func runeSystemChromeDidChange() {
        syncSystemChrome(notifyUIKit: true)
    }

    private func apply(_ action: RuneHostLifecycle.Action?) {
        guard didAttachRuneView else { return }
        switch action {
        case .pause:
            handle.pause()
        case .resume:
            handle.resume()
        case nil:
            break
        }
    }

    private func syncSystemChrome(notifyUIKit: Bool) {
        guard isViewLoaded, didAttachRuneView else { return }
        let raw = Unmanaged.passUnretained(view).toOpaque()
        let next = rune_ios_view_system_chrome(raw)
        let prev = systemChrome
        let orientationsChanged = prev.has_orientations != next.has_orientations
            || prev.orientation_mask != next.orientation_mask
        let statusBarChanged = prev.status_bar_hidden != next.status_bar_hidden
            || prev.status_bar_style != next.status_bar_style
        let homeIndicatorChanged =
            prev.home_indicator_auto_hidden != next.home_indicator_auto_hidden
        let deferredEdgesChanged =
            prev.deferred_system_gesture_edges != next.deferred_system_gesture_edges
        systemChrome = next
        guard notifyUIKit else { return }
        if statusBarChanged {
            setNeedsStatusBarAppearanceUpdate()
        }
        if homeIndicatorChanged {
            setNeedsUpdateOfHomeIndicatorAutoHidden()
        }
        if deferredEdgesChanged {
            setNeedsUpdateOfScreenEdgesDeferringSystemGestures()
        }
        if orientationsChanged {
            if #available(iOS 16.0, *) {
                setNeedsUpdateOfSupportedInterfaceOrientations()
            } else {
                UIViewController.attemptRotationToDeviceOrientation()
            }
        }
    }
}
#endif
