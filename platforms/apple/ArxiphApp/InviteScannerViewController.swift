// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

#if os(iOS)
import ArxiphRuneHost
import AVFoundation
import CoreImage
import os
import UIKit

/// Scanner overlay status mirrored from the Rust invite scan (`arxiph_ios_scan_status_fn`).
struct InviteScanOverlayStatus: Equatable {
    enum Phase: UInt32 { case scanning = 0, verified = 1, joining = 2, failed = 3 }
    enum Link: UInt32 { case connecting = 0, connected = 1, unreachable = 2 }

    var recovered: UInt32 = 0
    var total: UInt32 = 0
    var phase: Phase = .scanning
    var link: Link = .connecting
    var text: String = ""
}

/// Drops the repeated reads of one displayed frame (a 30 fps camera sees each 10 fps frame ~3x).
final class PayloadDeduper: @unchecked Sendable {
    private let lock = NSLock()
    private var last: Data?

    func isNew(_ payload: Data) -> Bool {
        lock.lock()
        defer { lock.unlock() }
        if payload == last { return false }
        last = payload
        return true
    }
}

/// Full-screen camera scanner for Arxiph's animated device-invite QR.
///
/// AVFoundation `AVCaptureMetadataOutput` (`.qr`) delivers every decoded symbol; binary frames are
/// forwarded as the error-corrected data codewords plus symbol version
/// (`CIQRCodeDescriptor.errorCorrectedPayload`), text symbols as UTF-8. Rust parses, collects
/// fountain frames in any order, and reports progress back for the overlay. Rune cannot open the
/// camera, so this native view sits above the Rune surface until the invite is verified.
final class InviteScannerViewController: UIViewController, AVCaptureMetadataOutputObjectsDelegate {
    private static let logger = Logger(subsystem: "com.arxiph.ios", category: "invite-scanner")

    private let captureSession = AVCaptureSession()
    private let metadataQueue = DispatchQueue(label: "com.arxiph.ios.invite-scanner")
    private var previewLayer: AVCaptureVideoPreviewLayer?
    private var device: AVCaptureDevice?
    private let deduper = PayloadDeduper()
    private let previewStatus: InviteScanOverlayStatus?
    private var dismissScheduled = false

    private let viewfinder = UIView()
    private let titleLabel = UILabel()
    private let countLabel = UILabel()
    private let linkLabel = UILabel()
    private let progressView = UIProgressView(progressViewStyle: .bar)
    private let card = UIVisualEffectView(effect: UIBlurEffect(style: .systemUltraThinMaterialDark))
    private let cancelButton = UIButton(type: .system)
    private let torchButton = UIButton(type: .system)
    private let deniedStack = UIStackView()

    var onClose: (() -> Void)?

    /// `previewStatus` renders the overlay over a placeholder without a camera (Simulator
    /// snapshots only); production always passes `nil`.
    init(previewStatus: InviteScanOverlayStatus? = nil) {
        self.previewStatus = previewStatus
        super.init(nibName: nil, bundle: nil)
        // `.overFullScreen` keeps the presenting Rune view in the window: with `.fullScreen`
        // UIKit removes it after the transition, and a detached Rune view latches wakes without
        // running `poll`, so the join progress behind the scanner froze until it was closed.
        modalPresentationStyle = .overFullScreen
    }

    @available(*, unavailable)
    required init?(coder: NSCoder) {
        fatalError("init(coder:) is not supported")
    }

    override var preferredStatusBarStyle: UIStatusBarStyle { .lightContent }

    override func viewDidLoad() {
        super.viewDidLoad()
        view.backgroundColor = .black
        view.accessibilityIdentifier = "invite-scanner"
        buildOverlay()
        if let previewStatus {
            showPreviewBackdrop()
            apply(previewStatus)
            torchButton.isHidden = false
            return
        }
        apply(InviteScanOverlayStatus())
        authorizeAndStart()
    }

    override func viewDidLayoutSubviews() {
        super.viewDidLayoutSubviews()
        previewLayer?.frame = view.bounds
    }

    override func viewWillDisappear(_ animated: Bool) {
        super.viewWillDisappear(animated)
        setTorch(on: false)
        let session = captureSession
        metadataQueue.async {
            if session.isRunning { session.stopRunning() }
        }
    }

    // MARK: - Camera

    private func authorizeAndStart() {
        switch AVCaptureDevice.authorizationStatus(for: .video) {
        case .authorized:
            configureSession()
        case .notDetermined:
            AVCaptureDevice.requestAccess(for: .video) { [weak self] granted in
                DispatchQueue.main.async {
                    granted ? self?.configureSession() : self?.showPermissionDenied()
                }
            }
        default:
            showPermissionDenied()
        }
    }

    private func configureSession() {
        guard let camera = AVCaptureDevice.default(.builtInWideAngleCamera, for: .video, position: .back),
              let input = try? AVCaptureDeviceInput(device: camera)
        else {
            showCameraUnavailable()
            return
        }
        device = camera
        captureSession.beginConfiguration()
        // Dense Version-20 frames need resolution: 1080p keeps >= 2 px per module at arm's length.
        if captureSession.canSetSessionPreset(.hd1920x1080) {
            captureSession.sessionPreset = .hd1920x1080
        }
        if captureSession.canAddInput(input) { captureSession.addInput(input) }
        let output = AVCaptureMetadataOutput()
        if captureSession.canAddOutput(output) {
            captureSession.addOutput(output)
            output.setMetadataObjectsDelegate(self, queue: metadataQueue)
            output.metadataObjectTypes = [.qr]
        }
        captureSession.commitConfiguration()

        if (try? camera.lockForConfiguration()) != nil {
            if camera.isFocusModeSupported(.continuousAutoFocus) { camera.focusMode = .continuousAutoFocus }
            if camera.isAutoFocusRangeRestrictionSupported { camera.autoFocusRangeRestriction = .near }
            camera.unlockForConfiguration()
        }
        torchButton.isHidden = !camera.hasTorch

        let layer = AVCaptureVideoPreviewLayer(session: captureSession)
        layer.videoGravity = .resizeAspectFill
        layer.frame = view.bounds
        view.layer.insertSublayer(layer, at: 0)
        previewLayer = layer

        let session = captureSession
        metadataQueue.async { session.startRunning() }
    }

    nonisolated func metadataOutput(
        _ output: AVCaptureMetadataOutput,
        didOutput metadataObjects: [AVMetadataObject],
        from connection: AVCaptureConnection
    ) {
        for object in metadataObjects {
            guard let code = object as? AVMetadataMachineReadableCodeObject else { continue }
            if let descriptor = code.descriptor as? CIQRCodeDescriptor {
                let payload = descriptor.errorCorrectedPayload
                guard deduper.isNew(payload) else { continue }
                let version = UInt8(clamping: descriptor.symbolVersion)
                payload.withUnsafeBytes { raw in
                    guard let base = raw.bindMemory(to: UInt8.self).baseAddress else { return }
                    _ = arxiph_ios_rune_submit_scanned_qr_codewords(base, raw.count, version)
                }
            } else if let text = code.stringValue, let data = text.data(using: .utf8) {
                guard deduper.isNew(data) else { continue }
                data.withUnsafeBytes { raw in
                    guard let base = raw.bindMemory(to: UInt8.self).baseAddress else { return }
                    _ = arxiph_ios_rune_submit_scanned_qr(base, raw.count)
                }
            }
        }
    }

    // MARK: - Status

    func apply(_ status: InviteScanOverlayStatus) {
        if status.total == 0 {
            countLabel.text = "Looking for the invite code…"
            progressView.setProgress(0, animated: false)
        } else {
            countLabel.text = "\(status.recovered) of \(status.total) frames"
            progressView.setProgress(Float(status.recovered) / Float(max(status.total, 1)), animated: true)
        }
        switch status.link {
        case .connecting:
            linkLabel.text = status.total == 0 ? "Point the camera at the moving QR code" : "Connecting to your other device…"
        case .connected:
            linkLabel.text = "Connected — your other device shows the same progress"
        case .unreachable:
            linkLabel.text = status.text.isEmpty ? "Can't reach your other device" : status.text
        }
        progressView.accessibilityLabel = "Invite frames received"
        progressView.accessibilityValue = countLabel.text

        switch status.phase {
        case .scanning:
            titleLabel.text = "Scan invite"
        case .verified:
            titleLabel.text = "Invite verified"
            linkLabel.text = "Compare the four words on both screens"
            progressView.setProgress(1, animated: true)
            scheduleDismiss(after: 0.6)
        case .joining:
            titleLabel.text = "Joining…"
            scheduleDismiss(after: 0.2)
        case .failed:
            titleLabel.text = "Scan failed"
            linkLabel.text = status.text
            scheduleDismiss(after: 1.2)
        }
        UIAccessibility.post(notification: .layoutChanged, argument: countLabel)
    }

    private func scheduleDismiss(after delay: TimeInterval) {
        guard previewStatus == nil, !dismissScheduled else { return }
        dismissScheduled = true
        DispatchQueue.main.asyncAfter(deadline: .now() + delay) { [weak self] in
            self?.close(cancelled: false)
        }
    }

    private func close(cancelled: Bool) {
        if cancelled {
            _ = arxiph_ios_rune_cancel_invite_scan()
        }
        setTorch(on: false)
        dismiss(animated: true) { [onClose] in onClose?() }
    }

    // MARK: - Torch

    private func setTorch(on: Bool) {
        guard let device, device.hasTorch, (try? device.lockForConfiguration()) != nil else { return }
        device.torchMode = on ? .on : .off
        device.unlockForConfiguration()
        torchButton.isSelected = on
        torchButton.accessibilityValue = on ? "On" : "Off"
    }

    @objc private func toggleTorch() {
        setTorch(on: !(device?.isTorchActive ?? false))
    }

    @objc private func cancelTapped() {
        close(cancelled: true)
    }

    @objc private func openSettings() {
        if let url = URL(string: UIApplication.openSettingsURLString) {
            UIApplication.shared.open(url)
        }
    }

    // MARK: - Layout

    private func buildOverlay() {
        let faience = UIColor(red: 0x44 / 255.0, green: 0xC4 / 255.0, blue: 0xC0 / 255.0, alpha: 1)
        let bone = UIColor(red: 0xE8 / 255.0, green: 0xDC / 255.0, blue: 0xC8 / 255.0, alpha: 1)

        viewfinder.translatesAutoresizingMaskIntoConstraints = false
        viewfinder.layer.borderColor = faience.cgColor
        viewfinder.layer.borderWidth = 3
        viewfinder.layer.cornerRadius = 22
        viewfinder.isAccessibilityElement = false
        view.addSubview(viewfinder)

        var cancelConfig = UIButton.Configuration.filled()
        cancelConfig.title = "Cancel"
        cancelConfig.baseBackgroundColor = UIColor.black.withAlphaComponent(0.55)
        cancelConfig.baseForegroundColor = bone
        cancelConfig.cornerStyle = .capsule
        cancelButton.configuration = cancelConfig
        cancelButton.addTarget(self, action: #selector(cancelTapped), for: .touchUpInside)
        cancelButton.accessibilityIdentifier = "invite-scanner-cancel"
        cancelButton.translatesAutoresizingMaskIntoConstraints = false
        view.addSubview(cancelButton)

        var torchConfig = UIButton.Configuration.filled()
        torchConfig.image = UIImage(systemName: "flashlight.off.fill")
        torchConfig.baseBackgroundColor = UIColor.black.withAlphaComponent(0.55)
        torchConfig.baseForegroundColor = bone
        torchConfig.cornerStyle = .capsule
        torchButton.configuration = torchConfig
        torchButton.configurationUpdateHandler = { button in
            var config = button.configuration
            config?.image = UIImage(systemName: button.isSelected ? "flashlight.on.fill" : "flashlight.off.fill")
            button.configuration = config
        }
        torchButton.accessibilityLabel = "Flashlight"
        torchButton.accessibilityIdentifier = "invite-scanner-torch"
        torchButton.addTarget(self, action: #selector(toggleTorch), for: .touchUpInside)
        torchButton.isHidden = true
        torchButton.translatesAutoresizingMaskIntoConstraints = false
        view.addSubview(torchButton)

        card.layer.cornerRadius = 20
        card.clipsToBounds = true
        card.translatesAutoresizingMaskIntoConstraints = false
        view.addSubview(card)

        titleLabel.font = .systemFont(ofSize: 20, weight: .semibold)
        titleLabel.textColor = bone
        titleLabel.accessibilityTraits = .header
        countLabel.font = .monospacedDigitSystemFont(ofSize: 17, weight: .medium)
        countLabel.textColor = faience
        countLabel.accessibilityIdentifier = "invite-scanner-count"
        linkLabel.font = .systemFont(ofSize: 14)
        linkLabel.textColor = bone.withAlphaComponent(0.8)
        linkLabel.numberOfLines = 0
        progressView.progressTintColor = faience
        progressView.trackTintColor = UIColor.white.withAlphaComponent(0.18)
        progressView.layer.cornerRadius = 4
        progressView.clipsToBounds = true
        progressView.accessibilityIdentifier = "invite-scanner-progress"

        let header = UIStackView(arrangedSubviews: [titleLabel, UIView(), countLabel])
        header.axis = .horizontal
        header.alignment = .firstBaseline
        let stack = UIStackView(arrangedSubviews: [header, progressView, linkLabel])
        stack.axis = .vertical
        stack.spacing = 12
        stack.translatesAutoresizingMaskIntoConstraints = false
        card.contentView.addSubview(stack)

        let guide = view.safeAreaLayoutGuide
        NSLayoutConstraint.activate([
            cancelButton.topAnchor.constraint(equalTo: guide.topAnchor, constant: 12),
            cancelButton.leadingAnchor.constraint(equalTo: guide.leadingAnchor, constant: 16),
            cancelButton.heightAnchor.constraint(greaterThanOrEqualToConstant: 44),
            torchButton.centerYAnchor.constraint(equalTo: cancelButton.centerYAnchor),
            torchButton.trailingAnchor.constraint(equalTo: guide.trailingAnchor, constant: -16),
            torchButton.widthAnchor.constraint(equalToConstant: 48),
            torchButton.heightAnchor.constraint(equalToConstant: 48),

            viewfinder.centerXAnchor.constraint(equalTo: view.centerXAnchor),
            viewfinder.centerYAnchor.constraint(equalTo: view.centerYAnchor, constant: -40),
            viewfinder.widthAnchor.constraint(equalTo: view.widthAnchor, multiplier: 0.78),
            viewfinder.heightAnchor.constraint(equalTo: viewfinder.widthAnchor),

            card.leadingAnchor.constraint(equalTo: guide.leadingAnchor, constant: 16),
            card.trailingAnchor.constraint(equalTo: guide.trailingAnchor, constant: -16),
            card.bottomAnchor.constraint(equalTo: guide.bottomAnchor, constant: -16),
            stack.topAnchor.constraint(equalTo: card.contentView.topAnchor, constant: 18),
            stack.leadingAnchor.constraint(equalTo: card.contentView.leadingAnchor, constant: 18),
            stack.trailingAnchor.constraint(equalTo: card.contentView.trailingAnchor, constant: -18),
            stack.bottomAnchor.constraint(equalTo: card.contentView.bottomAnchor, constant: -18),
            progressView.heightAnchor.constraint(equalToConstant: 8),
        ])
    }

    private func showPermissionDenied() {
        viewfinder.isHidden = true
        card.isHidden = true
        torchButton.isHidden = true
        let icon = UIImageView(image: UIImage(systemName: "camera.fill"))
        icon.tintColor = .white
        icon.contentMode = .scaleAspectFit
        let title = UILabel()
        title.text = "Camera access is off"
        title.font = .systemFont(ofSize: 22, weight: .semibold)
        title.textColor = .white
        title.textAlignment = .center
        let body = UILabel()
        body.text = "Allow Arxiph to use the camera in Settings to scan the invite, or cancel and paste the invite code instead."
        body.font = .systemFont(ofSize: 15)
        body.textColor = UIColor.white.withAlphaComponent(0.8)
        body.numberOfLines = 0
        body.textAlignment = .center
        var settingsConfig = UIButton.Configuration.filled()
        settingsConfig.title = "Open Settings"
        settingsConfig.cornerStyle = .capsule
        let settings = UIButton(configuration: settingsConfig)
        settings.accessibilityIdentifier = "invite-scanner-open-settings"
        settings.addTarget(self, action: #selector(openSettings), for: .touchUpInside)

        deniedStack.axis = .vertical
        deniedStack.spacing = 14
        deniedStack.alignment = .center
        [icon, title, body, settings].forEach(deniedStack.addArrangedSubview)
        deniedStack.translatesAutoresizingMaskIntoConstraints = false
        view.addSubview(deniedStack)
        NSLayoutConstraint.activate([
            icon.heightAnchor.constraint(equalToConstant: 44),
            icon.widthAnchor.constraint(equalToConstant: 44),
            settings.heightAnchor.constraint(greaterThanOrEqualToConstant: 44),
            deniedStack.centerYAnchor.constraint(equalTo: view.centerYAnchor),
            deniedStack.leadingAnchor.constraint(equalTo: view.leadingAnchor, constant: 32),
            deniedStack.trailingAnchor.constraint(equalTo: view.trailingAnchor, constant: -32),
        ])
    }

    private func showCameraUnavailable() {
        Self.logger.error("No back camera available for invite scanning")
        showPermissionDenied()
        if let title = deniedStack.arrangedSubviews.compactMap({ $0 as? UILabel }).first {
            title.text = "No camera available"
        }
    }

    /// Simulator snapshot backdrop standing in for the live camera feed.
    private func showPreviewBackdrop() {
        let gradient = CAGradientLayer()
        gradient.colors = [
            UIColor(red: 0.10, green: 0.09, blue: 0.08, alpha: 1).cgColor,
            UIColor(red: 0.22, green: 0.20, blue: 0.17, alpha: 1).cgColor,
        ]
        gradient.frame = UIScreen.main.bounds
        view.layer.insertSublayer(gradient, at: 0)
    }
}
#endif
