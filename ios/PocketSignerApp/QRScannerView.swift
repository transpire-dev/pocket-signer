// Copyright 2027 Gavin Carothers
// SPDX-License-Identifier: Apache-2.0

import AVFoundation
import CryptoKit
import PocketSignerKit
import SwiftUI
import UIKit

/// Mode-isolated camera QR scanner using `AVCaptureSession`. Rejects wrong-mode
/// QR codes before invoking `onScan`, stops capture immediately on acceptance,
/// and supports explicit retry via `resetToken`.
struct QRScannerView: View {
    // Stable sentinel so callers omitting `resetToken` don't reset the scanner on parent re-renders.
    static let defaultResetToken = UUID(uuidString: "00000000-0000-0000-0000-000000000000")!

    let mode: QRScannerMode
    let resetToken: UUID
    let onScan: (String) -> Void
    let onRejectedScan: ((String) -> Void)?
    @State private var permissionDenied = false

    init(
        mode: QRScannerMode,
        resetToken: UUID = Self.defaultResetToken,
        onScan: @escaping (String) -> Void,
        onRejectedScan: ((String) -> Void)? = nil
    ) {
        self.mode = mode
        self.resetToken = resetToken
        self.onScan = onScan
        self.onRejectedScan = onRejectedScan
    }

    var body: some View {
        #if targetEnvironment(simulator)
        ZStack {
            RoundedRectangle(cornerRadius: 16)
                .fill(Color(.secondarySystemBackground))
            VStack(spacing: 8) {
                Image(systemName: "qrcode.viewfinder")
                    .font(.largeTitle)
                    .foregroundStyle(.secondary)
                Text("Camera unavailable on Simulator")
                    .font(.subheadline.weight(.medium))
                Text(simulatorFallbackMessage)
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .multilineTextAlignment(.center)
                    .padding(.horizontal)
            }
        }
        #else
        if permissionDenied {
            ZStack {
                RoundedRectangle(cornerRadius: 16)
                    .fill(Color(.secondarySystemBackground))
                VStack(spacing: 8) {
                    Image(systemName: "camera.fill")
                        .font(.largeTitle)
                        .foregroundStyle(.secondary)
                    Text("Camera access denied")
                        .font(.subheadline.weight(.medium))
                    Text(permissionDeniedMessage)
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .multilineTextAlignment(.center)
                        .padding(.horizontal)
                }
            }
        } else {
            CameraQRViewControllerRepresentable(
                mode: mode,
                resetToken: resetToken,
                onScan: onScan,
                onRejectedScan: onRejectedScan,
                onPermissionDenied: { permissionDenied = true }
            )
        }
        #endif
    }

    private var simulatorFallbackMessage: String {
        switch mode {
        case .pairing:
            return "Paste the pocketsigner://pair URI from 'pocket-signer pair' below."
        case .paperRecovery:
            return "Enter the PSREC1 recovery code manually below."
        }
    }

    private var permissionDeniedMessage: String {
        switch mode {
        case .pairing:
            return "Enable Camera in iOS Settings or paste the pairing URI manually below."
        case .paperRecovery:
            return "Enable Camera in iOS Settings or enter the recovery code manually below."
        }
    }
}

#if !targetEnvironment(simulator)
private struct CameraQRViewControllerRepresentable: UIViewControllerRepresentable {
    let mode: QRScannerMode
    let resetToken: UUID
    let onScan: (String) -> Void
    let onRejectedScan: ((String) -> Void)?
    let onPermissionDenied: () -> Void

    func makeUIViewController(context: Context) -> CameraQRViewController {
        let vc = CameraQRViewController()
        vc.mode = mode
        vc.resetToken = resetToken
        vc.onScan = onScan
        vc.onRejectedScan = onRejectedScan
        vc.onPermissionDenied = onPermissionDenied
        return vc
    }

    func updateUIViewController(_ uiViewController: CameraQRViewController, context: Context) {
        uiViewController.onScan = onScan
        uiViewController.onRejectedScan = onRejectedScan
        uiViewController.onPermissionDenied = onPermissionDenied

        if uiViewController.mode != mode {
            uiViewController.mode = mode
            uiViewController.clearLastRejected()
        }
        if uiViewController.resetToken != resetToken {
            uiViewController.reset(for: resetToken)
        }
    }
}

private final class CaptureSessionRunner: @unchecked Sendable {
    let session = AVCaptureSession()
    private let queue = DispatchQueue(label: "org.pocketsigner.qrscanner")

    func start() {
        queue.async { [self] in
            if !session.isRunning {
                session.startRunning()
            }
        }
    }

    func stop() {
        queue.async { [self] in
            if session.isRunning {
                session.stopRunning()
            }
        }
    }
}

@MainActor
private final class CameraQRViewController: UIViewController, AVCaptureMetadataOutputObjectsDelegate {
    var mode: QRScannerMode = .pairing
    var resetToken: UUID = UUID()
    var onScan: ((String) -> Void)?
    var onRejectedScan: ((String) -> Void)?
    var onPermissionDenied: (() -> Void)?

    private let runner = CaptureSessionRunner()
    private var previewLayer: AVCaptureVideoPreviewLayer?
    private var rotationCoordinator: AVCaptureDevice.RotationCoordinator?
    private var rotationObservation: NSKeyValueObservation?
    private var didConfigure = false
    private var hasAccepted = false
    private var isViewActive = false
    // Store only a SHA-256 digest of the last rejected payload to avoid retaining raw recovery codes.
    private var lastRejectedHash: SHA256.Digest?

    override func viewDidLoad() {
        super.viewDidLoad()
        view.backgroundColor = .black
        checkPermissionAndStart()
    }

    override func viewWillAppear(_ animated: Bool) {
        super.viewWillAppear(animated)
        isViewActive = true
        if didConfigure {
            attachRotationObserverIfNeeded()
            if !hasAccepted {
                runner.start()
            }
        }
    }

    override func viewDidLayoutSubviews() {
        super.viewDidLayoutSubviews()
        previewLayer?.frame = view.bounds
        if let coordinator = rotationCoordinator {
            applyPreviewRotation(coordinator.videoRotationAngleForHorizonLevelPreview)
        }
    }

    override func viewWillDisappear(_ animated: Bool) {
        super.viewWillDisappear(animated)
        isViewActive = false
        rotationObservation?.invalidate()
        rotationObservation = nil
        runner.stop()
    }

    func clearLastRejected() {
        lastRejectedHash = nil
    }

    func reset(for newToken: UUID) {
        resetToken = newToken
        hasAccepted = false
        lastRejectedHash = nil
        if didConfigure && view.window != nil {
            runner.start()
        }
    }

    private func attachRotationObserverIfNeeded() {
        guard rotationObservation == nil, let coordinator = rotationCoordinator else { return }
        applyPreviewRotation(coordinator.videoRotationAngleForHorizonLevelPreview)
        rotationObservation = coordinator.observe(
            \.videoRotationAngleForHorizonLevelPreview,
            options: [.new]
        ) { [weak self] _, change in
            guard let angle = change.newValue else { return }
            Task { @MainActor [weak self] in
                self?.applyPreviewRotation(angle)
            }
        }
    }

    private func applyPreviewRotation(_ angle: CGFloat) {
        guard let connection = previewLayer?.connection,
              connection.isVideoRotationAngleSupported(angle) else {
            return
        }
        connection.videoRotationAngle = angle
    }

    private func checkPermissionAndStart() {
        switch AVCaptureDevice.authorizationStatus(for: .video) {
        case .authorized:
            configureAndStartSession()
        case .notDetermined:
            AVCaptureDevice.requestAccess(for: .video) { [weak self] granted in
                Task { @MainActor [weak self] in
                    guard let self else { return }
                    if granted {
                        guard self.view.window != nil else { return }
                        self.configureAndStartSession()
                    } else {
                        self.onPermissionDenied?()
                    }
                }
            }
        default:
            onPermissionDenied?()
        }
    }

    private func configureAndStartSession() {
        guard !didConfigure else {
            if !hasAccepted {
                runner.start()
            }
            return
        }
        let session = runner.session
        guard let device = AVCaptureDevice.default(for: .video),
              let input = try? AVCaptureDeviceInput(device: device),
              session.canAddInput(input) else {
            onPermissionDenied?()
            return
        }
        session.addInput(input)

        let output = AVCaptureMetadataOutput()
        guard session.canAddOutput(output) else { return }
        session.addOutput(output)
        output.setMetadataObjectsDelegate(self, queue: .main)
        output.metadataObjectTypes = [.qr]

        let preview = AVCaptureVideoPreviewLayer(session: session)
        preview.videoGravity = .resizeAspectFill
        preview.frame = view.bounds
        view.layer.addSublayer(preview)
        previewLayer = preview
        rotationCoordinator = AVCaptureDevice.RotationCoordinator(device: device, previewLayer: preview)
        attachRotationObserverIfNeeded()
        didConfigure = true

        if !hasAccepted {
            runner.start()
        }
    }

    private func handleScannedValue(_ value: String) {
        guard isViewActive, !hasAccepted else { return }

        switch QRScannerFilter.accept(value, mode: mode) {
        case .success(let accepted):
            hasAccepted = true
            lastRejectedHash = nil
            runner.stop()
            onScan?(accepted)

        case .failure(let error):
            let digest = SHA256.hash(data: Data(value.utf8))
            guard digest != lastRejectedHash else { return }
            lastRejectedHash = digest
            onRejectedScan?(error.localizedDescription)
        }
    }

    nonisolated func metadataOutput(
        _ output: AVCaptureMetadataOutput,
        didOutput metadataObjects: [AVMetadataObject],
        from connection: AVCaptureConnection
    ) {
        guard let obj = metadataObjects.first as? AVMetadataMachineReadableCodeObject,
              obj.type == .qr,
              let value = obj.stringValue else {
            return
        }
        MainActor.assumeIsolated {
            self.handleScannedValue(value)
        }
    }
}
#endif
