@preconcurrency import AVFoundation
import NativeShell
import UIKit

/// One camera session per mounted scanner. UIKit owns authorization and capture;
/// the NSH dialog owns presentation, cancellation and setup confirmation.
@MainActor
final class DingoQRScannerComponent: UIView, NshComponent, AVCaptureMetadataOutputObjectsDelegate {
    var view: UIView { self }
    override class var layerClass: AnyClass { AVCaptureVideoPreviewLayer.self }

    private let context: NshComponentContext
    private let session = AVCaptureSession()
    private let guide = CALayer()
    private var active = false
    private var started = false
    private var previewReady = false
    private var finished = false
    private var reportedInvalid = false

    // Serialize shutdown with the next scan, even if the dialog reopens immediately.
    private static let captureQueue = DispatchQueue(label: "net.xvv.dingo.ios.qr.capture")

    init(context: NshComponentContext) {
        self.context = context
        super.init(frame: .zero)
        backgroundColor = .black
        guide.borderColor = UIColor.white.withAlphaComponent(0.85).cgColor
        guide.borderWidth = 2
        guide.cornerRadius = 16
        layer.addSublayer(guide)
        NotificationCenter.default.addObserver(
            self, selector: #selector(stop), name: UIApplication.didEnterBackgroundNotification, object: nil
        )
    }

    @available(*, unavailable)
    required init?(coder: NSCoder) { fatalError() }

    func setProp(_ name: String, _ value: Any?) {
        guard name == "active" else { return }
        active = value as? Bool == true
        if active {
            startIfVisible()
        } else {
            stop()
        }
    }

    override func didMoveToWindow() {
        super.didMoveToWindow()
        if window == nil {
            if started { stop() }
        } else {
            startIfVisible()
        }
    }

    private func startIfVisible() {
        guard active, window != nil, !started, !finished else { return }
        started = true
        Task { @MainActor [weak self] in
            guard self?.finished == false else { return }
            #if targetEnvironment(simulator)
            self?.fail(.unavailable)
            #else
            guard AVCaptureDevice.default(for: .video) != nil else {
                self?.fail(.unavailable)
                return
            }
            let allowed = await AVCaptureDevice.requestAccess(for: .video)
            guard let self, !self.finished, self.window != nil else { return }
            guard allowed else {
                self.fail(.permission)
                return
            }
            self.configure()
            #endif
        }
    }

    private func configure() {
        let preview = layer as! AVCaptureVideoPreviewLayer
        preview.videoGravity = .resizeAspectFill
        preview.session = session
        let output = AVCaptureMetadataOutput()
        output.setMetadataObjectsDelegate(self, queue: .main)
        Self.captureQueue.async { [weak self, session] in
            let configured = Self.addCamera(to: session, output: output)
            DispatchQueue.main.async { [weak self] in
                guard let self, !self.finished else { return }
                guard configured else {
                    self.fail(.unavailable)
                    return
                }
                self.startCapture()
            }
        }
    }

    private func startCapture() {
        Self.captureQueue.async { [weak self, session] in
            session.startRunning()
            let running = session.isRunning
            DispatchQueue.main.async { [weak self] in
                guard let self, !self.finished else { return }
                guard running else {
                    self.fail(.unavailable)
                    return
                }
                self.previewReady = true
                self.setNeedsLayout()
            }
        }
    }

    private nonisolated static func addCamera(to session: AVCaptureSession, output: AVCaptureMetadataOutput) -> Bool {
        guard let device = AVCaptureDevice.default(for: .video),
              let input = try? AVCaptureDeviceInput(device: device) else { return false }

        session.beginConfiguration()
        defer { session.commitConfiguration() }
        guard session.canAddInput(input) else { return false }
        session.addInput(input)
        guard session.canAddOutput(output) else { return false }
        session.addOutput(output)
        guard output.availableMetadataObjectTypes.contains(.qr) else { return false }
        output.metadataObjectTypes = [.qr]
        return true
    }

    override func layoutSubviews() {
        super.layoutSubviews()
        let side = min(240, min(bounds.width, bounds.height) * 0.8)
        guide.frame = CGRect(x: bounds.midX - side / 2, y: bounds.midY - side / 2, width: side, height: side)
        guard previewReady, !finished,
              let connection = (layer as? AVCaptureVideoPreviewLayer)?.connection,
              let orientation = window?.windowScene?.interfaceOrientation else { return }
        let angle: CGFloat
        switch orientation {
        case .portraitUpsideDown: angle = 270
        case .landscapeLeft: angle = 180
        case .landscapeRight: angle = 0
        default: angle = 90
        }
        if connection.isVideoRotationAngleSupported(angle) {
            connection.videoRotationAngle = angle
        }
    }

    nonisolated func metadataOutput(
        _ output: AVCaptureMetadataOutput,
        didOutput metadataObjects: [AVMetadataObject],
        from connection: AVCaptureConnection
    ) {
        let payloads = metadataObjects.compactMap { ($0 as? AVMetadataMachineReadableCodeObject)?.stringValue }
        guard !payloads.isEmpty else { return }
        Task { @MainActor [weak self] in
            guard let self, !self.finished else { return }
            for raw in payloads {
                if let link = DingoSetupQRValidator.normalizedSetupLink(from: raw) {
                    self.stop()
                    UINotificationFeedbackGenerator().notificationOccurred(.success)
                    self.context.emit("scan", ["link": link])
                    return
                }
            }
            if !self.reportedInvalid {
                self.reportedInvalid = true
                self.context.emit("invalid")
            }
        }
    }

    private enum Failure: String { case permission, unavailable }

    private func fail(_ reason: Failure) {
        guard !finished else { return }
        stop()
        context.emit("error", ["reason": reason.rawValue])
    }

    @objc private func stop() {
        guard !finished else { return }
        finished = true
        Self.captureQueue.async { [session] in
            if session.isRunning { session.stopRunning() }
        }
    }
}
