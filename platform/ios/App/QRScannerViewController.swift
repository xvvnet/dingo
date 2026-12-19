@preconcurrency import AVFoundation
import UIKit

/// Coordinates on-demand QR code scanning from `dingo_host_request({"action":"scanSetupLink"})`.
///
/// Camera authorization is NEVER checked or requested at app launch; permission is requested
/// only when the user explicitly triggers QR scanning.
@MainActor
final class QRScannerCoordinator {
    static let shared = QRScannerCoordinator()

    private weak var activeNavController: UINavigationController?
    private var activeCompletion: ((String?, String?) -> Void)?

    private init() {}

    func presentScanner(
        from rootViewController: UIViewController?,
        completion: @escaping (String?, String?) -> Void
    ) {
        if activeCompletion != nil {
            completion(nil, "A QR scanner session is already active.")
            return
        }

        guard let presenter = topMostViewController(from: rootViewController) else {
            completion(nil, "Unable to present camera scanner.")
            return
        }

        #if targetEnvironment(simulator)
        completion(nil, "Camera QR scanning is unavailable on iOS Simulator.")
        return
        #else
        guard UIImagePickerController.isSourceTypeAvailable(.camera),
              AVCaptureDevice.default(for: .video) != nil else {
            completion(nil, "No camera is available on this device.")
            return
        }

        let status = AVCaptureDevice.authorizationStatus(for: .video)
        switch status {
        case .authorized:
            showScannerSheet(from: presenter, completion: completion)
        case .notDetermined:
            AVCaptureDevice.requestAccess(for: .video) { granted in
                DispatchQueue.main.async {
                    if granted {
                        guard let currentPresenter = self.topMostViewController(from: rootViewController) else {
                            completion(nil, "Unable to present camera scanner.")
                            return
                        }
                        self.showScannerSheet(from: currentPresenter, completion: completion)
                    } else {
                        completion(nil, "Camera access was denied. Allow camera access in iOS Settings to scan a setup QR code.")
                    }
                }
            }
        case .denied, .restricted:
            completion(nil, "Camera access is disabled. Allow camera access in iOS Settings to scan a setup QR code.")
        @unknown default:
            completion(nil, "Camera access is unavailable.")
        }
        #endif
    }

    func dismissActiveIfNeeded(reason: String) {
        guard let completion = activeCompletion else { return }
        activeCompletion = nil
        let nav = activeNavController
        activeNavController = nil
        if let nav, nav.presentingViewController != nil {
            nav.dismiss(animated: false) {
                completion(nil, reason)
            }
        } else {
            completion(nil, reason)
        }
    }

    private func showScannerSheet(
        from presenter: UIViewController,
        completion: @escaping (String?, String?) -> Void
    ) {
        activeCompletion = completion
        let scannerVC = QRScannerViewController { [weak self] result in
            guard let self else { return }
            let finish = self.activeCompletion
            self.activeCompletion = nil
            let nav = self.activeNavController
            self.activeNavController = nil

            let deliver: () -> Void = {
                switch result {
                case .success(let link):
                    finish?(link, nil)
                case .failure(let err):
                    finish?(nil, err.localizedDescription)
                }
            }

            if let nav, nav.presentingViewController != nil {
                nav.dismiss(animated: true, completion: deliver)
            } else {
                deliver()
            }
        }

        let nav = UINavigationController(rootViewController: scannerVC)
        nav.modalPresentationStyle = UIModalPresentationStyle.fullScreen
        activeNavController = nav
        presenter.present(nav, animated: true)
    }

    private func topMostViewController(from root: UIViewController?) -> UIViewController? {
        let base: UIViewController?
        if let root {
            base = root
        } else {
            base = UIApplication.shared.connectedScenes
                .compactMap { $0 as? UIWindowScene }
                .flatMap { $0.windows }
                .first { $0.isKeyWindow }?
                .rootViewController
        }
        var current = base
        while let presented = current?.presentedViewController {
            current = presented
        }
        return current
    }
}

private enum QRScanError: LocalizedError {
    case cancelled
    case unavailable(String)

    var errorDescription: String? {
        switch self {
        case .cancelled:
            return "QR scan cancelled."
        case .unavailable(let message):
            return message
        }
    }
}

/// Validates that a scanned QR string is a Dingo setup link (`dingo://setup?...`).
enum DingoSetupQRValidator {
    static func normalizedSetupLink(from raw: String) -> String? {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty, trimmed.count <= 4096 else {
            return nil
        }
        let lower = trimmed.lowercased()
        guard lower.hasPrefix("dingo://setup?") || lower.hasPrefix("dingo://setup/?") else {
            return nil
        }
        return trimmed
    }
}

@MainActor
private final class QRScannerViewController: UIViewController, AVCaptureMetadataOutputObjectsDelegate {
    private let onComplete: (Result<String, Error>) -> Void
    private let sessionQueue = DispatchQueue(label: "net.xvv.dingo.ios.qr.session")
    private let captureSession = AVCaptureSession()
    private var previewLayer: AVCaptureVideoPreviewLayer?
    private let statusLabel = UILabel()
    private let guideView = UIView()
    private var finished = false
    private var sessionConfigured = false

    init(onComplete: @escaping (Result<String, Error>) -> Void) {
        self.onComplete = onComplete
        super.init(nibName: nil, bundle: nil)
    }

    @available(*, unavailable)
    required init?(coder: NSCoder) {
        fatalError("init(coder:) is not supported")
    }

    override func viewDidLoad() {
        super.viewDidLoad()
        view.backgroundColor = .black
        title = NSLocalizedString("Scan Setup QR", comment: "QR scanner navigation title")

        let appearance = UINavigationBarAppearance()
        appearance.configureWithOpaqueBackground()
        appearance.backgroundColor = UIColor.black.withAlphaComponent(0.75)
        appearance.titleTextAttributes = [.foregroundColor: UIColor.white]
        navigationItem.standardAppearance = appearance
        navigationItem.scrollEdgeAppearance = appearance

        navigationItem.leftBarButtonItem = UIBarButtonItem(
            barButtonSystemItem: .cancel,
            target: self,
            action: #selector(cancelTapped)
        )
        navigationItem.leftBarButtonItem?.tintColor = .white

        setupOverlayUI()
        configureCaptureSession()
    }

    override func viewDidLayoutSubviews() {
        super.viewDidLayoutSubviews()
        previewLayer?.frame = view.bounds
        updateVideoOrientation()
    }

    override func viewWillAppear(_ animated: Bool) {
        super.viewWillAppear(animated)
        guard sessionConfigured else { return }
        let session = captureSession
        sessionQueue.async {
            if !session.isRunning {
                session.startRunning()
            }
        }
    }

    override func viewWillDisappear(_ animated: Bool) {
        super.viewWillDisappear(animated)
        let session = captureSession
        sessionQueue.async {
            if session.isRunning {
                session.stopRunning()
            }
        }
    }

    private func setupOverlayUI() {
        guideView.translatesAutoresizingMaskIntoConstraints = false
        guideView.layer.borderColor = UIColor.white.withAlphaComponent(0.85).cgColor
        guideView.layer.borderWidth = 2
        guideView.layer.cornerRadius = 16
        guideView.backgroundColor = .clear
        guideView.isUserInteractionEnabled = false
        view.addSubview(guideView)

        statusLabel.translatesAutoresizingMaskIntoConstraints = false
        statusLabel.text = NSLocalizedString(
            "Point the camera at a Dingo server setup QR code.",
            comment: "QR scanner instruction"
        )
        statusLabel.textColor = .white
        statusLabel.font = .preferredFont(forTextStyle: .callout)
        statusLabel.textAlignment = .center
        statusLabel.numberOfLines = 0
        statusLabel.backgroundColor = UIColor.black.withAlphaComponent(0.6)
        statusLabel.layer.cornerRadius = 10
        statusLabel.layer.masksToBounds = true
        view.addSubview(statusLabel)

        NSLayoutConstraint.activate([
            guideView.centerXAnchor.constraint(equalTo: view.centerXAnchor),
            guideView.centerYAnchor.constraint(equalTo: view.centerYAnchor, constant: -24),
            guideView.widthAnchor.constraint(equalToConstant: 240),
            guideView.heightAnchor.constraint(equalToConstant: 240),

            statusLabel.topAnchor.constraint(equalTo: guideView.bottomAnchor, constant: 24),
            statusLabel.leadingAnchor.constraint(equalTo: view.safeAreaLayoutGuide.leadingAnchor, constant: 24),
            statusLabel.trailingAnchor.constraint(equalTo: view.safeAreaLayoutGuide.trailingAnchor, constant: -24),
            statusLabel.heightAnchor.constraint(greaterThanOrEqualToConstant: 44),
        ])
    }

    private func configureCaptureSession() {
        guard let device = AVCaptureDevice.default(for: .video) else {
            finish(.failure(QRScanError.unavailable("No camera is available on this device.")))
            return
        }

        let input: AVCaptureDeviceInput
        do {
            input = try AVCaptureDeviceInput(device: device)
        } catch {
            finish(.failure(QRScanError.unavailable("Unable to open camera input.")))
            return
        }

        captureSession.beginConfiguration()
        guard captureSession.canAddInput(input) else {
            captureSession.commitConfiguration()
            finish(.failure(QRScanError.unavailable("Unable to attach camera input.")))
            return
        }
        captureSession.addInput(input)

        let metadataOutput = AVCaptureMetadataOutput()
        guard captureSession.canAddOutput(metadataOutput) else {
            captureSession.commitConfiguration()
            finish(.failure(QRScanError.unavailable("Unable to configure QR metadata output.")))
            return
        }
        captureSession.addOutput(metadataOutput)
        metadataOutput.setMetadataObjectsDelegate(self, queue: DispatchQueue.main)
        if metadataOutput.availableMetadataObjectTypes.contains(.qr) {
            metadataOutput.metadataObjectTypes = [.qr]
        } else {
            captureSession.commitConfiguration()
            finish(.failure(QRScanError.unavailable("QR code scanning is not supported on this device.")))
            return
        }
        captureSession.commitConfiguration()
        sessionConfigured = true

        let preview = AVCaptureVideoPreviewLayer(session: captureSession)
        preview.videoGravity = .resizeAspectFill
        preview.frame = view.bounds
        view.layer.insertSublayer(preview, at: 0)
        previewLayer = preview
        updateVideoOrientation()
    }

    private func updateVideoOrientation() {
        guard let connection = previewLayer?.connection,
              let orientation = view.window?.windowScene?.interfaceOrientation else {
            return
        }
        let angle: CGFloat
        switch orientation {
        case .portrait:
            angle = 90
        case .portraitUpsideDown:
            angle = 270
        case .landscapeLeft:
            angle = 180
        case .landscapeRight:
            angle = 0
        default:
            angle = 90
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
            self?.handleScannedPayloads(payloads)
        }
    }

    private func handleScannedPayloads(_ payloads: [String]) {
        guard !finished else { return }
        for raw in payloads {
            if let link = DingoSetupQRValidator.normalizedSetupLink(from: raw) {
                let feedback = UINotificationFeedbackGenerator()
                feedback.notificationOccurred(.success)
                finish(.success(link))
                return
            }
        }
        statusLabel.text = NSLocalizedString(
            "Not a Dingo setup QR code. Scan the QR code shown by your Dingo server.",
            comment: "QR scanner invalid code feedback"
        )
    }

    @objc private func cancelTapped() {
        finish(.failure(QRScanError.cancelled))
    }

    private func finish(_ result: Result<String, Error>) {
        guard !finished else { return }
        finished = true
        let session = captureSession
        sessionQueue.async {
            if session.isRunning {
                session.stopRunning()
            }
        }
        onComplete(result)
    }
}
