import OSLog
import NativeShell
import UIKit

/// Root controller for the production NSH bundle.
///
/// NSH owns the view tree and its app lifecycle. This controller only provides
/// the UIKit container, deep-link delivery, and host-level error presentation.
@MainActor
final class RootViewController: UIViewController {
    private static let logger = Logger(subsystem: "net.xvv.dingo.ios", category: "ui")

    private let nshApp: NshAppView = {
        dingo_nsh_register_ui_sets()
        let app = NshAppView()
        app.limits = NshLimits(memoryMB: 512, stackKB: 4096, loadBudget: 30, callBudget: 5, maxNodes: 500_000)
        app.register(component: "dingo.qr-scanner") { DingoQRScannerComponent(context: $0) }
        app.params = ["qrScanner": true]
        return app
    }()
    private var errorLabel: UILabel?

    override func viewDidLoad() {
        super.viewDidLoad()
        view.backgroundColor = UIColor(named: "LaunchBackground") ?? .systemBackground

        nshApp.frame = view.bounds
        nshApp.autoresizingMask = [.flexibleWidth, .flexibleHeight]
        nshApp.onError = { [weak self] message in self?.handleFatalAppError(message) }
        view.addSubview(nshApp)
        loadShippedBundle()
    }

    override var preferredStatusBarStyle: UIStatusBarStyle {
        NshAppView.preferredStatusBarStyle
    }

    override var prefersStatusBarHidden: Bool {
        NshAppView.prefersStatusBarHidden
    }

    override var preferredStatusBarUpdateAnimation: UIStatusBarAnimation {
        NshAppView.preferredStatusBarUpdateAnimation
    }

    override var supportedInterfaceOrientations: UIInterfaceOrientationMask {
        NshAppView.supportedInterfaceOrientations ?? super.supportedInterfaceOrientations
    }

    func openDeepLink(_ url: URL) {
        guard let link = DingoDeepLinkRouter.deepLink(from: url) else { return }
        nshApp.openURL(link)
    }

    private func loadShippedBundle() {
        guard let bundleURL = Bundle.main.url(forResource: "bundle", withExtension: "nshc", subdirectory: "nsh") else {
            handleFatalAppError("App bundle resource nsh/bundle.nshc is missing.")
            return
        }

        do {
            let grant = try DingoCapabilities.grant(for: bundleURL)
            try nshApp.grantCapabilities(grant)
            try nshApp.loadBundle(at: bundleURL)
        } catch {
            handleFatalAppError(error.localizedDescription)
        }
    }

    private func handleFatalAppError(_ message: String) {
        Self.logger.error("NSH app error: \(message, privacy: .private)")
        let label = errorLabel ?? {
            let label = UILabel()
            label.translatesAutoresizingMaskIntoConstraints = false
            label.numberOfLines = 0
            label.textAlignment = .center
            label.textColor = .secondaryLabel
            label.font = .preferredFont(forTextStyle: .footnote)
            view.addSubview(label)
            NSLayoutConstraint.activate([
                label.leadingAnchor.constraint(equalTo: view.safeAreaLayoutGuide.leadingAnchor, constant: 24),
                label.trailingAnchor.constraint(equalTo: view.safeAreaLayoutGuide.trailingAnchor, constant: -24),
                label.centerYAnchor.constraint(equalTo: view.centerYAnchor),
            ])
            errorLabel = label
            return label
        }()
        label.text = message
        label.isHidden = false
    }
}
