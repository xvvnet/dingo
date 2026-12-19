import OSLog
import UIKit

/// Root UIViewController hosting the production NSH 0.10.0 app (`bundle.nshc`)
/// with `dingo-native` registered in the Rust runtime.
@MainActor
final class RootViewController: UIViewController {
    private static let logger = Logger(subsystem: "net.xvv.dingo.ios", category: "ui")

    private var nshApp: OpaquePointer?
    private var errorLabel: UILabel?
    private var pendingURLs: [URL] = []
    private var isBundleLoaded = false

    override func viewDidLoad() {
        super.viewDidLoad()
        view.backgroundColor = UIColor(named: "LaunchBackground") ?? .systemBackground

        // Register `nsh/base` + `dingo-native` UI sets before creating the NSH surface.
        dingo_nsh_register_ui_sets()

        let app = dingo_nsh_app_create(view.bounds, false)
        nshApp = app

        let appView = nsh_app_view(app)
        appView.frame = view.bounds
        appView.autoresizingMask = [.flexibleWidth, .flexibleHeight]
        view.addSubview(appView)

        let rawSelf = Unmanaged.passUnretained(self).toOpaque()
        nsh_app_set_error_handler(
            app,
            { context, cMessage in
                guard let context else { return }
                let vc = Unmanaged<RootViewController>.fromOpaque(context).takeUnretainedValue()
                let message = String(cString: cMessage)
                DispatchQueue.main.async {
                    vc.handleFatalAppError(message)
                }
            },
            rawSelf,
            nil
        )

        loadShippedBundle()
    }

    deinit {
        if let app = nshApp {
            nsh_app_set_error_handler(app, nil, nil, nil)
            nsh_app_destroy(app)
            nshApp = nil
        }
    }

    override var preferredStatusBarStyle: UIStatusBarStyle {
        nsh_status_bar_style()
    }

    override var prefersStatusBarHidden: Bool {
        nsh_status_bar_hidden()
    }

    override var preferredStatusBarUpdateAnimation: UIStatusBarAnimation {
        nsh_status_bar_animation()
    }

    override var supportedInterfaceOrientations: UIInterfaceOrientationMask {
        let mask = nsh_supported_orientations()
        if mask.rawValue != 0 {
            return mask
        }
        return super.supportedInterfaceOrientations
    }

    func openDeepLink(_ url: URL) {
        guard let scheme = url.scheme?.lowercased(), scheme == "dingo" else {
            return
        }
        if let app = nshApp, isBundleLoaded {
            deliverURL(url, to: app)
        } else {
            pendingURLs.append(url)
        }
    }

    private func deliverURL(_ url: URL, to app: OpaquePointer) {
        let abs = url.absoluteString
        abs.withCString { cStr in
            if let err = nsh_app_open_url(app, cStr) {
                let message = String(cString: err)
                nsh_string_free(err)
                Self.logger.error("Failed to deliver deep link to NSH app: \(message, privacy: .public)")
            }
        }
    }

    private func loadShippedBundle() {
        guard let app = nshApp else { return }
        guard let bundleURL = Bundle.main.url(forResource: "bundle", withExtension: "nshc", subdirectory: "nsh") else {
            handleFatalAppError("App bundle resource nsh/bundle.nshc is missing.")
            return
        }

        let errPtr = bundleURL.path.withCString { cPath in
            nsh_app_load_bundle(app, cPath)
        }
        if let errPtr {
            let message = String(cString: errPtr)
            nsh_string_free(errPtr)
            handleFatalAppError(message)
            return
        }

        isBundleLoaded = true
        let queued = pendingURLs
        pendingURLs.removeAll()
        for url in queued {
            deliverURL(url, to: app)
        }
    }

    private func handleFatalAppError(_ message: String) {
        Self.logger.error("NSH app error: \(message, privacy: .public)")
        let label = errorLabel ?? {
            let lbl = UILabel()
            lbl.translatesAutoresizingMaskIntoConstraints = false
            lbl.numberOfLines = 0
            lbl.textAlignment = .center
            lbl.textColor = .secondaryLabel
            lbl.font = .preferredFont(forTextStyle: .footnote)
            view.addSubview(lbl)
            NSLayoutConstraint.activate([
                lbl.leadingAnchor.constraint(equalTo: view.safeAreaLayoutGuide.leadingAnchor, constant: 24),
                lbl.trailingAnchor.constraint(equalTo: view.safeAreaLayoutGuide.trailingAnchor, constant: -24),
                lbl.centerYAnchor.constraint(equalTo: view.centerYAnchor),
            ])
            errorLabel = lbl
            return lbl
        }()
        label.text = message
        label.isHidden = false
    }
}
