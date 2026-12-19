import UIKit

final class SceneDelegate: UIResponder, UIWindowSceneDelegate {
    var window: UIWindow?
    private var rootViewController: RootViewController?

    func scene(
        _ scene: UIScene,
        willConnectTo session: UISceneSession,
        options connectionOptions: UIScene.ConnectionOptions
    ) {
        guard let windowScene = scene as? UIWindowScene else {
            return
        }

        let window = UIWindow(windowScene: windowScene)
        let root = RootViewController()
        self.rootViewController = root
        self.window = window
        window.rootViewController = root
        window.makeKeyAndVisible()

        // Wire on-demand native QR scanner hook for `dingo_host_request({"action":"scanSetupLink"})`.
        DingoHostRegisterQRScanHandler { [weak root] completion in
            DispatchQueue.main.async {
                QRScannerCoordinator.shared.presentScanner(from: root) { link, error in
                    completion(link, error)
                }
            }
        }

        // Cold-launch custom URL scheme (`dingo://setup?...`).
        for context in connectionOptions.urlContexts {
            root.openDeepLink(context.url)
        }
        // Cold-launch NSUserActivity URL (if any).
        for activity in connectionOptions.userActivities {
            if let url = activity.webpageURL {
                root.openDeepLink(url)
            }
        }
    }

    func scene(_ scene: UIScene, openURLContexts URLContexts: Set<UIOpenURLContext>) {
        guard let root = rootViewController else { return }
        for context in URLContexts {
            root.openDeepLink(context.url)
        }
    }

    func scene(_ scene: UIScene, continue userActivity: NSUserActivity) {
        guard let root = rootViewController, let url = userActivity.webpageURL else { return }
        root.openDeepLink(url)
    }

    func sceneDidBecomeActive(_ scene: UIScene) {
        DingoHostNotifyLifecycleEvent(true)
    }

    func sceneWillResignActive(_ scene: UIScene) {
        DingoHostNotifyLifecycleEvent(false)
    }

    func sceneDidEnterBackground(_ scene: UIScene) {
        DingoHostNotifyLifecycleEvent(false)
        // Ensure camera session is released if the app is backgrounded while QR sheet was open.
        QRScannerCoordinator.shared.dismissActiveIfNeeded(reason: "QR scan cancelled.")
    }

    func sceneDidDisconnect(_ scene: UIScene) {
        DingoHostRegisterQRScanHandler(nil)
    }
}
