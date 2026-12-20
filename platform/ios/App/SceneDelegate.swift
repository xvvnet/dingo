import UIKit

final class SceneDelegate: UIResponder, UIWindowSceneDelegate {
    var window: UIWindow?
    private var rootViewController: RootViewController? { window?.rootViewController as? RootViewController }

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
        self.window = window
        window.rootViewController = root
        window.makeKeyAndVisible()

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
}
