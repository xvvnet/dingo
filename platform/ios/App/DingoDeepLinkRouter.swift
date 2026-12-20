import Foundation

/// Decides which incoming URLs (cold-launch URL contexts, `openURLContexts`,
/// user activities) are forwarded to the NSH app. Setup-link payload validation
/// stays with `DingoSetupQRValidator` and the NSH bundle.
enum DingoDeepLinkRouter {
    static let scheme = "dingo"

    /// Returns the URL when it uses the Dingo custom scheme, otherwise nil.
    static func deepLink(from url: URL) -> URL? {
        guard url.scheme?.lowercased() == scheme else { return nil }
        return url
    }
}
