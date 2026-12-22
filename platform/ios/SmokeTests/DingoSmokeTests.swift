import NativeShell
import UIKit
import XCTest
@testable import Dingo

/// Real-launch Simulator smoke suite for the embedded NSH iOS host.
///
/// Exercises the actual `Dingo.app` process launched by Xcode's XCTest host
/// runner without touching live networking, Packet Tunnel VPN APIs, or camera
/// capture hardware.
@MainActor
final class DingoSmokeTests: XCTestCase {
    nonisolated private static let uiTimeout: TimeInterval = 20.0
    private static let pollInterval: TimeInterval = 0.05

    /// RFC 2606 `.invalid` host so nothing can ever resolve on a real network.
    private static let testServerHost = "smoke.invalid"
    private static let testServerURL = "https://smoke.invalid"
    /// Canonical 32-byte all-zero Ed25519 test key (SHA-256 prefix: 6668 7AAD F862 BD77).
    private static let testPublicKey = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
    private static let testKeyFingerprint = "6668 7AAD F862 BD77"
    private static let testDeepLinkString =
        "dingo://setup?url=https%3A%2F%2Fsmoke.invalid&key=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA%3D"

    func testLaunchRenderDeepLinkAndQRScannerRegistration() throws {
        // 1. Verify the real app launched with embedded NSH bundle resources and RootViewController.
        let nshBundleURL = try XCTUnwrap(
            Bundle.main.url(forResource: "bundle", withExtension: "nshc", subdirectory: "nsh"),
            "Expected embedded nsh/bundle.nshc inside launched Dingo.app"
        )
        XCTAssertTrue(FileManager.default.fileExists(atPath: nshBundleURL.path))
        XCTAssertNotNil(
            Bundle.main.url(forResource: "app", withExtension: "json", subdirectory: "nsh"),
            "Expected embedded nsh/app.json inside launched Dingo.app"
        )

        let window = try waitForValue(description: "active key UIWindow") {
            self.activeKeyWindow()
        }
        let rootVC = try XCTUnwrap(
            window.rootViewController as? RootViewController,
            "Expected SceneDelegate to install RootViewController as window.rootViewController"
        )
        let appView = try XCTUnwrap(
            rootVC.view.subviews.compactMap { $0 as? NshAppView }.first,
            "Expected RootViewController to host an NshAppView subview"
        )
        XCTAssertGreaterThan(appView.bounds.width, 0, "Expected NshAppView to have non-zero width")
        XCTAssertGreaterThan(appView.bounds.height, 0, "Expected NshAppView to have non-zero height")
        XCTAssertEqual(
            appView.params["qrScanner"] as? Bool,
            true,
            "Expected RootViewController to advertise qrScanner capability in NshAppView.params"
        )
        assertNoFatalHostErrorLabel(in: rootVC)

        // 2. Verify the NSH bundle renders the expected Login UI controls.
        _ = try waitForView(withIdentifier: "mobile-login", in: window)
        let serverField = try XCTUnwrap(
            try waitForView(withIdentifier: "login-server", in: window) as? UITextField,
            "Expected login-server to mount a UITextField"
        )
        XCTAssertTrue(
            try waitForView(withIdentifier: "login-email", in: window) is UITextField,
            "Expected login-email to mount a UITextField"
        )
        XCTAssertTrue(
            try waitForView(withIdentifier: "login-password", in: window) is UITextField,
            "Expected login-password to mount a UITextField"
        )
        let scanButton = try waitForView(withIdentifier: "login-scan", in: window)
        _ = try waitForView(withIdentifier: "login-submit", in: window)
        _ = try waitForView(withIdentifier: "login-key-toggle", in: window)
        _ = try waitForView(withIdentifier: "login-privacy-link", in: window)
        XCTAssertNil(
            findView(withIdentifier: "loading", in: window),
            "Expected loading splash to clear once the login view mounted"
        )
        XCTAssertNil(
            findView(withIdentifier: "login-error", in: window),
            "Expected clean initial login screen with no error notice"
        )
        assertNoFatalHostErrorLabel(in: rootVC)

        // 3. Verify local deep-link routing & delivery without triggering network/VPN activity.
        let ignoredURL = try XCTUnwrap(URL(string: "https://smoke.invalid/setup"))
        XCTAssertNil(DingoDeepLinkRouter.deepLink(from: ignoredURL))
        rootVC.openDeepLink(ignoredURL)
        pumpMainRunLoop(for: 0.25)
        XCTAssertEqual(serverField.text ?? "", "", "Non-dingo URL must not populate service address")
        XCTAssertNil(
            findView(withIdentifier: "login-key", in: window),
            "Non-dingo URL must not expand the optional public key field"
        )

        let deepLinkURL = try XCTUnwrap(URL(string: Self.testDeepLinkString))
        XCTAssertEqual(DingoDeepLinkRouter.deepLink(from: deepLinkURL), deepLinkURL)
        XCTAssertEqual(
            DingoSetupQRValidator.normalizedSetupLink(from: Self.testDeepLinkString),
            Self.testDeepLinkString
        )
        XCTAssertNil(DingoSetupQRValidator.normalizedSetupLink(from: Self.testServerURL))

        rootVC.openDeepLink(deepLinkURL)

        let populatedServer = try waitForCondition(description: "login-server populated from local deep link") {
            let field = self.findView(withIdentifier: "login-server", in: window) as? UITextField
            return field?.text == Self.testServerHost
        }
        XCTAssertTrue(populatedServer)

        let keyField = try waitForValue(description: "login-key populated from local deep link") { () -> UITextField? in
            guard let field = self.findView(withIdentifier: "login-key", in: window) as? UITextField,
                  field.text == Self.testPublicKey else {
                return nil
            }
            return field
        }
        XCTAssertEqual(keyField.text, Self.testPublicKey)

        let pinnedText = try waitForValue(description: "login-pinned fingerprint displayed") { () -> String? in
            guard let view = self.findView(withIdentifier: "login-pinned", in: window) else {
                return nil
            }
            let text = self.collectAccessibilityText(in: view)
            return text.contains(Self.testKeyFingerprint) ? text : nil
        }
        XCTAssertTrue(
            pinnedText.contains(Self.testKeyFingerprint),
            "Expected pinned key fingerprint '\(Self.testKeyFingerprint)', got '\(pinnedText)'"
        )
        XCTAssertNil(
            findView(withIdentifier: "login-error", in: window),
            "Valid local setup deep link must not trigger an error banner"
        )

        // 4. Verify QR scanner entry mounts the registered `dingo.qr-scanner` component on Simulator
        //    and degrades cleanly to `unavailable` without touching camera APIs.
        //    Because `appView.params["qrScanner"] == true` was verified above, activating `login-scan`
        //    enters the `ScanDialog` path; if `dingo.qr-scanner` were unregistered, `ScanDialog` would
        //    stay open and never emit the simulator `unavailable` error that closes it and shows `login-error`.
        XCTAssertTrue(
            scanButton.accessibilityActivate(),
            "Expected login-scan button to accept accessibilityActivate()"
        )

        let scanErrorText = try waitForValue(description: "simulator QR scanner unavailable banner") { () -> String? in
            guard let banner = self.findView(withIdentifier: "login-error", in: window) else {
                return nil
            }
            let text = self.collectAccessibilityText(in: banner)
            return text.isEmpty ? nil : text
        }
        XCTAssertTrue(
            scanErrorText.contains("Can't scan. Paste the setup link or enter details manually.")
                || scanErrorText.contains("无法扫码，请粘贴设置链接或手动填写。"),
            "Expected localized simulator scan-unavailable message, got '\(scanErrorText)'"
        )

        let dialogClosed = try waitForCondition(description: "ScanDialog dismissed after unavailable event") {
            self.findViewInAllWindows(withIdentifier: "scan-cancel") == nil
        }
        XCTAssertTrue(dialogClosed)
        assertNoFatalHostErrorLabel(in: rootVC)
    }

    // MARK: - View Hierarchy Helpers

    private func activeKeyWindow() -> UIWindow? {
        let windowScenes = UIApplication.shared.connectedScenes.compactMap { $0 as? UIWindowScene }
        for scene in windowScenes {
            if let key = scene.windows.first(where: { $0.isKeyWindow }) {
                return key
            }
        }
        return windowScenes.first?.windows.first
    }

    private func allWindows() -> [UIWindow] {
        UIApplication.shared.connectedScenes
            .compactMap { $0 as? UIWindowScene }
            .flatMap(\.windows)
    }

    private func assertNoFatalHostErrorLabel(in rootVC: RootViewController) {
        let directErrorLabels = rootVC.view.subviews.compactMap { $0 as? UILabel }
        XCTAssertTrue(
            directErrorLabels.isEmpty,
            "RootViewController displayed a fatal error"
        )
    }

    private func findView(withIdentifier identifier: String, in root: UIView) -> UIView? {
        if root.accessibilityIdentifier == identifier {
            return root
        }
        for child in root.subviews {
            if let match = findView(withIdentifier: identifier, in: child) {
                return match
            }
        }
        return nil
    }

    private func findViewInAllWindows(withIdentifier identifier: String) -> UIView? {
        for window in allWindows() {
            if let match = findView(withIdentifier: identifier, in: window) {
                return match
            }
        }
        return nil
    }

    private func collectAccessibilityText(in view: UIView) -> String {
        var parts: [String] = []
        if let label = view.accessibilityLabel, !label.isEmpty {
            parts.append(label)
        } else if let text = (view as? UILabel)?.text, !text.isEmpty {
            parts.append(text)
        }
        for child in view.subviews where !child.isHidden {
            let childText = collectAccessibilityText(in: child)
            if !childText.isEmpty {
                parts.append(childText)
            }
        }
        return parts.joined(separator: " ")
    }

    private func pumpMainRunLoop(for duration: TimeInterval) {
        RunLoop.main.run(until: Date().addingTimeInterval(duration))
    }

    private func waitForView(
        withIdentifier identifier: String,
        in window: UIWindow,
        timeout: TimeInterval = DingoSmokeTests.uiTimeout
    ) throws -> UIView {
        try waitForValue(description: "view with accessibilityIdentifier '\(identifier)'", timeout: timeout) {
            self.findView(withIdentifier: identifier, in: window)
        }
    }

    private struct SmokeTimeoutError: Error, LocalizedError {
        let message: String
        var errorDescription: String? { message }
    }

    private func waitForValue<T>(
        description: String,
        timeout: TimeInterval = DingoSmokeTests.uiTimeout,
        probe: () -> T?
    ) throws -> T {
        let deadline = Date().addingTimeInterval(timeout)
        while true {
            if let value = probe() {
                return value
            }
            if Date() >= deadline {
                let markers = ["loading", "mobile-login", "login-server", "login-error", "tab-bar-layer"]
                    .filter { findViewInAllWindows(withIdentifier: $0) != nil }
                let hostError = allWindows().contains { window in
                    window.rootViewController?.view.subviews.contains { $0 is UILabel } == true
                }
                let message = "Timed out after \(timeout)s waiting for \(description). Views: \(markers), host error: \(hostError)"
                throw SmokeTimeoutError(message: message)
            }
            pumpMainRunLoop(for: Self.pollInterval)
        }
    }

    private func waitForCondition(
        description: String,
        timeout: TimeInterval = DingoSmokeTests.uiTimeout,
        condition: () -> Bool
    ) throws -> Bool {
        try waitForValue(description: description, timeout: timeout) {
            condition() ? true : nil
        }
    }
}
