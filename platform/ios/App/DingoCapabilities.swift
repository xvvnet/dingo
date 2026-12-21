import Foundation

enum DingoCapabilities {
    // Reviewed output of NSH 0.10.0 for the shared desktop/mobile declaration.
    // NSH itself tolerates absent declarations and drops unknown keys.
    private static let declaration = #"""
    {
        "network": {"hosts": [], "http": []},
        "process": {"execute": [], "exit": false, "env": []},
        "fs": {"read": [], "write": []},
        "statusBar": true,
        "clipboard": false,
        "picker": false,
        "application": true,
        "openUrl": {"schemes": ["https"]},
        "windows": {"kinds": ["normal", "popup"], "levels": ["floating", "desktopIcon"], "max": 3}
    }
    """#

    static func grant(for bundle: URL) throws -> String {
        let url = bundle.deletingLastPathComponent().appendingPathComponent("capabilities.json")
        let actual = try Data(contentsOf: url)
        guard try canonical(actual) == canonical(Data(declaration.utf8)) else {
            throw CocoaError(.fileReadCorruptFile, userInfo: [
                NSLocalizedDescriptionKey: "Unexpected NSH capabilities in the app bundle."
            ])
        }

        // Only the privacy link uses openUrl. QR and server access are native.
        return #"{"openUrl":{"schemes":["https"]}}"#
    }

    private static func canonical(_ data: Data) throws -> Data {
        let object = try JSONSerialization.jsonObject(with: data)
        return try JSONSerialization.data(withJSONObject: object, options: .sortedKeys)
    }
}
