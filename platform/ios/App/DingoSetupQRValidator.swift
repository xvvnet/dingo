import Foundation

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
