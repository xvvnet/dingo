// Decodes QR codes from image files with Apple's Vision framework, offline, and prints each payload as JSON
// (`{"file": ..., "payload": ... | null}` per line). Used only by admin/qr.test.mjs; nothing is sent anywhere.
//
//     swift admin/qr-decode.swift a.png b.png

import Foundation
import Vision

for path in CommandLine.arguments.dropFirst() {
    var payload: String? = nil
    let request = VNDetectBarcodesRequest()
    request.symbologies = [.qr]
    let handler = VNImageRequestHandler(url: URL(fileURLWithPath: path), options: [:])
    if (try? handler.perform([request])) != nil {
        payload = (request.results ?? []).compactMap { $0.payloadStringValue }.first
    }
    let line: [String: Any] = ["file": path, "payload": payload as Any? ?? NSNull()]
    let data = try JSONSerialization.data(withJSONObject: line, options: [.sortedKeys])
    print(String(data: data, encoding: .utf8)!)
}
