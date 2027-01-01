import Foundation

/// HTTPS transport for `examples/attestation-server` iOS routes.
public struct TakyaAppAttestHTTPTransport: TakyaAppAttestTransport {
    public let baseURL: URL
    public let session: URLSession

    public init(baseURL: URL, session: URLSession = .shared) {
        self.baseURL = baseURL
        self.session = session
    }

    public func fetchChallenge() async throws -> Data {
        let json = try await post(path: "/v1/ios/challenge", body: [:])
        guard let hex = (json["challenge"] as? String) ?? (json["nonce"] as? String),
              let data = Data(takyaHex: hex)
        else {
            throw TakyaAppAttestError.transport("challenge missing")
        }
        return data
    }

    public func submitAttestation(keyId: Data, attestation: Data, challenge: Data) async throws {
        _ = try await post(
            path: "/v1/ios/attest",
            body: [
                "challenge": challenge.takyaHex,
                "key_id": keyId.base64EncodedString(),
                "attestation": attestation.base64EncodedString(),
            ]
        )
    }

    public func submitAssertion(
        keyId: Data,
        assertion: Data,
        challenge: Data,
        clientData: Data
    ) async throws {
        _ = try await post(
            path: "/v1/ios/assert",
            body: [
                "challenge": challenge.takyaHex,
                "key_id": keyId.base64EncodedString(),
                "assertion": assertion.base64EncodedString(),
                "client_data": clientData.base64EncodedString(),
            ]
        )
    }

    public func submitDeviceCheck(token: Data, challenge: Data) async throws {
        _ = try await post(
            path: "/v1/ios/devicecheck",
            body: [
                "challenge": challenge.takyaHex,
                "device_token": token.base64EncodedString(),
            ]
        )
    }

    private func post(path: String, body: [String: String]) async throws -> [String: Any] {
        let url = URL(string: path, relativeTo: baseURL)?.absoluteURL ?? baseURL.appendingPathComponent(path)
        var request = URLRequest(url: url)
        request.httpMethod = "POST"
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        if !body.isEmpty {
            request.httpBody = try JSONSerialization.data(withJSONObject: body)
        }
        let (data, response) = try await session.data(for: request)
        let status = (response as? HTTPURLResponse)?.statusCode ?? 0
        guard (200..<300).contains(status) else {
            throw TakyaAppAttestError.transport("HTTP \(status)")
        }
        if data.isEmpty {
            return [:]
        }
        return (try JSONSerialization.jsonObject(with: data) as? [String: Any]) ?? [:]
    }
}

extension Data {
    var takyaHex: String {
        map { String(format: "%02x", $0) }.joined()
    }

    init?(takyaHex: String) {
        let trimmed = takyaHex.trimmingCharacters(in: .whitespacesAndNewlines)
        guard trimmed.count.isMultiple(of: 2) else { return nil }
        var data = Data()
        var index = trimmed.startIndex
        while index < trimmed.endIndex {
            let next = trimmed.index(index, offsetBy: 2)
            guard let byte = UInt8(trimmed[index..<next], radix: 16) else { return nil }
            data.append(byte)
            index = next
        }
        self = data
    }
}
