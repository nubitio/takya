import CryptoKit
import DeviceCheck
import Foundation
import Security

/// App Attest client. The device only produces attestation and assertion
/// objects; the backend verifies them. See ADR-019.
public enum TakyaAppAttest {
    public static let keychainAccount = "io.nubit.takya.appattest.keyId"

    /// `DCAppAttestService.isSupported`. False on the simulator and on devices
    /// that cannot attest.
    public static var isSupported: Bool {
        DCAppAttestService.shared.isSupported
    }

    /// DeviceCheck remains available on some devices that lack App Attest.
    public static var isDeviceCheckSupported: Bool {
        DCDevice.current.isSupported
    }

    /// Load a stored key id or create a new Secure Enclave key.
    public static func prepare() async throws -> Data {
        if let existing = loadKeyId() {
            return existing
        }
        guard isSupported else {
            throw TakyaAppAttestError.unsupported
        }
        let keyId = try await generateKey()
        try storeKeyId(keyId)
        return keyId
    }

    /// Attest the prepared key if the backend has not accepted it yet.
    @discardableResult
    public static func attestIfNeeded(
        transport: TakyaAppAttestTransport
    ) async throws -> TakyaAppAttestResult {
        guard isSupported else {
            recordFinding("APP_ATTEST_UNSUPPORTED simulator_or_old_device")
            if isDeviceCheckSupported {
                return try await fallbackDeviceCheck(transport: transport)
            }
            throw TakyaAppAttestError.unsupported
        }
        do {
            let keyId = try await prepare()
            let challenge = try await transport.fetchChallenge()
            let hash = Data(SHA256.hash(data: challenge))
            let attestation = try await attestKey(keyId: keyId, clientDataHash: hash)
            try await transport.submitAttestation(
                keyId: keyId,
                attestation: attestation,
                challenge: challenge
            )
            return TakyaAppAttestResult(
                supported: true,
                attested: true,
                usedDeviceCheckFallback: false,
                keyId: keyId,
                findings: []
            )
        } catch {
            recordFinding("APP_ATTEST_FAILED \(error.localizedDescription)")
            throw error
        }
    }

    /// Produce an assertion over `payload` for a sensitive request.
    public static func assertion(
        for payload: Data,
        transport: TakyaAppAttestTransport
    ) async throws -> TakyaAppAttestAssertion {
        guard isSupported else {
            recordFinding("APP_ATTEST_UNSUPPORTED assertion")
            throw TakyaAppAttestError.unsupported
        }
        let keyId = try await prepare()
        let challenge = try await transport.fetchChallenge()
        var clientData = payload
        clientData.append(challenge)
        let hash = Data(SHA256.hash(data: clientData))
        let assertion = try await generateAssertion(keyId: keyId, clientDataHash: hash)
        try await transport.submitAssertion(
            keyId: keyId,
            assertion: assertion,
            challenge: challenge,
            clientData: clientData
        )
        return TakyaAppAttestAssertion(
            keyId: keyId,
            assertion: assertion,
            clientData: clientData,
            challenge: challenge
        )
    }

    public static func loadKeyId() -> Data? {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrAccount as String: keychainAccount,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne,
        ]
        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        guard status == errSecSuccess, let data = item as? Data else {
            return nil
        }
        return data
    }

    public static func resetKeyId() {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrAccount as String: keychainAccount,
        ]
        SecItemDelete(query as CFDictionary)
    }

    static func fallbackDeviceCheck(
        transport: TakyaAppAttestTransport
    ) async throws -> TakyaAppAttestResult {
        let challenge = try await transport.fetchChallenge()
        let token = try await generateDeviceCheckToken()
        try await transport.submitDeviceCheck(token: token, challenge: challenge)
        return TakyaAppAttestResult(
            supported: false,
            attested: false,
            usedDeviceCheckFallback: true,
            keyId: nil,
            findings: ["APP_ATTEST_UNSUPPORTED", "DEVICE_CHECK_FALLBACK"]
        )
    }

    static func generateKey() async throws -> Data {
        try await withCheckedThrowingContinuation { continuation in
            DCAppAttestService.shared.generateKey { keyId, error in
                if let error {
                    continuation.resume(throwing: error)
                    return
                }
                guard let keyId, let data = Data(base64Encoded: keyId) else {
                    continuation.resume(throwing: TakyaAppAttestError.invalidKeyId)
                    return
                }
                continuation.resume(returning: data)
            }
        }
    }

    static func attestKey(keyId: Data, clientDataHash: Data) async throws -> Data {
        let keyIdString = keyId.base64EncodedString()
        return try await withCheckedThrowingContinuation { continuation in
            DCAppAttestService.shared.attestKey(keyIdString, clientDataHash: clientDataHash) { attestation, error in
                if let error {
                    continuation.resume(throwing: error)
                    return
                }
                guard let attestation else {
                    continuation.resume(throwing: TakyaAppAttestError.missingObject)
                    return
                }
                continuation.resume(returning: attestation)
            }
        }
    }

    static func generateAssertion(keyId: Data, clientDataHash: Data) async throws -> Data {
        let keyIdString = keyId.base64EncodedString()
        return try await withCheckedThrowingContinuation { continuation in
            DCAppAttestService.shared.generateAssertion(keyIdString, clientDataHash: clientDataHash) { assertion, error in
                if let error {
                    continuation.resume(throwing: error)
                    return
                }
                guard let assertion else {
                    continuation.resume(throwing: TakyaAppAttestError.missingObject)
                    return
                }
                continuation.resume(returning: assertion)
            }
        }
    }

    static func generateDeviceCheckToken() async throws -> Data {
        try await withCheckedThrowingContinuation { continuation in
            DCDevice.current.generateToken { token, error in
                if let error {
                    continuation.resume(throwing: error)
                    return
                }
                guard let token else {
                    continuation.resume(throwing: TakyaAppAttestError.missingObject)
                    return
                }
                continuation.resume(returning: token)
            }
        }
    }

    static func storeKeyId(_ keyId: Data) throws {
        resetKeyId()
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrAccount as String: keychainAccount,
            kSecValueData as String: keyId,
            kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
        ]
        let status = SecItemAdd(query as CFDictionary, nil)
        guard status == errSecSuccess else {
            throw TakyaAppAttestError.keychain(status)
        }
    }

    static func recordFinding(_ finding: String) {
        let config = TakyaIntegrity.currentConfig()
        let result = TakyaIntegrityResult(
            valid: true,
            jailbreakDetected: false,
            hookingDetected: false,
            debuggerAttached: false,
            simulatorDetected: finding.contains("simulator") || !isSupported,
            integrityFailed: finding.contains("FAILED"),
            screenCaptureDetected: false,
            nativeAvailable: true,
            jailbreakSignals: 0,
            hookingSignals: 0,
            simulatorSignals: isSupported ? 0 : 1,
            findings: [finding]
        )
        TakyaTelemetry.observe(config: config, result: result)
    }
}

/// Outcome of `attestIfNeeded`.
public struct TakyaAppAttestResult: Sendable, Equatable {
    public let supported: Bool
    public let attested: Bool
    public let usedDeviceCheckFallback: Bool
    public let keyId: Data?
    public let findings: [String]
}

/// Assertion produced for a request payload.
public struct TakyaAppAttestAssertion: Sendable, Equatable {
    public let keyId: Data
    public let assertion: Data
    public let clientData: Data
    public let challenge: Data
}

public enum TakyaAppAttestError: Error, Equatable {
    case unsupported
    case invalidKeyId
    case missingObject
    case keychain(OSStatus)
    case transport(String)
}

/// Pluggable transport so the host owns the backend URL and auth.
public protocol TakyaAppAttestTransport: Sendable {
    func fetchChallenge() async throws -> Data
    func submitAttestation(keyId: Data, attestation: Data, challenge: Data) async throws
    func submitAssertion(keyId: Data, assertion: Data, challenge: Data, clientData: Data) async throws
    func submitDeviceCheck(token: Data, challenge: Data) async throws
}
