import Foundation

/// Structured, auditable outcome of a Takya iOS integrity check.
public struct TakyaIntegrityResult: Sendable, Equatable {
    public let valid: Bool
    public let jailbreakDetected: Bool
    public let hookingDetected: Bool
    public let debuggerAttached: Bool
    public let simulatorDetected: Bool
    public let integrityFailed: Bool
    public let screenCaptureDetected: Bool
    public let nativeAvailable: Bool
    public let jailbreakSignals: UInt32
    public let hookingSignals: UInt32
    public let simulatorSignals: UInt32
    public let findings: [String]

    public init(
        valid: Bool,
        jailbreakDetected: Bool,
        hookingDetected: Bool,
        debuggerAttached: Bool,
        simulatorDetected: Bool,
        integrityFailed: Bool,
        screenCaptureDetected: Bool,
        nativeAvailable: Bool,
        jailbreakSignals: UInt32,
        hookingSignals: UInt32,
        simulatorSignals: UInt32,
        findings: [String]
    ) {
        self.valid = valid
        self.jailbreakDetected = jailbreakDetected
        self.hookingDetected = hookingDetected
        self.debuggerAttached = debuggerAttached
        self.simulatorDetected = simulatorDetected
        self.integrityFailed = integrityFailed
        self.screenCaptureDetected = screenCaptureDetected
        self.nativeAvailable = nativeAvailable
        self.jailbreakSignals = jailbreakSignals
        self.hookingSignals = hookingSignals
        self.simulatorSignals = simulatorSignals
        self.findings = findings
    }
}
