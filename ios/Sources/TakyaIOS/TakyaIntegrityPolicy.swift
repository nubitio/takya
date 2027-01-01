import Foundation

/// Runtime reaction when `TakyaIntegrity` records a failed check.
public enum TakyaIntegrityPolicy: String, Sendable {
    /// Record findings and return. Default for production telemetry.
    case reportOnly = "report_only"
    /// Deliver the structured result to a host callback.
    case callback
    /// Throw `TakyaIntegrityError` after recording findings.
    case failFast = "fail_fast"

    public static func parse(_ value: String?) -> TakyaIntegrityPolicy {
        guard let value else { return .reportOnly }
        let normalized = value.trimmingCharacters(in: .whitespacesAndNewlines)
            .lowercased()
            .replacingOccurrences(of: "-", with: "_")
        switch normalized {
        case "callback":
            return .callback
        case "fail_fast", "failfast":
            return .failFast
        default:
            return .reportOnly
        }
    }
}

/// Thrown by `fail_fast` when a check is invalid.
public struct TakyaIntegrityError: Error, Sendable {
    public let result: TakyaIntegrityResult

    public init(result: TakyaIntegrityResult) {
        self.result = result
    }
}
