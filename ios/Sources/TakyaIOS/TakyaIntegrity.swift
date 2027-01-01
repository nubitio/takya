import Foundation
#if canImport(UIKit)
import UIKit
#endif

/// Runtime integrity checks for iOS. Heuristics are opt-in and default off,
/// except debugger and code-signature presence, matching a conservative host.
public enum TakyaIntegrity {
    public typealias Callback = (TakyaIntegrityResult) -> Void

    private static let lock = NSLock()
    private static var configured = TakyaConfig()

    public static func configure(_ config: TakyaConfig) {
        lock.lock()
        configured = config
        lock.unlock()
        if config.denyAttach {
            _ = TakyaNativeBridge.denyAttach()
        }
    }

    public static func currentConfig() -> TakyaConfig {
        lock.lock()
        defer { lock.unlock() }
        return configured
    }

    /// Evaluate the configured checks and apply `report_only` / `callback` / `fail_fast`.
    @discardableResult
    public static func check(callback: Callback? = nil) throws -> TakyaIntegrityResult {
        let config = currentConfig()
        let result = evaluate(config)
        TakyaTelemetry.observe(config: config, result: result)
        if config.policy == .callback {
            callback?(result)
        }
        if config.policy == .failFast && !result.valid {
            TakyaTelemetry.flushBestEffort(timeout: 0.8)
            throw TakyaIntegrityError(result: result)
        }
        return result
    }

    static func evaluate(_ config: TakyaConfig) -> TakyaIntegrityResult {
        var findings: [String] = []
        var flags: UInt32 = 0
        if config.checkJailbreak { flags |= TakyaNativeBridge.scanJailbreak }
        if config.checkHooking { flags |= TakyaNativeBridge.scanHooking }
        if config.checkDebugger { flags |= TakyaNativeBridge.scanDebugger }
        if config.checkSimulator { flags |= TakyaNativeBridge.scanSimulator }
        if config.checkIntegrity { flags |= TakyaNativeBridge.scanIntegrity }

        let executable = Bundle.main.executablePath
        let native = TakyaNativeBridge.scan(flags: flags, executablePath: executable)

        var jailbreakBits = native.jailbreakBits
        if config.checkJailbreak {
            if jailbreakBits != 0 {
                findings.append(formatSignal("JAILBREAK_DETECTED", jailbreakBits, native.jailbreakDetail))
            }
            if config.checkJailbreakUrlSchemes {
                let schemeBits = urlSchemeBits(&findings)
                jailbreakBits |= schemeBits
            }
        }

        if config.checkHooking && native.hookingBits != 0 {
            findings.append(formatSignal("HOOKING_DETECTED", native.hookingBits, native.hookingDetail))
        }

        var debuggerAttached = false
        if config.checkDebugger {
            debuggerAttached = native.debuggerAttached
            if debuggerAttached {
                findings.append("DEBUG_DETECTED debugger_attached")
            }
        }

        let simulatorDetected = config.checkSimulator && native.simulatorBits != 0
        if simulatorDetected {
            findings.append(formatSignal("SIMULATOR_DETECTED", native.simulatorBits, native.simulatorDetail))
        }

        var integrityFailed = false
        if config.checkIntegrity {
            integrityFailed = evaluateIntegrity(config, native: native, findings: &findings)
        }

        var screenCaptureDetected = false
        var screenBits: UInt32 = 0
        if config.checkScreenCapture {
            #if canImport(UIKit)
            if TakyaScreenGuard.isCaptured {
                screenCaptureDetected = true
                screenBits |= 1
                findings.append("SCREEN_CAPTURE_DETECTED bits=0x1 signals=captured")
            }
            #endif
        }

        let jailbreakDetected = config.checkJailbreak && jailbreakBits != 0
        let hookingDetected = config.checkHooking && native.hookingBits != 0
        let debugClean = !config.checkDebugger || !debuggerAttached
        let valid = !jailbreakDetected && !hookingDetected && debugClean
            && !simulatorDetected && !integrityFailed && !screenCaptureDetected

        return TakyaIntegrityResult(
            valid: valid,
            jailbreakDetected: jailbreakDetected,
            hookingDetected: hookingDetected,
            debuggerAttached: debuggerAttached,
            simulatorDetected: simulatorDetected,
            integrityFailed: integrityFailed,
            screenCaptureDetected: screenCaptureDetected,
            nativeAvailable: native.nativeAvailable,
            jailbreakSignals: jailbreakBits,
            hookingSignals: native.hookingBits,
            simulatorSignals: native.simulatorBits,
            findings: findings
        )
    }

    private static func evaluateIntegrity(
        _ config: TakyaConfig,
        native: TakyaNativeScan,
        findings: inout [String]
    ) -> Bool {
        var failed = false
        if !native.codeSignaturePresent {
            findings.append("TAMPER_DETECTED missing LC_CODE_SIGNATURE")
            failed = true
        }
        if !native.nativeAvailable {
            findings.append("takya-ios-core is not linked; native checks skipped")
        }
        if !config.expectedBundleId.isEmpty {
            let actual = Bundle.main.bundleIdentifier ?? ""
            if actual != config.expectedBundleId {
                findings.append("TAMPER_DETECTED bundle id mismatch")
                failed = true
            }
        }
        let provision = mobileProvisionInfo()
        if provision.present {
            findings.append("signal:embedded.mobileprovision present")
        } else {
            findings.append("signal:embedded.mobileprovision absent")
        }
        if !config.expectedTeamId.isEmpty {
            if let team = provision.teamId, !team.isEmpty {
                if team != config.expectedTeamId {
                    findings.append("TAMPER_DETECTED team id mismatch")
                    failed = true
                }
            } else {
                findings.append("signal:team id unavailable (App Store builds often omit the profile)")
            }
        }
        return failed
    }

    private static func urlSchemeBits(_ findings: inout [String]) -> UInt32 {
        #if canImport(UIKit)
        let schemes = ["cydia", "sileo", "zbra", "filza", "undecimus"]
        var bits: UInt32 = 0
        for scheme in schemes {
            guard let url = URL(string: "\(scheme)://") else { continue }
            if UIApplication.shared.canOpenURL(url) {
                bits |= 1 << 3
                findings.append("JAILBREAK_DETECTED url_scheme:\(scheme)")
            }
        }
        return bits
        #else
        return 0
        #endif
    }

    static func mobileProvisionInfo() -> (present: Bool, teamId: String?) {
        guard let url = Bundle.main.url(forResource: "embedded", withExtension: "mobileprovision"),
              let data = try? Data(contentsOf: url),
              let text = String(data: data, encoding: .isoLatin1)
        else {
            return (false, nil)
        }
        guard let start = text.range(of: "<?xml"),
              let end = text.range(of: "</plist>")
        else {
            return (true, nil)
        }
        let plistText = String(text[start.lowerBound..<end.upperBound])
        guard let plistData = plistText.data(using: .utf8),
              let plist = try? PropertyListSerialization.propertyList(from: plistData, options: [], format: nil),
              let dict = plist as? [String: Any]
        else {
            return (true, nil)
        }
        if let team = dict["TeamIdentifier"] as? [String], let first = team.first {
            return (true, first)
        }
        if let entitlements = dict["Entitlements"] as? [String: Any],
           let team = entitlements["com.apple.developer.team-identifier"] as? String {
            return (true, team)
        }
        return (true, nil)
    }

    private static func formatSignal(_ code: String, _ bits: UInt32, _ detail: String) -> String {
        var line = "\(code) bits=0x\(String(bits, radix: 16))"
        if !detail.isEmpty {
            line += " detail=\(detail)"
        }
        return line
    }
}
