import Foundation
import TakyaIOSCore

struct TakyaNativeScan: Decodable {
    var jailbreakBits: UInt32
    var jailbreakDetail: String
    var hookingBits: UInt32
    var hookingDetail: String
    var debuggerAttached: Bool
    var simulatorBits: UInt32
    var simulatorDetail: String
    var codeSignaturePresent: Bool
    var nativeAvailable: Bool
}

enum TakyaNativeBridge {
    static let scanJailbreak: UInt32 = 1 << 0
    static let scanHooking: UInt32 = 1 << 1
    static let scanDebugger: UInt32 = 1 << 2
    static let scanSimulator: UInt32 = 1 << 3
    static let scanIntegrity: UInt32 = 1 << 4

    static func scan(flags: UInt32, executablePath: String?) -> TakyaNativeScan {
        let fallback = TakyaNativeScan(
            jailbreakBits: 0,
            jailbreakDetail: "",
            hookingBits: 0,
            hookingDetail: "",
            debuggerAttached: false,
            simulatorBits: 0,
            simulatorDetail: "",
            codeSignaturePresent: true,
            nativeAvailable: false
        )
        let jsonPtr: UnsafeMutablePointer<CChar>?
        if let executablePath {
            jsonPtr = executablePath.withCString { path in
                takya_ios_native_scan(flags, path)
            }
        } else {
            jsonPtr = takya_ios_native_scan(flags, nil)
        }
        guard let jsonPtr else { return fallback }
        defer { takya_ios_string_free(jsonPtr) }
        let json = String(cString: jsonPtr)
        guard let data = json.data(using: .utf8),
              let decoded = try? JSONDecoder().decode(TakyaNativeScan.self, from: data)
        else {
            return fallback
        }
        return decoded
    }

    static func denyAttach() -> Bool {
        takya_ios_deny_attach() == 0
    }
}
