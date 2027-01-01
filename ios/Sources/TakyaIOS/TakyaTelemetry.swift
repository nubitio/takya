import CryptoKit
import Foundation
import Security
#if canImport(UIKit)
import UIKit
#endif

/// Opt-in, self-hosted threat telemetry compatible with TKT1 and
/// `examples/telemetry-server`. Nothing is sent unless the host enables it
/// and pins an HTTPS endpoint it owns.
public enum TakyaTelemetry {
    public static let schema = "takya-telemetry/v1"
    public static let takyaVersion = "1.1.0"

    private static let lock = NSLock()
    private static var userId: String = ""
    private static let queue = DispatchQueue(label: "io.nubit.takya.telemetry")

    public static func setUserId(_ value: String?) {
        lock.lock()
        userId = value ?? ""
        lock.unlock()
    }

    static func observe(config: TakyaConfig, result: TakyaIntegrityResult) {
        guard ready(config) else { return }
        queue.async {
            let store = TakyaTelemetryStore(maxQueue: config.telemetryMaxQueue)
            store.ensureInstallId()
            let events = events(from: result, timestamp: Int64(Date().timeIntervalSince1970))
            var queued = false
            for event in events {
                if sampled(installId: store.installId, type: event.type, seq: store.nextSeq, sampling: config.telemetrySampling) {
                    store.enqueue(event)
                    queued = true
                }
            }
            if queued {
                flushOnce(config: config, store: store)
            }
        }
    }

    static func flushBestEffort(timeout: TimeInterval) {
        let group = DispatchGroup()
        group.enter()
        queue.async {
            let config = TakyaIntegrity.currentConfig()
            if ready(config) {
                let store = TakyaTelemetryStore(maxQueue: config.telemetryMaxQueue)
                store.ensureInstallId()
                _ = flushOnce(config: config, store: store)
            }
            group.leave()
        }
        _ = group.wait(timeout: .now() + timeout)
    }

    static func ready(_ config: TakyaConfig) -> Bool {
        config.telemetryEnabled && httpsEndpoint(config.telemetryEndpoint)
    }

    static func httpsEndpoint(_ endpoint: String) -> Bool {
        endpoint.hasPrefix("https://") && endpoint.count > 8
    }

    static func sampled(installId: String, type: String, seq: Int64, sampling: Int) -> Bool {
        if sampling >= 100 { return true }
        if sampling <= 0 { return false }
        var hash = 0
        for scalar in "\(installId)|\(type)|\(seq)".unicodeScalars {
            hash = 31 &* hash &+ Int(scalar.value)
        }
        let bucket = (hash & 0x7fff_ffff) % 100
        return bucket < sampling
    }

    static func events(from result: TakyaIntegrityResult, timestamp: Int64) -> [TakyaTelemetryEvent] {
        var events: [TakyaTelemetryEvent] = []
        if result.jailbreakDetected {
            events.append(.init(type: "JAILBREAK_DETECTED", detail: firstFinding(result, "JAILBREAK"), bits: Int64(result.jailbreakSignals), timestamp: timestamp))
        }
        if result.hookingDetected {
            events.append(.init(type: "HOOKING_DETECTED", detail: firstFinding(result, "HOOKING"), bits: Int64(result.hookingSignals), timestamp: timestamp))
        }
        if result.simulatorDetected {
            events.append(.init(type: "SIMULATOR_DETECTED", detail: firstFinding(result, "SIMULATOR"), bits: Int64(result.simulatorSignals), timestamp: timestamp))
        }
        if result.debuggerAttached {
            events.append(.init(type: "DEBUG_DETECTED", detail: "debugger_attached", bits: 0, timestamp: timestamp))
        }
        if result.integrityFailed {
            events.append(.init(type: "TAMPER_DETECTED", detail: firstFinding(result, "TAMPER"), bits: 0, timestamp: timestamp))
        }
        if result.screenCaptureDetected {
            events.append(.init(type: "SCREEN_CAPTURE_DETECTED", detail: "captured", bits: 1, timestamp: timestamp))
        }
        if result.findings.contains(where: { $0.contains("APP_ATTEST") }) {
            events.append(.init(type: "APP_ATTEST_SIGNAL", detail: firstFinding(result, "APP_ATTEST"), bits: 1, timestamp: timestamp))
        }
        if !result.valid && events.isEmpty {
            events.append(.init(type: "INTEGRITY_FAILURE", detail: result.findings.joined(separator: ","), bits: 0, timestamp: timestamp))
        }
        return events
    }

    static func canonicalBytes(_ batch: TakyaTelemetryBatch) -> Data {
        var lines: [String] = [
            schema,
            batch.installId,
            String(batch.seq),
            batch.nonce,
            String(batch.timestamp),
            batch.appVersion,
            batch.appBuild,
            batch.takyaVersion,
            batch.policy,
            String(batch.sdkInt),
            batch.manufacturer,
            batch.model,
            batch.userId,
            String(batch.events.count)
        ]
        var text = lines.joined(separator: "\n") + "\n"
        for event in batch.events {
            text += "\(event.type)\t\(event.detail)\t\(event.bits)\t\(event.timestamp)\n"
        }
        text += batch.publicKey + "\n"
        return Data(text.utf8)
    }

    static func toJson(_ batch: TakyaTelemetryBatch, signature: String) -> String {
        func esc(_ value: String) -> String {
            value
                .replacingOccurrences(of: "\\", with: "\\\\")
                .replacingOccurrences(of: "\"", with: "\\\"")
                .replacingOccurrences(of: "\n", with: "\\n")
        }
        var events = "["
        for (i, event) in batch.events.enumerated() {
            if i > 0 { events += "," }
            events += "{\"type\":\"\(esc(event.type))\",\"detail\":\"\(esc(event.detail))\",\"bits\":\(event.bits),\"timestamp\":\(event.timestamp)}"
        }
        events += "]"
        return "{"
            + "\"schema\":\"\(schema)\","
            + "\"installId\":\"\(esc(batch.installId))\","
            + "\"seq\":\(batch.seq),"
            + "\"nonce\":\"\(esc(batch.nonce))\","
            + "\"timestamp\":\(batch.timestamp),"
            + "\"appVersion\":\"\(esc(batch.appVersion))\","
            + "\"appBuild\":\"\(esc(batch.appBuild))\","
            + "\"takyaVersion\":\"\(esc(batch.takyaVersion))\","
            + "\"policy\":\"\(esc(batch.policy))\","
            + "\"sdkInt\":\(batch.sdkInt),"
            + "\"manufacturer\":\"\(esc(batch.manufacturer))\","
            + "\"model\":\"\(esc(batch.model))\","
            + "\"userId\":\"\(esc(batch.userId))\","
            + "\"events\":\(events),"
            + "\"publicKey\":\"\(esc(batch.publicKey))\","
            + "\"signature\":\"\(esc(signature))\","
            + "\"attestationChain\":[],"
            + "\"attestationChallenge\":\"\""
            + "}"
    }

    @discardableResult
    private static func flushOnce(config: TakyaConfig, store: TakyaTelemetryStore) -> Bool {
        let pending = store.peek(config.telemetryBatchSize)
        if pending.isEmpty { return true }
        guard let key = loadOrCreateKey() else { return false }
        let publicKey = key.publicKey.derRepresentation.base64EncodedString()
        lock.lock()
        let uid = userId
        lock.unlock()
        var manufacturer = ""
        var model = ""
        if config.telemetryIncludeDeviceModel {
            manufacturer = "Apple"
            #if canImport(UIKit)
            model = UIDevice.current.model
            #endif
        }
        let info = Bundle.main.infoDictionary
        let batch = TakyaTelemetryBatch(
            installId: store.installId,
            seq: store.nextSeq,
            nonce: randomId(),
            timestamp: Int64(Date().timeIntervalSince1970),
            appVersion: info?["CFBundleShortVersionString"] as? String ?? "",
            appBuild: info?["CFBundleVersion"] as? String ?? "",
            takyaVersion: takyaVersion,
            policy: config.policy.rawValue,
            sdkInt: ProcessInfo.processInfo.operatingSystemVersion.majorVersion,
            manufacturer: manufacturer,
            model: model,
            userId: uid,
            events: pending,
            publicKey: publicKey
        )
        let canonical = canonicalBytes(batch)
        guard let signature = try? key.signature(for: canonical) else { return false }
        let body = toJson(batch, signature: signature.derRepresentation.base64EncodedString())
        guard let url = URL(string: config.telemetryEndpoint) else { return false }
        var request = URLRequest(url: url)
        request.httpMethod = "POST"
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        request.httpBody = Data(body.utf8)
        let semaphore = DispatchSemaphore(value: 0)
        var ok = false
        URLSession.shared.dataTask(with: request) { _, response, _ in
            if let http = response as? HTTPURLResponse, (200..<300).contains(http.statusCode) {
                ok = true
            }
            semaphore.signal()
        }.resume()
        _ = semaphore.wait(timeout: .now() + 5)
        if ok {
            store.drop(pending.count)
            store.advanceSeq()
        }
        return ok
    }

    private static func firstFinding(_ result: TakyaIntegrityResult, _ token: String) -> String {
        result.findings.first(where: { $0.contains(token) }) ?? ""
    }

    private static func randomId() -> String {
        var bytes = [UInt8](repeating: 0, count: 16)
        _ = SecRandomCopyBytes(kSecRandomDefault, bytes.count, &bytes)
        return bytes.map { String(format: "%02x", $0) }.joined()
    }

    private static func loadOrCreateKey() -> P256.Signing.PrivateKey? {
        let tag = Data("io.nubit.takya.telemetry".utf8)
        let query: [String: Any] = [
            kSecClass as String: kSecClassKey,
            kSecAttrApplicationTag as String: tag,
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecReturnData as String: true
        ]
        var item: CFTypeRef?
        if SecItemCopyMatching(query as CFDictionary, &item) == errSecSuccess,
           let data = item as? Data,
           let key = try? P256.Signing.PrivateKey(rawRepresentation: data) {
            return key
        }
        guard let key = try? P256.Signing.PrivateKey() else { return nil }
        let add: [String: Any] = [
            kSecClass as String: kSecClassKey,
            kSecAttrApplicationTag as String: tag,
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecValueData as String: key.rawRepresentation,
            kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        ]
        SecItemDelete(query as CFDictionary)
        SecItemAdd(add as CFDictionary, nil)
        return key
    }
}

struct TakyaTelemetryEvent: Codable, Equatable {
    var type: String
    var detail: String
    var bits: Int64
    var timestamp: Int64
}

struct TakyaTelemetryBatch {
    var installId: String
    var seq: Int64
    var nonce: String
    var timestamp: Int64
    var appVersion: String
    var appBuild: String
    var takyaVersion: String
    var policy: String
    var sdkInt: Int
    var manufacturer: String
    var model: String
    var userId: String
    var events: [TakyaTelemetryEvent]
    var publicKey: String
}

final class TakyaTelemetryStore {
    private let defaults = UserDefaults.standard
    private let maxQueue: Int
    private let installKey = "io.nubit.takya.installId"
    private let seqKey = "io.nubit.takya.seq"
    private let queueKey = "io.nubit.takya.queue"

    init(maxQueue: Int) {
        self.maxQueue = maxQueue
    }

    var installId: String {
        defaults.string(forKey: installKey) ?? ""
    }

    var nextSeq: Int64 {
        let value = defaults.object(forKey: seqKey) as? Int64 ?? Int64(defaults.integer(forKey: seqKey))
        return max(1, value)
    }

    func ensureInstallId() {
        if installId.isEmpty {
            rotateInstallId()
        }
        if defaults.object(forKey: seqKey) == nil {
            defaults.set(1, forKey: seqKey)
        }
    }

    func rotateInstallId() {
        var bytes = [UInt8](repeating: 0, count: 16)
        _ = SecRandomCopyBytes(kSecRandomDefault, bytes.count, &bytes)
        defaults.set(bytes.map { String(format: "%02x", $0) }.joined(), forKey: installKey)
        defaults.set(1, forKey: seqKey)
    }

    func enqueue(_ event: TakyaTelemetryEvent) {
        var items = load()
        items.append(event)
        if items.count > maxQueue {
            items.removeFirst(items.count - maxQueue)
        }
        save(items)
    }

    func peek(_ count: Int) -> [TakyaTelemetryEvent] {
        Array(load().prefix(count))
    }

    func drop(_ count: Int) {
        var items = load()
        if count >= items.count {
            items.removeAll()
        } else {
            items.removeFirst(count)
        }
        save(items)
    }

    func advanceSeq() {
        defaults.set(nextSeq + 1, forKey: seqKey)
    }

    private func load() -> [TakyaTelemetryEvent] {
        guard let data = defaults.data(forKey: queueKey),
              let items = try? JSONDecoder().decode([TakyaTelemetryEvent].self, from: data)
        else {
            return []
        }
        return items
    }

    private func save(_ items: [TakyaTelemetryEvent]) {
        if let data = try? JSONEncoder().encode(items) {
            defaults.set(data, forKey: queueKey)
        }
    }
}
