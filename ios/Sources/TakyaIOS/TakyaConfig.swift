import Foundation

/// Host-supplied runtime settings. Environment heuristics stay off by default.
public struct TakyaConfig: Sendable {
    public var policy: TakyaIntegrityPolicy
    public var checkJailbreak: Bool
    public var checkJailbreakUrlSchemes: Bool
    public var checkHooking: Bool
    public var checkDebugger: Bool
    public var denyAttach: Bool
    public var checkSimulator: Bool
    public var checkIntegrity: Bool
    public var checkScreenCapture: Bool
    public var expectedBundleId: String
    public var expectedTeamId: String
    public var telemetryEnabled: Bool
    public var telemetryEndpoint: String
    public var telemetrySampling: Int
    public var telemetryBatchSize: Int
    public var telemetryMaxQueue: Int
    public var telemetryIncludeDeviceModel: Bool

    public init(
        policy: TakyaIntegrityPolicy = .reportOnly,
        checkJailbreak: Bool = false,
        checkJailbreakUrlSchemes: Bool = false,
        checkHooking: Bool = false,
        checkDebugger: Bool = true,
        denyAttach: Bool = false,
        checkSimulator: Bool = false,
        checkIntegrity: Bool = true,
        checkScreenCapture: Bool = false,
        expectedBundleId: String = "",
        expectedTeamId: String = "",
        telemetryEnabled: Bool = false,
        telemetryEndpoint: String = "",
        telemetrySampling: Int = 100,
        telemetryBatchSize: Int = 8,
        telemetryMaxQueue: Int = 64,
        telemetryIncludeDeviceModel: Bool = false
    ) {
        self.policy = policy
        self.checkJailbreak = checkJailbreak
        self.checkJailbreakUrlSchemes = checkJailbreakUrlSchemes
        self.checkHooking = checkHooking
        self.checkDebugger = checkDebugger
        self.denyAttach = denyAttach
        self.checkSimulator = checkSimulator
        self.checkIntegrity = checkIntegrity
        self.checkScreenCapture = checkScreenCapture
        self.expectedBundleId = expectedBundleId
        self.expectedTeamId = expectedTeamId
        self.telemetryEnabled = telemetryEnabled
        self.telemetryEndpoint = telemetryEndpoint
        self.telemetrySampling = min(100, max(1, telemetrySampling))
        self.telemetryBatchSize = min(32, max(1, telemetryBatchSize))
        self.telemetryMaxQueue = min(256, max(8, telemetryMaxQueue))
        self.telemetryIncludeDeviceModel = telemetryIncludeDeviceModel
    }

    public static func builder() -> Builder {
        Builder()
    }

    public final class Builder {
        private var config = TakyaConfig()

        public init() {}

        @discardableResult
        public func policy(_ policy: TakyaIntegrityPolicy) -> Builder {
            config.policy = policy
            return self
        }

        @discardableResult
        public func checkJailbreak(_ enabled: Bool) -> Builder {
            config.checkJailbreak = enabled
            return self
        }

        /// URL-scheme probes run only when this is true **and** the host
        /// declares the schemes in `LSApplicationQueriesSchemes`.
        @discardableResult
        public func checkJailbreakUrlSchemes(_ enabled: Bool) -> Builder {
            config.checkJailbreakUrlSchemes = enabled
            return self
        }

        @discardableResult
        public func checkHooking(_ enabled: Bool) -> Builder {
            config.checkHooking = enabled
            return self
        }

        @discardableResult
        public func checkDebugger(_ enabled: Bool) -> Builder {
            config.checkDebugger = enabled
            return self
        }

        /// `PT_DENY_ATTACH`. Off by default; not for App Store builds.
        @discardableResult
        public func denyAttach(_ enabled: Bool) -> Builder {
            config.denyAttach = enabled
            return self
        }

        @discardableResult
        public func checkSimulator(_ enabled: Bool) -> Builder {
            config.checkSimulator = enabled
            return self
        }

        @discardableResult
        public func checkIntegrity(_ enabled: Bool) -> Builder {
            config.checkIntegrity = enabled
            return self
        }

        @discardableResult
        public func checkScreenCapture(_ enabled: Bool) -> Builder {
            config.checkScreenCapture = enabled
            return self
        }

        @discardableResult
        public func expectedBundleId(_ value: String) -> Builder {
            config.expectedBundleId = value
            return self
        }

        @discardableResult
        public func expectedTeamId(_ value: String) -> Builder {
            config.expectedTeamId = value
            return self
        }

        @discardableResult
        public func telemetry(enabled: Bool, endpoint: String) -> Builder {
            config.telemetryEnabled = enabled
            config.telemetryEndpoint = endpoint
            return self
        }

        @discardableResult
        public func telemetrySampling(_ value: Int) -> Builder {
            config.telemetrySampling = min(100, max(1, value))
            return self
        }

        @discardableResult
        public func includeDeviceModel(_ enabled: Bool) -> Builder {
            config.telemetryIncludeDeviceModel = enabled
            return self
        }

        /// Apply a TKT1 blob (same layout as Android ADR-014). Invalid blobs are ignored.
        @discardableResult
        public func telemetryPin(_ blob: Data) -> Builder {
            if let pin = TakyaTelemetryPin.parse(blob) {
                config.telemetryEnabled = pin.enabled
                config.telemetryEndpoint = pin.endpoint
                config.telemetrySampling = Int(pin.samplingPercent)
                config.telemetryBatchSize = Int(pin.batchSize)
                config.telemetryMaxQueue = Int(pin.maxQueue)
                config.telemetryIncludeDeviceModel = pin.includeDeviceModel
            }
            return self
        }

        public func build() -> TakyaConfig {
            config
        }
    }
}

/// Decoded TKT1 telemetry pin.
public struct TakyaTelemetryPin: Equatable, Sendable {
    public var enabled: Bool
    public var includeDeviceModel: Bool
    public var attestSigningKey: Bool
    public var samplingPercent: UInt8
    public var batchSize: UInt8
    public var maxQueue: UInt16
    public var endpoint: String

    public static func parse(_ blob: Data) -> TakyaTelemetryPin? {
        let bytes = [UInt8](blob)
        guard let offset = findMagic(bytes) else { return nil }
        guard bytes.count >= offset + 12 else { return nil }
        let flags = bytes[offset + 4]
        let sampling = bytes[offset + 5]
        let batch = bytes[offset + 6]
        let maxQueue = UInt16(bytes[offset + 8]) | (UInt16(bytes[offset + 9]) << 8)
        let endpointLen = Int(bytes[offset + 10]) | (Int(bytes[offset + 11]) << 8)
        guard endpointLen <= 512, offset + 12 + endpointLen <= bytes.count else { return nil }
        let endpointData = Data(bytes[(offset + 12)..<(offset + 12 + endpointLen)])
        guard let endpoint = String(data: endpointData, encoding: .utf8) else { return nil }
        return TakyaTelemetryPin(
            enabled: flags & 1 != 0,
            includeDeviceModel: flags & 2 != 0,
            attestSigningKey: flags & 4 != 0,
            samplingPercent: min(100, max(1, sampling == 0 ? 100 : sampling)),
            batchSize: min(32, max(1, batch == 0 ? 8 : batch)),
            maxQueue: min(256, max(8, maxQueue == 0 ? 64 : maxQueue)),
            endpoint: endpoint
        )
    }

    private static func findMagic(_ bytes: [UInt8]) -> Int? {
        let magic: [UInt8] = [0x54, 0x4B, 0x54, 0x31] // TKT1
        if bytes.count >= 4 && Array(bytes[0..<4]) == magic {
            return 0
        }
        guard bytes.count >= 4 else { return nil }
        for i in 0...(bytes.count - 4) {
            if Array(bytes[i..<(i + 4)]) == magic {
                return i
            }
        }
        return nil
    }
}
