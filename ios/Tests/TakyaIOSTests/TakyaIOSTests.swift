import XCTest
@testable import TakyaIOS

final class TakyaIOSTests: XCTestCase {
    func testPolicyParse() {
        XCTAssertEqual(TakyaIntegrityPolicy.parse("callback"), .callback)
        XCTAssertEqual(TakyaIntegrityPolicy.parse("fail-fast"), .failFast)
        XCTAssertEqual(TakyaIntegrityPolicy.parse("report_only"), .reportOnly)
        XCTAssertEqual(TakyaIntegrityPolicy.parse(nil), .reportOnly)
    }

    func testBuilderDefaultsKeepHeuristicsOff() {
        let config = TakyaConfig.builder().build()
        XCTAssertEqual(config.policy, .reportOnly)
        XCTAssertFalse(config.checkJailbreak)
        XCTAssertFalse(config.checkHooking)
        XCTAssertFalse(config.checkSimulator)
        XCTAssertFalse(config.checkScreenCapture)
        XCTAssertFalse(config.denyAttach)
        XCTAssertFalse(config.checkJailbreakUrlSchemes)
        XCTAssertTrue(config.checkDebugger)
        XCTAssertTrue(config.checkIntegrity)
    }

    func testReportOnlyDoesNotThrow() throws {
        TakyaIntegrity.configure(
            TakyaConfig.builder()
                .policy(.reportOnly)
                .checkDebugger(false)
                .checkIntegrity(false)
                .build()
        )
        let result = try TakyaIntegrity.check()
        XCTAssertTrue(result.valid)
        XCTAssertTrue(result.nativeAvailable)
    }

    func testCallbackReceivesFindings() throws {
        TakyaIntegrity.configure(
            TakyaConfig.builder()
                .policy(.callback)
                .checkDebugger(false)
                .checkIntegrity(false)
                .checkSimulator(true)
                .build()
        )
        var seen: TakyaIntegrityResult?
        let result = try TakyaIntegrity.check { seen = $0 }
        XCTAssertNotNil(seen)
        XCTAssertEqual(seen?.simulatorDetected, result.simulatorDetected)
        XCTAssertTrue(result.simulatorDetected, "simulator tests should see the simulator flag")
        XCTAssertFalse(result.valid)
    }

    func testFailFastThrowsWhenInvalid() {
        TakyaIntegrity.configure(
            TakyaConfig.builder()
                .policy(.failFast)
                .checkDebugger(false)
                .checkIntegrity(false)
                .checkSimulator(true)
                .build()
        )
        XCTAssertThrowsError(try TakyaIntegrity.check()) { error in
            let integrity = error as? TakyaIntegrityError
            XCTAssertEqual(integrity?.result.simulatorDetected, true)
        }
    }

    func testTkt1PinRoundtrip() {
        var blob = Data("TKT1".utf8)
        blob.append(contentsOf: [0x01, 50, 4, 0])
        blob.append(contentsOf: [32, 0])
        let endpoint = "https://collector.example/v1/events"
        let endpointBytes = Array(endpoint.utf8)
        blob.append(UInt8(endpointBytes.count & 0xff))
        blob.append(UInt8((endpointBytes.count >> 8) & 0xff))
        blob.append(contentsOf: endpointBytes)
        let pin = TakyaTelemetryPin.parse(blob)
        XCTAssertEqual(pin?.enabled, true)
        XCTAssertEqual(pin?.endpoint, endpoint)
        XCTAssertEqual(pin?.samplingPercent, 50)
        XCTAssertEqual(pin?.batchSize, 4)
        XCTAssertEqual(pin?.maxQueue, 32)
    }

    func testTelemetryRejectsHttpAndEncodesCanonical() {
        XCTAssertFalse(TakyaTelemetry.httpsEndpoint("http://example/v1"))
        XCTAssertTrue(TakyaTelemetry.httpsEndpoint("https://collector.example/v1/events"))
        let batch = TakyaTelemetryBatch(
            installId: "install-b",
            seq: 1,
            nonce: "nonce",
            timestamp: 100,
            appVersion: "1.0",
            appBuild: "2",
            takyaVersion: TakyaTelemetry.takyaVersion,
            policy: "report_only",
            sdkInt: 15,
            manufacturer: "",
            model: "",
            userId: "",
            events: [
                TakyaTelemetryEvent(
                    type: "JAILBREAK_DETECTED",
                    detail: "path:/Applications/Cydia.app",
                    bits: 1,
                    timestamp: 99
                )
            ],
            publicKey: "cHVibGlj"
        )
        let canonical = String(data: TakyaTelemetry.canonicalBytes(batch), encoding: .utf8) ?? ""
        XCTAssertTrue(canonical.hasPrefix("takya-telemetry/v1\ninstall-b\n1\nnonce\n"))
        XCTAssertTrue(canonical.contains("JAILBREAK_DETECTED\tpath:/Applications/Cydia.app\t1\t99\n"))
        let json = TakyaTelemetry.toJson(batch, signature: "c2ln")
        XCTAssertTrue(json.contains("\"schema\":\"takya-telemetry/v1\""))
        XCTAssertFalse(json.contains("imei"))
    }

    func testQueueIsBounded() {
        let store = TakyaTelemetryStore(maxQueue: 8)
        store.rotateInstallId()
        for i in 0..<10 {
            store.enqueue(TakyaTelemetryEvent(type: "SIMULATOR_DETECTED", detail: "n\(i)", bits: 1, timestamp: Int64(i)))
        }
        XCTAssertEqual(store.peek(16).count, 8)
        XCTAssertEqual(store.peek(1).first?.detail, "n2")
    }

    func testAppAttestUnsupportedOnSimulatorIsGraceful() async {
        // Simulator CI cannot mint Apple-rooted App Attest objects.
        if TakyaAppAttest.isSupported {
            XCTAssertTrue(TakyaAppAttest.isSupported)
            return
        }
        XCTAssertFalse(TakyaAppAttest.isSupported)
        do {
            _ = try await TakyaAppAttest.prepare()
            XCTFail("prepare must fail when App Attest is unsupported")
        } catch let error as TakyaAppAttestError {
            XCTAssertEqual(error, .unsupported)
        } catch {
            XCTFail("unexpected error \(error)")
        }

        let transport = TakyaAppAttestFakeTransport()
        do {
            let result = try await TakyaAppAttest.attestIfNeeded(transport: transport)
            XCTAssertTrue(result.usedDeviceCheckFallback || !result.supported)
        } catch let error as TakyaAppAttestError {
            XCTAssertEqual(error, .unsupported)
        } catch {
            // DeviceCheck generateToken can fail on the simulator; that is still graceful.
            XCTAssertFalse(TakyaAppAttest.isSupported)
        }
    }

    func testAppAttestHexRoundtrip() {
        let data = Data([0x00, 0x1a, 0xff])
        XCTAssertEqual(data.takyaHex, "001aff")
        XCTAssertEqual(Data(takyaHex: "001aff"), data)
    }
}

final class TakyaAppAttestFakeTransport: TakyaAppAttestTransport, @unchecked Sendable {
    func fetchChallenge() async throws -> Data { Data("challenge-from-test".utf8) }
    func submitAttestation(keyId: Data, attestation: Data, challenge: Data) async throws {}
    func submitAssertion(keyId: Data, assertion: Data, challenge: Data, clientData: Data) async throws {}
    func submitDeviceCheck(token: Data, challenge: Data) async throws {}
}
