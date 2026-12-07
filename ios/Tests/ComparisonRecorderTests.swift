import XCTest
@testable import Cuven

/// 对比测试's recorder (ComparisonRecorder.swift): only app-started connections count, arm B's
/// option names the feature, a changed configuration stops the run, a failed start is undone and
/// an end the app missed is detected from iOS's connectedDate.
@MainActor
final class ComparisonRecorderTests: XCTestCase {
    private static let feature = ExperimentalCatalog.decode("""
    [{"id":"hop","title":"端点跳跃","detail":"一行","info":"说明。","memory":"内存。","section":"连接",\
    "requires":[],"relayBit":7,"failsClosed":false,"comparable":true,"profile":false}]
    """)[0]

    private var clock = Date(timeIntervalSinceReferenceDate: 800_000_000)

    private func recorder() -> ComparisonRecorder {
        let recorder = ComparisonRecorder(dayKeys: MemoryDayKeys())
        recorder.now = { [unowned self] in self.clock }
        return recorder
    }

    private func profile(obfuscation: ObfuscationLevel = .balanced, experiments: [String] = []) throws -> VPNProfile {
        try VPNProfile(host: "203.0.113.1", transport: .hy2, obfuscationLevel: obfuscation, experiments: experiments)
    }

    func testNothingIsCountedWithoutARun() throws {
        let recorder = recorder()
        XCTAssertNil(recorder.experimentsForAppStart(saved: try profile()), "no option without a run")
        recorder.connected(since: clock)
        recorder.ended(requestedByApp: false)
        XCTAssertNil(recorder.run)
    }

    func testArmBNamesTheFeatureAndArmANothing() throws {
        let recorder = recorder()
        let saved = try profile()
        recorder.begin(Self.feature, saved: saved)
        XCTAssertEqual(recorder.experimentsForAppStart(saved: saved), "", "arm A: today's behaviour")
        recorder.connected(since: clock)
        recorder.ended(requestedByApp: true)
        clock += ComparisonRun.minimumArmInterval
        XCTAssertEqual(recorder.experimentsForAppStart(saved: saved), "hop", "arm B adds the feature")
        recorder.connected(since: clock)
        XCTAssertEqual(recorder.run?.tally(.b).periods, 1)
    }

    func testChangedConfigurationStopsTheRun() throws {
        let recorder = recorder()
        recorder.begin(Self.feature, saved: try profile())
        XCTAssertEqual(recorder.experimentsForAppStart(saved: try profile()), "")
        recorder.connected(since: clock)
        XCTAssertNil(recorder.experimentsForAppStart(saved: try profile(obfuscation: .strong)))
        XCTAssertTrue(recorder.paused)
        XCTAssertEqual(recorder.run?.tally(.a).drops, 1, "the tracked connection is closed")
        XCTAssertNil(recorder.experimentsForAppStart(saved: try profile()), "a paused run stays paused")

        let again = self.recorder()
        again.begin(Self.feature, saved: try profile())
        XCTAssertNil(again.experimentsForAppStart(saved: try profile(experiments: ["hop"])),
                     "with the feature turned on, arm A would not be today's behaviour")
        XCTAssertTrue(again.paused)
    }

    func testAFailedStartIsUndone() throws {
        let recorder = recorder()
        let saved = try profile()
        recorder.begin(Self.feature, saved: saved)
        let before = recorder.run
        _ = recorder.experimentsForAppStart(saved: saved)
        recorder.cancelAppStart()
        XCTAssertEqual(recorder.run, before)
        recorder.connected(since: clock)
        XCTAssertEqual(recorder.run, before, "nothing is tracked after a cancelled start")
    }

    func testAMissedEndIsDetected() throws {
        let recorder = recorder()
        let saved = try profile()
        recorder.begin(Self.feature, saved: saved)
        _ = recorder.experimentsForAppStart(saved: saved)
        let first = clock
        recorder.connected(since: first)
        recorder.connected(since: first) // a repeated read of the same connection
        recorder.observe(TunnelStatsSnapshot.forTest(carrierFallbacks: 2))
        // iOS reconnected on demand while the app was away.
        recorder.connected(since: first + 300)
        recorder.observe(TunnelStatsSnapshot.forTest(carrierFallbacks: 9))
        recorder.observe(relayMbps: 99)
        recorder.ended(requestedByApp: false)
        let a = try XCTUnwrap(recorder.run).tally(.a)
        XCTAssertEqual(a.drops, 1)
        XCTAssertEqual(a.tcpSwitches, 2, "nothing after the missed end is credited to the arm")
        XCTAssertEqual(a.relayMbps, [])
        XCTAssertEqual(a.handshakeMillis.count, 1)
    }

    func testBeginRefusesFeaturesBothArmsCannotDifferIn() throws {
        let recorder = recorder()
        for json in [#""failsClosed":true,"comparable":true,"profile":false"#,
                     #""failsClosed":false,"comparable":false,"profile":false"#,
                     #""failsClosed":false,"comparable":true,"profile":true"#] {
            let feature = ExperimentalCatalog.decode("""
            [{"id":"x","title":"x","detail":"x","info":"x","memory":"x","section":"连接","requires":[],"relayBit":-1,\(json)}]
            """)[0]
            recorder.begin(feature, saved: try profile())
            XCTAssertNil(recorder.run, json)
        }
        recorder.begin(Self.feature, saved: try VPNProfile(host: "203.0.113.1", transport: .hy2, highSecurity: true))
        XCTAssertNil(recorder.run, "no 对比测试 in 高安全模式")
    }

    func testDigestFollowsEverySavedField() throws {
        XCTAssertEqual(ComparisonRecorder.digest(try profile()), ComparisonRecorder.digest(try profile()))
        XCTAssertNotEqual(ComparisonRecorder.digest(try profile()), ComparisonRecorder.digest(try profile(obfuscation: .off)))
    }
}

private extension TunnelStatsSnapshot {
    static func forTest(carrierFallbacks: Int64) -> TunnelStatsSnapshot {
        let direction = Direction(payload: 0, packets: 0)
        let protection = Protection(alwaysOn: false, includeAllNetworks: false, systemServices: false, blockLAN: false,
                                    strictInbound: false, dns: "", postQuantum: "", ipv4: "", ipv6: "")
        return TunnelStatsSnapshot(v: 1, session: "s", t: 0, phase: "connected", phaseSeconds: 0, transport: "cuvenWG",
                                   reconnects: 0, transportSwitches: 0, up: direction, down: direction,
                                   protection: protection, carrierFallbacks: carrierFallbacks)
    }
}
