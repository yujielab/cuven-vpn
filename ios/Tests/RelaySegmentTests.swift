import Foundation
import XCTest
@testable import Cuven

/// The relay segment of 测速 (SPEC11 §5): the params the core takes, its snapshots, the quiet lines,
/// the bottleneck rule, and the model running the segment before the Cloudflare test on fakes.
final class RelaySegmentTests: XCTestCase {
    private static let relayKey = Data(repeating: 3, count: 32).base64EncodedString()
    private static let pin = String(repeating: "cd", count: 32)
    private static let peer = Data(repeating: 7, count: 32).base64EncodedString()

    private static func cuven(https3: Bool = true, smart: Bool = false,
                              preference: TransportPreference = .auto, serverName: String? = nil) throws -> VPNProfile {
        try VPNProfile(
            host: "203.0.113.7", transport: .cuvenWG,
            wireGuard: WireGuardProfile(tunnelAddresses: ["10.7.0.2/32"], peerPublicKey: peer),
            port: 8443, serverName: serverName, https3Camouflage: https3, smartMode: smart, certificatePin: pin,
            transportPreference: preference
        )
    }

    // MARK: Params and target

    func testParamsHoldExactlyTheKeysTheCoreAccepts() throws {
        let target = try XCTUnwrap(RelaySpeedTarget.make(profile: try Self.cuven(), connected: true, activeTransport: .cuvenWG))
        let data = try XCTUnwrap(target.params(relayKey: Self.relayKey, limited: true).json())
        let object = try XCTUnwrap(JSONSerialization.jsonObject(with: data) as? [String: Any])
        XCTAssertEqual(Set(object.keys), ["v", "endpoint", "relayKey", "carrier", "pin", "limited"],
                       "an absent server name is left out, never null (the core's parser is strict)")
        XCTAssertEqual(object["v"] as? Int, 1)
        XCTAssertEqual(object["endpoint"] as? String, "203.0.113.7:8443")
        XCTAssertEqual(object["relayKey"] as? String, Self.relayKey)
        XCTAssertEqual(object["carrier"] as? String, "https3")
        XCTAssertEqual(object["pin"] as? String, Self.pin)
        XCTAssertEqual(object["limited"] as? Bool, true)

        let named = try XCTUnwrap(RelaySpeedTarget.make(profile: try Self.cuven(serverName: "relay.example"),
                                                        connected: true, activeTransport: nil))
        let namedObject = try XCTUnwrap(JSONSerialization.jsonObject(
            with: try XCTUnwrap(named.params(relayKey: Self.relayKey, limited: false).json())) as? [String: Any])
        XCTAssertEqual(namedObject["sni"] as? String, "relay.example")
    }

    func testOnlyAConnectedCuvenHTTPSRelayHasASegment() throws {
        let profile = try Self.cuven()
        XCTAssertEqual(RelaySpeedTarget.make(profile: profile, connected: true, activeTransport: .cuvenWG)?.carrier, .https3)
        XCTAssertNil(RelaySpeedTarget.make(profile: profile, connected: false, activeTransport: .cuvenWG), "disconnected: no line")
        XCTAssertNil(RelaySpeedTarget.make(profile: profile, connected: true, activeTransport: .hy2),
                     "the tunnel runs the Hysteria 2 fallback")
        XCTAssertNil(RelaySpeedTarget.make(profile: try Self.cuven(https3: false), connected: true, activeTransport: nil),
                     "the raw UDP relay has no HTTPS port")
        XCTAssertNotNil(RelaySpeedTarget.make(profile: try Self.cuven(https3: false, smart: true), connected: true,
                                              activeTransport: nil), "smart mode always uses the HTTPS relay")
        XCTAssertNil(RelaySpeedTarget.make(profile: try VPNProfile(host: "203.0.113.8", transport: .hy2), connected: true, activeTransport: .hy2))
        XCTAssertEqual(RelaySpeedTarget.make(profile: try Self.cuven(preference: .preferTCP), connected: true,
                                             activeTransport: nil)?.carrier, .tcp)
        XCTAssertNil(RelaySpeedTarget.make(profile: profile, connected: true, activeTransport: nil, transportUnknown: true),
                     "automatic fallback with an unknown running protocol: no segment, as for Hysteria 2")
    }

    // MARK: Snapshots and lines

    func testSnapshotsDecodeAndSetTheStatus() {
        let json = #"{"phase":"finished","progress":1,"latencyMs":38.2,"jitterMs":1.1,"download":{"samples":[],"reading":48.2,"p90":48.2,"loadedLatencyMs":null,"loadedJitterMs":null,"plannedDuration":10},"upload":{"samples":[],"reading":12.1,"p90":null,"loadedLatencyMs":null,"loadedJitterMs":null,"plannedDuration":10},"bytesUsed":123456,"limitedByDataMode":false,"carrier":"https3"}"#
        let snapshot = RelaySegmentSnapshot.decode(json)
        XCTAssertTrue(snapshot.isOver)
        var result = RelaySegmentResult()
        result.apply(snapshot)
        XCTAssertEqual(result, RelaySegmentResult(status: .finished, downloadMbps: 48.2, uploadMbps: 12.1, latencyMs: 38.2,
                                                  bytesUsed: 123456))
        XCTAssertEqual(RelaySegmentText.line(result), "到中继 ↓ 48.2 · ↑ 12.1 Mbps · 38.2 ms")

        let cases: [(String, RelaySegmentResult.Status)] = [
            (#"{"phase":"failed","error":"unsupported"}"#, .unsupported),
            (#"{"phase":"failed","error":"busy"}"#, .failed("中继正忙，稍后再测")),
            (#"{"phase":"failed","error":"budget","retryAfter":120}"#, .failed("本小时到中继的测速用量已满")),
            (#"{"phase":"failed","error":"pin"}"#, .failed("未能测到中继的速度")),
            ("not json", .failed("未能测到中继的速度")),
            (#"{"phase":"download","progress":0.4}"#, .measuring),
            (#"{"phase":"stopped"}"#, .stopped),
        ]
        for (json, status) in cases {
            var result = RelaySegmentResult()
            result.apply(RelaySegmentSnapshot.decode(json))
            XCTAssertEqual(result.status, status, json)
        }
        XCTAssertEqual(RelaySegmentSnapshot.decode(#"{"phase":"failed","error":"budget","retryAfter":120}"#).retryAfter, 120)
    }

    func testMeasuredValuesSurviveALaterFailure() {
        var result = RelaySegmentResult()
        result.apply(RelaySegmentSnapshot(phase: "download", latencyMs: 30, download: 50, bytesUsed: 1000))
        result.apply(RelaySegmentSnapshot(phase: "failed", bytesUsed: 0, error: "unreachable"))
        XCTAssertEqual(result.downloadMbps, 50)
        XCTAssertEqual(result.latencyMs, 30)
        XCTAssertEqual(result.bytesUsed, 1000, "bytes never count down")
        XCTAssertEqual(RelaySegmentText.line(result), "到中继 ↓ 50.0 · ↑ – Mbps · 30 ms")
        XCTAssertEqual(RelaySegmentText.detail(result, SpeedTestSnapshot(throughTunnel: true)), "未能测到中继的速度")
    }

    func testLinesForEveryState() {
        let measuring = RelaySegmentResult()
        XCTAssertEqual(RelaySegmentText.line(measuring), "到中继 ↓ – · ↑ – Mbps · – ms")
        XCTAssertEqual(RelaySegmentText.spoken(measuring), "到中继，下载 尚未测量，上传 尚未测量，延迟 尚未测量")
        let old = RelaySegmentResult(status: .unsupported)
        XCTAssertEqual(RelaySegmentText.line(old), "更新服务器后可测到中继的速度")
        XCTAssertNil(RelaySegmentText.detail(old, SpeedTestSnapshot(throughTunnel: true)))
        let busy = RelaySegmentResult(status: .failed("中继正忙，稍后再测"))
        XCTAssertEqual(RelaySegmentText.line(busy), "中继正忙，稍后再测")
        XCTAssertNil(RelaySegmentText.detail(busy, SpeedTestSnapshot(throughTunnel: true)))
    }

    // MARK: Bottleneck

    func testTheBottleneckIsNamedOnlyWhenItIsClear() {
        XCTAssertEqual(RelayBottleneck.judge(segment: 100, fullPath: 40), .relayToInternet)
        XCTAssertEqual(RelayBottleneck.judge(segment: 100, fullPath: 59.9), .relayToInternet)
        XCTAssertNil(RelayBottleneck.judge(segment: 100, fullPath: 60))
        XCTAssertNil(RelayBottleneck.judge(segment: 100, fullPath: 89))
        XCTAssertEqual(RelayBottleneck.judge(segment: 100, fullPath: 90), .phoneToRelay)
        XCTAssertEqual(RelayBottleneck.judge(segment: 100, fullPath: 120), .phoneToRelay)
        XCTAssertNil(RelayBottleneck.judge(segment: nil, fullPath: 50))
        XCTAssertNil(RelayBottleneck.judge(segment: 0, fullPath: 50))
        XCTAssertEqual(RelayBottleneck.relayToInternet.text, "瓶颈在中继到互联网")
        XCTAssertEqual(RelayBottleneck.phoneToRelay.text, "瓶颈在手机到中继")
    }

    func testTheBottleneckWaitsForTheFullPathsFinalReading() {
        let relay = RelaySegmentResult(status: .finished, downloadMbps: 100, uploadMbps: 40, latencyMs: 30)
        var snapshot = SpeedTestSnapshot(throughTunnel: true)
        snapshot.download.reading = 30
        snapshot.upload.reading = 39
        for phase in [SpeedTestPhase.relay, .latency, .download] {
            snapshot.phase = phase
            XCTAssertNil(RelayBottleneck.judge(relay, snapshot), "\(phase)")
        }
        snapshot.phase = .upload
        snapshot.downloadComplete = true
        XCTAssertEqual(RelayBottleneck.judge(relay, snapshot), .relayToInternet, "the download decides")
        snapshot.download.reading = 75
        XCTAssertNil(RelayBottleneck.judge(relay, snapshot), "inconclusive download, upload still running")
        snapshot.phase = .finished
        snapshot.uploadComplete = true
        XCTAssertEqual(RelayBottleneck.judge(relay, snapshot), .phoneToRelay, "then the upload says it")
        XCTAssertEqual(RelaySegmentText.detail(relay, snapshot), "瓶颈在手机到中继")
        XCTAssertNil(RelayBottleneck.judge(RelaySegmentResult(status: .stopped, downloadMbps: 100), snapshot),
                     "a stopped segment says nothing")
    }

    func testProgressMakesRoomForTheSegment() {
        XCTAssertEqual(SpeedTestPlan.progress(.relay, fraction: 0.5, withRelay: true)!, 0.175, accuracy: 1e-12)
        XCTAssertEqual(SpeedTestPlan.progress(.latency, fraction: 0, withRelay: true)!, 0.35, accuracy: 1e-12)
        XCTAssertEqual(SpeedTestPlan.progress(.finished, fraction: 0, withRelay: true), 1)
        XCTAssertNil(SpeedTestPlan.progress(.stopped, fraction: 0, withRelay: true))
        XCTAssertEqual(SpeedTestPlan.progress(.latency, fraction: 1, withRelay: false), SpeedTestPlan.progress(.latency, fraction: 1))
        // A segment that ended early leaves the Cloudflare phases the rest of the ring.
        XCTAssertEqual(SpeedTestPlan.progress(.latency, fraction: 0, withRelay: true, relayEnd: 0.02)!, 0.02, accuracy: 1e-12)
        let half = SpeedTestPlan.progress(.upload, fraction: 0.5)!
        XCTAssertEqual(SpeedTestPlan.progress(.upload, fraction: 0.5, withRelay: true, relayEnd: 0.1)!, 0.1 + 0.9 * half,
                       accuracy: 1e-12)
    }

    /// An older relay answers its first request with unsupported: the ring does not jump, and the
    /// line goes straight to 「更新服务器后可测到中继的速度」 without a line of dashes before it.
    func testAnUnsupportedSegmentCostsTheRingNothing() {
        var state = SpeedTestState(run: 1, throughTunnel: true, plan: .standard, relay: true)
        XCTAssertEqual(state.snapshot.phase, .relay)
        XCTAssertNil(state.snapshot.relay, "no line before the segment says something")
        state.recordRelay(RelaySegmentSnapshot(phase: "latency", progress: 0.01))
        XCTAssertNil(state.snapshot.relay, "still nothing measured")
        state.recordRelay(RelaySegmentSnapshot(phase: "failed", progress: 0.01, error: "unsupported"))
        XCTAssertEqual(state.snapshot.relay?.status, .unsupported)
        state.endRelay(nil)
        XCTAssertEqual(state.snapshot.phase, .latency)
        XCTAssertLessThan(state.snapshot.progress, 0.01, "no fake progress")
        state.recordLatency(nil)
        XCTAssertGreaterThan(state.snapshot.progress, 0.0035)
        XCTAssertLessThan(state.snapshot.progress, 0.05)
    }

    /// A stopped or failed Cloudflare phase keeps its partial reading, which names no bottleneck;
    /// a stop after both directions ran to their end keeps the verdict.
    func testAPartialReadingNamesNoBottleneck() {
        func measured(stopIn phase: SpeedTestPhase, failure: String?) -> SpeedTestState {
            var state = SpeedTestState(run: 1, throughTunnel: true, plan: .standard, relay: true)
            state.recordRelay(RelaySegmentSnapshot(phase: "finished", progress: 1, latencyMs: 30, download: 100,
                                                   upload: 100))
            state.endRelay(nil)
            state.recordLatency(nil)
            state.recordLatency(20)
            state.endLatency()
            state.beginDirection(.download)
            // 20 Mbps: 250 kB every 0.1 s, for 2 s before a stop or for the whole phase.
            let steps = phase == .download ? 20 : 100
            for step in 0..<steps {
                state.recordBytes(250_000, at: Double(step) * 0.1)
            }
            if phase != .download {
                state.tick(at: 10.5)
                state.endDirection()
                state.beginDirection(.upload)
                for step in 0..<100 {
                    state.recordBytes(250_000, at: 20 + Double(step) * 0.1)
                }
                state.tick(at: 30.5)
                state.endDirection()
                state.beginPacketLoss()
            }
            state.close(failure: failure)
            return state
        }
        for failure in [nil, "无法连接测速服务器"] {
            let early = measured(stopIn: .download, failure: failure)
            XCTAssertNotNil(early.snapshot.download.reading)
            XCTAssertFalse(early.snapshot.downloadComplete)
            XCTAssertNil(RelayBottleneck.judge(early.snapshot.relay!, early.snapshot), "\(String(describing: failure))")
            let late = measured(stopIn: .packetLoss, failure: failure)
            XCTAssertTrue(late.snapshot.downloadComplete)
            XCTAssertTrue(late.snapshot.uploadComplete)
            XCTAssertEqual(RelayBottleneck.judge(late.snapshot.relay!, late.snapshot), .relayToInternet)
        }
    }

    // MARK: Model

    private static var fastPlan: SpeedTestPlan {
        var plan = SpeedTestPlan.standard
        plan.latencyRequests = 3
        plan.loadedLatencyInterval = 0.04
        plan.phaseDuration = 0.3
        plan.sampleWindow = 0.05
        plan.minimumFirstSampleBytes = 1000
        plan.slowStart = 0.05
        plan.downloadLadder = SizeLadder(steps: [20_000, 40_000], stepUpBelow: 1.5)
        plan.uploadLadder = SizeLadder(steps: [20_000], stepUpBelow: 1.5)
        plan.packetCount = 20
        plan.packetRate = 400
        plan.packetTimeout = 0.2
        plan.packetTick = 0.005
        plan.tick = 0.01
        plan.requestTimeout = 2
        return plan
    }

    @MainActor
    private func waitUntil(_ timeout: TimeInterval = 10, _ condition: () -> Bool) async throws {
        let deadline = Date().addingTimeInterval(timeout)
        while !condition() {
            guard Date() < deadline else {
                XCTFail("condition not reached")
                return
            }
            try await Task.sleep(nanoseconds: 5_000_000)
        }
    }

    private static let measured = [
        #"{"phase":"latency","progress":0.05}"#,
        #"{"phase":"download","progress":0.3,"latencyMs":38,"download":{"reading":40},"bytesUsed":4000}"#,
        #"{"phase":"upload","progress":0.7,"latencyMs":38,"download":{"reading":48.2},"upload":{"reading":10},"bytesUsed":9000}"#,
        #"{"phase":"finished","progress":1,"latencyMs":38,"download":{"reading":48.2},"upload":{"reading":12.1},"bytesUsed":10000}"#,
    ]

    @MainActor
    func testTheSegmentRunsFirstAndTheCloudflareTestFollows() async throws {
        let network = FakeSpeedNetwork()
        let client = FakeRelayClient(script: Self.measured)
        let model = SpeedTestModel(network: network, plan: Self.fastPlan)
        model.start(throughTunnel: true, relay: RelaySegmentRequest(client: client) { limited in
            RelaySpeedParams(endpoint: "203.0.113.7:443", relayKey: Self.relayKey, carrier: .https3, sni: nil, pin: nil,
                             limited: limited).json()
        })
        XCTAssertEqual(model.snapshot.phase, .relay)
        XCTAssertNil(model.snapshot.relay, "no line until the segment says something")
        try await waitUntil { !model.isRunning }

        let snapshot = model.snapshot
        XCTAssertEqual(snapshot.phase, .finished)
        XCTAssertEqual(snapshot.relay, RelaySegmentResult(status: .finished, downloadMbps: 48.2, uploadMbps: 12.1,
                                                          latencyMs: 38, bytesUsed: 10000))
        XCTAssertEqual(snapshot.bytesUsed, network.payloadBytes + 10000, "「本次测速用量」 counts the segment too")
        XCTAssertNotNil(snapshot.download.reading, "the Cloudflare test ran after the segment")
        XCTAssertEqual(network.clientsMade, 3)
        let params = try XCTUnwrap(client.startedWith)
        XCTAssertTrue(params.contains(#""limited":false"#))
        XCTAssertTrue(params.contains(Self.relayKey))
        XCTAssertFalse(client.stopped)
    }

    @MainActor
    func testAnOldRelayStillGetsTheFullTest() async throws {
        let network = FakeSpeedNetwork()
        let client = FakeRelayClient(script: [#"{"phase":"failed","progress":0,"error":"unsupported"}"#])
        let model = SpeedTestModel(network: network, plan: Self.fastPlan)
        model.start(throughTunnel: true, relay: RelaySegmentRequest(client: client) { _ in Data("{}".utf8) })
        try await waitUntil { !model.isRunning }
        XCTAssertEqual(model.snapshot.phase, .finished)
        XCTAssertEqual(model.snapshot.relay?.status, .unsupported)
        XCTAssertEqual(RelaySegmentText.line(try XCTUnwrap(model.snapshot.relay)), "更新服务器后可测到中继的速度")
    }

    @MainActor
    func testAnUnreadableKeyFailsQuietlyAndTheTestGoesOn() async throws {
        let network = FakeSpeedNetwork()
        let client = FakeRelayClient(script: Self.measured)
        let model = SpeedTestModel(network: network, plan: Self.fastPlan)
        model.start(throughTunnel: true, relay: RelaySegmentRequest(client: client) { _ in nil })
        try await waitUntil { !model.isRunning }
        XCTAssertEqual(model.snapshot.phase, .finished)
        XCTAssertEqual(model.snapshot.relay?.status, .failed("未能测到中继的速度"))
        XCTAssertNil(client.startedWith, "nothing was started without the key")
    }

    @MainActor
    func testNoSegmentWithoutTheTunnel() async throws {
        let network = FakeSpeedNetwork()
        let client = FakeRelayClient(script: Self.measured)
        let model = SpeedTestModel(network: network, plan: Self.fastPlan)
        model.start(throughTunnel: false, relay: RelaySegmentRequest(client: client) { _ in Data("{}".utf8) })
        XCTAssertEqual(model.snapshot.phase, .latency)
        XCTAssertNil(model.snapshot.relay)
        try await waitUntil { !model.isRunning }
        XCTAssertNil(client.startedWith)
    }

    @MainActor
    func testStoppingDuringTheSegmentStopsTheCoreAndNothingFollows() async throws {
        let network = FakeSpeedNetwork()
        let client = FakeRelayClient(script: [#"{"phase":"download","progress":0.3,"latencyMs":38,"download":{"reading":40}}"#])
        let model = SpeedTestModel(network: network, plan: Self.fastPlan)
        model.start(throughTunnel: true, relay: RelaySegmentRequest(client: client) { _ in Data("{}".utf8) })
        try await waitUntil { model.snapshot.relay?.downloadMbps != nil }
        model.stop()
        XCTAssertEqual(model.snapshot.phase, .stopped)
        XCTAssertEqual(model.snapshot.relay?.status, .stopped)
        XCTAssertEqual(model.snapshot.relay?.downloadMbps, 40, "the values so far stay")
        XCTAssertNil(model.snapshot.latencyMs, "the Cloudflare latency was never measured")
        XCTAssertTrue(client.stopped)
        try await Task.sleep(nanoseconds: 200_000_000)
        XCTAssertEqual(network.clientsMade, 0, "the Cloudflare test never started")
        XCTAssertEqual(model.snapshot.phase, .stopped)
    }
}

/// The core's relay test, scripted: each snapshot call returns the next entry, the last repeats.
final class FakeRelayClient: RelaySpeedClient, @unchecked Sendable {
    private let lock = NSLock()
    private let script: [String]
    private var index = 0
    private var _startedWith: String?
    private var _stopped = false

    init(script: [String]) {
        self.script = script
    }

    var startedWith: String? { locked { _startedWith } }
    var stopped: Bool { locked { _stopped } }

    func start(_ paramsJSON: String) throws {
        locked { _startedWith = paramsJSON }
    }

    func snapshot() -> String {
        locked {
            let entry = script[min(index, script.count - 1)]
            index += 1
            return entry
        }
    }

    func stop() {
        locked { _stopped = true }
    }

    private func locked<Result>(_ body: () -> Result) -> Result {
        lock.lock()
        defer { lock.unlock() }
        return body()
    }
}
