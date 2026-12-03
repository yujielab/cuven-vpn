import Foundation
import Observation
import XCTest
@testable import Cuven

/// 测速's runner and model (SPEC10 §2) on a fake network with the times shrunk: the order of the
/// phases, the requests each one makes, data caps, the strict-profile rule for packet loss,
/// failures that keep partial results, and stopping. Real clocks, so assertions leave room.
final class SpeedTestModelTests: XCTestCase {
    /// A whole test in about 1.5 s.
    private static var fastPlan: SpeedTestPlan {
        var plan = SpeedTestPlan.standard
        plan.latencyRequests = 5
        plan.loadedLatencyInterval = 0.04
        plan.phaseDuration = 0.5
        plan.sampleWindow = 0.05
        plan.minimumFirstSampleBytes = 1000
        plan.slowStart = 0.1
        plan.downloadLadder = SizeLadder(steps: [20_000, 40_000, 80_000], stepUpBelow: 1.5)
        plan.uploadLadder = SizeLadder(steps: [20_000, 40_000], stepUpBelow: 1.5)
        plan.packetCount = 40
        plan.packetRate = 400
        plan.packetTimeout = 0.3
        plan.packetTick = 0.005
        plan.tick = 0.01
        plan.requestTimeout = 2
        return plan
    }

    /// Waits until the model's test ended.
    @MainActor
    private func waitUntilIdle(_ model: SpeedTestModel, timeout: TimeInterval = 10) async throws {
        let deadline = Date().addingTimeInterval(timeout)
        while model.isRunning {
            guard Date() < deadline else {
                XCTFail("the test did not end")
                return
            }
            try await Task.sleep(nanoseconds: 10_000_000)
        }
    }

    @MainActor
    private func waitUntil(_ model: SpeedTestModel, timeout: TimeInterval = 10, _ condition: (SpeedTestSnapshot) -> Bool)
        async throws {
        let deadline = Date().addingTimeInterval(timeout)
        while !condition(model.snapshot) {
            guard Date() < deadline else {
                XCTFail("condition not reached")
                return
            }
            try await Task.sleep(nanoseconds: 5_000_000)
        }
    }

    @MainActor
    func testAFullTestRunsThePhasesInOrder() async throws {
        // Virtual time: the phases, ladder steps and sample counts do not depend on how fast the
        // machine runs (a slow CI simulator once ran this test out of real time).
        let network = FakeSpeedNetwork(clock: VirtualClock())
        network.latencies = [500, 20, 22, 20, 22, 21]
        network.loadedLatency = 60
        network.dropEvery = 10
        let model = SpeedTestModel(network: network, plan: Self.fastPlan)
        XCTAssertEqual(model.snapshot.phase, .idle)
        model.start(throughTunnel: true)
        XCTAssertTrue(model.isRunning)
        XCTAssertEqual(model.snapshot.phase, .latency)
        XCTAssertEqual(model.snapshot.run, 1)
        try await waitUntilIdle(model)

        let snapshot = model.snapshot
        XCTAssertEqual(snapshot.phase, .finished)
        XCTAssertEqual(snapshot.progress, 1)
        XCTAssertTrue(snapshot.throughTunnel)
        XCTAssertFalse(snapshot.limitedByDataMode)
        // The first round trip (500 ms, connection setup) is not counted.
        XCTAssertEqual(snapshot.latencyMs, 21)
        XCTAssertEqual(snapshot.jitterMs!, 2, accuracy: 1e-9)
        for direction in [snapshot.download, snapshot.upload] {
            XCTAssertGreaterThanOrEqual(direction.samples.count, 5)
            XCTAssertNotNil(direction.reading)
            XCTAssertNotNil(direction.p90)
            XCTAssertEqual(direction.loadedLatencyMs, 60)
            XCTAssertEqual(direction.loadedJitterMs, 0)
            XCTAssertEqual(direction.plannedDuration, 0.5)
            XCTAssertLessThanOrEqual(direction.samples.last!.time, 0.5 + 1e-9)
        }
        XCTAssertEqual(snapshot.packetLoss.measured, 40)
        XCTAssertEqual(snapshot.packetLoss.lost, 4)
        XCTAssertEqual(snapshot.packetLoss.lossRatio!, 0.1, accuracy: 1e-12)
        XCTAssertNotNil(snapshot.packetLoss.medianRTTMs)
        XCTAssertNil(snapshot.packetLoss.unavailableReason)
        XCTAssertEqual(snapshot.bytesUsed, network.payloadBytes)

        // Main connection: 5 round trips, then downloads, then uploads; each direction had its own
        // prober, whose requests are never on the main connection.
        let main = network.log(client: 0)
        XCTAssertEqual(Array(main.prefix(5)), Array(repeating: "latency", count: 5))
        let firstUpload = try XCTUnwrap(main.firstIndex { $0.hasPrefix("upload") })
        XCTAssertTrue(main[5..<firstUpload].allSatisfy { $0.hasPrefix("download") })
        XCTAssertTrue(main[firstUpload...].allSatisfy { $0.hasPrefix("upload") })
        XCTAssertEqual(main[5], "download 20000", "the ladder starts at its first step")
        XCTAssertTrue(main.contains("download 80000"), "fast requests step up")
        XCTAssertEqual(network.clientsMade, 3)
        XCTAssertTrue(network.log(client: 1).allSatisfy { $0 == "latency" })
        XCTAssertTrue(network.log(client: 2).allSatisfy { $0 == "latency" })
        XCTAssertEqual(network.invalidatedClients, 3, "every session is released")
        XCTAssertEqual(network.channelsMade, 1)
        XCTAssertTrue(network.channelsClosed)
        XCTAssertEqual(network.target, .cloudflare)
    }

    @MainActor
    func testDataCapEndsTheDirections() async throws {
        let network = FakeSpeedNetwork()
        var plan = Self.fastPlan
        plan.downloadCap = 150_000
        plan.uploadCap = 70_000
        plan.phaseDuration = 5
        let model = SpeedTestModel(network: network, plan: plan)
        model.start(throughTunnel: false)
        try await waitUntilIdle(model)
        XCTAssertEqual(model.snapshot.phase, .finished)
        // Request sizes are clamped to what is left under the cap.
        let main = network.log(client: 0)
        XCTAssertEqual(
            main.filter { $0.hasPrefix("download") },
            ["download 20000", "download 40000", "download 80000", "download 10000"]
        )
        XCTAssertEqual(main.filter { $0.hasPrefix("upload") }, ["upload 20000", "upload 40000", "upload 10000"])
        XCTAssertEqual(network.downloadBytes, 150_000)
        XCTAssertEqual(network.uploadBytes, 70_000)
        XCTAssertNotNil(model.snapshot.download.reading)
        XCTAssertNotNil(model.snapshot.upload.reading)
    }

    @MainActor
    func testLowDataModeIsReported() async throws {
        let network = FakeSpeedNetwork()
        network.cost = PathCost(isExpensive: true)
        let model = SpeedTestModel(network: network, plan: Self.fastPlan)
        model.start(throughTunnel: false)
        try await waitUntilIdle(model)
        XCTAssertTrue(model.snapshot.limitedByDataMode)
        XCTAssertEqual(model.snapshot.phase, .finished)
    }

    @MainActor
    func testStrictProfileSkipsPacketLossThroughTheTunnelOnly() async throws {
        let network = FakeSpeedNetwork()
        let model = SpeedTestModel(network: network, plan: Self.fastPlan)
        model.start(throughTunnel: true, blocksPlainDNS: true)
        try await waitUntilIdle(model)
        XCTAssertEqual(model.snapshot.phase, .finished)
        XCTAssertEqual(model.snapshot.progress, 1)
        XCTAssertEqual(model.snapshot.packetLoss.unavailableReason, SpeedTestRunner.plainDNSBlockedReason)
        XCTAssertNil(model.snapshot.packetLoss.lossRatio)
        XCTAssertEqual(network.channelsMade, 0, "no DNS query is sent")

        // Disconnected, the core is not in the way: packet loss is measured.
        model.start(throughTunnel: false, blocksPlainDNS: true)
        XCTAssertEqual(model.snapshot.run, 2)
        XCTAssertNil(model.snapshot.download.reading, "a new test starts from empty values")
        try await waitUntilIdle(model)
        XCTAssertNil(model.snapshot.packetLoss.unavailableReason)
        XCTAssertEqual(model.snapshot.packetLoss.measured, 40)
        XCTAssertEqual(network.channelsMade, 1)
    }

    @MainActor
    func testUnreachableServerFailsAtOnce() async throws {
        let network = FakeSpeedNetwork()
        network.failLatency = [0]
        let model = SpeedTestModel(network: network, plan: Self.fastPlan)
        model.start(throughTunnel: true)
        try await waitUntilIdle(model)
        XCTAssertEqual(model.snapshot.phase, .failed("无法连接测速服务器"))
        XCTAssertNil(model.snapshot.latencyMs)
        XCTAssertEqual(network.log(client: 0), [], "nothing after the failure")
        XCTAssertEqual(network.invalidatedClients, network.clientsMade)
    }

    @MainActor
    func testAFewFailedRoundTripsAreSkipped() async throws {
        let network = FakeSpeedNetwork()
        network.failLatency = [2, 3]
        network.latencies = [100, 30]
        let model = SpeedTestModel(network: network, plan: Self.fastPlan)
        model.start(throughTunnel: true)
        try await waitUntilIdle(model)
        XCTAssertEqual(model.snapshot.phase, .finished)
        XCTAssertEqual(model.snapshot.latencyMs, 30)
    }

    @MainActor
    func testUploadFailureKeepsTheResultsSoFar() async throws {
        let network = FakeSpeedNetwork()
        network.uploadError = .httpStatus(429)
        let model = SpeedTestModel(network: network, plan: Self.fastPlan)
        model.start(throughTunnel: true)
        try await waitUntilIdle(model)
        XCTAssertEqual(model.snapshot.phase, .failed("测速服务器暂时不可用"))
        XCTAssertNotNil(model.snapshot.latencyMs)
        XCTAssertNotNil(model.snapshot.download.reading)
        XCTAssertNotNil(model.snapshot.download.loadedLatencyMs)
        XCTAssertNil(model.snapshot.upload.reading)
        XCTAssertNil(model.snapshot.packetLoss.lossRatio)
        XCTAssertEqual(network.channelsMade, 0)
    }

    @MainActor
    func testRefusedSizeContinuesOneStepDown() async throws {
        let network = FakeSpeedNetwork()
        network.refuseFrom = 80_000
        let model = SpeedTestModel(network: network, plan: Self.fastPlan)
        model.start(throughTunnel: false)
        try await waitUntilIdle(model)
        XCTAssertEqual(model.snapshot.phase, .finished)
        let downloads = network.log(client: 0).filter { $0.hasPrefix("download") }
        XCTAssertEqual(downloads.filter { $0 == "download 80000" }.count, 1, "refused once, never asked again")
        XCTAssertEqual(downloads.last, "download 40000")
        XCTAssertNotNil(model.snapshot.download.reading)
    }

    @MainActor
    func testRefusedSmallestSizeFails() async throws {
        let network = FakeSpeedNetwork()
        network.refuseFrom = 20_000
        let model = SpeedTestModel(network: network, plan: Self.fastPlan)
        model.start(throughTunnel: false)
        try await waitUntilIdle(model)
        XCTAssertEqual(model.snapshot.phase, .failed("测速服务器暂时不可用"))
        XCTAssertNotNil(model.snapshot.latencyMs)
        XCTAssertEqual(network.log(client: 0).filter { $0.hasPrefix("download") }, ["download 20000"])
    }

    @MainActor
    func testDatagramChannelFailure() async throws {
        let network = FakeSpeedNetwork()
        network.channelFails = true
        let model = SpeedTestModel(network: network, plan: Self.fastPlan)
        model.start(throughTunnel: false)
        try await waitUntilIdle(model)
        XCTAssertEqual(model.snapshot.phase, .failed("无法发送丢包测试数据包"))
        XCTAssertNotNil(model.snapshot.upload.reading)
        XCTAssertTrue(network.channelsClosed)
    }

    @MainActor
    func testStopKeepsTheResultsAndNothingMovesAfterwards() async throws {
        let network = FakeSpeedNetwork()
        var plan = Self.fastPlan
        plan.phaseDuration = 5
        let model = SpeedTestModel(network: network, plan: plan)
        model.start(throughTunnel: true)
        try await waitUntil(model) { $0.download.samples.count >= 3 }
        model.start(throughTunnel: true) // ignored while a test runs
        XCTAssertEqual(model.snapshot.run, 1)
        model.stop()
        XCTAssertFalse(model.isRunning)
        let stopped = model.snapshot
        XCTAssertEqual(stopped.phase, .stopped)
        XCTAssertNotNil(stopped.latencyMs)
        XCTAssertGreaterThanOrEqual(stopped.download.samples.count, 3)
        XCTAssertGreaterThan(stopped.progress, SpeedTestPlan.progress(.download, fraction: 0)!)
        XCTAssertLessThan(stopped.progress, 1)
        try await Task.sleep(nanoseconds: 300_000_000)
        XCTAssertEqual(model.snapshot, stopped, "nothing changes after a stop")
        XCTAssertEqual(network.activeTransfers, 0, "the requests were cancelled")
        XCTAssertEqual(network.invalidatedClients, network.clientsMade)
        model.stop() // nothing to stop
        XCTAssertEqual(model.snapshot, stopped)
    }

    @MainActor
    func testStopDuringPacketLossClosesTheChannel() async throws {
        let network = FakeSpeedNetwork()
        var plan = Self.fastPlan
        plan.packetRate = 50
        let model = SpeedTestModel(network: network, plan: plan)
        model.start(throughTunnel: false)
        try await waitUntil(model) { $0.packetLoss.measured >= 3 }
        model.stop()
        let stopped = model.snapshot
        XCTAssertEqual(stopped.phase, .stopped)
        XCTAssertLessThan(stopped.packetLoss.measured, 40)
        XCTAssertTrue(network.channelsClosed)
        let sent = network.datagramsSent
        try await Task.sleep(nanoseconds: 200_000_000)
        XCTAssertEqual(network.datagramsSent, sent, "no query after the stop")
        XCTAssertEqual(model.snapshot, stopped)
    }

    @MainActor
    func testPublishesAtMostTwentyTimesASecond() async throws {
        let network = FakeSpeedNetwork()
        let model = SpeedTestModel(network: network, plan: Self.fastPlan)
        let counter = ChangeCounter()
        counter.observe(model)
        let started = Date()
        model.start(throughTunnel: false)
        try await waitUntilIdle(model)
        let seconds = Date().timeIntervalSince(started)
        // Start, end and one per 50 ms tick at most.
        XCTAssertLessThanOrEqual(counter.changes, Int(seconds / 0.05) + 4)
        XCTAssertGreaterThan(counter.changes, 3)
    }
}

/// Counts changes of `snapshot` through Observation.
@MainActor
private final class ChangeCounter {
    var changes = 0

    func observe(_ model: SpeedTestModel) {
        withObservationTracking {
            _ = model.snapshot
        } onChange: { [weak self] in
            Task { @MainActor in
                guard let self else { return }
                self.changes += 1
                self.observe(model)
            }
        }
    }
}

/// A network in memory: round trips of fixed lengths, transfers at about 40 Mbps in small chunks,
/// and a DNS server that drops every `dropEvery`-th query.
final class FakeSpeedNetwork: SpeedTestNetwork, @unchecked Sendable {
    private let lock = NSLock()
    // Configuration.
    var cost = PathCost()
    /// The main connection's round trips in order; the last repeats.
    var latencies: [Double] = [20]
    var loadedLatency: Double = 50
    /// Main-connection latency requests that fail, by index.
    var failLatency: Set<Int> = []
    var uploadError: SpeedTestError?
    /// Transfers of at least this many bytes are refused with HTTP 403.
    var refuseFrom: Int?
    var dropEvery = 0
    var channelFails = false
    let chunk = 5000
    let chunkInterval: UInt64 = 1_000_000

    // What happened.
    private var logs: [[String]] = []
    private(set) var invalidatedClients = 0
    private(set) var channelsMade = 0
    private(set) var channelsClosed = false
    private(set) var target: PacketLossTarget?
    private(set) var downloadBytes: Int64 = 0
    private(set) var uploadBytes: Int64 = 0
    private(set) var datagramBytes: Int64 = 0
    private(set) var datagramsSent = 0
    private(set) var activeTransfers = 0

    var clientsMade: Int { locked { logs.count } }
    var payloadBytes: Int64 { locked { downloadBytes + uploadBytes + datagramBytes } }
    func log(client: Int) -> [String] { locked { client < logs.count ? logs[client] : [] } }

    func locked<Result>(_ body: () -> Result) -> Result {
        lock.lock()
        defer { lock.unlock() }
        return body()
    }

    /// Virtual time when set; the real clock otherwise (tests that race a stop against a run).
    let clock: VirtualClock?

    init(clock: VirtualClock? = nil) {
        self.clock = clock
    }

    func now() -> TimeInterval { clock?.now() ?? ProcessInfo.processInfo.systemUptime }

    func sleep(_ seconds: TimeInterval) async throws {
        if let clock {
            try await clock.sleep(seconds)
        } else {
            try await Task.sleep(nanoseconds: UInt64(max(0, seconds) * 1_000_000_000))
        }
    }

    func pathCost() async -> PathCost { locked { cost } }

    func makeHTTPClient(requestTimeout: TimeInterval) -> SpeedTestHTTPClient {
        let index = locked { () -> Int in
            logs.append([])
            return logs.count - 1
        }
        return FakeHTTPClient(network: self, index: index)
    }

    func makeDatagramChannel(to target: PacketLossTarget) -> SpeedTestDatagramChannel {
        locked {
            channelsMade += 1
            self.target = target
        }
        return FakeDatagramChannel(network: self)
    }

    fileprivate func note(_ client: Int, _ entry: String) {
        locked { logs[client].append(entry) }
    }

    fileprivate func invalidated() { locked { invalidatedClients += 1 } }
    fileprivate func transfer(_ delta: Int) { locked { activeTransfers += delta } }
    fileprivate func counted(download: Int64 = 0, upload: Int64 = 0, datagram: Int64 = 0) {
        locked {
            downloadBytes += download
            uploadBytes += upload
            datagramBytes += datagram
        }
    }

    fileprivate func sent(_ datagram: Data) -> Bool {
        locked {
            datagramsSent += 1
            datagramBytes += Int64(datagram.count)
            return dropEvery == 0 || datagramsSent % dropEvery != 0
        }
    }

    fileprivate func closedChannel() { locked { channelsClosed = true } }
}

private final class FakeHTTPClient: SpeedTestHTTPClient, @unchecked Sendable {
    let network: FakeSpeedNetwork
    let index: Int
    private let lock = NSLock()
    private var invalidated = false
    private var latencyRequests = 0

    init(network: FakeSpeedNetwork, index: Int) {
        self.network = network
        self.index = index
    }

    private func begin() throws -> Int {
        lock.lock()
        defer { lock.unlock() }
        guard !invalidated else { throw CancellationError() }
        latencyRequests += 1
        return latencyRequests - 1
    }

    func latencySample() async throws -> Double? {
        let request = try begin()
        try await network.sleep(0.002)
        if index == 0 {
            if network.failLatency.contains(request) { throw SpeedTestError.unreachable }
            network.note(index, "latency")
            let latencies = network.latencies
            return latencies[min(request, latencies.count - 1)]
        }
        network.note(index, "latency")
        return network.loadedLatency
    }

    func download(bytes: Int, received: @escaping @Sendable (Int64) -> Void) async throws {
        _ = try begin()
        network.note(index, "download \(bytes)")
        if let limit = network.refuseFrom, bytes >= limit { throw SpeedTestError.httpStatus(403) }
        try await deliver(bytes) { count in
            self.network.counted(download: count)
            received(count)
        }
    }

    func upload(_ body: Data, sent: @escaping @Sendable (Int64) -> Void) async throws {
        _ = try begin()
        network.note(index, "upload \(body.count)")
        if let error = network.uploadError { throw error }
        try await deliver(body.count) { count in
            self.network.counted(upload: count)
            sent(count)
        }
    }

    private func deliver(_ total: Int, _ report: (Int64) -> Void) async throws {
        network.transfer(1)
        defer { network.transfer(-1) }
        var delivered = 0
        while delivered < total {
            try await network.sleep(Double(network.chunkInterval) / 1e9)
            let count = min(network.chunk, total - delivered)
            report(Int64(count))
            delivered += count
        }
    }

    func invalidate() {
        lock.lock()
        let first = !invalidated
        invalidated = true
        lock.unlock()
        if first { network.invalidated() }
    }
}

private final class FakeDatagramChannel: SpeedTestDatagramChannel, @unchecked Sendable {
    let network: FakeSpeedNetwork
    private let lock = NSLock()
    private var receiver: (@Sendable (Data) -> Void)?
    private var closed = false

    init(network: FakeSpeedNetwork) {
        self.network = network
    }

    func open(received: @escaping @Sendable (Data) -> Void) async throws {
        try await network.sleep(0.001)
        if network.channelFails { throw SpeedTestError.datagramChannel }
        adopt(received)
    }

    private func adopt(_ received: @escaping @Sendable (Data) -> Void) {
        lock.lock()
        defer { lock.unlock() }
        receiver = closed ? nil : received
    }

    func send(_ datagram: Data) {
        lock.lock()
        let closed = self.closed
        lock.unlock()
        guard !closed, network.sent(datagram) else { return }
        // Answer after 2 ms: the query with QR and RA set.
        var answer = [UInt8](datagram)
        answer[2] |= 0x80
        answer[3] |= 0x80
        let reply = Data(answer)
        let deliver: @Sendable () -> Void = { [weak self] in
            guard let self, let receiver = self.openReceiver() else { return }
            self.network.counted(datagram: Int64(reply.count))
            receiver(reply)
        }
        if let clock = network.clock {
            // On the virtual clock the answer is due 2 ms after this send, however late a task
            // would have been scheduled.
            clock.after(0.002, deliver)
        } else {
            Task {
                try? await self.network.sleep(0.002)
                deliver()
            }
        }
    }

    private func openReceiver() -> (@Sendable (Data) -> Void)? {
        lock.lock()
        defer { lock.unlock() }
        return closed ? nil : receiver
    }

    func close() {
        lock.lock()
        closed = true
        receiver = nil
        lock.unlock()
        network.closedChannel()
    }
}

/// Time that moves only when every sleeper is waiting: a driver resumes the sleepers whose wake time
/// is the earliest pending one, and moves on only once each sleeper it resumed has slept again (or,
/// for one that finished instead, after a quiet quarter second of real time). Timers (`after`) are
/// registered at the moment they are set and fire at their exact virtual time. Durations then come
/// out of the event order alone, however slowly the machine runs.
final class VirtualClock: @unchecked Sendable {
    private struct Sleeper {
        let id: Int
        let wake: TimeInterval
        let continuation: CheckedContinuation<Void, Never>
    }

    private struct Timer {
        let id: Int
        let wake: TimeInterval
        let action: @Sendable () -> Void
    }

    /// A resumed sleeper that neither sleeps again nor shows activity for this long has finished.
    private static let quietGrace: TimeInterval = 0.25

    private let lock = NSLock()
    private var time: TimeInterval = 1000
    private var sleepers: [Sleeper] = []
    private var timers: [Timer] = []
    private var nextID = 0
    private var cancelled: Set<Int> = []
    /// Sleepers the last advance resumed that have not registered a sleep since.
    private var awaited = 0
    /// Real time of the latest registration (a sleep or a timer).
    private var lastActivity = ProcessInfo.processInfo.systemUptime
    private var driver: Task<Void, Never>?

    init() {
        driver = Task.detached { [weak self] in
            while !Task.isCancelled {
                for _ in 0..<50 { await Task.yield() }
                guard let self else { return }
                if self.settled(), self.advance() { continue }
                try? await Task.sleep(nanoseconds: 500_000)
            }
        }
    }

    deinit { driver?.cancel() }

    func now() -> TimeInterval {
        lock.lock()
        defer { lock.unlock() }
        return time
    }

    /// Runs `action` at `seconds` of virtual time from now.
    func after(_ seconds: TimeInterval, _ action: @escaping @Sendable () -> Void) {
        lock.lock()
        nextID += 1
        timers.append(Timer(id: nextID, wake: time + max(0, seconds), action: action))
        lastActivity = ProcessInfo.processInfo.systemUptime
        lock.unlock()
    }

    func sleep(_ seconds: TimeInterval) async throws {
        try Task.checkCancellation()
        let id: Int = {
            lock.lock()
            defer { lock.unlock() }
            nextID += 1
            return nextID
        }()
        await withTaskCancellationHandler {
            await withCheckedContinuation { (continuation: CheckedContinuation<Void, Never>) in
                lock.lock()
                if cancelled.remove(id) != nil {
                    lock.unlock()
                    continuation.resume()
                    return
                }
                sleepers.append(Sleeper(id: id, wake: time + max(0, seconds), continuation: continuation))
                awaited = max(0, awaited - 1)
                lastActivity = ProcessInfo.processInfo.systemUptime
                lock.unlock()
            }
        } onCancel: {
            lock.lock()
            if let index = sleepers.firstIndex(where: { $0.id == id }) {
                let sleeper = sleepers.remove(at: index)
                lock.unlock()
                sleeper.continuation.resume()
            } else {
                cancelled.insert(id)
                lock.unlock()
            }
        }
        try Task.checkCancellation()
    }

    /// Every sleeper the last advance resumed has slept again, or nothing happened for a while.
    private func settled() -> Bool {
        lock.lock()
        defer { lock.unlock() }
        if awaited == 0 { return true }
        if ProcessInfo.processInfo.systemUptime - lastActivity >= Self.quietGrace {
            awaited = 0
            return true
        }
        return false
    }

    /// Moves to the earliest wake time, fires its timers and resumes its sleepers; false when
    /// nothing waits.
    private func advance() -> Bool {
        lock.lock()
        guard let wake = (sleepers.map(\.wake) + timers.map(\.wake)).min() else {
            lock.unlock()
            return false
        }
        time = max(time, wake)
        let dueTimers = timers.filter { $0.wake <= time }.sorted { ($0.wake, $0.id) < ($1.wake, $1.id) }
        timers.removeAll { $0.wake <= time }
        let due = sleepers.filter { $0.wake <= time }
        sleepers.removeAll { $0.wake <= time }
        awaited = due.count
        lastActivity = ProcessInfo.processInfo.systemUptime
        lock.unlock()
        for timer in dueTimers { timer.action() }
        for sleeper in due { sleeper.continuation.resume() }
        return true
    }
}
