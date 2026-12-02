import Foundation

/// One test's working state (SPEC10 §2): the snapshot 测速 shows, and what it is computed from.
/// Pure: the runner changes it through `SpeedTestRecorder`, and every call that takes a time gets
/// it from the same monotonic clock.
///
/// Values appear when they are ready: latency and jitter when the latency phase ends, a
/// direction's loaded latency and its final reading when that phase ends. Stopping or failing
/// keeps everything measured so far and fills in the latency figures of the phase it interrupts.
/// After that the state is closed: later writes change nothing, so no measurement moves after a
/// stop.
struct SpeedTestState: Sendable {
    private(set) var snapshot: SpeedTestSnapshot
    private(set) var plan: SpeedTestPlan
    /// Finished, stopped or failed.
    private(set) var isClosed = false

    private var latencyRequestsDone = 0
    private var latencySamples: [Double] = []
    private var latencyEnded = false
    private var direction: SpeedDirection?
    private var meter: DirectionMeter?
    private var loadedSamples: [Double] = []
    private var tracker: PacketLossTracker?
    private let querySize = Int64(DNSProbePacket.query(id: 0).count)
    /// The test starts with the relay segment (SPEC11 §5).
    private let withRelay: Bool
    /// The segment as measured so far; published in `snapshot.relay` once it has a value or an
    /// outcome.
    private var relay = RelaySegmentResult()
    /// The progress the segment reached when it ended; the Cloudflare phases fill the rest.
    private var relayEnd = SpeedTestPlan.relayShare

    init(run: Int, throughTunnel: Bool, plan: SpeedTestPlan, relay: Bool = false) {
        self.plan = plan
        withRelay = relay
        snapshot = SpeedTestSnapshot(throughTunnel: throughTunnel, plannedDuration: plan.phaseDuration)
        snapshot.run = run
        snapshot.phase = relay ? .relay : .latency
        snapshot.packetLoss = PacketLossResult(
            total: plan.packetCount, target: plan.packetTarget.label, timeout: plan.packetTimeout
        )
    }

    /// The caps for the current path (decided once, before the first transfer).
    mutating func applyPathCost(_ cost: PathCost) {
        guard !isClosed else { return }
        plan = plan.applying(cost)
        snapshot.limitedByDataMode = plan.limitedByDataMode
    }

    // MARK: Relay segment (SPEC11 §5)

    /// A snapshot of the core's relay test; its bytes count toward 「本次测速用量」.
    mutating func recordRelay(_ relaySnapshot: RelaySegmentSnapshot) {
        guard !isClosed, snapshot.phase == .relay else { return }
        let before = relay.bytesUsed
        relay.apply(relaySnapshot)
        snapshot.bytesUsed += max(0, relay.bytesUsed - before)
        publishRelay()
        moveProgress(relaySnapshot.progress)
    }

    /// The segment is over (`failure` when it could not run at all); the Cloudflare test follows
    /// from the progress the segment reached.
    mutating func endRelay(_ failure: RelaySegmentResult.Status?) {
        guard !isClosed, snapshot.phase == .relay else { return }
        if let failure {
            relay.status = failure
        } else if relay.status == .measuring {
            relay.status = .stopped
        }
        publishRelay()
        relayEnd = snapshot.progress
        snapshot.phase = .latency
        moveProgress(0)
    }

    // MARK: Latency

    /// One request of the latency phase finished; `ms` is its sample, nil when it gives none (the
    /// discarded first request, or no timing metrics).
    mutating func recordLatency(_ ms: Double?) {
        guard !isClosed else { return }
        latencyRequestsDone += 1
        if let ms, ms.isFinite { latencySamples.append(ms) }
        moveProgress(Double(latencyRequestsDone) / Double(max(1, plan.latencyRequests)))
    }

    mutating func endLatency() {
        guard !isClosed else { return }
        publishLatency()
    }

    // MARK: Download and upload

    mutating func beginDirection(_ next: SpeedDirection) {
        guard !isClosed else { return }
        direction = next
        meter = plan.meter(next)
        loadedSamples = []
        snapshot.phase = next == .download ? .download : .upload
        moveProgress(0)
    }

    /// The current direction is over: by time, or at the cap.
    var meterDone: Bool { meter?.isDone ?? true }
    /// Bytes left under the current direction's cap.
    var meterRemaining: Int64 { meter?.remaining ?? 0 }
    /// The current direction's first byte has arrived (or been sent).
    var meterBegun: Bool { meter?.window.origin != nil }

    /// Payload bytes of the current direction arrived (download) or were sent (upload) at `now`.
    /// Returns whether the phase is over.
    @discardableResult
    mutating func recordBytes(_ count: Int64, at now: TimeInterval) -> Bool {
        guard !isClosed, let direction, var meter else { return true }
        let samples = meter.record(count, at: now)
        snapshot.bytesUsed += max(0, count)
        self.meter = meter
        appendSamples(samples, direction: direction, at: now)
        return meter.isDone
    }

    /// The clock moved: closes windows during a stall and ends the phase on time. Returns whether
    /// the phase is over.
    @discardableResult
    mutating func tick(at now: TimeInterval) -> Bool {
        guard !isClosed, let direction, var meter else { return true }
        let samples = meter.advance(to: now)
        self.meter = meter
        appendSamples(samples, direction: direction, at: now)
        return meter.isDone
    }

    /// Ends the current direction early: no further request fits under the cap.
    mutating func finishMeter(at now: TimeInterval) {
        guard !isClosed, let direction, var meter else { return }
        let samples = meter.finish(at: now)
        self.meter = meter
        appendSamples(samples, direction: direction, at: now)
    }

    /// A round trip on the second connection while the current direction runs.
    mutating func recordLoadedLatency(_ ms: Double) {
        guard !isClosed, direction != nil, ms.isFinite else { return }
        loadedSamples.append(ms)
    }

    /// The current direction ended normally: its final reading and loaded latency.
    mutating func endDirection() {
        guard !isClosed, let direction else { return }
        let slowStart = plan.slowStart
        update(direction) { $0.finish(slowStart: slowStart) }
        switch direction {
        case .download: snapshot.downloadComplete = true
        case .upload: snapshot.uploadComplete = true
        }
        publishLoadedLatency()
        self.direction = nil
        meter = nil
    }

    // MARK: Packet loss

    mutating func beginPacketLoss() {
        guard !isClosed else { return }
        tracker = PacketLossTracker(total: plan.packetCount, rate: plan.packetRate, timeout: plan.packetTimeout)
        snapshot.phase = .packetLoss
        moveProgress(0)
    }

    /// The sequence numbers to send now, marked as sent; also times out overdue packets.
    mutating func duePackets(at now: TimeInterval) -> Range<Int> {
        guard !isClosed, var tracker else { return 0..<0 }
        tracker.expire(at: now)
        let due = tracker.takeDue(at: now)
        snapshot.bytesUsed += Int64(due.count) * querySize
        self.tracker = tracker
        publishPacketLoss()
        return due
    }

    /// A datagram of `size` bytes arrived at `now`; `sequence` is the probe it answers, if any.
    mutating func recordAnswer(sequence: Int?, size: Int, at now: TimeInterval) {
        guard !isClosed, var tracker else { return }
        snapshot.bytesUsed += Int64(max(0, size))
        if let sequence {
            tracker.receive(sequence, at: now)
        }
        self.tracker = tracker
        publishPacketLoss()
    }

    /// Every packet was sent and has an outcome.
    var packetLossComplete: Bool { tracker?.isComplete ?? true }

    /// Packet loss cannot be measured in this test; `reason` is shown in its details.
    mutating func skipPacketLoss(reason: String) {
        guard !isClosed else { return }
        snapshot.packetLoss.unavailableReason = reason
    }

    // MARK: End

    mutating func finish() {
        guard !isClosed else { return }
        snapshot.phase = .finished
        snapshot.progress = 1
        isClosed = true
    }

    /// The test stopped (`message` nil) or failed; everything measured so far stays.
    mutating func close(failure message: String?) {
        guard !isClosed else { return }
        // Stopped during the segment: its values so far stay; with none there is no line.
        if snapshot.phase == .relay, relay.status == .measuring {
            relay.status = .stopped
            if relay.hasValues { snapshot.relay = relay }
        }
        // Stopped during the relay segment: the Cloudflare figures were never measured.
        if snapshot.phase != .relay, !latencyEnded {
            publishLatency()
        }
        if direction != nil {
            publishLoadedLatency()
        }
        snapshot.phase = message.map(SpeedTestPhase.failed) ?? .stopped
        isClosed = true
    }

    // MARK: Helpers

    private mutating func appendSamples(_ samples: [SpeedSample], direction: SpeedDirection, at now: TimeInterval) {
        if !samples.isEmpty {
            update(direction) { $0.append(samples) }
        }
        moveProgress(meter?.fraction(at: now) ?? 1)
    }

    /// The segment's line appears once it says something: a value, or an outcome such as an older
    /// relay.
    private mutating func publishRelay() {
        if relay.hasValues || relay.status != .measuring {
            snapshot.relay = relay
        }
    }

    private mutating func publishLatency() {
        latencyEnded = true
        snapshot.latencyMs = SpeedStats.median(latencySamples)
        snapshot.jitterMs = SpeedStats.jitter(latencySamples)
    }

    private mutating func publishLoadedLatency() {
        guard let direction else { return }
        let median = SpeedStats.median(loadedSamples)
        let jitter = SpeedStats.jitter(loadedSamples)
        update(direction) {
            $0.loadedLatencyMs = median
            $0.loadedJitterMs = jitter
        }
    }

    private mutating func publishPacketLoss() {
        guard let tracker else { return }
        let reason = snapshot.packetLoss.unavailableReason
        snapshot.packetLoss = tracker.result(target: plan.packetTarget.label)
        snapshot.packetLoss.unavailableReason = reason
        moveProgress(Double(tracker.measured) / Double(tracker.total))
    }

    private mutating func update(_ direction: SpeedDirection, _ body: (inout SpeedDirectionResult) -> Void) {
        switch direction {
        case .download: body(&snapshot.download)
        case .upload: body(&snapshot.upload)
        }
    }

    /// Progress never moves back.
    private mutating func moveProgress(_ fraction: Double) {
        guard let value = SpeedTestPlan.progress(snapshot.phase, fraction: fraction, withRelay: withRelay,
                                                 relayEnd: relayEnd) else { return }
        snapshot.progress = max(snapshot.progress, value)
    }
}

/// The state behind a lock, shared by the runner's tasks and the URLSession and Network callbacks.
final class SpeedTestRecorder: @unchecked Sendable {
    private let lock = NSLock()
    private var state: SpeedTestState

    init(_ state: SpeedTestState) {
        self.state = state
    }

    var snapshot: SpeedTestSnapshot {
        lock.lock()
        defer { lock.unlock() }
        return state.snapshot
    }

    func read<Result>(_ body: (SpeedTestState) -> Result) -> Result {
        lock.lock()
        defer { lock.unlock() }
        return body(state)
    }

    @discardableResult
    func update<Result>(_ body: (inout SpeedTestState) -> Result) -> Result {
        lock.lock()
        defer { lock.unlock() }
        return body(&state)
    }
}
