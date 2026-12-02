import Foundation

/// Runs one speed test (SPEC10 §2) on a `SpeedTestNetwork` and writes every result into a
/// `SpeedTestRecorder`. Foundation only, so the order, the caps and the stop behaviour are tested
/// with a fake network.
///
/// Order: unloaded latency, download (with loaded latency), upload (with loaded latency), packet
/// loss. A phase that cannot reach the server fails the test and keeps the results so far.
/// `cancel` cancels every request and the datagram channel at once; the model closes the state
/// first, so nothing a late callback writes is shown.
final class SpeedTestRunner: @unchecked Sendable {
    /// Why 丢包 is not measured while the tunnel runs a strict profile: the core drops every
    /// packet to or from port 53 (tunnel.RejectPlainDNS), and the tunnel's own DNS is HTTPS.
    static let plainDNSBlockedReason = "智能模式和高安全模式阻止明文 DNS，无法用 DNS 查询测量丢包。"
    /// Failed latency requests after which the latency phase fails (the first always fails it).
    static let latencyFailureLimit = 3

    /// HTTP statuses that refuse a request's size rather than the client: 403 (speed.cloudflare.com
    /// answers it to `bytes=100000000` from some networks, checked on 2026-12-02) and 413.
    static func refusesSize(_ error: SpeedTestError) -> Bool {
        error == .httpStatus(403) || error == .httpStatus(413)
    }

    private let network: SpeedTestNetwork
    private let recorder: SpeedTestRecorder
    private let blocksPlainDNS: Bool

    private let lock = NSLock()
    private var cancelled = false
    private var clients: [ObjectIdentifier: SpeedTestHTTPClient] = [:]
    private var channels: [ObjectIdentifier: SpeedTestDatagramChannel] = [:]
    private var transfer: Task<Void, Error>?

    /// `blocksPlainDNS`: the tunnel runs a profile whose core drops plain DNS (智能模式 or
    /// 高安全模式), so packet loss is skipped with `plainDNSBlockedReason`.
    init(network: SpeedTestNetwork, recorder: SpeedTestRecorder, blocksPlainDNS: Bool) {
        self.network = network
        self.recorder = recorder
        self.blocksPlainDNS = blocksPlainDNS
    }

    /// Runs the test to its end. Failures are written into the recorder; cancellation ends it
    /// quietly.
    func run() async {
        do {
            let cost = await network.pathCost()
            try checkCancellation()
            recorder.update { $0.applyPathCost(cost) }
            let plan = recorder.read(\.plan)
            let main = try register(network.makeHTTPClient(requestTimeout: plan.requestTimeout))
            defer { release(main) }
            try await measureLatency(main, plan: plan)
            try await measureDirection(.download, client: main, plan: plan)
            try await measureDirection(.upload, client: main, plan: plan)
            if blocksPlainDNS {
                recorder.update { $0.skipPacketLoss(reason: Self.plainDNSBlockedReason) }
            } else {
                try await measurePacketLoss(plan: plan)
            }
            recorder.update { $0.finish() }
        } catch let error as SpeedTestError {
            recorder.update { $0.close(failure: error.message) }
        } catch {
            // Cancelled: whoever cancelled closed the state. Anything else counts as unreachable.
            if !(error is CancellationError) && !isCancelled {
                recorder.update { $0.close(failure: SpeedTestError.unreachable.message) }
            }
        }
    }

    /// Cancels the running requests and the datagram channel now. Idempotent.
    func cancel() {
        lock.lock()
        cancelled = true
        let clients = Array(self.clients.values)
        let channels = Array(self.channels.values)
        let transfer = self.transfer
        self.clients = [:]
        self.channels = [:]
        self.transfer = nil
        lock.unlock()
        transfer?.cancel()
        clients.forEach { $0.invalidate() }
        channels.forEach { $0.close() }
    }

    private var isCancelled: Bool {
        lock.lock()
        defer { lock.unlock() }
        return cancelled
    }

    /// Throws when the task or the runner was cancelled.
    private func checkCancellation() throws {
        if Task.isCancelled || isCancelled { throw CancellationError() }
    }

    // MARK: Latency (SPEC10 §2.1)

    private func measureLatency(_ client: SpeedTestHTTPClient, plan: SpeedTestPlan) async throws {
        var succeeded = 0
        var failed = 0
        for index in 0..<plan.latencyRequests {
            try checkCancellation()
            do {
                let sample = try await client.latencySample()
                succeeded += 1
                // The first request pays for the connection's setup.
                recorder.update { $0.recordLatency(index == 0 ? nil : sample) }
            } catch let error as SpeedTestError {
                failed += 1
                if succeeded == 0 || failed >= Self.latencyFailureLimit { throw error }
                recorder.update { $0.recordLatency(nil) }
            }
        }
        recorder.update { $0.endLatency() }
    }

    // MARK: Download and upload (SPEC10 §2.2–2.4)

    private func measureDirection(
        _ direction: SpeedDirection, client: SpeedTestHTTPClient, plan: SpeedTestPlan
    ) async throws {
        recorder.update { $0.beginDirection(direction) }
        // Random, so nothing on the way can compress it; made once and reused by every request.
        let body = direction == .upload ? RandomPayload.make(count: plan.uploadBodySize) : Data()
        let prober = try register(network.makeHTTPClient(requestTimeout: plan.requestTimeout))
        defer { release(prober) }
        try await withThrowingTaskGroup(of: Void.self) { group in
            group.addTask { await self.probeLoadedLatency(prober, plan: plan) }
            group.addTask { await self.runClock(plan: plan) }
            defer { group.cancelAll() }
            try await self.transferLoop(direction, client: client, body: body, plan: plan)
        }
        recorder.update { $0.endDirection() }
    }

    /// Sequential requests on the main connection, sized by the ladder, until the meter says the
    /// phase is over.
    private func transferLoop(
        _ direction: SpeedDirection, client: SpeedTestHTTPClient, body: Data, plan: SpeedTestPlan
    ) async throws {
        var ladder = plan.ladder(direction)
        let started = network.now()
        while true {
            try checkCancellation()
            let (done, remaining, begun) = recorder.read { ($0.meterDone, $0.meterRemaining, $0.meterBegun) }
            if done { return }
            // Requests that end without a byte must not go on forever.
            if !begun && network.now() - started > plan.requestTimeout { throw SpeedTestError.unreachable }
            guard let size = ladder.nextSize(remaining: remaining) else {
                recorder.update { $0.finishMeter(at: network.now()) }
                return
            }
            let requestStarted = network.now()
            do {
                guard try await transfer(direction, size: size, client: client, body: body) else { return }
            } catch let error as SpeedTestError {
                // A size the server will not serve: continue one step down.
                guard Self.refusesSize(error), ladder.refuse() else { throw error }
                continue
            }
            ladder.record(duration: network.now() - requestStarted)
        }
    }

    /// One request. Returns false when the meter ended the phase during it (the request was
    /// cancelled for that).
    private func transfer(
        _ direction: SpeedDirection, size: Int, client: SpeedTestHTTPClient, body: Data
    ) async throws -> Bool {
        let recorder = self.recorder
        let network = self.network
        let count: @Sendable (Int64) -> Void = { [weak self] bytes in
            if recorder.update({ $0.recordBytes(bytes, at: network.now()) }) {
                self?.cancelTransfer()
            }
        }
        let task = Task<Void, Error> {
            switch direction {
            case .download: try await client.download(bytes: size, received: count)
            case .upload: try await client.upload(body.prefix(size), sent: count)
            }
        }
        guard adopt(task) else {
            task.cancel()
            throw CancellationError()
        }
        defer { forget(task) }
        do {
            try await withTaskCancellationHandler {
                try await task.value
            } onCancel: {
                task.cancel()
            }
            return true
        } catch {
            if Task.isCancelled || isCancelled { throw CancellationError() }
            if recorder.read(\.meterDone) { return false }
            throw error
        }
    }

    /// Makes `task` the current transfer, which `cancel` and the meter cancel. False once cancelled.
    private func adopt(_ task: Task<Void, Error>) -> Bool {
        lock.lock()
        defer { lock.unlock() }
        guard !cancelled else { return false }
        transfer = task
        return true
    }

    private func forget(_ task: Task<Void, Error>) {
        lock.lock()
        defer { lock.unlock() }
        if transfer == task {
            transfer = nil
        }
    }

    private func cancelTransfer() {
        lock.lock()
        let transfer = self.transfer
        lock.unlock()
        transfer?.cancel()
    }

    /// Closes windows while data stalls, moves the progress, and ends the phase on time.
    private func runClock(plan: SpeedTestPlan) async {
        while !Task.isCancelled && !isCancelled {
            do {
                try await network.sleep(plan.tick)
            } catch {
                return
            }
            if recorder.update({ $0.tick(at: network.now()) }) {
                cancelTransfer()
                return
            }
        }
    }

    /// A round trip every `loadedLatencyInterval` on a second connection while the direction
    /// runs. The connection's first request is not counted; errors are skipped.
    private func probeLoadedLatency(_ prober: SpeedTestHTTPClient, plan: SpeedTestPlan) async {
        var first = true
        while !Task.isCancelled && !isCancelled {
            let started = network.now()
            do {
                let sample = try await prober.latencySample()
                if !first, let sample {
                    recorder.update { $0.recordLoadedLatency(sample) }
                }
            } catch {
                if Task.isCancelled { return }
            }
            first = false
            let wait = plan.loadedLatencyInterval - (network.now() - started)
            if wait > 0 {
                do {
                    try await network.sleep(wait)
                } catch {
                    return
                }
            }
        }
    }

    // MARK: Packet loss (SPEC10 §2.5)

    private func measurePacketLoss(plan: SpeedTestPlan) async throws {
        recorder.update { $0.beginPacketLoss() }
        let channel = try register(network.makeDatagramChannel(to: plan.packetTarget))
        defer { release(channel) }
        let recorder = self.recorder
        let network = self.network
        try await channel.open { datagram in
            let sequence = DNSProbePacket.responseID(datagram).map(Int.init)
            recorder.update { $0.recordAnswer(sequence: sequence, size: datagram.count, at: network.now()) }
        }
        while true {
            try checkCancellation()
            let due = recorder.update { $0.duePackets(at: network.now()) }
            for sequence in due {
                channel.send(DNSProbePacket.query(id: UInt16(truncatingIfNeeded: sequence)))
            }
            if recorder.read(\.packetLossComplete) { return }
            try await network.sleep(plan.packetTick)
        }
    }

    // MARK: Clients and channels

    private func register(_ client: SpeedTestHTTPClient) throws -> SpeedTestHTTPClient {
        lock.lock()
        let accepted = !cancelled
        if accepted { clients[ObjectIdentifier(client)] = client }
        lock.unlock()
        guard accepted else {
            client.invalidate()
            throw CancellationError()
        }
        return client
    }

    private func release(_ client: SpeedTestHTTPClient) {
        lock.lock()
        clients[ObjectIdentifier(client)] = nil
        lock.unlock()
        client.invalidate()
    }

    private func register(_ channel: SpeedTestDatagramChannel) throws -> SpeedTestDatagramChannel {
        lock.lock()
        let accepted = !cancelled
        if accepted { channels[ObjectIdentifier(channel)] = channel }
        lock.unlock()
        guard accepted else {
            channel.close()
            throw CancellationError()
        }
        return channel
    }

    private func release(_ channel: SpeedTestDatagramChannel) {
        lock.lock()
        channels[ObjectIdentifier(channel)] = nil
        lock.unlock()
        channel.close()
    }
}

/// Incompressible bytes for the upload body: SplitMix64 from a system-random seed.
enum RandomPayload {
    static func make(count: Int) -> Data {
        guard count > 0 else { return Data() }
        var system = SystemRandomNumberGenerator()
        var state = system.next()
        var data = Data(count: count)
        data.withUnsafeMutableBytes { buffer in
            var offset = 0
            while offset < count {
                state &+= 0x9E37_79B9_7F4A_7C15
                var word = state
                word = (word ^ (word >> 30)) &* 0xBF58_476D_1CE4_E5B9
                word = (word ^ (word >> 27)) &* 0x94D0_49BB_1331_11EB
                word ^= word >> 31
                if offset + 8 <= count {
                    buffer.storeBytes(of: word, toByteOffset: offset, as: UInt64.self)
                } else {
                    for index in offset..<count {
                        buffer[index] = UInt8(truncatingIfNeeded: word >> (8 * UInt64(index - offset)))
                    }
                }
                offset += 8
            }
        }
        return data
    }
}
