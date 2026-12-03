import Foundation
import Observation

/// 测速's model (SPEC10 §2): starts and stops a test and owns the snapshot the page shows.
///
/// All measurement runs off the main actor, in `SpeedTestRunner`, which writes into a locked
/// `SpeedTestState`. While a test runs, this model copies that state into `snapshot` at most
/// every `publishInterval` (20 times a second) and only when it changed, so the page redraws at a
/// calm rate however fast bytes arrive. Results live in memory only: nothing is stored or logged.
///
/// `stop` closes the state first, then cancels every request and the datagram channel: the
/// results so far stay, and nothing that arrives afterwards changes them.
@MainActor
@Observable
final class SpeedTestModel {
    private(set) var snapshot: SpeedTestSnapshot

    @ObservationIgnored private let network: SpeedTestNetwork
    @ObservationIgnored private let plan: SpeedTestPlan
    @ObservationIgnored private let publishInterval: TimeInterval
    @ObservationIgnored private var recorder: SpeedTestRecorder?
    @ObservationIgnored private var runner: SpeedTestRunner?
    @ObservationIgnored private var relayRunner: RelaySegmentRunner?
    @ObservationIgnored private var runTask: Task<Void, Never>?
    @ObservationIgnored private var publisher: Task<Void, Never>?
    /// Counts the tests started, so a test that ends late does not end the next one.
    @ObservationIgnored private var runs = 0
    /// Called with the relay segment's download when a test ends with that segment finished
    /// (对比测试 records it); never for a stopped or failed segment.
    @ObservationIgnored var onRelayFinished: ((Double) -> Void)?
    /// Called when a test with a relay segment starts (对比测试 notes the carrier reading before it).
    @ObservationIgnored var onRelayStarted: (() -> Void)?

    init(network: SpeedTestNetwork, plan: SpeedTestPlan = .standard, publishInterval: TimeInterval = 0.05) {
        self.network = network
        self.plan = plan
        self.publishInterval = publishInterval
        snapshot = SpeedTestSnapshot(throughTunnel: false, plannedDuration: plan.phaseDuration)
    }

    /// A test is running (its phase is latency, download, upload or packet loss).
    var isRunning: Bool { recorder != nil }

    /// Starts a test unless one is running. The previous results are replaced at once.
    /// - Parameters:
    ///   - throughTunnel: the VPN is connected, so the test's traffic goes through the tunnel.
    ///   - blocksPlainDNS: the connected profile is in 智能模式 or 高安全模式, whose core drops
    ///     plain DNS; packet loss is then skipped with a reason instead of reading 100 %.
    ///   - relay: the phone → relay segment to measure first (SPEC11 §5), only through the
    ///     tunnel to a Cuven Solomon HTTPS relay.
    func start(throughTunnel: Bool, blocksPlainDNS: Bool = false, relay: RelaySegmentRequest? = nil) {
        guard recorder == nil else { return }
        runs += 1
        let run = runs
        let relay = throughTunnel ? relay : nil
        let recorder = SpeedTestRecorder(SpeedTestState(run: run, throughTunnel: throughTunnel, plan: plan,
                                                        relay: relay != nil))
        let runner = SpeedTestRunner(
            network: network, recorder: recorder, blocksPlainDNS: throughTunnel && blocksPlainDNS
        )
        let relayRunner = relay.map { RelaySegmentRunner(request: $0, network: network, recorder: recorder) }
        self.recorder = recorder
        self.runner = runner
        self.relayRunner = relayRunner
        assign(recorder.snapshot)
        if relay != nil { onRelayStarted?() }
        // Off the main actor: the runner's work never waits for the UI.
        runTask = Task.detached { [weak self] in
            if let relayRunner {
                await relayRunner.run()
            }
            await runner.run()
            await self?.runEnded(run)
        }
        let nanoseconds = UInt64(max(0.001, publishInterval) * 1_000_000_000)
        publisher = Task { [weak self] in
            while !Task.isCancelled {
                try? await Task.sleep(nanoseconds: nanoseconds)
                guard !Task.isCancelled, let self else { return }
                self.publish(run)
            }
        }
    }

    /// Stops the running test: 「已停止」 with the results so far. Does nothing when none runs.
    func stop() {
        guard let recorder, let runner else { return }
        recorder.update { $0.close(failure: nil) }
        relayRunner?.cancel()
        runner.cancel()
        runTask?.cancel()
        end(recorder)
    }

    private func runEnded(_ run: Int) {
        guard run == runs, let recorder else { return }
        end(recorder)
    }

    private func publish(_ run: Int) {
        guard run == runs, let recorder else { return }
        assign(recorder.snapshot)
    }

    private func end(_ recorder: SpeedTestRecorder) {
        publisher?.cancel()
        publisher = nil
        runTask = nil
        runner = nil
        relayRunner = nil
        self.recorder = nil
        let snapshot = recorder.snapshot
        assign(snapshot)
        if let relay = snapshot.relay, relay.status == .finished, let mbps = relay.downloadMbps {
            onRelayFinished?(mbps)
        }
    }

    /// Observation tracks `snapshot` as a whole, so it is assigned only when it changed.
    private func assign(_ next: SpeedTestSnapshot) {
        if next != snapshot {
            snapshot = next
        }
    }
}
