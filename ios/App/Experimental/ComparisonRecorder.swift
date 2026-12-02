import CryptoKit
import Foundation
import Observation

/// The one running 对比测试, fed by the controller and the speed test (ComparisonRun.swift).
///
/// Only connections the app starts take part: an on-demand start or one from iOS Settings passes
/// no options, so it runs with the saved configuration and is not counted. Arm B adds the feature
/// to that one connection through the start option `TunnelConfiguration.experimentsKey`; the
/// saved configuration never changes, and the core accepts an arm id only for a comparable feature
/// that never fails closed (`ExperimentalSet`).
///
/// The run belongs to the configuration saved when it began: once that changes (another setting,
/// another server, or the feature turned on in 实验性功能), the run pauses for good, so one table
/// never mixes configurations. It lives in memory only: closing the app clears it.
@MainActor
@Observable
final class ComparisonRecorder {
    private(set) var run: ComparisonRun?
    /// The saved configuration changed since the run began; no connection is counted any more.
    private(set) var paused = false
    /// A digest of the configuration saved when the run began (never stored).
    @ObservationIgnored private var configuration: String?
    /// The tracked connection was started by the app with this run's arm.
    @ObservationIgnored private var tracking = false
    /// iOS's `connectedDate` of the tracked connection once it came up; another value later means
    /// the app missed its end (an on-demand restart while the app was in the background).
    @ObservationIgnored private var connectedSince: Date?
    /// The run before the latest start, in case that start fails to reach iOS.
    @ObservationIgnored private var beforeStart: ComparisonRun?
    @ObservationIgnored var now: () -> Date = Date.init

    /// - Parameter speedTest: the model whose finished relay segments this recorder takes.
    init(speedTest: SpeedTestModel? = nil) {
        speedTest?.onRelayFinished = { [weak self] mbps in
            self?.observe(relayMbps: mbps)
        }
    }

    /// Starts comparing `feature` under the `saved` configuration, replacing any earlier run.
    func begin(_ feature: ExperimentalFeature, saved: VPNProfile) {
        run = ComparisonRun(feature: feature)
        configuration = Self.digest(saved)
        paused = false
        tracking = false
        connectedSince = nil
    }

    /// Ends the run and forgets its table.
    func clear() {
        run = nil
        configuration = nil
        paused = false
        tracking = false
        connectedSince = nil
    }

    /// The start option of a connection the app starts now with `saved`: the feature arm B adds
    /// (empty for arm A); nil when no run is counting (the option is then left out).
    func experimentsForAppStart(saved: VPNProfile?) -> String? {
        guard var current = run, !paused else { return nil }
        guard let saved, Self.digest(saved) == configuration, !saved.experiments.contains(current.featureID) else {
            // Close what was tracked without counting more.
            if tracking { ended(requestedByApp: false) }
            paused = true
            return nil
        }
        beforeStart = current
        let date = now()
        let arm = current.start(at: date, day: ComparisonRun.day(of: date))
        run = current
        tracking = true
        connectedSince = nil
        return arm == .b ? current.featureID : ""
    }

    /// The start that `experimentsForAppStart` prepared never reached iOS: forget it.
    func cancelAppStart() {
        guard tracking, let previous = beforeStart else { return }
        run = previous
        tracking = false
        beforeStart = nil
    }

    /// The VPN is connected; `since` is iOS's `connectedDate`. Safe to call on every status read.
    func connected(since: Date?) {
        guard tracking, var current = run else { return }
        if let known = connectedSince {
            // The same connection, or one the app did not start after an end it missed.
            if since != known { ended(requestedByApp: false) }
            return
        }
        connectedSince = since
        let date = now()
        current.connected(at: date, day: ComparisonRun.day(of: date))
        run = current
    }

    /// The VPN is down. `requestedByApp`: the app stopped it (disconnect, or a restart that applies
    /// settings).
    func ended(requestedByApp: Bool) {
        guard tracking, var current = run else { return }
        tracking = false
        connectedSince = nil
        current.end(at: now(), requestedByApp: requestedByApp)
        run = current
    }

    /// A statistics snapshot of the running tunnel.
    func observe(_ snapshot: TunnelStatsSnapshot) {
        guard tracking, var current = run, let fallbacks = snapshot.carrierFallbacks else { return }
        current.observe(switches: fallbacks)
        run = current
    }

    /// A relay-segment speed test that finished.
    func observe(relayMbps: Double) {
        guard tracking, var current = run else { return }
        current.observe(relayMbps: relayMbps)
        run = current
    }

    /// The digest of a saved configuration: SHA-256 of its JSON with sorted keys.
    static func digest(_ profile: VPNProfile) -> String? {
        let encoder = JSONEncoder()
        encoder.outputFormatting = .sortedKeys
        guard let data = try? encoder.encode(profile) else { return nil }
        return SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
    }
}
