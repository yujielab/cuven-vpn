import Foundation
import Observation

/// The one running 对比测试, fed by the controller and the speed test (ComparisonRun.swift).
///
/// Only connections the app starts take part: an on-demand start or one from iOS Settings passes
/// no options, so it runs with the saved configuration and is not counted. Arm B adds the feature
/// to that one connection through the start option `TunnelConfiguration.experimentsKey`; the
/// saved configuration never changes. The run lives in memory only: closing the app clears it.
@MainActor
@Observable
final class ComparisonRecorder {
    static let shared = ComparisonRecorder()

    private(set) var run: ComparisonRun?
    /// The tracked connection was started by the app with this run's arm.
    @ObservationIgnored private var tracking = false
    @ObservationIgnored var now: () -> Date = Date.init

    /// Starts comparing `feature`, replacing any earlier run.
    func begin(_ feature: ExperimentalFeature) {
        run = ComparisonRun(feature: feature)
        tracking = false
    }

    /// Ends the run and forgets its table.
    func clear() {
        run = nil
        tracking = false
    }

    /// The start option of a connection the app starts now: the features arm B adds, joined by
    /// commas; nil when no run is going (the option is then left out).
    func experimentsForAppStart() -> String? {
        guard var current = run else { return nil }
        let date = now()
        let arm = current.start(at: date, day: ComparisonRun.day(of: date))
        run = current
        tracking = true
        return arm == .b ? current.featureID : ""
    }

    /// The VPN reached `connected`.
    func connected() {
        guard tracking, var current = run else { return }
        current.connected(at: now())
        run = current
    }

    /// The VPN is down. `requestedByApp`: the app stopped it (disconnect, or a restart that applies
    /// settings).
    func ended(requestedByApp: Bool) {
        guard tracking, var current = run else { return }
        tracking = false
        current.end(at: now(), requestedByApp: requestedByApp)
        run = current
    }

    /// A statistics snapshot of the running tunnel.
    func observe(_ snapshot: TunnelStatsSnapshot) {
        guard tracking, var current = run, let fallbacks = snapshot.carrierFallbacks else { return }
        current.observe(switches: fallbacks)
        run = current
    }

    /// A finished relay-segment speed test.
    func observe(relayMbps: Double) {
        guard tracking, var current = run else { return }
        current.observe(relayMbps: relayMbps)
        run = current
    }
}
