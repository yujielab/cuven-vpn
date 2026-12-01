import Foundation
import Observation

/// The app's view of the tunnel statistics (SPEC-UI §7.5, DESIGN-UI §6.1). It asks the running
/// extension for a `cuven.stats.v1` snapshot and derives rates, the 60-second history and the
/// traffic composition. Everything stays in memory; nothing is logged or persisted.
///
/// Cadence: 监控 polls once a second only while it is on screen, the scene is active and the
/// tunnel is connected or reconnecting (`poll` runs in the view's `.task(id:)`, which SwiftUI
/// cancels on disappear). At most one request is in flight; the next one goes out `interval`
/// after the previous reply or its 2-second timeout.
///
/// Observation tracks each property separately, and every property is assigned only when its
/// value changes, so a view that reads `carrier` or `phase` is not invalidated by the 1 s tick
/// (CRITIQUE-UI I9).
@MainActor
@Observable
final class TunnelStatsModel {
    /// The one model of the app, so the history survives switching destinations.
    static let shared = TunnelStatsModel()

    /// Failed polls in a row after which the monitor says it cannot read the statistics.
    static let staleAfterFailures = 3
    /// How long the extension may take to answer.
    static let requestTimeout: Duration = .seconds(2)

    private(set) var snapshot: TunnelStatsSnapshot?
    private(set) var receivedAt: Date?
    private(set) var rates: TrafficRates?
    private(set) var history: [RateSample] = []
    private(set) var composition: TrafficComposition?
    /// The carrier of the latest snapshot ("https3", "tcp", "udp", "hy2"); changes rarely.
    private(set) var carrier: String?
    /// The latest snapshot's phase ("starting", "connected", "reconnecting"); changes rarely.
    private(set) var phase: String?
    /// The carrier's negotiated key exchange, for example "X25519MLKEM768"; changes rarely.
    private(set) var keyExchange: String?
    /// When the current reconnect began (`receivedAt − phaseSeconds`) while the phase is
    /// reconnecting; it moves only when the estimate shifts by more than 2 s.
    private(set) var reconnectingSince: Date?
    private(set) var consecutiveFailures = 0

    var isStale: Bool { consecutiveFailures >= Self.staleAfterFailures }

    @ObservationIgnored private var accumulator = StatsAccumulator()
    @ObservationIgnored private var requestInFlight = false

    init() {}

    // MARK: Polling

    /// One request. Returns whether a usable snapshot arrived. Does nothing unless the tunnel is
    /// up or coming up.
    @discardableResult
    func refreshOnce(_ vpn: VPNController) async -> Bool {
        guard vpn.tunnelRunning, !requestInFlight else { return false }
        requestInFlight = true
        defer { requestInFlight = false }
        let reply = await vpn.providerMessage(TunnelStatsSnapshot.message, timeout: Self.requestTimeout)
        guard let reply,
              let decoded = try? JSONDecoder().decode(TunnelStatsSnapshot.self, from: reply),
              decoded.v <= StatsAccumulator.supportedVersion else {
            if vpn.tunnelRunning {
                assign(\.consecutiveFailures, consecutiveFailures + 1)
            }
            return false
        }
        apply(decoded, at: Date())
        return true
    }

    /// `refreshOnce`, then a pause of `interval`, until the calling task is cancelled.
    func poll(_ vpn: VPNController, every interval: Duration) async {
        while !Task.isCancelled {
            await refreshOnce(vpn)
            do {
                try await Task.sleep(for: interval)
            } catch {
                return
            }
        }
    }

    /// What 监控 runs while it is on screen: `resume`, then `poll`.
    func pollLive(_ vpn: VPNController, every interval: Duration) async {
        resume(connectedSince: vpn.connectedDate)
        await poll(vpn, every: interval)
    }

    /// Call before polling starts again. Drops everything when the tunnel connected again since
    /// the last snapshot (so no figure of an earlier session shows), and the rates and history
    /// when the last snapshot is too old to continue them.
    func resume(connectedSince: Date?, now: Date = Date()) {
        guard let receivedAt else { return }
        if let connectedSince, connectedSince > receivedAt {
            reset()
            return
        }
        if now.timeIntervalSince(receivedAt) * 1000 > Double(StatsAccumulator.maxGapMillis) {
            accumulator.clearHistory()
            assign(\.rates, nil)
            assign(\.history, [])
        }
    }

    /// Clears everything (on disconnect).
    func reset() {
        accumulator.reset()
        assign(\.snapshot, nil)
        assign(\.receivedAt, nil)
        assign(\.rates, nil)
        assign(\.history, [])
        assign(\.composition, nil)
        assign(\.carrier, nil)
        assign(\.phase, nil)
        assign(\.keyExchange, nil)
        assign(\.reconnectingSince, nil)
        assign(\.consecutiveFailures, 0)
    }

    // MARK: Ingest

    private func apply(_ s: TunnelStatsSnapshot, at now: Date) {
        accumulator.ingest(s)
        assign(\.consecutiveFailures, 0)
        assign(\.snapshot, s)
        receivedAt = now
        assign(\.rates, accumulator.rates)
        assign(\.history, accumulator.history)
        assign(\.composition, TrafficComposition.make(s))
        assign(\.carrier, s.carrier)
        assign(\.phase, s.phase)
        assign(\.keyExchange, s.keyExchange)

        guard s.phase == "reconnecting" else {
            assign(\.reconnectingSince, nil)
            return
        }
        let since = now.addingTimeInterval(-Double(max(0, s.phaseSeconds)))
        if let current = reconnectingSince, abs(current.timeIntervalSince(since)) <= 2 {
            return
        }
        reconnectingSince = since
    }

    /// Assigns only when the value changes: Observation does not compare values, so an equal
    /// assignment would still invalidate every view that reads the property.
    private func assign<Value: Equatable>(_ keyPath: ReferenceWritableKeyPath<TunnelStatsModel, Value>, _ value: Value) {
        if self[keyPath: keyPath] != value {
            self[keyPath: keyPath] = value
        }
    }
}
