import Foundation
import NetworkExtension
import Observation

/// The app's view of the tunnel statistics (SPEC-UI §7.5, DESIGN-UI §6.1). It asks the running
/// extension for a `cuven.stats.v1` snapshot and derives rates, the 60-second history and the
/// traffic composition. Everything stays in memory; nothing is logged or persisted.
///
/// Cadence: 监控 polls once a second only while it is on screen, the scene is active and the
/// tunnel is connected or reconnecting (`poll` runs in the view's `.task(id:)`, which SwiftUI
/// cancels on disappear). At most one request is in flight; the next one goes out `interval`
/// after the previous reply or its 2-second timeout. A reply that comes after its timeout still
/// counts when it is the newest, so a slow extension is never shown as unreadable for good.
///
/// When reads fail, `lastFailure` says why (StatsReadOutcome.swift), for the reason line under
/// 「暂时读不到隧道统计数据」.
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
    /// `consecutiveFailures` reached `staleAfterFailures`. Stored, so it changes only on the
    /// transitions and the header pill is not redrawn by every failed tick.
    private(set) var stale = false
    /// Why the latest request gave no snapshot; nil once one arrives.
    private(set) var lastFailure: StatsReadFailure?

    var isStale: Bool { stale }

    @ObservationIgnored private var accumulator = StatsAccumulator()
    @ObservationIgnored private var requestInFlight = false
    @ObservationIgnored private var probe = StatsProbePolicy()
    /// How the latest old-extension check ended, kept rather than reduced to answered or not
    /// (RESEARCH7-ipc-code §6.3); 诊断 counts it under its own kind as well.
    @ObservationIgnored private(set) var lastProbeOutcome: ProviderMessageOutcome?

    init() {}

    // MARK: Polling

    /// One request. Returns whether a usable snapshot arrived. Does nothing unless the tunnel is
    /// up or coming up.
    @discardableResult
    func refreshOnce(_ vpn: VPNController) async -> Bool {
        guard vpn.tunnelRunning, !requestInFlight else { return false }
        requestInFlight = true
        defer { requestInFlight = false }
        let connection = vpn.connectedDate
        let outcome = await vpn.providerRequest(TunnelStatsSnapshot.messageData, timeout: Self.requestTimeout) {
            [weak self] late in
            Task { @MainActor in
                // Only while the same connection is up: a reconnect meanwhile reset the model.
                guard let self, vpn.tunnelRunning, vpn.connectedDate == connection else { return }
                self.acceptLate(late)
            }
        }
        switch StatsReply.classify(outcome) {
        case .snapshot(let snapshot):
            accept(snapshot)
            // A ready session names the protocol it uses, which settles an unanswered
            // active-transport question (VPNController.queryActiveTransport).
            if snapshot.phase == TunnelStatsSnapshot.Phase.connected.rawValue, let transport = snapshot.transportValue {
                vpn.noteActiveTransport(transport)
            }
            return true
        case .failure(let failure):
            let refined = await refine(failure, vpn: vpn)
            // A disconnect meanwhile is not a failure; the view resets the model.
            if vpn.tunnelRunning {
                recordFailure(refined)
            }
            return false
        }
    }

    /// An empty reply from an extension that answers `cuven.active-transport` means the extension
    /// predates 监控. Checked at most every `StatsProbePolicy.interval`, and only while connected
    /// (the old extension answers that message only then).
    private func refine(_ failure: StatsReadFailure, vpn: VPNController) async -> StatsReadFailure {
        let now = ProcessInfo.processInfo.systemUptime
        if vpn.status == .connected, probe.shouldProbe(after: failure, now: now) {
            let answer = await vpn.providerRequest(
                Data(AppMessageRoute.activeTransportName.utf8), timeout: Self.requestTimeout, kind: .probe
            )
            lastProbeOutcome = answer
            probe.record(answered: answer.data?.isEmpty == false, now: ProcessInfo.processInfo.systemUptime)
        }
        return probe.refine(failure)
    }

    private func acceptLate(_ data: Data) {
        guard case .snapshot(let snapshot) = StatsReply.classify(.reply(data)) else { return }
        accept(snapshot)
    }

    /// Applies a snapshot unless a newer one of the same session is already shown; either way the
    /// extension answered, so the failures are over.
    private func accept(_ s: TunnelStatsSnapshot) {
        if StatsReply.supersedes(s, snapshot) {
            apply(s, at: Date())
        } else {
            clearFailures()
        }
    }

    private func recordFailure(_ failure: StatsReadFailure) {
        assign(\.consecutiveFailures, consecutiveFailures + 1)
        assign(\.lastFailure, failure)
        assign(\.stale, consecutiveFailures >= Self.staleAfterFailures)
    }

    private func clearFailures() {
        assign(\.consecutiveFailures, 0)
        assign(\.lastFailure, nil)
        assign(\.stale, false)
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
        clearFailures()
        probe = StatsProbePolicy()
        lastProbeOutcome = nil
    }

    // MARK: Ingest

    private func apply(_ s: TunnelStatsSnapshot, at now: Date) {
        accumulator.ingest(s)
        clearFailures()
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
