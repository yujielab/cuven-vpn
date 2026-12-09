import Foundation
import NetworkExtension
import Observation

/// What 监控's views read: one frame a tick (MonitorLogic.swift), published field by field and
/// only when a field changes, so a view that shows the uptime is not redrawn by the chart and
/// nothing is redrawn by a reply between ticks. The views never read `TunnelStatsModel`'s
/// snapshot themselves.
@MainActor
@Observable
final class MonitorDisplay {
    /// One for the app, so the chart survives a quick switch between sections.
    static let shared = MonitorDisplay()

    private(set) var state: MonitorState = .notConnected
    /// Seconds since iOS reported the connection; nil reads 「—」.
    private(set) var uptime: Int64?
    private(set) var down: Double?
    private(set) var up: Double?
    private(set) var downSeries: [Double?] = TickSeries().values
    private(set) var upSeries: [Double?] = TickSeries().values
    private(set) var scaleTop: Double = MonitorScale.minimumTop
    private(set) var downloaded: Int64?
    private(set) var uploaded: Int64?
    private(set) var latencyMs: Int64?
    private(set) var details: MonitorDetails = .empty
    /// What the running tunnel enforces; nil before the first snapshot.
    private(set) var protection: ProtectionSummary?
    /// The tracker shield's report from the newest snapshot.
    private(set) var privacy: PrivacyReport?
    /// The DNS path the extension reports, for the report's 「系统 DNS 经本机解析」.
    private(set) var dnsPath: String?

    @ObservationIgnored private var ticker = MonitorTicker()
    @ObservationIgnored private var pageStart: Date?
    @ObservationIgnored private var lastTick: Date?

    init() {}

    /// A page session starts: the rates and series start over unless the last tick was moments
    /// ago (a quick switch between sections).
    func begin(now: Date = Date()) {
        pageStart = now
        if let lastTick, now.timeIntervalSince(lastTick) <= Double(MonitorTicker.maxGapMillis) / 1000 {
            return
        }
        ticker.reset()
    }

    /// One tick: reads the controller and the statistics model once and publishes the frame.
    func tick(vpn: VPNController, stats: TunnelStatsModel, now: Date = Date()) {
        lastTick = now
        let mode = MonitorMode(vpn.status)
        let snapshot = mode == .live ? stats.snapshot : nil
        let start = pageStart ?? now
        let since = max(stats.receivedAt ?? start, start)
        let frame = ticker.advance(mode: mode, reasserting: vpn.status == .reasserting,
                                   sample: snapshot.map { MonitorSample($0) },
                                   dataAge: max(0, now.timeIntervalSince(since)))
        assign(\.state, frame.state)
        assign(\.down, frame.down)
        assign(\.up, frame.up)
        assign(\.downSeries, frame.downSeries)
        assign(\.upSeries, frame.upSeries)
        assign(\.scaleTop, frame.scaleTop)
        assign(\.downloaded, frame.downloaded)
        assign(\.uploaded, frame.uploaded)
        assign(\.uptime, Self.uptime(state: frame.state, connectedDate: vpn.connectedDate, now: now))
        assign(\.latencyMs, frame.state == .live ? snapshot?.rttMs.flatMap { $0 >= 0 ? $0 : nil } : nil)
        assign(\.details, MonitorDetails.make(snapshot, expectedTransport: vpn.displayedServer?.transport))
        assign(\.protection, snapshot.map { ProtectionStatus.live($0) })
        assign(\.privacy, snapshot?.privacy)
        assign(\.dnsPath, snapshot?.protection.dnsPath)
    }

    static func uptime(state: MonitorState, connectedDate: Date?, now: Date) -> Int64? {
        guard state.connected, let connectedDate else { return nil }
        return Int64(max(0, now.timeIntervalSince(connectedDate)))
    }

    /// Assigns only when the value changes: Observation does not compare values.
    private func assign<Value: Equatable>(_ keyPath: ReferenceWritableKeyPath<MonitorDisplay, Value>, _ value: Value) {
        if self[keyPath: keyPath] != value {
            self[keyPath: keyPath] = value
        }
    }
}
