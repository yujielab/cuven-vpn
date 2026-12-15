import Foundation
import NetworkExtension

// What 监控 shows, as pure values (the 2026-12 rebuild, docs/branches/APP.md). One page tick a
// second turns the newest `cuven.stats.v1` snapshot into a frame: smoothed rates, two fixed
// 60-slot series, a chart scale that only moves with hysteresis, the session totals and a calm
// state. Nothing here reads the clock or the network, so every rule is tested
// (MonitorLogicTests).

// MARK: - Mode and state

/// The tunnel as iOS reports it.
enum MonitorMode: Equatable, Sendable {
    /// Connected or reconnecting: statistics are polled.
    case live
    case connecting
    case notConnected

    init(_ status: NEVPNStatus) {
        switch status {
        case .connected, .reasserting: self = .live
        case .connecting: self = .connecting
        default: self = .notConnected
        }
    }
}

/// The one state line of the page. It changes only with the connection or after a lasting gap
/// in the data, never on a single late reply.
enum MonitorState: Equatable, Sendable {
    case notConnected
    case connecting
    /// Connected; the first figures have not arrived yet.
    case waiting
    case live
    /// iOS or the extension reports a reconnect: rates read 0, totals stay.
    case reconnecting
    /// Connected, but no figures for longer than `staleAfter`: rates read 「—」, totals stay.
    case quiet

    /// Seconds without new figures before the page says so.
    static let staleAfter: TimeInterval = 5

    /// - Parameters:
    ///   - reconnectingPhase: the newest snapshot's phase is reconnecting.
    ///   - hasData: a snapshot of this connection has arrived.
    ///   - dataAge: seconds since the newest snapshot, or since the page started when that is
    ///     later (or there is none).
    static func make(mode: MonitorMode, reasserting: Bool, reconnectingPhase: Bool, hasData: Bool,
                     dataAge: TimeInterval) -> MonitorState {
        switch mode {
        case .notConnected: return .notConnected
        case .connecting: return .connecting
        case .live:
            if reasserting { return .reconnecting }
            if dataAge > staleAfter { return .quiet }
            if reconnectingPhase { return .reconnecting }
            return hasData ? .live : .waiting
        }
    }

    /// The tunnel is up (or coming back), so the uptime and totals have meaning.
    var connected: Bool {
        switch self {
        case .waiting, .live, .reconnecting, .quiet: true
        case .notConnected, .connecting: false
        }
    }
}

// MARK: - Smoothing

/// An exponentially weighted moving average of a rate, weighted by the time between samples, so
/// a late reply counts for more and a quick one for less. A value falling toward zero snaps to 0
/// below `floor`, so an idle line reads 0 rather than a few bytes.
struct RateSmoother: Equatable, Sendable {
    /// Seconds for the average to cover 63 % of a step.
    static let timeConstant: Double = 2.5
    /// Bytes per second.
    static let floor: Double = 50

    private(set) var value: Double?

    init() {}

    /// The weight a sample `seconds` after the previous one gets.
    static func weight(seconds: Double) -> Double {
        guard seconds.isFinite, seconds > 0 else { return 0 }
        return 1 - exp(-seconds / timeConstant)
    }

    mutating func add(_ raw: Double, seconds: Double) {
        let sample = raw.isFinite ? max(0, raw) : 0
        guard let current = value else {
            value = sample
            return
        }
        var next = current + Self.weight(seconds: seconds) * (sample - current)
        if sample < Self.floor, next < Self.floor {
            next = 0
        }
        value = next
    }

    /// Straight to 0 (reconnecting: nothing moves).
    mutating func zero() {
        value = 0
    }

    mutating func reset() {
        value = nil
    }
}

// MARK: - Series

/// The last 60 ticks, oldest first. It always holds `capacity` slots, so the chart's time axis is
/// fixed from the first tick: new values enter on the right and empty slots are nil (no line).
struct TickSeries: Equatable, Sendable {
    static let capacity = 60

    private(set) var values: [Double?]

    init() {
        values = Array(repeating: nil, count: Self.capacity)
    }

    mutating func push(_ value: Double?) {
        values.removeFirst()
        values.append(value.map { $0.isFinite ? max(0, $0) : 0 })
    }

    mutating func clear() {
        values = Array(repeating: nil, count: Self.capacity)
    }

    /// The largest value in the window, 0 when empty.
    var peak: Double {
        values.compactMap { $0 }.max() ?? 0
    }
}

// MARK: - Chart scale

/// The top of the chart's Y axis: the first step of the 1-2-5 ladder (10 KB/s, 20 KB/s, 50 KB/s,
/// 100 KB/s … in bytes per second) that holds the peak with 10 % headroom. The grid has three
/// lines: 0, half and the top; only the top is labelled.
enum MonitorScale {
    static let minimumTop: Double = 10_000
    static let headroom: Double = 1.1
    private static let ladder: [Double] = [1, 2, 5]

    static func nice(above peak: Double) -> Double {
        let target = (peak.isFinite ? max(0, peak) : 0) * headroom
        var decade = minimumTop
        while decade < 1e18 {
            for step in ladder where decade * step >= target {
                return decade * step
            }
            decade *= 10
        }
        return decade
    }

    /// 「10 KB/s」, 「1 MB/s」, 「500 KB/s」: the top label, without trailing zeros.
    static func label(_ top: Double) -> String {
        let formatted = TrafficFormat.speed(top)
        var value = formatted.value
        if value.contains(".") {
            while value.hasSuffix("0") {
                value.removeLast()
            }
            if value.hasSuffix(".") {
                value.removeLast()
            }
        }
        return "\(value) \(formatted.unit)"
    }
}

/// The scale with hysteresis: it grows at once when the window's peak needs more room, and
/// shrinks only after the peak has stayed under `shrinkBelow` of the top for `shrinkAfterTicks`
/// ticks in a row. So a spike widens the axis immediately and the axis settles back calmly once
/// the spike has left the window.
struct MonitorScaleTracker: Equatable, Sendable {
    static let shrinkBelow: Double = 0.45
    static let shrinkAfterTicks = 10

    private(set) var top: Double = MonitorScale.minimumTop
    private var lowTicks = 0

    init() {}

    mutating func update(peak: Double) {
        let wanted = MonitorScale.nice(above: peak)
        if wanted > top {
            top = wanted
            lowTicks = 0
            return
        }
        guard wanted < top, peak < top * Self.shrinkBelow else {
            lowTicks = 0
            return
        }
        lowTicks += 1
        if lowTicks >= Self.shrinkAfterTicks {
            top = wanted
            lowTicks = 0
        }
    }

    mutating func reset() {
        self = MonitorScaleTracker()
    }
}

// MARK: - Tick grid

/// The page tick: one fixed grid of instants a second apart from the start of the page session.
/// Polls start on it and the frame advances on it, whatever the replies do; a tick missed while
/// the main actor was busy is skipped, never run late twice.
enum MonitorTick {
    static let interval: Duration = .seconds(1)

    /// The first grid point after `previous` that lies strictly after `elapsed` (both measured
    /// from the start of the grid).
    static func nextOffset(after previous: Duration, elapsed: Duration, interval: Duration = MonitorTick.interval) -> Duration {
        var next = previous + interval
        guard interval > .zero, next <= elapsed else { return next }
        let behind = elapsed - next
        let skipped = Int((behind / interval).rounded(.down))
        if skipped > 0 {
            next += interval * skipped
        }
        while next <= elapsed {
            next += interval
        }
        return next
    }
}

// MARK: - Frame

/// The newest snapshot, reduced to what the frame needs.
struct MonitorSample: Equatable, Sendable {
    var session: String
    /// The extension's uptime clock in milliseconds.
    var t: Int64
    /// Payload bytes of this tunnel session.
    var up: Int64
    var down: Int64
    /// The snapshot's phase is reconnecting.
    var reconnecting: Bool

    init(session: String, t: Int64, up: Int64, down: Int64, reconnecting: Bool) {
        self.session = session
        self.t = t
        self.up = up
        self.down = down
        self.reconnecting = reconnecting
    }

    init(_ s: TunnelStatsSnapshot) {
        self.init(session: s.session, t: s.t, up: s.up.payload, down: s.down.payload,
                  reconnecting: s.phase == TunnelStatsSnapshot.Phase.reconnecting.rawValue)
    }
}

/// What the page shows for one tick.
struct MonitorFrame: Equatable, Sendable {
    var state: MonitorState
    /// Smoothed payload rates in bytes per second; nil reads 「—」.
    var down: Double?
    var up: Double?
    var downSeries: [Double?]
    var upSeries: [Double?]
    /// The chart's top in bytes per second.
    var scaleTop: Double
    /// Payload bytes of this tunnel session; nil reads 「—」.
    var downloaded: Int64?
    var uploaded: Int64?
}

/// Turns one snapshot a tick into frames.
///
/// Rules (all tested):
/// 1. Off the live mode everything is cleared.
/// 2. A new snapshot of the same session, 0 < Δt ≤ `maxGapMillis` after the previous one, adds
///    max(0, Δbytes) / Δt to each smoother; a decrease counts as 0. A snapshot of another session
///    starts the rates over; a longer gap only moves the reference.
/// 3. The same snapshot again (no reply since the last tick) changes nothing: the rates hold.
/// 4. Live: the series take the smoothed rates. Reconnecting: rates are 0. Waiting or quiet: the
///    rates read 「—」 and the series take a gap.
/// 5. The totals are the newest snapshot's, in every connected state.
struct MonitorTicker: Sendable {
    static let maxGapMillis: Int64 = 3000

    private var previous: MonitorSample?
    private var downRate = RateSmoother()
    private var upRate = RateSmoother()
    private var downSeries = TickSeries()
    private var upSeries = TickSeries()
    private var scale = MonitorScaleTracker()

    init() {}

    mutating func advance(mode: MonitorMode, reasserting: Bool, sample: MonitorSample?,
                          dataAge: TimeInterval) -> MonitorFrame {
        guard mode == .live else {
            reset()
            let state = MonitorState.make(mode: mode, reasserting: false, reconnectingPhase: false, hasData: false,
                                          dataAge: 0)
            return frame(state, totals: nil)
        }
        if let sample {
            ingest(sample)
        }
        let state = MonitorState.make(mode: mode, reasserting: reasserting,
                                      reconnectingPhase: sample?.reconnecting ?? false, hasData: sample != nil,
                                      dataAge: dataAge)
        switch state {
        case .reconnecting:
            downRate.zero()
            upRate.zero()
            downSeries.push(0)
            upSeries.push(0)
        case .live:
            downSeries.push(downRate.value)
            upSeries.push(upRate.value)
        default:
            downSeries.push(nil)
            upSeries.push(nil)
        }
        scale.update(peak: max(downSeries.peak, upSeries.peak))
        return frame(state, totals: sample)
    }

    mutating func reset() {
        self = MonitorTicker()
    }

    private mutating func ingest(_ s: MonitorSample) {
        guard let p = previous, p.session == s.session else {
            previous = s
            downRate.reset()
            upRate.reset()
            return
        }
        guard s.t != p.t else { return }
        previous = s
        let (elapsed, overflow) = s.t.subtractingReportingOverflow(p.t)
        guard !overflow, elapsed > 0, elapsed <= Self.maxGapMillis else { return }
        let seconds = Double(elapsed) / 1000
        downRate.add(Self.rate(from: p.down, to: s.down, seconds: seconds), seconds: seconds)
        upRate.add(Self.rate(from: p.up, to: s.up, seconds: seconds), seconds: seconds)
    }

    private func frame(_ state: MonitorState, totals: MonitorSample?) -> MonitorFrame {
        let rates = state == .live || state == .reconnecting
        return MonitorFrame(
            state: state,
            down: rates ? downRate.value : nil,
            up: rates ? upRate.value : nil,
            downSeries: downSeries.values,
            upSeries: upSeries.values,
            scaleTop: scale.top,
            downloaded: state.connected ? totals.map { max(0, $0.down) } : nil,
            uploaded: state.connected ? totals.map { max(0, $0.up) } : nil
        )
    }

    private static func rate(from old: Int64, to new: Int64, seconds: Double) -> Double {
        let (delta, overflow) = new.subtractingReportingOverflow(old)
        guard !overflow, delta > 0, seconds > 0 else { return 0 }
        return Double(delta) / seconds
    }
}

// MARK: - Details in plain words

/// The folded 详细信息: each line in plain words (APP.md copy rules: no protocol, crypto or
/// product names), and only what the running session reports in `cuven.stats.v1`, never what a
/// setting says; 「—」 when the session has not said. Equatable, so the page republishes it only
/// when a line changes.
struct MonitorDetails: Equatable, Sendable {
    /// 「主线路」, or 「备用线路」 while the fallback carrier is in use.
    var line: String
    /// 「抗量子」 only when the session reports a post-quantum key exchange; 「标准」 for a classical
    /// one.
    var encryption: String
    /// 「1 次」.
    var reconnects: String
    var networkChanges: String
    /// Each protection as the session enforces it.
    var protections: [Protection]

    struct Protection: Equatable, Sendable, Identifiable {
        let id: ProtectionRow.Kind
        let title: String
        let value: String
    }

    static let empty = MonitorDetails(line: "—", encryption: "—", reconnects: "—", networkChanges: "—",
                                      protections: placeholderProtections)

    static func make(_ s: TunnelStatsSnapshot?) -> MonitorDetails {
        guard let s else { return .empty }
        return MonitorDetails(
            line: line(s.carrier),
            encryption: encryption(keyExchange: s.keyExchange, postQuantum: s.protection.postQuantum),
            reconnects: times(s.reconnects),
            networkChanges: s.migrations.map(times) ?? "—",
            protections: protections(ProtectionStatus.live(s))
        )
    }

    static func line(_ carrier: String?) -> String {
        switch carrier {
        case "tcp", "rome-t": "备用线路"
        case "https3", "rome-q", "rome", "udp", "hy2": "主线路"
        default: "—"
        }
    }

    /// From the handshake the session reports: an ML-KEM group is post-quantum. Without a
    /// reported group only a classical or not-applicable report reads 「标准」; anything else is
    /// unknown.
    static func encryption(keyExchange: String?, postQuantum: String) -> String {
        if let keyExchange, !keyExchange.isEmpty {
            return keyExchange.uppercased().contains("MLKEM") ? "抗量子" : "标准"
        }
        switch postQuantum {
        case "classical", "notApplicable": return "标准"
        default: return "—"
        }
    }

    static func times(_ count: Int64) -> String {
        "\(max(0, count)) 次"
    }

    /// The live rows in plain words. Post-quantum is the 加密 line, so it is not repeated.
    static func protections(_ summary: ProtectionSummary) -> [Protection] {
        summary.rows.filter { $0.kind != .postQuantum }.map {
            Protection(id: $0.kind, title: title($0.kind), value: value($0.level))
        }
    }

    /// Before the session reports: the same rows, each 「—」, so opening the fold early shows
    /// nothing that is not true.
    static let placeholderProtections: [Protection] = ProtectionRow.Kind.allCases
        .filter { $0 != .postQuantum && $0 != .obfuscation }
        .map { Protection(id: $0, title: title($0), value: "—") }

    static func title(_ kind: ProtectionRow.Kind) -> String {
        switch kind {
        case .killSwitch: "断线时阻断流量"
        case .bypass: "防止应用绕过"
        case .dns: "加密域名查询"
        case .postQuantum: "抗量子"
        case .obfuscation: "流量伪装"
        case .ipv6: "IPv6 防泄漏"
        }
    }

    static func value(_ level: ProtectionLevel) -> String {
        switch level {
        case .on: "已开启"
        case .partial: "部分"
        case .off: "未开启"
        case .unavailable: "—"
        case .intercepting: "拦截中"
        }
    }
}

/// The running mode for 「保护」: what the session was started with, shown only while connected.
enum MonitorProtectionMode {
    static func title(connected: Bool, smartMode: Bool?, highSecurity: Bool?) -> String {
        guard connected, let smartMode, let highSecurity else { return "—" }
        if smartMode { return "智能模式" }
        return highSecurity ? "高安全模式" : "标准模式"
    }
}
