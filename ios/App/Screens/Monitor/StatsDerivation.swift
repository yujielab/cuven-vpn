import Foundation

// What 监控 derives from consecutive `cuven.stats.v1` snapshots (SPEC-UI §7.6). Pure value types,
// Foundation only; the tunnel extension sends cumulative counters and the app computes rates,
// history and the traffic composition. Nothing here is persisted.

/// Payload rates in bytes per second.
struct TrafficRates: Equatable, Sendable {
    let up: Double
    let down: Double
}

/// One point of the throughput history; `t` is the snapshot's uptime clock in milliseconds.
struct RateSample: Equatable, Sendable, Identifiable {
    let t: Int64
    let up: Double
    let down: Double

    var id: Int64 { t }
}

/// Rates and the 60-second history from consecutive snapshots of one tunnel session.
///
/// Rules (SPEC-UI §7.6, all tested):
/// 1. A snapshot with `v` above `supportedVersion` is ignored; nothing changes.
/// 2. The first snapshot, or one from another session, starts over: no rates, empty history.
/// 3. A clock step of 0 or less, or more than `maxGapMillis`, also starts over.
/// 4. Otherwise rate = max(0, Δpayload) × 1000 / Δt per direction; the sample is appended and
///    the history keeps the newest `historyLimit` samples. Counters are never trusted to be
///    monotonic: a decrease counts as 0.
struct StatsAccumulator: Sendable {
    static let supportedVersion = TunnelStatsSnapshot.currentVersion
    static let historyLimit = 60
    static let maxGapMillis: Int64 = 3000

    private(set) var latest: TunnelStatsSnapshot?
    private(set) var rates: TrafficRates?
    private(set) var history: [RateSample] = []

    init() {}

    mutating func ingest(_ s: TunnelStatsSnapshot) {
        guard s.v <= Self.supportedVersion else { return }
        guard let previous = latest, previous.session == s.session else {
            startOver(at: s)
            return
        }
        let (elapsed, overflow) = s.t.subtractingReportingOverflow(previous.t)
        guard !overflow, elapsed > 0, elapsed <= Self.maxGapMillis else {
            startOver(at: s)
            return
        }
        let up = Self.rate(from: previous.up.payload, to: s.up.payload, millis: elapsed)
        let down = Self.rate(from: previous.down.payload, to: s.down.payload, millis: elapsed)
        rates = TrafficRates(up: up, down: down)
        history.append(RateSample(t: s.t, up: up, down: down))
        if history.count > Self.historyLimit {
            history.removeFirst(history.count - Self.historyLimit)
        }
        latest = s
    }

    /// Drops the rates and history but keeps the latest snapshot (the next one starts over anyway
    /// when it comes more than `maxGapMillis` later).
    mutating func clearHistory() {
        rates = nil
        history = []
    }

    mutating func reset() {
        latest = nil
        rates = nil
        history = []
    }

    private mutating func startOver(at s: TunnelStatsSnapshot) {
        latest = s
        rates = nil
        history = []
    }

    private static func rate(from old: Int64, to new: Int64, millis: Int64) -> Double {
        let (delta, overflow) = new.subtractingReportingOverflow(old)
        guard !overflow, delta > 0, millis > 0 else { return 0 }
        return Double(delta) * 1000 / Double(millis)
    }
}

/// How the bytes on the wire divide up, for Cuven Solomon over a measured carrier (SPEC-UI §7.6,
/// CRITIQUE-UI I4). Hysteria 2 and the legacy UDP carrier get no composition: there the inner
/// bytes are not comparable with the wire bytes.
struct TrafficComposition: Equatable, Sendable {
    enum Part: String, Sendable, CaseIterable {
        case payload, padding, cover, overhead
    }

    struct Segment: Equatable, Sendable, Identifiable {
        let part: Part
        let label: String
        let bytes: Int64
        /// Share of `max(wire, payload + padding + cover)`.
        let fraction: Double

        var id: Part { part }
    }

    /// Both directions' carrier bytes.
    let totalWireBytes: Int64
    /// In `Part` order. Padding and cover appear only when they are reported and nonzero.
    let segments: [Segment]
    /// The core reports padding on its own, so the overhead segment is protocol overhead only
    /// (「协议开销」); otherwise padding is inside it (「协议开销与填充」).
    let paddingReported: Bool

    /// Padding or cover traffic is part of the total (phase 2, obfuscation).
    var hasObfuscationTraffic: Bool {
        segments.contains { $0.part == .padding || $0.part == .cover }
    }

    static func make(_ s: TunnelStatsSnapshot) -> TrafficComposition? {
        guard s.transport == VPNTransport.cuvenWG.rawValue,
              s.carrier == "https3" || s.carrier == "tcp",
              let upWire = s.up.wire, let downWire = s.down.wire else { return nil }
        let wire = sum(upWire, downWire)
        guard wire > 0 else { return nil }

        let payload = sum(s.up.payload, s.down.payload)
        let padding = sum(s.up.padding ?? 0, s.down.padding ?? 0)
        let cover = sum(s.up.cover ?? 0, s.down.cover ?? 0)
        let carried = sum(sum(payload, padding), cover)
        let overhead = max(0, wire - min(carried, wire))
        let denominator = Double(max(wire, carried))

        // Phase 1 reports no padding: its bytes are inside the overhead.
        let paddingReported = s.up.padding != nil || s.down.padding != nil
        var segments = [Segment(part: .payload, label: "真实流量", bytes: payload,
                                fraction: Double(payload) / denominator)]
        if padding > 0 {
            segments.append(Segment(part: .padding, label: "填充", bytes: padding,
                                    fraction: Double(padding) / denominator))
        }
        if cover > 0 {
            segments.append(Segment(part: .cover, label: "掩护流量", bytes: cover,
                                    fraction: Double(cover) / denominator))
        }
        segments.append(Segment(part: .overhead, label: paddingReported ? "协议开销" : "协议开销与填充",
                                bytes: overhead, fraction: Double(overhead) / denominator))
        return TrafficComposition(totalWireBytes: wire, segments: segments, paddingReported: paddingReported)
    }

    /// Saturating sum of two counters; negative counters count as 0.
    private static func sum(_ a: Int64, _ b: Int64) -> Int64 {
        let (total, overflow) = max(0, a).addingReportingOverflow(max(0, b))
        return overflow ? Int64.max : total
    }
}

/// User-facing names of the carrier the tunnel runs over (the extension reports
/// `https3` / `tcp` / `udp` / `hy2`, and for Cuven Rome `rome-q` / `rome-t` / `rome`; anything else
/// is unknown).
enum CarrierLabel {
    /// The 通道 chip: 「HTTP/3 · QUIC」, 「TLS · TCP 备用通道」, 「UDP（旧版）」, 「QUIC」, Rome's
    /// 「HTTP/3 · QUIC」 or 「HTTP/2 · TLS · TCP」; nil when unknown (Rome between connections too).
    static func chip(_ carrier: String?) -> String? {
        switch carrier {
        case "https3", "rome-q": "HTTP/3 · QUIC"
        case "tcp": "TLS · TCP 备用通道"
        case "rome-t": "HTTP/2 · TLS · TCP"
        case "udp": "UDP（旧版）"
        case "hy2": "QUIC"
        default: nil
        }
    }

    /// The route name: 「Cuven Solomon · HTTPS/3」, 「Cuven Solomon · TCP」, 「Hysteria 2」…
    static func route(_ transport: VPNTransport, carrier: String?) -> String {
        switch transport {
        case .hy2:
            return VPNTransport.hy2.title
        case .cuvenWG:
            let name = VPNTransport.cuvenWG.title
            switch carrier {
            case "https3": return "\(name) · HTTPS/3"
            case "tcp": return "\(name) · TCP"
            case "udp": return "\(name) · UDP（旧版）"
            default: return name
            }
        case .rome:
            let name = VPNTransport.rome.title
            switch carrier {
            case "rome-q": return "\(name) · HTTP/3"
            case "rome-t": return "\(name) · TCP"
            default: return name
            }
        }
    }

    /// The carrier a saved profile starts with: "https3", "udp", "rome" or "hy2".
    static func expected(_ transport: VPNTransport, https3: Bool) -> String {
        switch transport {
        case .hy2: "hy2"
        case .rome: "rome"
        case .cuvenWG: https3 ? "https3" : "udp"
        }
    }

    /// The caption of the encrypted link in the path diagram.
    static func flowCaption(_ carrier: String?) -> String {
        switch carrier {
        case "https3": "HTTP/3 · TLS 1.3"
        case "tcp": "TLS 1.3 · TCP"
        case "rome-q": "HTTP/3 · TLS 1.3"
        case "rome-t": "HTTP/2 · TLS 1.3 · TCP"
        case "udp": "WireGuard · UDP"
        case "hy2": "QUIC · TLS 1.3"
        default: "加密通道"
        }
    }

    /// The path diagram for VoiceOver. Cuven Solomon encrypts up to the server only.
    static func spokenFlow(_ transport: VPNTransport, carrier: String?) -> String {
        "本机到 \(transport.title) 服务器：\(flowCaption(carrier)) 加密。服务器到网站：由网站的 HTTPS 保护。"
    }
}

/// When 监控 polls the extension for statistics (DESIGN-UI §6.1, SPEC-UI §10.5; COST-5a's UI
/// sampling): only while the tunnel is live (connected or reasserting), the scene is active and 监控
/// is the visible section. 诊断 and 扩展资源 read once on open and on ↻, and never poll.
struct MonitorPollKey: Equatable {
    let live: Bool
    let active: Bool
    let visible: Bool

    var polls: Bool { live && active && visible }
}
