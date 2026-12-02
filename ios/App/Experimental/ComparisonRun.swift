import Foundation

// 实验性功能 › 对比测试 (ROADMAP16 §4, field A/B protocol): the app alternates arm A (today) and
// arm B (one experimental feature) at the connections it starts, at most one change per 10
// minutes, and keeps a per-arm table: connections, failures, drops, handshake time, TCP switches
// and relay-segment speed. Nothing is uploaded; the owner copies the table by hand. The table
// holds counts and durations only: no server, address, site, key or time of day.
// Foundation only, so the Linux XCTests run it (Tests/ExperimentalTests.swift).

enum ComparisonArm: String, Codable, CaseIterable, Sendable {
    /// Today's behaviour.
    case a
    /// With the feature under test.
    case b

    var other: ComparisonArm { self == .a ? .b : .a }

    var title: String {
        switch self {
        case .a: "A · 现状"
        case .b: "B · 开启"
        }
    }
}

/// One arm's results.
struct ComparisonTally: Equatable, Codable, Sendable {
    /// Times this arm was entered (an alternation).
    var periods = 0
    /// Connections the app started in this arm.
    var connections = 0
    /// Connections that never came up.
    var failures = 0
    /// Connections that came up and were lost without the app stopping them.
    var drops = 0
    /// Start to connected, per connection that came up (the newest `sampleLimit`).
    var handshakeMillis: [Int] = []
    /// Carrier switches (TCP fallback and back) seen in the connection statistics.
    var tcpSwitches: Int64 = 0
    /// Relay-segment speed test results in Mbit/s (the newest `sampleLimit`).
    var relayMbps: [Double] = []
    /// The days this arm ran, as day numbers; only how many there are is shown.
    var days: Set<Int> = []

    static let sampleLimit = 64

    mutating func append(handshake millis: Int) {
        handshakeMillis.append(max(0, millis))
        if handshakeMillis.count > Self.sampleLimit { handshakeMillis.removeFirst() }
    }

    mutating func append(relayMbps value: Double) {
        guard value.isFinite, value >= 0 else { return }
        relayMbps.append(value)
        if relayMbps.count > Self.sampleLimit { relayMbps.removeFirst() }
    }

    var medianHandshakeMillis: Int? { Self.median(handshakeMillis.map(Double.init)).map { Int($0.rounded()) } }
    var medianRelayMbps: Double? { Self.median(relayMbps) }

    static func median(_ values: [Double]) -> Double? {
        guard !values.isEmpty else { return nil }
        let sorted = values.sorted()
        let middle = sorted.count / 2
        return sorted.count % 2 == 1 ? sorted[middle] : (sorted[middle - 1] + sorted[middle]) / 2
    }
}

/// A running comparison of one feature.
struct ComparisonRun: Equatable, Codable, Sendable {
    /// At most one change of arm per this many seconds.
    static let minimumArmInterval: TimeInterval = 600
    /// The protocol asks for this many alternations per arm …
    static let requiredPeriods = 6
    /// … on at least this many days.
    static let requiredDays = 2

    let featureID: String
    let featureTitle: String
    private(set) var arm: ComparisonArm
    /// When the current arm began; nil before the first connection.
    private(set) var armSince: Date?
    private(set) var tallies: [ComparisonArm: ComparisonTally]
    /// The connection being tracked.
    private(set) var pending: Pending?

    struct Pending: Equatable, Codable, Sendable {
        let arm: ComparisonArm
        let startedAt: Date
        var connectedAt: Date?
        /// The highest switch count the statistics showed for this connection.
        var switches: Int64 = 0
    }

    init(feature: ExperimentalFeature) {
        featureID = feature.id
        featureTitle = feature.title
        arm = .a
        tallies = [.a: ComparisonTally(), .b: ComparisonTally()]
    }

    func tally(_ arm: ComparisonArm) -> ComparisonTally { tallies[arm] ?? ComparisonTally() }

    /// The arm of a connection the app starts now: the current one, or the other once
    /// `minimumArmInterval` has passed since it began. A connection still tracked (no end seen)
    /// is closed first as a failure or a drop.
    mutating func start(at now: Date, day: Int) -> ComparisonArm {
        if pending != nil { end(at: now, requestedByApp: false) }
        if let since = armSince {
            if now.timeIntervalSince(since) >= Self.minimumArmInterval {
                arm = arm.other
                armSince = now
                tallies[arm, default: ComparisonTally()].periods += 1
            }
        } else {
            armSince = now
            tallies[arm, default: ComparisonTally()].periods += 1
        }
        tallies[arm, default: ComparisonTally()].connections += 1
        tallies[arm, default: ComparisonTally()].days.insert(day)
        pending = Pending(arm: arm, startedAt: now)
        return arm
    }

    /// The tracked connection came up.
    mutating func connected(at now: Date) {
        guard var current = pending, current.connectedAt == nil else { return }
        current.connectedAt = now
        tallies[current.arm, default: ComparisonTally()]
            .append(handshake: Int((now.timeIntervalSince(current.startedAt) * 1000).rounded()))
        pending = current
    }

    /// A statistics snapshot of the tracked connection: its carrier switch count so far.
    mutating func observe(switches: Int64) {
        guard var current = pending, current.connectedAt != nil else { return }
        current.switches = max(current.switches, switches)
        pending = current
    }

    /// A relay-segment speed test finished during the tracked connection.
    mutating func observe(relayMbps: Double) {
        guard let current = pending, current.connectedAt != nil else { return }
        tallies[current.arm, default: ComparisonTally()].append(relayMbps: relayMbps)
    }

    /// The tracked connection ended: a failure when it never came up, a drop when it came up
    /// and the app did not stop it.
    mutating func end(at now: Date, requestedByApp: Bool) {
        guard let current = pending else { return }
        pending = nil
        if current.connectedAt == nil {
            // A start the app itself cancelled is neither a failure nor a connection.
            if requestedByApp {
                tallies[current.arm, default: ComparisonTally()].connections -= 1
            } else {
                tallies[current.arm, default: ComparisonTally()].failures += 1
            }
            return
        }
        tallies[current.arm, default: ComparisonTally()].tcpSwitches += current.switches
        if !requestedByApp { tallies[current.arm, default: ComparisonTally()].drops += 1 }
    }

    /// Both arms reached the protocol's alternations and days.
    var isComplete: Bool {
        ComparisonArm.allCases.allSatisfy {
            tally($0).periods >= Self.requiredPeriods && tally($0).days.count >= Self.requiredDays
        }
    }

    /// 「还需 A 3 轮、B 4 轮，至少 2 天」, or nil once complete.
    var remainingText: String? {
        guard !isComplete else { return nil }
        let parts = ComparisonArm.allCases.compactMap { arm -> String? in
            let left = Self.requiredPeriods - tally(arm).periods
            return left > 0 ? "\(arm.rawValue.uppercased()) \(left) 轮" : nil
        }
        let days = ComparisonArm.allCases.map { tally($0).days.count }.min() ?? 0
        var text = parts.isEmpty ? "" : "还需 " + parts.joined(separator: "、")
        if days < Self.requiredDays {
            text += (text.isEmpty ? "还需" : "，") + "在至少 \(Self.requiredDays) 天里进行"
        }
        return text
    }

    /// One line of the table: a measure and its value in each arm.
    struct Row: Equatable, Sendable {
        let title: String
        let a: String
        let b: String
    }

    /// The table, as the page shows it and the report copies it.
    var rows: [Row] {
        let a = tally(.a), b = tally(.b)
        func ms(_ value: Int?) -> String { value.map { "\($0) ms" } ?? "—" }
        func mbps(_ value: Double?) -> String { value.map { String(format: "%.1f Mbit/s", $0) } ?? "—" }
        return [
            Row(title: "轮次", a: "\(a.periods)", b: "\(b.periods)"),
            Row(title: "连接", a: "\(a.connections)", b: "\(b.connections)"),
            Row(title: "失败", a: "\(a.failures)", b: "\(b.failures)"),
            Row(title: "中断", a: "\(a.drops)", b: "\(b.drops)"),
            Row(title: "握手中位数", a: ms(a.medianHandshakeMillis), b: ms(b.medianHandshakeMillis)),
            Row(title: "TCP 切换", a: "\(a.tcpSwitches)", b: "\(b.tcpSwitches)"),
            Row(title: "中转测速中位数", a: mbps(a.medianRelayMbps), b: mbps(b.medianRelayMbps)),
            Row(title: "天数", a: "\(a.days.count)", b: "\(b.days.count)"),
        ]
    }

    /// The table the owner copies: plain text, counts and durations only.
    func report(appVersion: String) -> String {
        var lines = [
            "Cuven Solomon 对比测试",
            "功能：\(featureTitle)（\(featureID)）",
            "应用：\(appVersion)",
            "状态：" + (remainingText ?? "已完成"),
            "项目\tA 现状\tB 开启",
        ]
        lines += rows.map { "\($0.title)\t\($0.a)\t\($0.b)" }
        return lines.joined(separator: "\n")
    }

    /// The day number of `date` in `calendar` (its ordinal in the era), so arms count days
    /// without keeping dates.
    static func day(of date: Date, calendar: Calendar = .current) -> Int {
        calendar.ordinality(of: .day, in: .era, for: date) ?? 0
    }
}
