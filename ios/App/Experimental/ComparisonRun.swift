import Foundation

// 实验性功能 › 对比测试 (ROADMAP16 §4, field A/B protocol): the app alternates arm A (today) and
// arm B (one experimental feature) at the connections it starts, at most one change per 10
// minutes, and keeps a per-arm table: connections, failures, drops, handshake time, TCP switches
// and relay-segment speed. Nothing is uploaded; the owner copies the table by hand. The table
// holds counts and durations only: no server, address, site, key, date or time of day. Between
// launches it is kept as a `ComparisonRecord` (the feature id, the per-arm aggregates and an opaque
// keyed token of each arm's latest day; the lead approved this storage, 2026-12-02).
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
    /// Times this arm was entered and at least one of its connections came up (an alternation).
    var periods = 0
    /// Connections the app started in this arm.
    var connections = 0
    /// Connections that never came up.
    var failures = 0
    /// Connections that came up and were lost without the app stopping them.
    var drops = 0
    /// Start to connected, per connection that came up (the newest `sampleLimit`).
    var handshakeMillis: [Int] = []
    /// Swaps from HTTPS/3 to the TCP carrier, as far as the statistics were read (only while 监控
    /// is open).
    var tcpSwitches: Int64 = 0
    /// Relay-segment speed test results in Mbit/s (the newest `sampleLimit`).
    var relayMbps: [Double] = []
    /// 唤醒后立即重连's runs only (nil otherwise, and absent from the record): wakes while the
    /// connection ran Cuven Solomon with a usable path, and the core's wake redials (nil until the core
    /// counts them), as far as the statistics were read.
    var solomonWakes: Int64?
    var wakeRedials: Int64?
    /// Connections of a gated run (`ComparisonRun.gated`) that came up but, by every reading, never ran
    /// what the run compares: a fallback to Hysteria 2 or to the TCP carrier, or arm B's feature not on.
    var notCounted: Int?
    /// Recorded before connections were checked for that (record version < 4) in a run of a Cuven
    /// Solomon feature: some may have run on Hysteria 2. The report says so; nothing is guessed.
    var fallbackUnchecked: Bool?
    /// Some connection of this arm counted wakes but no redials (an extension or core from before the
    /// redial counter, e.g. a run spanning that update): its redial total is partial, never shown.
    var wakeRedialsPartial: Bool?
    /// On how many days a connection of this arm came up.
    var dayCount = 0
    /// An opaque token of the latest of those days (an HMAC of the day under a key kept on this
    /// device, ComparisonRecorder), so a day is counted once without keeping a date.
    var lastDay: String?

    mutating func count(day: String) {
        guard day != lastDay else { return }
        dayCount += 1
        lastDay = day
    }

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
struct ComparisonRun: Equatable, Sendable {
    /// At most one change of arm per this many seconds.
    static let minimumArmInterval: TimeInterval = 600
    /// The protocol asks for this many alternations per arm …
    static let requiredPeriods = 6
    /// … on at least this many days.
    static let requiredDays = 2

    let featureID: String
    let featureTitle: String
    /// The other choices of the feature's picker (隧道拥塞控制), which a saved configuration must not
    /// turn on for arm A to be today's behaviour; empty for a switch.
    let alternatives: [String]
    /// What arm B does beyond the feature's own ⓘ, shown with the run and in the report: 提前安装隧道设置
    /// holds traffic while a connection is being made.
    var armNote: String? { featureID == "early-settings" ? "B 组：此组在连接建立前会暂停网络" : nil }
    /// The run counts wakes and their redials (唤醒后立即重连, DESIGN19 REL-B).
    var countsWakes: Bool { featureID == Self.wakeRedial }
    static let wakeRedial = "wake-redial"
    /// The carrier the comparison counts on: "https3" for a feature that needs it (隧道拥塞控制,
    /// TCP 分段适配; DESIGN17 A7d), whose arms differ only there. A connection of such a run counts
    /// (its period, day and handshake) once a statistics reading shows it on that carrier, and only
    /// speed tests made while it is there are kept. nil: every connection counts when it comes up.
    let carrierOnly: String?
    /// The feature needs Cuven Solomon (`requires` "cuven"): a connection counts only once a reading
    /// shows it on WireGuard (not after a fallback to Hysteria 2) and, in arm B, with the feature on.
    let solomonOnly: Bool
    /// A connection counts only once a statistics reading shows it running what the run compares.
    var gated: Bool { carrierOnly != nil || solomonOnly }
    private(set) var arm: ComparisonArm
    /// When the current arm began; nil before the first connection.
    private(set) var armSince: Date?
    /// A connection of the current arm came up, so the arm's period counts.
    private(set) var armCounted = false
    private(set) var tallies: [ComparisonArm: ComparisonTally]
    /// The connection being tracked.
    private(set) var pending: Pending?

    struct Pending: Equatable, Sendable {
        let arm: ComparisonArm
        let startedAt: Date
        var connectedAt: Date?
        /// The highest switch count the statistics showed for this connection.
        var switches: Int64 = 0
        /// The highest Solomon wake count, and core wake redial count (nil until counted), the statistics
        /// showed for this connection.
        var wakes: Int64 = 0
        /// nil until the core counts wake redials.
        var wakeRedials: Int64?
        /// A statistics reading with the wake counts arrived for this connection.
        var sawWakes = false
        /// The day token of when it came up, until it counts (`carrierOnly`).
        var day: String?
        /// Its period, day and handshake were counted.
        var counted = false
        /// The carrier the latest statistics reading showed.
        var carrier: String?
        /// The latest reading showed it running what the run compares (`qualifies`).
        var qualifies = false
        /// A statistics reading arrived for it.
        var read = false
        /// A speed test started while the latest reading showed the run's carrier: the switch
        /// count of that reading (`relayStarted`).
        var relaySwitches: Int64?
    }

    /// HTTP/3 for the features whose arms differ only on that carrier: a choice of 隧道拥塞控制,
    /// TCP 分段适配 (DESIGN17 A7d) and TCP 加速 (TCP-TERM, negotiated only by the HTTPS/3 carrier). Never for a feature whose effect includes leaving HTTP/3 (QUIC
    /// 握手伪装 falls back to TCP when it cannot apply), whose TCP connections are the result.
    static func carrierOnly(_ feature: ExperimentalFeature) -> String? {
        guard feature.requires.contains("https3") else { return nil }
        return !feature.alternatives.isEmpty || ["segment-fit", "tcp-term"].contains(feature.id) ? "https3" : nil
    }

    init(feature: ExperimentalFeature) {
        featureID = feature.id
        featureTitle = feature.title
        alternatives = feature.alternatives
        carrierOnly = Self.carrierOnly(feature)
        solomonOnly = feature.requires.contains("cuven")
        arm = .a
        tallies = [.a: ComparisonTally(), .b: ComparisonTally()]
    }

    /// The run of a stored record, for `feature` (whose id the record names), at `now`. The record
    /// keeps no time: the current arm counts as begun now, so it changes 10 minutes later at the
    /// earliest, and no connection is being tracked.
    init?(record: ComparisonRecord, feature: ExperimentalFeature, now: Date) {
        guard ComparisonRecord.readable.contains(record.v), record.feature == feature.id else { return nil }
        var record = record
        if record.v < 3 {
            // The app-side redial counts go; an arm that already counted Solomon wakes can never get a
            // complete core redial total for the run.
            record.a.wakeRedials = nil
            record.b.wakeRedials = nil
            if (record.a.solomonWakes ?? 0) > 0 { record.a.wakeRedialsPartial = true }
            if (record.b.solomonWakes ?? 0) > 0 { record.b.wakeRedialsPartial = true }
        }
        if record.v < 4 && feature.requires.contains("cuven") {
            // Connections were counted without checking for a fallback to Hysteria 2 (or, in arm B,
            // that the feature was on): an arm that counted any is marked, not guessed at.
            if record.a.connections > 0 { record.a.fallbackUnchecked = true }
            if record.b.connections > 0 { record.b.fallbackUnchecked = true }
        }
        record.v = ComparisonRecord.version
        featureID = feature.id
        featureTitle = feature.title
        alternatives = feature.alternatives
        carrierOnly = Self.carrierOnly(feature)
        solomonOnly = feature.requires.contains("cuven")
        arm = record.armB ? .b : .a
        armSince = now
        armCounted = record.armCounted
        tallies = [.a: record.a, .b: record.b]
    }

    /// What is kept between launches.
    var record: ComparisonRecord {
        ComparisonRecord(feature: featureID, armB: arm == .b, armCounted: armCounted, a: tally(.a), b: tally(.b))
    }

    func tally(_ arm: ComparisonArm) -> ComparisonTally { tallies[arm] ?? ComparisonTally() }

    /// The arm of a connection the app starts now: the current one, or the other once
    /// `minimumArmInterval` has passed since it began. A connection still tracked (no end seen)
    /// is closed first as a failure or a drop.
    mutating func start(at now: Date) -> ComparisonArm {
        if pending != nil { end(at: now, requestedByApp: false) }
        if let since = armSince {
            // An arm changes only after one of its connections came up.
            if armCounted && now.timeIntervalSince(since) >= Self.minimumArmInterval {
                arm = arm.other
                armSince = now
                armCounted = false
            }
        } else {
            armSince = now
        }
        // A gated run counts a connection only once it counts or fails, so one the app never saw end
        // (a relaunch) leaves nothing behind.
        if !gated { tallies[arm, default: ComparisonTally()].connections += 1 }
        pending = Pending(arm: arm, startedAt: now)
        return arm
    }

    /// The arm `start(at:)` would choose now, without starting anything.
    func nextArm(at now: Date) -> ComparisonArm {
        guard let since = armSince, armCounted, now.timeIntervalSince(since) >= Self.minimumArmInterval else {
            return arm
        }
        return arm.other
    }

    /// When the next connection may use the other arm; nil when it already would, or before an
    /// arm counts.
    func armChange(after now: Date) -> Date? {
        guard let since = armSince, armCounted else { return nil }
        let change = since + Self.minimumArmInterval
        return change > now ? change : nil
    }

    /// The tracked connection came up on `day`. It counts now, or for a `carrierOnly` run once a
    /// reading shows it on that carrier (`observe(carrier:)`).
    mutating func connected(at now: Date, day: String) {
        guard var current = pending, current.connectedAt == nil else { return }
        current.connectedAt = now
        current.day = day
        pending = current
        if !gated { countPending() }
    }

    /// Counts the tracked connection's period, day and handshake, once.
    private mutating func countPending() {
        guard var current = pending, let connectedAt = current.connectedAt, !current.counted else { return }
        current.counted = true
        if gated { tallies[current.arm, default: ComparisonTally()].connections += 1 }
        if current.arm == arm && !armCounted {
            armCounted = true
            tallies[arm, default: ComparisonTally()].periods += 1
        }
        if let day = current.day { tallies[current.arm, default: ComparisonTally()].count(day: day) }
        tallies[current.arm, default: ComparisonTally()]
            .append(handshake: Int((connectedAt.timeIntervalSince(current.startedAt) * 1000).rounded()))
        current.day = nil
        pending = current
    }

    /// Whether the tracked connection's speed tests and switches count: it counted, and for a
    /// `carrierOnly` run the latest reading shows it on that carrier.
    var pendingCounts: Bool {
        guard let current = pending, current.counted else { return false }
        return !gated || current.qualifies
    }

    /// A statistics snapshot of the tracked connection: its carrier switch count so far.
    mutating func observe(switches: Int64) {
        guard var current = pending, current.connectedAt != nil else { return }
        current.switches = max(current.switches, switches)
        pending = current
    }

    /// A statistics snapshot of the tracked connection: its Solomon wakes and their redials so far.
    mutating func observe(wakes: Int64, redials: Int64?) {
        guard countsWakes, var current = pending, current.connectedAt != nil else { return }
        current.wakes = max(current.wakes, wakes)
        current.sawWakes = true
        if let redials { current.wakeRedials = max(current.wakeRedials ?? 0, redials) }
        pending = current
    }

    /// A statistics snapshot of the tracked connection: the carrier it runs on now (nil while no
    /// engine runs), its transport ("cuvenWG" | "hy2") and the 实验性功能 ids on for the session (nil
    /// from an extension that predates them). A gated run counts the connection once a reading shows
    /// it running what the run compares: the run's carrier, WireGuard for a Cuven Solomon feature, and
    /// in arm B the feature on.
    mutating func observe(carrier: String?, transport: String? = nil, experiments: [String]? = nil) {
        guard var current = pending, current.connectedAt != nil else { return }
        current.carrier = carrier
        current.read = true
        var qualifies = carrierOnly == nil || carrier == carrierOnly
        if solomonOnly {
            qualifies = qualifies && carrier != nil && transport == VPNTransport.cuvenWG.rawValue
                && (current.arm == .a || experiments?.contains(featureID) == true)
        }
        current.qualifies = qualifies
        pending = current
        if gated && qualifies { countPending() }
    }

    /// When the tracked connection started: tells it apart from a later one.
    var pendingStart: Date? { pending?.startedAt }

    /// A relay-segment speed test starts during the tracked connection. For a `carrierOnly` run
    /// its result will count only if the reading before it showed the run's carrier and the one
    /// after it still does, with no carrier switch in between.
    mutating func relayStarted() {
        guard var current = pending else { return }
        current.relaySwitches = gated && pendingCounts ? current.switches : nil
        pending = current
    }

    /// A relay-segment speed test finished during the tracked connection (`startedAt`, when given:
    /// only if it is still that connection).
    mutating func observe(relayMbps: Double, startedAt: Date? = nil) {
        guard var current = pending, pendingCounts, startedAt == nil || startedAt == current.startedAt else { return }
        if gated {
            let before = current.relaySwitches
            current.relaySwitches = nil
            pending = current
            guard let before, before == current.switches else { return }
        }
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
                if !gated { tallies[current.arm, default: ComparisonTally()].connections -= 1 }
            } else {
                if gated { tallies[current.arm, default: ComparisonTally()].connections += 1 }
                tallies[current.arm, default: ComparisonTally()].failures += 1
            }
            return
        }
        // Up, but never seen running what the run compares (a fallback, or arm B's feature off):
        // not part of the comparison, and counted as such when a reading showed it.
        guard current.counted else {
            if gated && current.read {
                tallies[current.arm, default: ComparisonTally()].notCounted =
                    (tallies[current.arm]?.notCounted ?? 0) + 1
            }
            return
        }
        tallies[current.arm, default: ComparisonTally()].tcpSwitches += current.switches
        if countsWakes {
            var tally = tallies[current.arm, default: ComparisonTally()]
            tally.solomonWakes = (tally.solomonWakes ?? 0) + current.wakes
            if let redials = current.wakeRedials {
                tally.wakeRedials = (tally.wakeRedials ?? 0) + redials
            } else if current.sawWakes {
                tally.wakeRedialsPartial = true
            }
            tallies[current.arm] = tally
        }
        if !requestedByApp { tallies[current.arm, default: ComparisonTally()].drops += 1 }
    }

    /// Both arms reached the protocol's alternations and days.
    var isComplete: Bool {
        ComparisonArm.allCases.allSatisfy {
            tally($0).periods >= Self.requiredPeriods && tally($0).dayCount >= Self.requiredDays
        }
    }

    /// 「还需 A 3 轮、B 4 轮，至少 2 天」, or nil once complete.
    var remainingText: String? {
        guard !isComplete else { return nil }
        let parts = ComparisonArm.allCases.compactMap { arm -> String? in
            let left = Self.requiredPeriods - tally(arm).periods
            return left > 0 ? "\(arm.rawValue.uppercased()) \(left) 轮" : nil
        }
        let days = ComparisonArm.allCases.map { tally($0).dayCount }.min() ?? 0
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
        var rows = [
            Row(title: "轮次", a: "\(a.periods)", b: "\(b.periods)"),
            Row(title: "连接", a: "\(a.connections)", b: "\(b.connections)"),
            Row(title: "失败", a: "\(a.failures)", b: "\(b.failures)"),
            Row(title: "中断", a: "\(a.drops)", b: "\(b.drops)"),
            Row(title: "握手中位数", a: ms(a.medianHandshakeMillis), b: ms(b.medianHandshakeMillis)),
            Row(title: "TCP 切换", a: "\(a.tcpSwitches)", b: "\(b.tcpSwitches)"),
            Row(title: "中转测速中位数", a: mbps(a.medianRelayMbps), b: mbps(b.medianRelayMbps)),
            Row(title: "天数", a: "\(a.dayCount)", b: "\(b.dayCount)"),
        ]
        if gated, (a.notCounted ?? 0) + (b.notCounted ?? 0) > 0 {
            rows.append(Row(title: "因回退或功能未生效未计入", a: "\(a.notCounted ?? 0)", b: "\(b.notCounted ?? 0)"))
        }
        if countsWakes {
            rows.append(Row(title: "唤醒（Solomon）", a: "\(a.solomonWakes ?? 0)", b: "\(b.solomonWakes ?? 0)"))
            // Only with complete counts in both arms: one arm's (or a partial) number against
            // another would mislead.
            if let ra = a.wakeRedials, let rb = b.wakeRedials, a.wakeRedialsPartial != true, b.wakeRedialsPartial != true {
                rows.append(Row(title: "唤醒后重连", a: "\(ra)", b: "\(rb)"))
            }
        }
        return rows
    }

    /// The table the owner copies: plain text, counts and durations only.
    func report(appVersion: String) -> String {
        var lines = [
            "Cuven Solomon 对比测试",
            "功能：\(featureTitle)（\(featureID)）",
            "应用：\(appVersion)",
            "状态：" + (remainingText ?? "已完成"),
        ]
        if carrierOnly == "https3" {
            lines.append("只计入在 HTTP/3 通道上的连接；中转测速只计入开始前和结束后都在 HTTP/3 上、其间未切换通道的结果")
        }
        if solomonOnly {
            lines.append("只计入在 Cuven Solomon（WireGuard）上运行、且 B 组开启了该功能的连接；回退到 Hysteria 2 的连接不计入")
        }
        if tally(.a).fallbackUnchecked == true || tally(.b).fallbackUnchecked == true {
            lines.append("更新前记录的连接未区分是否回退到 Hysteria 2，可能包含未运行该功能的连接")
        }
        if let armNote { lines.append(armNote) }
        if countsWakes {
            lines.append("唤醒只计入连接在 Cuven Solomon 上且有可用网络时的唤醒（智能模式切到 Hysteria 2 时不计）；只统计读到的部分")
        }
        lines.append("项目\tA 现状\tB 开启")
        lines += rows.map { "\($0.title)\t\($0.a)\t\($0.b)" }
        return lines.joined(separator: "\n")
    }

    /// The day number of `date` in `calendar`'s time zone, so arms count days without keeping
    /// dates: 1 for 0001-01-01 of the proleptic Gregorian calendar, by arithmetic on the local date
    /// whatever calendar the user chose. It replaces `ordinality(of: .day, in: .era)` in the user's
    /// calendar, which could take minutes on iOS 18 and stalled CI. The numbers are not the old
    /// ones in every case: with a Japanese, Buddhist, ROC, Hebrew, Islamic or Persian calendar the
    /// old ordinal in the era differs, and for Gregorian the equality was checked only against
    /// Linux Foundation. A run that spans the update may therefore count one extra day per arm.
    static func day(of date: Date, calendar: Calendar = .current) -> Int {
        var gregorian = Calendar(identifier: .gregorian)
        gregorian.timeZone = calendar.timeZone
        let parts = gregorian.dateComponents([.year, .month, .day], from: date)
        guard let year = parts.year, let month = parts.month, let day = parts.day else { return 0 }
        return daysFromCivil(year: year, month: month, day: day) - daysFromCivil(year: 1, month: 1, day: 1) + 1
    }

    /// Days from 1970-01-01 to a proleptic Gregorian date (H. Hinnant's days_from_civil).
    static func daysFromCivil(year: Int, month: Int, day: Int) -> Int {
        let y = month <= 2 ? year - 1 : year
        let era = (y >= 0 ? y : y - 399) / 400
        let yearOfEra = y - era * 400
        let dayOfYear = (153 * (month > 2 ? month - 3 : month + 9) + 2) / 5 + day - 1
        let dayOfEra = yearOfEra * 365 + yearOfEra / 4 - yearOfEra / 100 + dayOfYear
        return era * 146_097 + dayOfEra - 719_468
    }
}

/// 对比测试 as kept between launches: the feature id, the current arm and the per-arm aggregates.
/// The id is its only text; there is no name, address, key, time or traffic content.
struct ComparisonRecord: Codable, Equatable, Sendable {
    /// 2: the latest day is a keyed token, never a day number (records of version 1 are dropped).
    /// 4: a Cuven Solomon feature's connections count only on WireGuard with arm B's feature on.
    static let version = 4
    /// Records of version 2 are still read: their wake redial counts were the extension's own (before
    /// the core owned the redial, DESIGN19 REL-B) and are dropped, so a run that spans the update never
    /// compares them with the core's.
    /// Records of version 3 are read with arms of a Cuven Solomon feature marked `fallbackUnchecked`.
    static let readable: Set<Int> = [2, 3, 4]

    var v = Self.version
    var feature: String
    var armB: Bool
    var armCounted: Bool
    /// The configuration changed during the run; it counts nothing more.
    var paused = false
    var a: ComparisonTally
    var b: ComparisonTally

    /// Encoded form; nil only if encoding fails.
    var encoded: Data? { try? JSONEncoder().encode(self) }

    /// A stored record, or nil when it is malformed, of another version, or larger than expected.
    static func decode(_ data: Data) -> ComparisonRecord? {
        guard data.count <= 16 << 10 else { return nil }
        return try? JSONDecoder().decode(Self.self, from: data)
    }
}
