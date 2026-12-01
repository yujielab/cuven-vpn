import Foundation

// Block B of 诊断 (RESEARCH7-ipc-verdict §5): how the app's provider messages ended in this app
// process, per kind, with nil and empty data kept apart. Pure values, Foundation only. The counts
// live in memory only; nothing is logged or stored, and no message content is kept.

/// The provider messages the app sends, one row each on 诊断.
enum ProviderMessageKind: String, CaseIterable, Sendable {
    case ping
    case stats
    /// 监控's check whether an extension that does not answer `cuven.stats.v1` answers
    /// `cuven.active-transport` (StatsProbePolicy). Same bytes as `activeTransport`; the caller
    /// names the kind.
    case probe
    /// `cuven.active-transport` when the tunnel connects.
    case activeTransport
    /// `cuven.notify.prefs` and `cuven.notify.stop-intent`.
    case notify
    case exemptSettings
    case capture
    case other

    /// The kind of `message`, from its name or prefix alone (no JSON is decoded).
    init(message: Data) {
        if message == ExtensionPing.messageData {
            self = .ping
        } else if message == TunnelStatsSnapshot.messageData {
            self = .stats
        } else if message == Data(AppMessageRoute.activeTransportName.utf8) {
            self = .activeTransport
        } else if message.starts(with: Data(CaptureMessage.prefix.utf8)) {
            self = .capture
        } else if message.starts(with: Data(ExemptionMessage.settingsPrefix.utf8)) {
            self = .exemptSettings
        } else if message.starts(with: Data("cuven.notify.".utf8)) {
            self = .notify
        } else {
            self = .other
        }
    }

    var title: String {
        switch self {
        case .ping: "ping"
        case .stats: "统计"
        case .probe: "旧版扩展检查"
        case .activeTransport: "当前协议"
        case .notify: "通知设置"
        case .exemptSettings: "例外规则"
        case .capture: "例外采集"
        case .other: "其他"
        }
    }
}

/// How one request ended, as 诊断 counts it.
enum ProviderOutcomeClass: String, Equatable, Sendable {
    /// Data with at least one byte.
    case reply
    /// The system called back with nil.
    case nilReply
    /// The system called back with empty data.
    case emptyData
    case timeout
    case sendFailed
    case noTunnelSession

    init(_ outcome: ProviderMessageOutcome) {
        switch outcome {
        case .reply(let data): self = data.isEmpty ? .emptyData : .reply
        case .nilReply: self = .nilReply
        case .timedOut: self = .timeout
        case .sendFailed: self = .sendFailed
        case .noTunnelSession: self = .noTunnelSession
        }
    }

    var title: String {
        switch self {
        case .reply: "回复"
        case .nilReply: "nil"
        case .emptyData: "空数据"
        case .timeout: "超时"
        case .sendFailed: "发送失败"
        case .noTunnelSession: "无会话"
        }
    }
}

/// A system error as 诊断 shows it: its domain and code only, never its text.
struct ErrorCode: Equatable, Sendable {
    let domain: String
    let code: Int

    /// Longest domain shown; NetworkExtension's are shorter.
    static let maxDomainLength = 48

    var text: String {
        let shown = domain.count > Self.maxDomainLength ? String(domain.prefix(Self.maxDomainLength)) + "…" : domain
        return "\(shown) \(code)"
    }
}

/// One kind's counts.
struct MessageTally: Equatable, Sendable {
    /// Latencies kept per class, newest last, for the median.
    static let latencyWindow = 64

    /// Requests made, including those without a tunnel session to send to.
    var sent = 0
    var replies = 0
    var nils = 0
    var empties = 0
    var timeouts = 0
    var sendFailures = 0
    var noSession = 0
    /// Replies with data that came after their timeout.
    var late = 0
    var lastSendFailure: ErrorCode?
    var last: ProviderOutcomeClass?
    /// Milliseconds from send to a nil reply.
    private(set) var nilMillis: [Int] = []
    /// Milliseconds from send to a reply with data.
    private(set) var replyMillis: [Int] = []

    var lastNilMillis: Int? { nilMillis.last }
    var medianNilMillis: Int? { Self.median(nilMillis) }
    var lastReplyMillis: Int? { replyMillis.last }
    var medianReplyMillis: Int? { Self.median(replyMillis) }

    mutating func record(_ outcome: ProviderMessageOutcome, millis: Int) {
        let kind = ProviderOutcomeClass(outcome)
        last = kind
        switch kind {
        case .reply:
            replies += 1
            Self.append(millis, to: &replyMillis)
        case .nilReply:
            nils += 1
            Self.append(millis, to: &nilMillis)
        case .emptyData:
            empties += 1
        case .timeout:
            timeouts += 1
        case .sendFailed:
            sendFailures += 1
            if case .sendFailed(let domain, let code) = outcome {
                lastSendFailure = ErrorCode(domain: domain, code: code)
            }
        case .noTunnelSession:
            noSession += 1
        }
    }

    private static func append(_ millis: Int, to values: inout [Int]) {
        values.append(max(0, millis))
        if values.count > latencyWindow { values.removeFirst(values.count - latencyWindow) }
    }

    /// The middle value, or the mean of the two middle values (rounded down).
    static func median(_ values: [Int]) -> Int? {
        guard !values.isEmpty else { return nil }
        let sorted = values.sorted()
        let middle = sorted.count / 2
        if sorted.count % 2 == 1 { return sorted[middle] }
        return (sorted[middle - 1] + sorted[middle]) / 2
    }
}

/// The first outcome of a request sent while the tunnel was up, in this app process.
struct FirstOutcome: Equatable, Sendable {
    let kind: ProviderMessageKind
    let outcome: ProviderOutcomeClass
    let millis: Int
    /// Seconds after the app process started.
    let sinceLaunch: TimeInterval
}

/// All kinds together, for the verdict. Only requests sent while the tunnel was connected or
/// reconnecting count: iOS answers nil to a message for a tunnel that is down, which says nothing
/// about the channel.
struct MessageEvidence: Equatable, Sendable {
    var replies = 0
    var nils = 0
    var empties = 0
    var timeouts = 0
    var sendFailures = 0
    /// Replies with data after their timeout: the extension did answer, slowly.
    var late = 0
    var lastSendFailure: ErrorCode?
    /// The first such outcome in this app process.
    var first: ProviderOutcomeClass?

    /// Outcomes that are not a reply with data and not a missing session.
    var failures: Int { nils + empties + timeouts + sendFailures }

    /// Something was tried and nothing ever answered with data, not even late.
    var allFailed: Bool { replies == 0 && late == 0 && failures > 0 }
}

/// Every kind's tally, the first outcome and the evidence for the verdict.
struct MessageLedger: Equatable, Sendable {
    private(set) var tallies: [ProviderMessageKind: MessageTally] = [:]
    private(set) var first: FirstOutcome?
    private(set) var evidence = MessageEvidence()

    init() {}

    func tally(_ kind: ProviderMessageKind) -> MessageTally {
        tallies[kind] ?? MessageTally()
    }

    /// A request of `kind` is being made.
    mutating func sent(_ kind: ProviderMessageKind) {
        tallies[kind, default: MessageTally()].sent += 1
    }

    /// How it ended. `whileUp`: it was sent while the tunnel was connected or reconnecting.
    mutating func record(_ kind: ProviderMessageKind, _ outcome: ProviderMessageOutcome, millis: Int,
                         sinceLaunch: TimeInterval, whileUp: Bool) {
        tallies[kind, default: MessageTally()].record(outcome, millis: millis)
        let outcomeClass = ProviderOutcomeClass(outcome)
        guard whileUp, outcomeClass != .noTunnelSession else { return }
        if first == nil {
            first = FirstOutcome(kind: kind, outcome: outcomeClass, millis: max(0, millis), sinceLaunch: sinceLaunch)
            evidence.first = outcomeClass
        }
        switch outcomeClass {
        case .reply: evidence.replies += 1
        case .nilReply: evidence.nils += 1
        case .emptyData: evidence.empties += 1
        case .timeout: evidence.timeouts += 1
        case .sendFailed:
            evidence.sendFailures += 1
            if case .sendFailed(let domain, let code) = outcome {
                evidence.lastSendFailure = ErrorCode(domain: domain, code: code)
            }
        case .noTunnelSession: break
        }
    }

    /// A reply with data arrived after its request timed out.
    mutating func recordLate(_ kind: ProviderMessageKind) {
        tallies[kind, default: MessageTally()].late += 1
        evidence.late += 1
    }
}

extension Duration {
    /// Whole milliseconds, never negative.
    var wholeMilliseconds: Int {
        let parts = components
        let millis = parts.seconds * 1000 + parts.attoseconds / 1_000_000_000_000_000
        return Int(clamping: max(0, millis))
    }
}
