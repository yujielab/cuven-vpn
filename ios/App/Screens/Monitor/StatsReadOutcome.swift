import Foundation

// Why 监控 has no statistics, and what its header says meanwhile. Pure values, Foundation only.
// A reason names the failure kind and, for a system error, its domain and code; never an
// address, a key or the content of a reply.

/// How one provider message ended, as `VPNController.providerRequest` reports it.
enum ProviderMessageOutcome: Equatable, Sendable {
    /// The extension answered with these bytes (possibly none: empty data is kept apart from nil).
    case reply(Data)
    /// The system called back with nil: the extension answered nil, or iOS did not hand the
    /// message to it.
    case nilReply
    /// No answer within the timeout.
    case timedOut
    /// The app has no packet tunnel session to send to.
    case noTunnelSession
    /// `sendProviderMessage` threw.
    case sendFailed(domain: String, code: Int)

    /// `sendFailed` with the error's domain and code; nothing else of the error is kept.
    init(sendError error: Error) {
        let error = error as NSError
        self = .sendFailed(domain: error.domain, code: error.code)
    }

    /// The reply's bytes, or nil for every other outcome.
    var data: Data? {
        if case .reply(let data) = self { return data }
        return nil
    }
}

/// Why a `cuven.stats.v1` request gave no snapshot.
enum StatsReadFailure: Equatable, Sendable {
    /// The system called back without data. A current extension always answers, so the request
    /// most likely did not reach it.
    case noReply
    /// No answer within the timeout.
    case timedOut
    /// The reply is not a snapshot this app can read, or it is from a newer format version.
    case incompatible
    /// The extension answered that it has no tunnel session.
    case noSession
    /// The extension does not know `cuven.stats.v1` but answers `cuven.active-transport`: it is a
    /// build from before 监控.
    case outdatedExtension
    /// The message could not be sent: `sendProviderMessage` threw (with its error's domain and
    /// code), or the app has no packet tunnel session.
    case cannotSend(domain: String?, code: Int?)

    /// Longest error domain shown; NetworkExtension's are shorter.
    static let maxDomainLength = 48

    /// The reason line under 「暂时读不到隧道统计数据」.
    var reason: String {
        switch self {
        case .noReply:
            return "隧道扩展没有回复"
        case .timedOut:
            return "隧道扩展回复超时"
        case .incompatible:
            return "统计数据格式不兼容"
        case .noSession:
            return "隧道尚未建立会话"
        case .outdatedExtension:
            return "隧道扩展版本过旧"
        case .cannotSend(let domain, let code):
            guard let domain, let code else { return "无法与隧道扩展通信" }
            let shown = domain.count > Self.maxDomainLength ? String(domain.prefix(Self.maxDomainLength)) + "…" : domain
            return "无法与隧道扩展通信（\(shown) \(code)）"
        }
    }
}

/// A `cuven.stats.v1` request's result.
enum StatsReadResult: Equatable, Sendable {
    case snapshot(TunnelStatsSnapshot)
    case failure(StatsReadFailure)
}

enum StatsReply {
    /// Classifies a provider message's outcome. A reply decodes as a snapshot of a supported
    /// version, else as `TunnelStatsUnavailable`; an empty reply counts as no reply.
    static func classify(
        _ outcome: ProviderMessageOutcome, supportedVersion: Int = StatsAccumulator.supportedVersion
    ) -> StatsReadResult {
        switch outcome {
        case .reply(let data):
            guard !data.isEmpty else { return .failure(.noReply) }
            let decoder = JSONDecoder()
            if let snapshot = try? decoder.decode(TunnelStatsSnapshot.self, from: data) {
                return snapshot.v <= supportedVersion ? .snapshot(snapshot) : .failure(.incompatible)
            }
            if let unavailable = try? decoder.decode(TunnelStatsUnavailable.self, from: data),
               unavailable.unavailable == TunnelStatsUnavailable.noSession {
                return .failure(.noSession)
            }
            return .failure(.incompatible)
        case .nilReply:
            return .failure(.noReply)
        case .timedOut:
            return .failure(.timedOut)
        case .noTunnelSession:
            return .failure(.cannotSend(domain: nil, code: nil))
        case .sendFailed(let domain, let code):
            return .failure(.cannotSend(domain: domain, code: code))
        }
    }

    /// Whether `s` should replace `current`: when there is none, when it is from another tunnel
    /// session, or when it is a later sample of the same session. A reply that arrives after its
    /// timeout, behind a newer one, is dropped, so the history never runs backwards.
    static func supersedes(_ s: TunnelStatsSnapshot, _ current: TunnelStatsSnapshot?) -> Bool {
        guard let current, s.session == current.session else { return true }
        return s.t > current.t
    }
}

/// When 监控 checks whether an extension that answers `cuven.stats.v1` with nothing answers at
/// all: an extension from before 监控 answers only `cuven.active-transport`. One check at most
/// every `interval`; the verdict holds in between.
struct StatsProbePolicy: Equatable, Sendable {
    static let interval: TimeInterval = 15

    /// The extension answered the last check.
    private(set) var answered: Bool?
    private var checkedAt: TimeInterval?

    init() {}

    /// Only after `.noReply`, and at most once per `interval` (monotonic seconds).
    func shouldProbe(after failure: StatsReadFailure, now: TimeInterval) -> Bool {
        guard failure == .noReply else { return false }
        guard let checkedAt else { return true }
        return now - checkedAt >= Self.interval || now < checkedAt
    }

    mutating func record(answered: Bool, now: TimeInterval) {
        self.answered = answered
        checkedAt = now
    }

    /// `.noReply` becomes `.outdatedExtension` once the extension was seen answering the check.
    func refine(_ failure: StatsReadFailure) -> StatsReadFailure {
        failure == .noReply && answered == true ? .outdatedExtension : failure
    }
}

/// The first row of 监控 while the tunnel is up. It must not claim live updates that are not
/// arriving.
enum MonitorLiveHeader: Equatable, Sendable {
    /// 「重连中」: the system or the extension reports a reconnect.
    case reconnecting
    /// 「读不到统计」: several requests in a row failed.
    case unreadable
    /// 「正在读取统计」: no snapshot yet in this connection.
    case reading
    /// 「实时 · 每秒更新」
    case live

    /// `phase` is the latest snapshot's, nil before the first one. A stale phase never wins over
    /// failed reads; the system's own reconnect state always shows.
    static func make(reasserting: Bool, phase: String?, stale: Bool) -> MonitorLiveHeader {
        if reasserting { return .reconnecting }
        if stale { return .unreadable }
        if phase == TunnelStatsSnapshot.Phase.reconnecting.rawValue { return .reconnecting }
        if phase == nil { return .reading }
        return .live
    }
}
