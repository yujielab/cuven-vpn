import Foundation

// Where 监控 reads its statistics from (SPEC8-mailbox): the provider message first, and the
// keychain mailbox (Mailbox.swift) once iOS is seen refusing the messages. Pure values, Foundation
// only; `TunnelStatsModel` drives them and `StatsMailboxClient` does the keychain work.

/// The source of the statistics in one 监控 page session.
enum StatsChannel: Equatable, Sendable {
    /// `cuven.stats.v1` as a provider message.
    case message
    /// The keychain mailbox.
    case mailbox
}

/// When a page session moves to the mailbox, and when it moves back.
///
/// It starts on the message. A request that comes back nil (`.noReply`) moves it to the mailbox
/// when the app's own signature fails the IPC gate (诊断 A4/A5), or after 3 nils in a row. On the
/// mailbox, one message still goes out every 30 seconds; the first snapshot it brings moves the
/// session back.
struct StatsChannelPolicy: Equatable, Sendable {
    static let nilsBeforeMailbox = 3
    static let messageRetryInterval: TimeInterval = 30

    private(set) var channel: StatsChannel = .message
    /// Messages in a row that came back nil.
    private(set) var consecutiveNils = 0
    /// When the last message's result was recorded (monotonic seconds).
    private var lastMessageAt: TimeInterval?

    init() {}

    /// Whether this tick sends the message: always on the message channel, and every
    /// `messageRetryInterval` on the mailbox (or when the clock went back).
    func sendsMessage(now: TimeInterval) -> Bool {
        guard channel == .mailbox, let lastMessageAt else { return true }
        return now - lastMessageAt >= Self.messageRetryInterval || now < lastMessageAt
    }

    /// A message's result. `signatureFailsGate`: the app's signature was read and fails the gate.
    mutating func record(_ result: StatsReadResult, signatureFailsGate: Bool, now: TimeInterval) {
        lastMessageAt = now
        switch result {
        case .snapshot:
            channel = .message
            consecutiveNils = 0
        case .failure(.noReply):
            consecutiveNils += 1
            if signatureFailsGate || consecutiveNils >= Self.nilsBeforeMailbox {
                channel = .mailbox
            }
        case .failure:
            // Not nil: a timeout, an old extension or no session says nothing about the gate.
            consecutiveNils = 0
        }
    }
}

/// The line 监控 shows under the tiles while it reads the mailbox. The UI calls the mailbox 「统计中转」;
/// 「备用通道」 is the TCP carrier's name.
enum MailboxLine: Equatable, Sendable {
    /// Snapshots arrive through the mailbox.
    case reading
    /// The saved configuration has no key K, or the running tunnel started before it was saved.
    case needsReconnect
    /// Waiting for the first snapshot.
    case waiting
    /// No snapshot for `Mailbox.silentAfter` seconds.
    case silent

    /// - Parameters:
    ///   - keyUsable: the running tunnel has K.
    ///   - waited: seconds since this page session moved to the mailbox.
    ///   - sinceSnapshot: seconds since the last snapshot of this page session; nil before one.
    static func make(keyUsable: Bool, waited: TimeInterval, sinceSnapshot: TimeInterval?) -> MailboxLine {
        guard keyUsable else { return .needsReconnect }
        guard let sinceSnapshot else { return waited >= Mailbox.silentAfter ? .silent : .waiting }
        return sinceSnapshot >= Mailbox.silentAfter ? .silent : .reading
    }

    var text: String {
        switch self {
        case .reading: "经统计中转读取：签名不允许应用直接与隧道扩展通信"
        case .needsReconnect: "请断开后重新连接一次以启用统计中转"
        case .waiting: "正在通过统计中转读取…"
        case .silent: "统计中转没有回应"
        }
    }

    /// The line links to 诊断, which names the signature problem and shows the mailbox (block D).
    var linksDiagnostics: Bool { self == .reading || self == .silent }

    /// A tick without a snapshot counts as a failed read (监控's 「读不到统计」).
    var countsMisses: Bool { self == .needsReconnect || self == .silent }
}

/// The app's mailbox counts in this app process, for 诊断 block D. Memory only.
struct MailboxTally: Equatable, Sendable {
    /// Requests written to the keychain.
    var requestsWritten = 0
    /// Requests the keychain refused.
    var requestFailures = 0
    var accepted = 0
    var rejected: [MailboxRejection: Int] = [:]
    /// When the last snapshot was accepted.
    var lastAcceptedAt: Date?
    /// The extension build the last accepted snapshot names.
    var lastBuild: String?
    /// How the extension learned of the request the last accepted snapshot answers.
    var lastTrigger: MailboxTrigger?
    /// The active transport the last accepted snapshot names; nil when it named none.
    var lastTransport: VPNTransport?

    init() {}

    var rejectedTotal: Int { rejected.values.reduce(0, +) }

    /// Nothing was tried in this app process.
    var unused: Bool { requestsWritten + requestFailures + accepted + rejectedTotal == 0 }

    /// One exchange: whether a request was written (nil when none was due), and what was read.
    mutating func record(wroteRequest: Bool?, read: MailboxReader.Read, at now: Date) {
        switch wroteRequest {
        case true?: requestsWritten += 1
        case false?: requestFailures += 1
        case nil: break
        }
        switch read {
        case .accepted(let snapshot):
            accepted += 1
            lastAcceptedAt = now
            lastBuild = snapshot.build
            lastTrigger = snapshot.trigger
            lastTransport = VPNTransport(rawValue: snapshot.transport)
        case .rejected(let reason):
            rejected[reason, default: 0] += 1
        case .empty, .superseded:
            break
        }
    }

    /// The transport the last snapshot named, if it was accepted after `connectedSince` and is at
    /// most `Mailbox.snapshotFreshness` old: 当前协议 when its own message fails.
    func transport(connectedSince: Date?, now: Date) -> VPNTransport? {
        guard let lastTransport, let lastAcceptedAt, let connectedSince, lastAcceptedAt >= connectedSince,
              abs(now.timeIntervalSince(lastAcceptedAt)) <= Mailbox.snapshotFreshness else { return nil }
        return lastTransport
    }
}
