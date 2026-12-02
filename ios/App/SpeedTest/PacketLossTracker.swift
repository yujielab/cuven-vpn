import Foundation

/// The packet loss measurement's bookkeeping (SPEC10 §2.5). Pure: the caller passes a monotonic
/// clock time with every call.
///
/// Packets are numbered 0..<total and paced at `rate` per second from the first call to
/// `takeDue`. A packet is received when its answer arrives within `timeout` of its send; it is
/// lost once `timeout` has passed without one. Late and repeated answers do not count.
struct PacketLossTracker: Equatable, Sendable {
    let total: Int
    let rate: Double
    let timeout: TimeInterval

    private enum State: UInt8, Equatable, Sendable { case unsent, outstanding, received, lost }

    private var states: [State]
    private var sentAt: [TimeInterval]
    /// Clock time of the first send.
    private(set) var start: TimeInterval?
    private(set) var sent = 0
    private(set) var received = 0
    private(set) var lost = 0
    /// Round trips of the received packets, in milliseconds.
    private(set) var roundTrips: [Double] = []
    /// Packets before this one are all resolved; sends are in order, so expiry scans from here.
    private var oldestOutstanding = 0

    init(total: Int = 1000, rate: Double = 100, timeout: TimeInterval = 3) {
        precondition(total > 0 && total <= Int(UInt16.max) + 1 && rate > 0 && timeout > 0)
        self.total = total
        self.rate = rate
        self.timeout = timeout
        states = Array(repeating: .unsent, count: total)
        sentAt = Array(repeating: 0, count: total)
    }

    var measured: Int { received + lost }
    /// Every packet was sent and has an outcome.
    var isComplete: Bool { measured == total }

    /// The packets due by `now` at the pacing rate, marked as sent at `now`. The first call sends
    /// packet 0 at once.
    mutating func takeDue(at now: TimeInterval) -> Range<Int> {
        let begin = start ?? now
        start = begin
        let elapsed = max(0, now - begin)
        let due = min(total, Int((elapsed * rate).rounded(.down)) + 1)
        guard due > sent else { return sent..<sent }
        let range = sent..<due
        for sequence in range {
            states[sequence] = .outstanding
            sentAt[sequence] = now
        }
        sent = due
        return range
    }

    /// An answer for `sequence` arrived at `now`. Returns whether it counted as received.
    @discardableResult
    mutating func receive(_ sequence: Int, at now: TimeInterval) -> Bool {
        guard states.indices.contains(sequence), states[sequence] == .outstanding else { return false }
        let elapsed = now - sentAt[sequence]
        guard elapsed <= timeout else {
            states[sequence] = .lost
            lost += 1
            return false
        }
        states[sequence] = .received
        received += 1
        roundTrips.append(max(0, elapsed) * 1000)
        return true
    }

    /// Marks the packets whose time ran out by `now` as lost.
    mutating func expire(at now: TimeInterval) {
        while oldestOutstanding < sent {
            switch states[oldestOutstanding] {
            case .received, .lost:
                oldestOutstanding += 1
            case .outstanding:
                guard now - sentAt[oldestOutstanding] > timeout else { return }
                states[oldestOutstanding] = .lost
                lost += 1
                oldestOutstanding += 1
            case .unsent:
                return
            }
        }
    }

    /// The figures for 丢包测量.
    func result(target: String) -> PacketLossResult {
        PacketLossResult(
            total: total, sent: sent, received: received, lost: lost,
            medianRTTMs: SpeedStats.median(roundTrips), target: target, timeout: timeout
        )
    }
}
