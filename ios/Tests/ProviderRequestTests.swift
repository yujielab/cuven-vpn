import Foundation
import XCTest
@testable import Cuven

/// One provider message through the seam `VPNController.providerRequest` uses (ProviderRequest,
/// RESEARCH7-ipc-code §6.5): a fake send answers with data, nil, empty data, late, twice, or
/// throws; and how 诊断 counts the outcomes (MessageLedger). Logic only.
final class ProviderRequestTests: XCTestCase {
    /// Keeps the system's response handler so a test can call it later.
    private final class FakeSession: @unchecked Sendable {
        private let lock = NSLock()
        private var handler: (@Sendable (Data?) -> Void)?

        func keep(_ handler: @escaping @Sendable (Data?) -> Void) {
            lock.lock()
            self.handler = handler
            lock.unlock()
        }

        func respond(_ data: Data?) {
            lock.lock()
            let handler = self.handler
            lock.unlock()
            handler?(data)
        }
    }

    private final class Box<Value>: @unchecked Sendable {
        private let lock = NSLock()
        private var stored: [Value] = []

        func append(_ value: Value) {
            lock.lock()
            stored.append(value)
            lock.unlock()
        }

        var values: [Value] {
            lock.lock()
            defer { lock.unlock() }
            return stored
        }
    }

    private struct SendError: Error {}

    /// Runs one request and waits for its outcome.
    private func outcome(
        timeout: Duration = .seconds(5), late: (@Sendable (Data) -> Void)? = nil,
        send: @escaping @Sendable (@escaping @Sendable (Data?) -> Void) throws -> Void
    ) -> ProviderMessageOutcome? {
        let done = expectation(description: "outcome")
        let result = Box<ProviderMessageOutcome>()
        Task {
            result.append(await ProviderRequest.run(timeout: timeout, late: late) { handler in try send(handler) })
            done.fulfill()
        }
        wait(for: [done], timeout: 10)
        XCTAssertEqual(result.values.count, 1)
        return result.values.first
    }

    func testReplyNilAndEmptyStayApart() {
        let reply = Data("{\"v\":1}".utf8)
        XCTAssertEqual(outcome { $0(reply) }, .reply(reply))
        XCTAssertEqual(outcome { $0(nil) }, .nilReply)
        XCTAssertEqual(outcome { $0(Data()) }, .reply(Data()))
        XCTAssertEqual(ProviderOutcomeClass(.reply(Data())), .emptyData)
        XCTAssertEqual(ProviderOutcomeClass(.nilReply), .nilReply)
        XCTAssertEqual(ProviderOutcomeClass(.reply(reply)), .reply)
    }

    func testReplyFromAnotherThreadBeforeTheTimeout() {
        XCTAssertEqual(outcome { handler in
            DispatchQueue.global().asyncAfter(deadline: .now() + 0.02) { handler(Data("x".utf8)) }
        }, .reply(Data("x".utf8)))
    }

    func testThrowingSendKeepsDomainAndCode() {
        let error = NSError(domain: "NEVPNErrorDomain", code: 5, userInfo: [NSLocalizedDescriptionKey: "203.0.113.9"])
        XCTAssertEqual(outcome { _ in throw error }, .sendFailed(domain: "NEVPNErrorDomain", code: 5))
        guard case .sendFailed(let domain, _) = outcome(send: { _ in throw SendError() }) else {
            return XCTFail("a thrown error is a send failure")
        }
        XCTAssertFalse(domain.isEmpty)
    }

    func testTimeoutThenLateReply() {
        let session = FakeSession()
        let late = Box<Data>()
        let start = ContinuousClock.now
        XCTAssertEqual(outcome(timeout: .milliseconds(50), late: { late.append($0) }) { session.keep($0) }, .timedOut)
        XCTAssertGreaterThanOrEqual(start.duration(to: .now), .milliseconds(50))
        // A late nil goes nowhere; late data goes to `late`, once per response.
        session.respond(nil)
        session.respond(Data("late".utf8))
        XCTAssertEqual(late.values, [Data("late".utf8)])
    }

    func testLateReplyWithoutHandlerIsDropped() {
        let session = FakeSession()
        XCTAssertEqual(outcome(timeout: .milliseconds(20)) { session.keep($0) }, .timedOut)
        session.respond(Data("late".utf8))
    }

    func testSecondResponseIsIgnored() {
        let late = Box<Data>()
        XCTAssertEqual(outcome(late: { late.append($0) }) { handler in
            handler(nil)
            handler(Data("again".utf8))
        }, .nilReply)
        // After the first response the second one counts as late.
        XCTAssertEqual(late.values, [Data("again".utf8)])
    }

    func testResponseRacingTheTimeoutResumesOnce() {
        // A double resume would trap; every run must end exactly once.
        for index in 0..<200 {
            let delay = Double(index % 3) / 1000
            let result = outcome(timeout: .milliseconds(1)) { handler in
                DispatchQueue.global().asyncAfter(deadline: .now() + delay) { handler(Data([1])) }
            }
            XCTAssertTrue(result == .timedOut || result == .reply(Data([1])))
        }
    }

    // MARK: MessageLedger

    func testLedgerCountsEveryOutcomeApart() {
        var ledger = MessageLedger()
        let outcomes: [ProviderMessageOutcome] = [
            .reply(Data("a".utf8)), .nilReply, .nilReply, .reply(Data()), .timedOut,
            .sendFailed(domain: "NEVPNErrorDomain", code: 1), .noTunnelSession,
        ]
        for (index, outcome) in outcomes.enumerated() {
            ledger.sent(.stats)
            ledger.record(.stats, outcome, millis: index * 10, sinceLaunch: 5, whileUp: true)
        }
        ledger.recordLate(.stats)
        let tally = ledger.tally(.stats)
        XCTAssertEqual(tally.sent, 7)
        XCTAssertEqual([tally.replies, tally.nils, tally.empties, tally.timeouts, tally.sendFailures, tally.noSession, tally.late],
                       [1, 2, 1, 1, 1, 1, 1])
        XCTAssertEqual(tally.lastNilMillis, 20)
        XCTAssertEqual(tally.medianNilMillis, 15)
        XCTAssertEqual(tally.lastReplyMillis, 0)
        XCTAssertEqual(tally.lastSendFailure, ErrorCode(domain: "NEVPNErrorDomain", code: 1))
        XCTAssertEqual(tally.last, .noTunnelSession)
        XCTAssertEqual(ledger.first, FirstOutcome(kind: .stats, outcome: .reply, millis: 0, sinceLaunch: 5))
        let evidence = ledger.evidence
        XCTAssertEqual([evidence.replies, evidence.nils, evidence.empties, evidence.timeouts, evidence.sendFailures, evidence.late],
                       [1, 2, 1, 1, 1, 1])
        XCTAssertEqual(ledger.tally(.capture), MessageTally())
    }

    func testLedgerFirstOutcomeSkipsMissingSessions() {
        var ledger = MessageLedger()
        ledger.record(.stats, .noTunnelSession, millis: 0, sinceLaunch: 1, whileUp: true)
        ledger.record(.probe, .timedOut, millis: 2000, sinceLaunch: 4, whileUp: true)
        ledger.record(.stats, .nilReply, millis: 3, sinceLaunch: 6, whileUp: true)
        XCTAssertEqual(ledger.first?.kind, .probe)
        XCTAssertEqual(ledger.first?.outcome, .timeout)
        XCTAssertEqual(ledger.evidence.first, .timeout)
    }

    func testMedianAndLatencyWindow() {
        XCTAssertNil(MessageTally.median([]))
        XCTAssertEqual(MessageTally.median([7]), 7)
        XCTAssertEqual(MessageTally.median([9, 1, 5]), 5)
        XCTAssertEqual(MessageTally.median([4, 1, 3, 2]), 2)
        var tally = MessageTally()
        for millis in 0..<(MessageTally.latencyWindow + 10) {
            tally.record(.nilReply, millis: millis)
        }
        XCTAssertEqual(tally.lastNilMillis, MessageTally.latencyWindow + 9)
        XCTAssertEqual(tally.medianNilMillis, 10 + MessageTally.latencyWindow / 2 - 1)
        XCTAssertEqual(tally.nils, MessageTally.latencyWindow + 10)
    }

    func testTallyRowText() {
        XCTAssertEqual(DiagnosticsDocument.tallyRow("统计", MessageTally()).value, "未发送")
        var tally = MessageTally()
        tally.sent = 3
        tally.record(.nilReply, millis: 2)
        tally.record(.nilReply, millis: 4)
        tally.record(.timedOut, millis: 2000)
        let row = DiagnosticsDocument.tallyRow("统计", tally)
        XCTAssertEqual(row.value, "发送 3 · nil 2 · 超时 1")
        XCTAssertEqual(row.mark, .fail)
        XCTAssertEqual(row.footnote, "到 nil 最近 4 ms，中位 3 ms")
    }

    func testDurationInMilliseconds() {
        XCTAssertEqual(Duration.milliseconds(1500).wholeMilliseconds, 1500)
        XCTAssertEqual(Duration.microseconds(999).wholeMilliseconds, 0)
        XCTAssertEqual(Duration.seconds(-1).wholeMilliseconds, 0)
    }
}
