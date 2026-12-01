import Foundation
import XCTest
@testable import Cuven

/// Why 监控 has no statistics (StatsReadOutcome.swift): classifying a `cuven.stats.v1` request's
/// outcome, the reason line, which late replies count, when the old-extension check runs, and
/// what the header pill says. Logic only; no UI.
final class StatsReadOutcomeTests: XCTestCase {
    private func snapshot(session: UUID = UUID(), t: Int64 = 1000, version: Int = TunnelStatsSnapshot.currentVersion)
        -> TunnelStatsSnapshot {
        let facts = TunnelStatsFacts(
            session: session, phase: .connected, phaseSeconds: 5, connectedSeconds: 5, transport: .cuvenWG,
            reconnects: 0, transportSwitches: 0, alwaysOn: false, includeAllNetworks: true,
            systemServices: true, blockLAN: true, strictInbound: false, dnsOverHTTPS: true,
            requirePostQuantum: false, ipv4Tunneled: true, ipv6Tunneled: true
        )
        var s = TunnelStatsSnapshot.make(facts: facts, retired: CoreTotals(), live: nil, uptimeMillis: t)
        s.v = version
        return s
    }

    private func encoded(_ s: TunnelStatsSnapshot) throws -> Data {
        try JSONEncoder().encode(s)
    }

    // MARK: Classification

    func testReplyWithSnapshotIsUsed() throws {
        let s = snapshot()
        XCTAssertEqual(StatsReply.classify(.reply(try encoded(s))), .snapshot(s))
    }

    func testNewerVersionOrUnknownShapeIsIncompatible() throws {
        let newer = snapshot(version: TunnelStatsSnapshot.currentVersion + 1)
        XCTAssertEqual(StatsReply.classify(.reply(try encoded(newer))), .failure(.incompatible))
        XCTAssertEqual(StatsReply.classify(.reply(Data("{\"v\":1}".utf8))), .failure(.incompatible))
        XCTAssertEqual(StatsReply.classify(.reply(Data("not json".utf8))), .failure(.incompatible))
        // Another reason than "noSession" is not readable either.
        let encoding = TunnelStatsUnavailable(TunnelStatsUnavailable.encoding).encoded
        XCTAssertEqual(StatsReply.classify(.reply(encoding)), .failure(.incompatible))
    }

    func testNoSessionReply() throws {
        let reply = TunnelStatsUnavailable(TunnelStatsUnavailable.noSession).encoded
        XCTAssertEqual(StatsReply.classify(.reply(reply)), .failure(.noSession))
        // The literal the extension falls back to reads the same.
        XCTAssertEqual(StatsReply.classify(.reply(Data(#"{"v":1,"unavailable":"noSession"}"#.utf8))),
                       .failure(.noSession))
        // It never passes for a snapshot.
        XCTAssertNil(try? JSONDecoder().decode(TunnelStatsSnapshot.self, from: reply))
        let decoded = try JSONDecoder().decode(TunnelStatsUnavailable.self, from: reply)
        XCTAssertEqual(decoded, TunnelStatsUnavailable(TunnelStatsUnavailable.noSession))
        XCTAssertEqual(decoded.v, TunnelStatsSnapshot.currentVersion)
    }

    func testOutcomesWithoutSnapshot() {
        XCTAssertEqual(StatsReply.classify(.emptyReply), .failure(.noReply))
        XCTAssertEqual(StatsReply.classify(.reply(Data())), .failure(.noReply))
        XCTAssertEqual(StatsReply.classify(.timedOut), .failure(.timedOut))
        XCTAssertEqual(StatsReply.classify(.noTunnelSession), .failure(.cannotSend(domain: nil, code: nil)))
        XCTAssertEqual(StatsReply.classify(.sendFailed(domain: "NEVPNErrorDomain", code: 2)),
                       .failure(.cannotSend(domain: "NEVPNErrorDomain", code: 2)))
    }

    func testSendErrorKeepsOnlyDomainAndCode() {
        let error = NSError(domain: "NEVPNErrorDomain", code: 1,
                            userInfo: [NSLocalizedDescriptionKey: "server 198.51.100.7 key abc"])
        let outcome = ProviderMessageOutcome(sendError: error)
        XCTAssertEqual(outcome, .sendFailed(domain: "NEVPNErrorDomain", code: 1))
        XCTAssertNil(outcome.data)
        guard case .failure(let failure) = StatsReply.classify(outcome) else {
            return XCTFail("a send error is a failure")
        }
        XCTAssertEqual(failure.reason, "无法与隧道扩展通信（NEVPNErrorDomain 1）")
        XCTAssertFalse(failure.reason.contains("198.51.100.7"))
    }

    func testReasons() {
        XCTAssertEqual(StatsReadFailure.noReply.reason, "隧道扩展没有回复")
        XCTAssertEqual(StatsReadFailure.timedOut.reason, "隧道扩展回复超时")
        XCTAssertEqual(StatsReadFailure.incompatible.reason, "统计数据格式不兼容")
        XCTAssertEqual(StatsReadFailure.noSession.reason, "隧道尚未建立会话")
        XCTAssertEqual(StatsReadFailure.outdatedExtension.reason, "隧道扩展版本过旧")
        XCTAssertEqual(StatsReadFailure.cannotSend(domain: nil, code: nil).reason, "无法与隧道扩展通信")
        XCTAssertEqual(StatsReadFailure.cannotSend(domain: "NETunnelProviderErrorDomain", code: 3).reason,
                       "无法与隧道扩展通信（NETunnelProviderErrorDomain 3）")
        let long = String(repeating: "d", count: 200)
        let reason = StatsReadFailure.cannotSend(domain: long, code: 7).reason
        XCTAssertEqual(reason, "无法与隧道扩展通信（\(String(repeating: "d", count: StatsReadFailure.maxDomainLength))… 7）")
    }

    func testOutcomeData() {
        XCTAssertEqual(ProviderMessageOutcome.reply(Data("ok".utf8)).data, Data("ok".utf8))
        XCTAssertNil(ProviderMessageOutcome.emptyReply.data)
        XCTAssertNil(ProviderMessageOutcome.timedOut.data)
        XCTAssertNil(ProviderMessageOutcome.noTunnelSession.data)
    }

    // MARK: Late replies

    func testSupersedes() {
        let session = UUID()
        let current = snapshot(session: session, t: 2000)
        XCTAssertTrue(StatsReply.supersedes(current, nil), "the first snapshot always counts")
        XCTAssertTrue(StatsReply.supersedes(snapshot(session: session, t: 2001), current))
        XCTAssertFalse(StatsReply.supersedes(snapshot(session: session, t: 2000), current))
        XCTAssertFalse(StatsReply.supersedes(snapshot(session: session, t: 1500), current),
                       "a late reply behind a newer one is dropped")
        XCTAssertTrue(StatsReply.supersedes(snapshot(session: UUID(), t: 10), current),
                      "another tunnel session starts over")
    }

    // MARK: Old-extension check

    func testProbeOnlyAfterNoReplyAndAtMostEveryInterval() {
        var probe = StatsProbePolicy()
        XCTAssertFalse(probe.shouldProbe(after: .timedOut, now: 100))
        XCTAssertFalse(probe.shouldProbe(after: .noSession, now: 100))
        XCTAssertFalse(probe.shouldProbe(after: .incompatible, now: 100))
        XCTAssertTrue(probe.shouldProbe(after: .noReply, now: 100))
        probe.record(answered: false, now: 100)
        XCTAssertFalse(probe.shouldProbe(after: .noReply, now: 100 + StatsProbePolicy.interval - 1))
        XCTAssertTrue(probe.shouldProbe(after: .noReply, now: 100 + StatsProbePolicy.interval))
        // A clock that went back (it should not) checks again.
        XCTAssertTrue(probe.shouldProbe(after: .noReply, now: 50))
    }

    func testRefine() {
        var probe = StatsProbePolicy()
        XCTAssertEqual(probe.refine(.noReply), .noReply, "unchecked")
        probe.record(answered: false, now: 0)
        XCTAssertEqual(probe.refine(.noReply), .noReply, "the extension answers nothing at all")
        probe.record(answered: true, now: 20)
        XCTAssertEqual(probe.refine(.noReply), .outdatedExtension)
        XCTAssertEqual(probe.refine(.timedOut), .timedOut)
        XCTAssertEqual(probe.refine(.noSession), .noSession)
        XCTAssertEqual(StatsProbePolicy(), StatsProbePolicy())
    }

    // MARK: Header pill

    func testLiveHeader() {
        XCTAssertEqual(MonitorLiveHeader.make(reasserting: false, phase: nil, stale: false), .reading)
        XCTAssertEqual(MonitorLiveHeader.make(reasserting: false, phase: nil, stale: true), .unreadable,
                       "never 实时 while nothing was read")
        XCTAssertEqual(MonitorLiveHeader.make(reasserting: false, phase: "connected", stale: false), .live)
        XCTAssertEqual(MonitorLiveHeader.make(reasserting: false, phase: "connected", stale: true), .unreadable)
        XCTAssertEqual(MonitorLiveHeader.make(reasserting: false, phase: "reconnecting", stale: false), .reconnecting)
        XCTAssertEqual(MonitorLiveHeader.make(reasserting: false, phase: "reconnecting", stale: true), .unreadable,
                       "an old snapshot's phase does not hide failed reads")
        XCTAssertEqual(MonitorLiveHeader.make(reasserting: true, phase: nil, stale: true), .reconnecting)
        XCTAssertEqual(MonitorLiveHeader.make(reasserting: true, phase: "connected", stale: false), .reconnecting)
        XCTAssertEqual(MonitorLiveHeader.make(reasserting: false, phase: "starting", stale: false), .live)
    }
}
