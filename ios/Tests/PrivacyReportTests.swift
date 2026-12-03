import XCTest
@testable import Cuven

/// 追踪器拦截 and 隐私报告 (DESIGN13 §3.6, shield's handoff): settings and control codecs, the
/// report's decoding and the card's states, lines and strict-mode rules.
final class PrivacyReportTests: XCTestCase {
    /// shield's `statsJSON`, as its handoff documents it.
    private static let reportJSON = """
    {"v":1,"state":"on","strict":false,"version":1,"services":117,\
    "gates":{"tls":{"checked":97,"blocked":7,"allowed":1,"unchecked":3},"quic":{"checked":19,"blocked":2,"allowed":0,"unchecked":1},\
    "http":{"checked":0,"blocked":0,"allowed":0,"unchecked":0},"dns":{"checked":200,"blocked":3,"allowed":0,"unchecked":0,"observed":4},\
    "cname":{"checked":5,"blocked":0,"allowed":0,"unchecked":0}},\
    "categories":{"ads":5,"analytics":4,"attribution":3,"fingerprint":0,"cloaked":0,"newcat":2},\
    "byService":[[17,5],[3,4],[9,5],[0,1],[-4,2],[8]],"uncheckedECH":2,"ownDNS":0,"pauseSeconds":0,"revision":4}
    """

    private func report(_ json: String = reportJSON) throws -> PrivacyReport {
        try XCTUnwrap(PrivacyReport.decode(Data(json.utf8)))
    }

    private func card(_ report: PrivacyReport?, connected: Bool = true, enabled: Bool = true,
                      allowed: [Int] = [], session: Set<Int> = [], strict: Bool = false, alwaysOn: Bool = false,
                      dnsPath: String? = "core-doh", name: (Int) -> String? = { _ in nil }) -> PrivacyReportCard {
        .make(report: report, connected: connected, enabled: enabled, settings: TrackerSettings(revision: 4, allowed: allowed.map { .init(id: $0, name: "服务 \($0)") }),
              session: session, strict: strict, alwaysOn: alwaysOn, dnsPath: dnsPath, name: name)
    }

    private typealias Allowed = TrackerSettings.Allowed

    func testSettingsCodec() throws {
        let settings = TrackerSettings(revision: 3, allowed: [Allowed(id: 9, name: "B"), Allowed(id: 3, name: "A"),
                                                              Allowed(id: 9, name: "C"), Allowed(id: -1, name: "X"),
                                                              Allowed(id: 0, name: "Y")])
        XCTAssertEqual(settings.allowed, [Allowed(id: 3, name: "A"), Allowed(id: 9, name: "B")])
        XCTAssertEqual(settings.allowedIDs, [3, 9])
        XCTAssertEqual(TrackerSettings.decode(try XCTUnwrap(settings.encoded)), settings)
        XCTAssertNil(TrackerSettings.decode(Data(count: TrackerSettings.maxEncodedBytes + 1)))
        let many = TrackerSettings(allowed: (1...400).map { Allowed(id: $0, name: String(repeating: "名", count: 40)) })
        XCTAssertEqual(many.allowed.count, TrackerSettings.maxAllowed)
        XCTAssertEqual(many.allowed[0].name.utf8.count, 63, "names are cut on a character within 64 bytes")
        XCTAssertNotNil(many.encoded, "a full list still fits")
    }

    /// A remembered 放行 is pinned to the service's name: a catalogue update that gives its id to
    /// another service, or drops the id, makes that service block again (fail closed).
    func testAllowedFollowsTheServiceNotTheID() throws {
        let settings = TrackerSettings(revision: 7, allowed: [Allowed(id: 3, name: "AppsFlyer"),
                                                              Allowed(id: 9, name: "Adjust")])
        let unchanged = settings.reconciled { [3: "AppsFlyer", 9: "Adjust", 12: "New"][$0] }
        XCTAssertEqual(unchanged, settings, "same names: kept, revision unchanged")

        let renamed = settings.reconciled { [3: "Branch", 9: "Adjust"][$0] }
        XCTAssertEqual(renamed.allowed, [Allowed(id: 9, name: "Adjust")], "id 3 now names another service")
        XCTAssertEqual(renamed.revision, 8, "the extension takes the shorter list")
        XCTAssertEqual(PrivacyControl(settings: renamed).allowed, [Allowed(id: 9, name: "Adjust")])

        let withdrawn = settings.reconciled { [9: "Adjust"][$0] }
        XCTAssertEqual(withdrawn.allowedIDs, [9], "an id the catalogue no longer has")
    }

    /// The pairs reach the shield, which checks the name against its own catalogue; nameless or
    /// bare-id entries never let anything through.
    func testControlSendsPairsAndDropsNamelessEntries() throws {
        let settings = TrackerSettings(revision: 2, allowed: [Allowed(id: 3, name: ""), Allowed(id: 9, name: "Adjust")])
        XCTAssertEqual(settings.allowed, [Allowed(id: 9, name: "Adjust")])
        let json = try XCTUnwrap(String(data: try XCTUnwrap(PrivacyControl(settings: settings).message), encoding: .utf8))
        XCTAssertTrue(json.contains(#""allowed":[{"id":9,"name":"Adjust"}]"#) ||
                      json.contains(#""allowed":[{"name":"Adjust","id":9}]"#), json)
        XCTAssertNil(TrackerSettings.decode(Data(#"{"revision":2,"allowed":[9,3]}"#.utf8)),
                     "bare ids were never written; such settings are not read")
    }

    func testControlMatchesShield() throws {
        let control = PrivacyControl(settings: TrackerSettings(revision: 5, allowed: [.init(id: 1, name: "A")]), pause: 3600, session: [2, 2],
                                     allowExperimental: true)
        XCTAssertEqual(control.pause, PrivacyControl.maxPauseSeconds)
        XCTAssertEqual(control.session, [2])
        let message = try XCTUnwrap(control.message)
        XCTAssertTrue(message.starts(with: Data("cuven.privacy.v1 {".utf8)))
        let json = try XCTUnwrap(JSONSerialization.jsonObject(with: message.dropFirst("cuven.privacy.v1 ".utf8.count)) as? [String: Any])
        XCTAssertEqual(Set(json.keys), ["rev", "pause", "allowed", "session", "clear", "allowExperimental"])
        XCTAssertEqual(PrivacyControl(settings: TrackerSettings(), pause: -5).pause, 0)
    }

    func testReportDecoding() throws {
        let r = try report()
        XCTAssertEqual(r.state, .on)
        XCTAssertEqual(r.blocked, 12, "the sum of gates.*.blocked")
        XCTAssertEqual(r.unchecked, 4)
        XCTAssertEqual(r.observed, 4)
        XCTAssertEqual(r.byService.map(\.id), [17, 3, 9], "malformed and non-catalogue pairs are dropped")
        XCTAssertNil(PrivacyReport.decode(Data(#"{"v":2,"state":"on"}"#.utf8)))
        XCTAssertNil(PrivacyReport.decode(Data("{".utf8)))
        XCTAssertNotNil(PrivacyReport.decode(Data(#"{"v":1,"state":"fault"}"#.utf8)), "optional parts may be missing")
    }

    func testCardWhileBlocking() throws {
        let c = card(try report(), allowed: [3], name: { $0 == 17 ? "示例广告" : nil })
        XCTAssertEqual(c.state, .on)
        XCTAssertEqual(c.headline, "已拦截 12 次")
        XCTAssertEqual(c.categoryLine, "广告 5 · 统计分析 4 · 归因 3 · 其他 2")
        XCTAssertEqual(c.services.map(\.id), [9, 17, 3], "most blocked first, then by id")
        XCTAssertEqual(c.services[1].name, "示例广告")
        XCTAssertEqual(c.services[0].name, "服务商 #9", "no name ever comes from the extension")
        XCTAssertTrue(c.services[2].allowed)
        XCTAssertEqual(c.coverageLine, "核对比例：TLS 97% · QUIC 95% · DNS 100%")
        XCTAssertEqual(c.uncheckedLine, "未核对 4 次")
        XCTAssertEqual(c.echLine, "疑似 ECH 隐藏 2 次")
        XCTAssertTrue(c.observedLine?.hasPrefix("疑似追踪（未核实）4 次：") == true)
        XCTAssertNil(c.ownDNSLine)
        XCTAssertEqual(c.dnsPathValue, "是")
        XCTAssertTrue(c.canPause)
        XCTAssertEqual(c.hint, PrivacyReportCard.retryHint)
    }

    func testStrictModeNeverPausesOrRemembers() throws {
        for (reportStrict, modeStrict) in [(true, false), (false, true)] {
            var r = try report()
            r.strict = reportStrict
            let c = card(r, allowed: [3], session: [17], strict: modeStrict, alwaysOn: true)
            XCTAssertFalse(c.canPause)
            XCTAssertTrue(c.strict)
            XCTAssertFalse(c.services.first { $0.id == 3 }!.allowed, "remembered 放行 is ignored in 高安全模式")
            XCTAssertTrue(c.services.first { $0.id == 17 }!.allowed, "this connection's 放行 holds")
            XCTAssertNil(c.hint, "始终开启 is on")
        }
    }

    func testStates() throws {
        XCTAssertEqual(card(nil, connected: false).headline, "未连接")
        XCTAssertEqual(card(try report(), enabled: false).headline, "已关闭")
        XCTAssertNil(card(try report(), enabled: false).categoryLine, "a report from before the switch went off is not shown")
        XCTAssertNil(card(try report(), connected: false).categoryLine, "nothing counted shows while disconnected")
        XCTAssertEqual(card(nil).state, .reading)
        var r = try report()
        r.state = .paused
        r.pauseSeconds = 61
        XCTAssertEqual(card(r).headline, "已暂停（剩余 61 秒）")
        XCTAssertFalse(card(r).canPause)
        r.state = .fault
        XCTAssertEqual(card(r).headline, "出现故障，已全部放行")
        r = try report(#"{"v":1,"state":"on"}"#)
        XCTAssertEqual(card(r).headline, "本次连接尚未拦截")
        XCTAssertNil(card(r).hint)
        XCTAssertNil(card(r).coverageLine)
        XCTAssertEqual(card(r, dnsPath: "os-doh").dnsPathValue, "否（另有 DNS 配置优先）")
        XCTAssertEqual(card(r, dnsPath: "future-path").dnsPathValue, "不适用", "an unknown path asserts nothing")
    }

    func testRecentRing() throws {
        let ring = PrivacyRecentBlock.decode(Data(
            #"[{"service":17,"gate":"tls","category":"attribution","agoSeconds":12}]"#.utf8))
        XCTAssertEqual(ring, [PrivacyRecentBlock(service: 17, gate: "tls", category: "attribution", agoSeconds: 12)])
        func entries(_ entry: String, _ count: Int) -> Data {
            Data(("[" + Array(repeating: entry, count: count).joined(separator: ",") + "]").utf8)
        }
        let long = #"{"service":17,"gate":"tls","category":"ads","agoSeconds":9223372036854775807}"#
        XCTAssertGreaterThan(entries(long, 60).count, PrivacyRecentBlock.maxEncodedBytes)
        XCTAssertNil(PrivacyRecentBlock.decode(entries(long, 60)), "more than 4 KiB")
        let short = #"{"service":17,"gate":"t","category":"a","agoSeconds":-5}"#
        let many = PrivacyRecentBlock.decode(entries(short, 40))
        XCTAssertEqual(many?.count, PrivacyRecentBlock.maxEntries)
        XCTAssertEqual(many?.first?.agoSeconds, 0)
        XCTAssertNil(PrivacyRecentBlock.decode(Data(#"[{"service":17,"category":"a","agoSeconds":1}]"#.utf8)),
                     "a malformed entry refuses the ring")
        let clamped = PrivacyRecentBlock.decode(Data(
            #"[{"service":9223372036854775807,"gate":"t","category":"a","agoSeconds":1},{"service":3,"gate":"t","category":"a","agoSeconds":9223372036854775807}]"#.utf8))
        XCTAssertEqual(clamped?.map(\.service), [3], "a service id outside 1…Int32.max is dropped")
        XCTAssertEqual(clamped?.first?.agoSeconds, 600)
    }

    func testHugeCountsNeverTrap() throws {
        let max = "9223372036854775807"
        let json = """
        {"v":1,"state":"on","gates":{"tls":{"checked":\(max),"blocked":\(max),"allowed":\(max),"unchecked":\(max),"observed":\(max)},\
        "quic":{"checked":\(max),"blocked":\(max),"unchecked":\(max)},"dns":{"blocked":\(max)}},\
        "categories":{"ads":\(max),"x":\(max),"y":\(max),"z":\(max)},"byService":[[17,\(max)],[3,\(max)]],\
        "uncheckedECH":\(max),"ownDNS":\(max),"pauseSeconds":\(max)}
        """
        let r = try report(json)
        XCTAssertEqual(r.blocked, PrivacyReport.maxCount)
        XCTAssertEqual(r.unchecked, PrivacyReport.maxCount)
        XCTAssertEqual(r.pauseSeconds, PrivacyControl.maxPauseSeconds)
        XCTAssertEqual(r.byService.first?.blocked, PrivacyReport.maxCount)
        XCTAssertEqual(r.categories["ads"], PrivacyReport.maxCount)
        XCTAssertEqual(r.uncheckedECH, PrivacyReport.maxCount)
        XCTAssertEqual(r.ownDNS, PrivacyReport.maxCount)
        XCTAssertEqual(r.gates["tls"]?.checked, PrivacyReport.maxCount)
        XCTAssertEqual(r.gates["tls"]?.allowed, PrivacyReport.maxCount)
        let c = card(r)
        XCTAssertEqual(c.headline, "已拦截 \(PrivacyReport.maxCount) 次")
        XCTAssertEqual(c.categoryLine, "广告 \(PrivacyReport.maxCount) · 其他 \(PrivacyReport.maxCount)")
        XCTAssertEqual(c.echLine, "疑似 ECH 隐藏 \(PrivacyReport.maxCount) 次")
        XCTAssertEqual(c.ownDNSLine, "应用自带加密 DNS \(PrivacyReport.maxCount) 次")
        XCTAssertNotNil(c.coverageLine)
    }

    func testDelivery() {
        XCTAssertEqual(PrivacyDelivery.state(sent: 5, reported: 5), .delivered)
        XCTAssertEqual(PrivacyDelivery.state(sent: 5, reported: 6), .delivered)
        XCTAssertEqual(PrivacyDelivery.state(sent: 5, reported: 4).text, "未送达，下次连接生效")
        XCTAssertEqual(PrivacyDelivery.state(sent: 5, reported: nil), .pending)
    }
}
