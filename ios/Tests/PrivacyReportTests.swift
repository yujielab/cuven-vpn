import XCTest
@testable import Cuven

/// 追踪器拦截 and 隐私报告 (DESIGN13 §3.6): settings and control codecs, the report's decoding and
/// the card's states, lines and strict-mode rules.
final class PrivacyReportTests: XCTestCase {
    private static let reportJSON = """
    {"v":1,"state":"on","rev":4,"list":"内置 v1","blocked":12,"checked":340,"unchecked":3,\
    "categories":[{"id":"analytics","blocked":4},{"id":"ads","blocked":5},{"id":"attribution","blocked":3},{"id":"new","blocked":0}],\
    "services":[{"id":17,"category":"ads","blocked":5},{"id":3,"category":"analytics","blocked":4},{"id":9,"category":"attribution","blocked":5}],\
    "coverage":{"dns":0.995,"tls":0.97},"ownDNS":2,"dnsPath":"core-doh"}
    """

    private func report(_ json: String = reportJSON) throws -> PrivacyReport {
        try XCTUnwrap(PrivacyReport.decode(Data(json.utf8)))
    }

    func testSettingsCodec() throws {
        let settings = TrackerSettings(revision: 3, enabled: true, allowed: [9, 3, 9, -1, 0])
        XCTAssertEqual(settings.allowed, [3, 9])
        XCTAssertEqual(TrackerSettings.decode(try XCTUnwrap(settings.encoded)), settings)
        XCTAssertNil(TrackerSettings.decode(Data(count: TrackerSettings.maxEncodedBytes + 1)))
        XCTAssertEqual(TrackerSettings(allowed: Array(1...400)).allowed.count, TrackerSettings.maxAllowed)
    }

    func testControlCapsThePause() throws {
        let control = PrivacyControl(settings: TrackerSettings(revision: 5, enabled: true, allowed: [1]),
                                     pause: 3600, session: [2, 2])
        XCTAssertEqual(control.pause, PrivacyControl.maxPauseSeconds)
        XCTAssertEqual(control.session, [2])
        let message = try XCTUnwrap(control.message)
        XCTAssertTrue(message.starts(with: Data("cuven.privacy.v1 {".utf8)))
        XCTAssertEqual(PrivacyControl(settings: TrackerSettings(), pause: -5).pause, 0)
    }

    func testReportDecoding() throws {
        let r = try report()
        XCTAssertEqual(r.state, .on)
        XCTAssertEqual(r.services.count, 3)
        XCTAssertNil(r.coverage?.quic)
        XCTAssertNil(PrivacyReport.decode(Data(#"{"v":2}"#.utf8)))
        let hostile = Self.reportJSON.replacingOccurrences(of: #"{"id":3,"#, with: #"{"id":-9223372036854775808,"#)
        XCTAssertEqual(try report(hostile).services.map(\.id), [17, 9], "non-catalogue ids are dropped")
        XCTAssertNil(PrivacyReport.decode(Data("{".utf8)))
    }

    func testCardWhileBlocking() throws {
        let card = PrivacyReportCard.make(report: try report(), connected: true,
                                          settings: TrackerSettings(revision: 4, enabled: true, allowed: [3]),
                                          strict: false, alwaysOn: false, name: { $0 == 17 ? "示例广告" : nil })
        XCTAssertEqual(card.state, .on)
        XCTAssertEqual(card.headline, "已拦截 12 次")
        XCTAssertEqual(card.categoryLine, "广告 5 · 统计 4 · 归因 3")
        XCTAssertEqual(card.services.map(\.id), [9, 17, 3], "most blocked first, then by id")
        XCTAssertEqual(card.services[1].name, "示例广告")
        XCTAssertEqual(card.services[0].name, "服务商 #9", "no name ever comes from the extension")
        XCTAssertTrue(card.services[2].allowed)
        XCTAssertEqual(card.coverageLine, "核对比例：DNS 99% · TLS 97%")
        XCTAssertEqual(card.uncheckedLine, "未核对 3 次")
        XCTAssertEqual(card.ownDNSLine, "应用自带加密 DNS 2 次")
        XCTAssertEqual(card.dnsPathValue, "是")
        XCTAssertTrue(card.canPause)
        XCTAssertEqual(card.hint, PrivacyReportCard.retryHint)
    }

    func testStrictModeNeverPausesOrRemembers() throws {
        let card = PrivacyReportCard.make(report: try report(), connected: true,
                                          settings: TrackerSettings(revision: 4, enabled: true, allowed: [3]),
                                          session: [17], strict: true, alwaysOn: true, name: { _ in nil })
        XCTAssertFalse(card.canPause)
        XCTAssertFalse(card.remembersAllowed)
        XCTAssertFalse(card.services.first { $0.id == 3 }!.allowed, "remembered 放行 is ignored in 高安全模式")
        XCTAssertTrue(card.services.first { $0.id == 17 }!.allowed, "this connection's 放行 holds")
        XCTAssertNil(card.hint, "始终开启 is on")
    }

    func testStates() throws {
        let on = TrackerSettings(enabled: true)
        func card(_ report: PrivacyReport?, connected: Bool = true, settings: TrackerSettings = on) -> PrivacyReportCard {
            .make(report: report, connected: connected, settings: settings, strict: false, alwaysOn: false, name: { _ in nil })
        }
        XCTAssertEqual(card(nil, connected: false).state, .disconnected)
        XCTAssertEqual(card(nil, connected: false, settings: TrackerSettings()).state, .off)
        XCTAssertEqual(card(try report(), connected: false).categoryLine, nil, "nothing counted shows while disconnected")
        var r = try report()
        r.state = .paused
        r.pausedFor = 61
        XCTAssertEqual(card(r).state, .paused(minutes: 2))
        XCTAssertFalse(card(r).canPause)
        r.state = .fault
        XCTAssertEqual(card(r).headline, "拦截出错，本次连接暂不拦截")
        r.state = .on
        r.blocked = 0
        r.categories = []
        XCTAssertEqual(card(r).headline, "本次连接还没有拦截")
        XCTAssertNil(card(r).hint)
        r.dnsPath = "os-doh"
        XCTAssertEqual(card(r).dnsPathValue, "否（另有 DNS 配置优先）")
        r.dnsPath = "future-path"
        XCTAssertEqual(card(r).dnsPathValue, "不适用", "an unknown path asserts nothing")
        XCTAssertEqual(card(nil).state, .reading, "connected before the first report")
        XCTAssertEqual(card(nil, settings: TrackerSettings()).state, .off)
    }

    func testDelivery() {
        XCTAssertEqual(PrivacyDelivery.state(sent: 5, reported: 5), .delivered)
        XCTAssertEqual(PrivacyDelivery.state(sent: 5, reported: 6), .delivered)
        XCTAssertEqual(PrivacyDelivery.state(sent: 5, reported: 4).text, "未送达，下次连接生效")
        XCTAssertEqual(PrivacyDelivery.state(sent: 5, reported: nil), .pending)
    }
}
