import XCTest
@testable import Cuven

/// 实验性功能 and 对比测试 (ROADMAP16 decision 30, §4): the catalogue's decoding and rules, the
/// A/B run's arm alternation and table, the start option and the saved list.
final class ExperimentalTests: XCTestCase {
    // MARK: Catalogue

    /// The core's JSON for 报文大小整形, as core/mobile/experimental.go writes it.
    private static let shapingJSON = """
    {"id":"shaping","title":"报文大小整形","detail":"神经网络决定填充大小；模型无法加载时连接失败",\
    "info":"由小型神经网络选择每个报文填充后的大小。","memory":"不保留任何数据。","section":"连接",\
    "requires":["cuven","smart"],"relayBit":-1,"failsClosed":true,"comparable":false,"profile":true}
    """

    private static func feature(_ id: String, section: String = "连接", requires: [String] = [],
                                relayBit: Int = -1, failsClosed: Bool = false, comparable: Bool = true,
                                profile: Bool = false) -> ExperimentalFeature {
        let json = """
        {"id":"\(id)","title":"\(id) 标题","detail":"一行","info":"说明。","memory":"内存里保留计数。",\
        "section":"\(section)","requires":[\(requires.map { "\"\($0)\"" }.joined(separator: ","))],\
        "relayBit":\(relayBit),"failsClosed":\(failsClosed),"comparable":\(comparable),"profile":\(profile)}
        """
        return ExperimentalCatalog.decode("[\(json)]")[0]
    }

    func testDecodesTheCoreCatalogue() {
        let features = ExperimentalCatalog.decode("[\(Self.shapingJSON)]")
        XCTAssertEqual(features.count, 1)
        let shaping = features[0]
        XCTAssertEqual(shaping.id, "shaping")
        XCTAssertEqual(shaping.requires, ["cuven", "smart"])
        XCTAssertTrue(shaping.failsClosed)
        XCTAssertTrue(shaping.profile)
        XCTAssertFalse(shaping.needsRelay)
        XCTAssertTrue(shaping.infoText.hasSuffix("\n\n不保留任何数据。"), "the ⓘ ends with what stays in memory")
    }

    func testMalformedCatalogueListsNothing() {
        XCTAssertEqual(ExperimentalCatalog.decode("not json"), [])
        XCTAssertEqual(ExperimentalCatalog.decode(#"[{"id":"x"}]"#), [], "a feature without its texts is not shown")
        XCTAssertEqual(ExperimentalCatalog.sections([]), [])
    }

    func testRelayFeatureSaysItNeedsTheServer() {
        let hop = Self.feature("hop", relayBit: 7)
        XCTAssertTrue(hop.needsRelay)
        XCTAssertTrue(hop.infoText.contains("服务器未开启时保持现状"))
        let pq = Self.feature("pq", relayBit: 4, failsClosed: true, comparable: false)
        XCTAssertTrue(pq.infoText.contains("服务器未开启时无法连接"), "a fail-closed feature never claims to fall back")
        XCTAssertFalse(pq.infoText.contains("保持现状"))
    }

    func testSectionsKeepOrderAndPutUnknownLast() {
        let features = [
            Self.feature("d1", section: "诊断"), Self.feature("n1", section: "新分组"),
            Self.feature("c1", section: "连接"), Self.feature("p1", section: "隐私"), Self.feature("c2", section: "连接"),
        ]
        let sections = ExperimentalCatalog.sections(features)
        XCTAssertEqual(sections.map(\.title), ["连接", "隐私", "诊断", "新分组"])
        XCTAssertEqual(sections[0].features.map(\.id), ["c1", "c2"])
    }

    func testUnavailableReason() {
        let shaping = Self.feature("s", requires: ["cuven", "smart"])
        typealias C = ExperimentalCatalog.Configuration
        XCTAssertNil(ExperimentalCatalog.unavailableReason(shaping, in: C(transport: .cuvenWG, smartMode: true)))
        XCTAssertEqual(ExperimentalCatalog.unavailableReason(shaping, in: C(transport: .hy2, smartMode: false)),
                       "需要 Cuven Solomon 和智能模式。")
        XCTAssertEqual(ExperimentalCatalog.unavailableReason(shaping, in: C(transport: .cuvenWG, smartMode: false)),
                       "需要智能模式。")
        XCTAssertEqual(ExperimentalCatalog.unavailableReason(shaping, in: C(transport: nil, smartMode: true)),
                       "需要 Cuven Solomon。")
        let newer = Self.feature("n", requires: ["ipv6"])
        XCTAssertEqual(ExperimentalCatalog.unavailableReason(newer, in: C(transport: .cuvenWG, smartMode: true)),
                       "需要更新应用。", "a requirement this app cannot check keeps the feature off")
    }

    func testComparableFeatures() {
        typealias C = ExperimentalCatalog.Configuration
        let saved = C(transport: .cuvenWG, smartMode: false)
        let features = [
            Self.feature("ok"),
            Self.feature("strict", failsClosed: true),
            Self.feature("plain", comparable: false),
            Self.feature("needs-smart", requires: ["smart"]),
            Self.feature("already-on"),
        ]
        XCTAssertEqual(ExperimentalCatalog.comparable(features, saved: saved, savedOn: ["already-on"]).map(\.id), ["ok"])
        XCTAssertEqual(ExperimentalCatalog.comparable(features, saved: nil, savedOn: []), [], "nothing before a save")
        XCTAssertEqual(ExperimentalCatalog.comparable(features, saved: C(transport: .cuvenWG, smartMode: false,
                                                                         highSecurity: true), savedOn: []), [],
                       "高安全模式 offers no 对比测试")
        XCTAssertEqual(ExperimentalCatalog.comparable([Self.feature("field", profile: true)], saved: saved, savedOn: []), [],
                       "a profile field is the same in both arms")
        XCTAssertEqual(ExperimentalStart.conditions(transport: .hy2, smartMode: false, https3: false, highSecurity: true),
                       ["hy2", "high"])
    }

    func testDefaultOnSwitchesSaveOnlyTheirOff() throws {
        let json = #"[{"id":"tcp-term","title":"TCP 加速","detail":"","info":"","memory":"","section":"连接","requires":["cuven"],"relayBit":-1,"failsClosed":false,"comparable":true,"profile":false,"defaultOn":true}]"#
        let feature = try XCTUnwrap(ExperimentalCatalog.decode(json).first)
        XCTAssertEqual(feature.defaultOn, true)
        XCTAssertTrue(ExperimentalCatalog.isOn(feature, in: []), "absent means on")
        XCTAssertTrue(ExperimentalCatalog.isOn(feature, in: ["tcp-term"]), "a bare id still means on")
        let off = ExperimentalCatalog.setting(false, feature, in: ["tcp-term", "other"])
        XCTAssertEqual(off, ["-tcp-term", "other"])
        XCTAssertFalse(ExperimentalCatalog.isOn(feature, in: off))
        XCTAssertEqual(ExperimentalCatalog.setting(true, feature, in: off), ["other"])
        XCTAssertEqual(VPNProfile.experimentIDs(Array(off)), ["-tcp-term", "other"], "the profile keeps the off marker")
    }

    func testOnCountSkipsUnknownAndUnavailableIDs() {
        typealias C = ExperimentalCatalog.Configuration
        let features = [Self.feature("shaping", requires: ["cuven", "smart"], profile: true),
                        Self.feature("hop"), Self.feature("smart-only", requires: ["smart"])]
        let ids: Set<String> = ["hop", "smart-only", "withdrawn"]
        XCTAssertEqual(ExperimentalCatalog.onCount(features, experiments: ids, shaping: true,
                                                   in: C(transport: .cuvenWG, smartMode: true)), 3)
        XCTAssertEqual(ExperimentalCatalog.onCount(features, experiments: ids, shaping: false,
                                                   in: C(transport: .cuvenWG, smartMode: false)), 1)
    }

    // MARK: Run

    private let t0 = Date(timeIntervalSinceReferenceDate: 800_000_000)

    /// One app-started connection that comes up at once and is stopped by the app.
    private func cycle(_ run: inout ComparisonRun, at time: Date, day: String) -> ComparisonArm {
        let arm = run.start(at: time)
        run.connected(at: time + 1, day: day)
        run.end(at: time + 2, requestedByApp: true)
        return arm
    }

    func testArmsAlternateAtMostOncePerTenMinutes() {
        var run = ComparisonRun(feature: Self.feature("f"))
        XCTAssertEqual(cycle(&run, at: t0, day: "d1"), .a)
        XCTAssertEqual(run.nextArm(at: t0 + 599), .a)
        XCTAssertEqual(run.armChange(after: t0 + 100), t0 + 600)
        XCTAssertEqual(cycle(&run, at: t0 + 599, day: "d1"), .a, "within 10 minutes the arm stays")
        XCTAssertEqual(run.nextArm(at: t0 + 600), .b)
        XCTAssertNil(run.armChange(after: t0 + 600))
        XCTAssertEqual(cycle(&run, at: t0 + 600, day: "d1"), .b)
        XCTAssertEqual(cycle(&run, at: t0 + 1200, day: "d2"), .a)
        XCTAssertEqual(run.tally(.a).periods, 2)
        XCTAssertEqual(run.tally(.b).periods, 1)
        XCTAssertEqual(run.tally(.a).dayCount, 2)
        XCTAssertEqual(run.tally(.a).connections, 3)
    }

    func testAnArmChangesOnlyAfterOneOfItsConnectionsCameUp() {
        var run = ComparisonRun(feature: Self.feature("f"))
        _ = run.start(at: t0)
        run.end(at: t0 + 30, requestedByApp: false) // failed
        XCTAssertEqual(run.start(at: t0 + 700), .a, "a failed arm is not left after 10 minutes")
        run.end(at: t0 + 701, requestedByApp: true) // cancelled
        XCTAssertNil(run.armChange(after: t0 + 701))
        XCTAssertEqual(run.tally(.a).periods, 0)
        XCTAssertEqual(run.tally(.a).dayCount, 0, "a day counts only with a connection that came up")
        XCTAssertEqual(run.tally(.a).connections, 1)
        XCTAssertEqual(run.tally(.a).failures, 1)
    }

    func testOutcomesOfAConnection() {
        var run = ComparisonRun(feature: Self.feature("f"))
        // Comes up after 1.2 s, sees 2 then 1 TCP switches, the app stops it.
        _ = run.start(at: t0)
        run.observe(switches: 5) // before it is up: ignored
        run.connected(at: t0 + 1.2, day: "d1")
        run.connected(at: t0 + 9, day: "d1") // a repeated status: ignored
        run.observe(switches: 2)
        run.observe(switches: 1)
        run.observe(relayMbps: 40)
        run.end(at: t0 + 30, requestedByApp: true)
        // Never comes up.
        _ = run.start(at: t0 + 40)
        run.end(at: t0 + 50, requestedByApp: false)
        // Comes up and is lost.
        _ = run.start(at: t0 + 60)
        run.connected(at: t0 + 60.8, day: "d1")
        run.observe(relayMbps: 60)
        run.end(at: t0 + 90, requestedByApp: false)
        // Started, then cancelled by the app before it came up: not counted.
        _ = run.start(at: t0 + 100)
        run.end(at: t0 + 101, requestedByApp: true)

        let a = run.tally(.a)
        XCTAssertEqual(a.connections, 3)
        XCTAssertEqual(a.failures, 1)
        XCTAssertEqual(a.drops, 1)
        XCTAssertEqual(a.handshakeMillis, [1200, 800])
        XCTAssertEqual(a.medianHandshakeMillis, 1000)
        XCTAssertEqual(a.tcpSwitches, 2)
        XCTAssertEqual(a.medianRelayMbps, 50)
        XCTAssertNil(run.pending)
        XCTAssertEqual(run.tally(.b), ComparisonTally())
    }

    /// REL-B: 唤醒后立即重连's run counts Solomon wakes and redials per arm (the extension counts only
    /// wakes on Cuven Solomon with a usable path); other runs keep no such count, and the record
    /// keeps the old keys for them.
    func testWakeRedialRunCountsWakesPerArm() throws {
        var run = ComparisonRun(feature: Self.feature("wake-redial", requires: ["cuven"]))
        _ = run.start(at: t0)
        run.observe(wakes: 9, redials: 9) // before it is up: ignored
        run.connected(at: t0 + 1, day: "d1")
        run.observe(carrier: "udp", transport: "cuvenWG")
        run.observe(wakes: 3, redials: 1)
        run.observe(wakes: 2, redials: 0) // an older reading
        run.end(at: t0 + 30, requestedByApp: true)
        _ = run.start(at: t0 + 40)
        run.connected(at: t0 + 41, day: "d1")
        run.observe(carrier: "udp", transport: "cuvenWG")
        run.observe(wakes: 1, redials: 1)
        run.end(at: t0 + 50, requestedByApp: false)
        XCTAssertEqual(run.tally(.a).solomonWakes, 4)
        XCTAssertEqual(run.tally(.a).wakeRedials, 2)
        XCTAssertNil(run.tally(.b).solomonWakes)
        XCTAssertEqual(run.rows.last, .init(title: "唤醒（Solomon）", a: "4", b: "0"))
        XCTAssertFalse(run.rows.contains { $0.title == "唤醒后重连" }, "arm B has no redial count: no row")
        XCTAssertTrue(run.report(appVersion: "1").contains("唤醒只计入连接在 Cuven Solomon 上"))
        let restored = try XCTUnwrap(ComparisonRecord.decode(try XCTUnwrap(run.record.encoded)))
        XCTAssertEqual(restored.a.solomonWakes, 4)

        // Until the core counts redials (nil), the redial row is not shown: one arm's app-side count
        // would mislead.
        var unknown = ComparisonRun(feature: Self.feature("wake-redial", requires: ["cuven"]))
        _ = unknown.start(at: t0)
        unknown.connected(at: t0 + 1, day: "d1")
        unknown.observe(carrier: "udp", transport: "cuvenWG")
        unknown.observe(wakes: 2, redials: nil)
        unknown.end(at: t0 + 30, requestedByApp: true)
        XCTAssertEqual(unknown.tally(.a).solomonWakes, 2)
        XCTAssertNil(unknown.tally(.a).wakeRedials)
        XCTAssertFalse(unknown.rows.contains { $0.title == "唤醒后重连" })
        XCTAssertTrue(unknown.rows.contains { $0.title == "唤醒（Solomon）" })

        var other = ComparisonRun(feature: Self.feature("f"))
        _ = other.start(at: t0)
        other.connected(at: t0 + 1, day: "d1")
        other.observe(wakes: 3, redials: 1)
        other.end(at: t0 + 30, requestedByApp: true)
        XCTAssertNil(other.tally(.a).solomonWakes)
        XCTAssertFalse(other.rows.contains { $0.title.hasPrefix("唤醒") })
        let object = try JSONSerialization.jsonObject(with: try XCTUnwrap(other.record.encoded)) as? [String: Any]
        XCTAssertNil((object?["a"] as? [String: Any])?["solomonWakes"], "absent for other runs")
    }

    /// 提前安装隧道设置's arm B holds traffic while connecting: 对比测试 says so.
    func testEarlySettingsRunSaysArmBHoldsTraffic() {
        let run = ComparisonRun(feature: Self.feature("early-settings"))
        XCTAssertEqual(run.armNote, "B 组：此组在连接建立前会暂停网络")
        XCTAssertTrue(run.report(appVersion: "1").contains("此组在连接建立前会暂停网络"))
        XCTAssertNil(ComparisonRun(feature: Self.feature("f")).armNote)
    }

    /// The redial row needs complete counts in both arms: a connection that counted wakes but no
    /// redials (a run spanning the update that brings the core counter) makes its arm partial.
    func testRedialRowNeedsCompleteCountsInBothArms() throws {
        var run = ComparisonRun(feature: Self.feature("wake-redial", requires: ["cuven"]))
        func connection(at time: Date, redials: Int64?) {
            _ = run.start(at: time)
            run.connected(at: time + 1, day: "d1")
            run.observe(carrier: "udp", transport: "cuvenWG")
            run.observe(wakes: 2, redials: redials)
            run.end(at: time + 30, requestedByApp: true)
        }
        // Arm A: one connection before the counter (nil), one after.
        connection(at: t0, redials: nil)
        connection(at: t0 + 60, redials: 1)
        XCTAssertEqual(run.tally(.a).wakeRedialsPartial, true)
        XCTAssertEqual(run.tally(.a).wakeRedials, 1)
        XCTAssertFalse(run.rows.contains { $0.title == "唤醒后重连" }, "a partial arm shows no row")

        var tallyA = ComparisonTally(), tallyB = ComparisonTally()
        tallyA.solomonWakes = 4; tallyA.wakeRedials = 1
        tallyB.solomonWakes = 5; tallyB.wakeRedials = 3
        let complete = try XCTUnwrap(ComparisonRun(
            record: ComparisonRecord(feature: "wake-redial", armB: false, armCounted: true, a: tallyA, b: tallyB),
            feature: Self.feature("wake-redial", requires: ["cuven"]), now: t0))
        XCTAssertEqual(complete.rows.last, .init(title: "唤醒后重连", a: "1", b: "3"), "both complete: shown")
    }

    /// A record from before the core owned the wake redial (version 2) restores without its app-side
    /// redial counts; its wakes and other counts stay.
    func testAnOlderRecordDropsItsAppSideRedials() throws {
        var tally = ComparisonTally()
        tally.connections = 3
        tally.solomonWakes = 5
        tally.wakeRedials = 2
        var record = ComparisonRecord(feature: "wake-redial", armB: false, armCounted: true, a: tally, b: tally)
        record.v = 2
        let run = try XCTUnwrap(ComparisonRun(record: record, feature: Self.feature("wake-redial", requires: ["cuven"]),
                                              now: t0))
        XCTAssertNil(run.tally(.a).wakeRedials)
        XCTAssertNil(run.tally(.b).wakeRedials)
        XCTAssertEqual(run.tally(.a).solomonWakes, 5)
        XCTAssertEqual(run.tally(.a).connections, 3)
        XCTAssertEqual(run.record.v, ComparisonRecord.version)
        XCTAssertFalse(run.rows.contains { $0.title == "唤醒后重连" })
        XCTAssertEqual(run.tally(.a).wakeRedialsPartial, true, "wakes counted under v2: the redial total can never be complete")
        var noWakes = record
        noWakes.v = 2
        noWakes.a.solomonWakes = 0
        noWakes.b.solomonWakes = nil
        let clean = try XCTUnwrap(ComparisonRun(record: noWakes, feature: Self.feature("wake-redial", requires: ["cuven"]),
                                                now: t0))
        XCTAssertNil(clean.tally(.a).wakeRedialsPartial, "no wakes yet: nothing partial")
        XCTAssertNil(clean.tally(.b).wakeRedialsPartial)
        record.v = 1
        XCTAssertNil(ComparisonRun(record: record, feature: Self.feature("wake-redial", requires: ["cuven"]), now: t0),
                     "version 1 stays unreadable")
    }

    /// A Cuven Solomon feature's run counts a connection only once a reading shows it on WireGuard
    /// and, in arm B, with the feature on: one that fell back to Hysteria 2 (or ran without the
    /// feature) is shown as not counted, never as a connection of its arm.
    func testASolomonRunCountsOnlyOnWireGuardWithTheFeatureOn() throws {
        let feature = Self.feature("dial-first", requires: ["cuven"])
        var run = ComparisonRun(feature: feature)
        func connection(at time: Date, transport: String?, experiments: [String]? = nil) -> ComparisonArm {
            let arm = run.start(at: time)
            run.connected(at: time + 1, day: "d1")
            if let transport { run.observe(carrier: "udp", transport: transport, experiments: experiments) }
            run.end(at: time + 30, requestedByApp: true)
            return arm
        }
        XCTAssertEqual(connection(at: t0, transport: "hy2"), .a)
        XCTAssertEqual(run.tally(.a).connections, 0, "fell back to Hysteria 2")
        XCTAssertEqual(run.tally(.a).periods, 0)
        XCTAssertEqual(run.tally(.a).notCounted, 1)
        _ = connection(at: t0 + 40, transport: nil)
        XCTAssertEqual(run.tally(.a).notCounted, 1, "no reading: nothing known, nothing counted either way")
        XCTAssertEqual(run.tally(.a).connections, 0)
        _ = connection(at: t0 + 80, transport: "cuvenWG")
        XCTAssertEqual(run.tally(.a).connections, 1)
        XCTAssertEqual(run.tally(.a).periods, 1)

        // Arm B: on WireGuard without the feature on, or with it on but on Hysteria 2, does not count.
        let later = t0 + ComparisonRun.minimumArmInterval + 100
        XCTAssertEqual(connection(at: later, transport: "cuvenWG", experiments: []), .b)
        XCTAssertEqual(connection(at: later + 40, transport: "hy2", experiments: ["dial-first"]), .b)
        XCTAssertEqual(connection(at: later + 80, transport: "cuvenWG", experiments: ["other"]), .b)
        XCTAssertEqual(run.tally(.b).connections, 0)
        XCTAssertEqual(run.tally(.b).periods, 0)
        XCTAssertEqual(run.tally(.b).notCounted, 3)
        XCTAssertEqual(connection(at: later + 120, transport: "cuvenWG", experiments: ["dial-first"]), .b)
        XCTAssertEqual(run.tally(.b).connections, 1)
        XCTAssertEqual(run.tally(.b).periods, 1)
        XCTAssertEqual(run.tally(.b).notCounted, 3)

        // A connection counted on WireGuard that later falls back stays counted; a failure still counts.
        _ = run.start(at: later + 160)
        run.end(at: later + 161, requestedByApp: false)
        XCTAssertEqual(run.tally(.b).failures, 1)
        XCTAssertEqual(run.tally(.b).connections, 2)

        XCTAssertTrue(run.rows.contains(.init(title: "因回退或功能未生效未计入", a: "1", b: "3")))
        let report = run.report(appVersion: "1")
        XCTAssertTrue(report.contains("回退到 Hysteria 2 的连接不计入"))
        XCTAssertTrue(report.contains("因回退或功能未生效未计入\t1\t3"))
        XCTAssertFalse(report.contains("更新前记录的连接"))
        let restored = try XCTUnwrap(ComparisonRun(record: run.record, feature: feature, now: later + 200))
        XCTAssertEqual(restored.tally(.b).notCounted, 3)
        XCTAssertNil(restored.tally(.b).fallbackUnchecked, "a version 4 record is not marked")

        // Nothing excluded: no row. A feature that does not need Cuven Solomon counts on coming up.
        var clean = ComparisonRun(feature: feature)
        _ = clean.start(at: t0)
        clean.connected(at: t0 + 1, day: "d1")
        clean.observe(carrier: "udp", transport: "cuvenWG", experiments: [])
        XCTAssertFalse(clean.rows.contains { $0.title.hasPrefix("因回退") })
        var plain = ComparisonRun(feature: Self.feature("f"))
        _ = plain.start(at: t0)
        plain.connected(at: t0 + 1, day: "d1")
        XCTAssertEqual(plain.tally(.a).periods, 1)
        plain.observe(carrier: "udp", transport: "hy2", experiments: [])
        plain.end(at: t0 + 2, requestedByApp: true)
        XCTAssertEqual(plain.tally(.a).connections, 1)
        XCTAssertNil(plain.tally(.a).notCounted)
        XCTAssertFalse(plain.report(appVersion: "1").contains("Hysteria 2"))
    }

    /// A record from before the check (version 3) of a Cuven Solomon feature: each arm that counted
    /// connections is marked as possibly including fallbacks, not guessed at; its counts stay.
    func testAnOlderSolomonRecordMarksItsArmsUnchecked() throws {
        var counted = ComparisonTally()
        counted.connections = 2
        counted.periods = 1
        var record = ComparisonRecord(feature: "dial-first", armB: true, armCounted: true, a: counted, b: ComparisonTally())
        record.v = 3
        let feature = Self.feature("dial-first", requires: ["cuven"])
        let run = try XCTUnwrap(ComparisonRun(record: record, feature: feature, now: t0))
        XCTAssertEqual(run.tally(.a).fallbackUnchecked, true)
        XCTAssertNil(run.tally(.b).fallbackUnchecked, "no connections: nothing to mark")
        XCTAssertEqual(run.tally(.a).connections, 2)
        XCTAssertEqual(run.record.v, 4)
        XCTAssertTrue(run.report(appVersion: "1").contains("更新前记录的连接未区分是否回退到 Hysteria 2"))
        let again = try XCTUnwrap(ComparisonRun(record: run.record, feature: feature, now: t0))
        XCTAssertEqual(again.tally(.a).fallbackUnchecked, true, "the mark is kept")

        record.feature = "f"
        let other = try XCTUnwrap(ComparisonRun(record: record, feature: Self.feature("f"), now: t0))
        XCTAssertNil(other.tally(.a).fallbackUnchecked, "a feature that runs on both transports is not marked")
        XCTAssertEqual(other.record.v, 4)
    }

    func testAnUnendedConnectionIsClosedByTheNextStart() {
        var run = ComparisonRun(feature: Self.feature("f"))
        _ = run.start(at: t0)
        _ = run.start(at: t0 + 10)
        XCTAssertEqual(run.tally(.a).connections, 2)
        XCTAssertEqual(run.tally(.a).failures, 1)
    }

    func testSamplesAreCapped() {
        var tally = ComparisonTally()
        for i in 0..<(ComparisonTally.sampleLimit + 10) {
            tally.append(handshake: i)
            tally.append(relayMbps: Double(i))
        }
        tally.append(relayMbps: .nan)
        XCTAssertEqual(tally.handshakeMillis.count, ComparisonTally.sampleLimit)
        XCTAssertEqual(tally.handshakeMillis.first, 10, "the newest are kept")
        XCTAssertEqual(tally.relayMbps.count, ComparisonTally.sampleLimit)
    }

    func testCompletionNeedsSixPeriodsPerArmOnTwoDays() {
        var run = ComparisonRun(feature: Self.feature("f"))
        XCTAssertEqual(run.remainingText, "还需 A 6 轮、B 6 轮，在至少 2 天里进行")
        var time = t0
        for period in 0..<12 {
            _ = cycle(&run, at: time, day: period < 6 ? "d1" : "d2")
            time += 600
        }
        XCTAssertEqual(run.tally(.a).periods, 6)
        XCTAssertEqual(run.tally(.b).periods, 6)
        XCTAssertTrue(run.isComplete)
        XCTAssertNil(run.remainingText)

        var oneDay = ComparisonRun(feature: Self.feature("f"))
        time = t0
        for _ in 0..<12 {
            _ = cycle(&oneDay, at: time, day: "d1")
            time += 600
        }
        XCTAssertFalse(oneDay.isComplete)
        XCTAssertEqual(oneDay.remainingText, "还需在至少 2 天里进行")
    }

    func testStartsThatNeverComeUpNeverComplete() {
        // Cancelled and failed starts over two days: no period, no day, never 「已完成」.
        var run = ComparisonRun(feature: Self.feature("f"))
        var time = t0
        for i in 0..<24 {
            _ = run.start(at: time)
            run.end(at: time + 1, requestedByApp: i % 2 == 0)
            time += 600
        }
        XCTAssertFalse(run.isComplete)
        XCTAssertEqual(run.tally(.a).periods + run.tally(.b).periods, 0)
        XCTAssertEqual(run.tally(.a).failures, 12)
    }

    func testReportHoldsOnlyCountsAndDurations() {
        var run = ComparisonRun(feature: Self.feature("hop"))
        _ = run.start(at: t0)
        run.connected(at: t0 + 0.5, day: "d1")
        let report = run.report(appVersion: "1.2 (34)")
        XCTAssertTrue(report.hasPrefix("Cuven Solomon 对比测试\n功能：hop 标题（hop）\n应用：1.2 (34)\n"))
        XCTAssertTrue(report.contains("握手中位数\t500 ms\t—"))
        XCTAssertEqual(report.split(separator: "\n").count, 5 + run.rows.count)
        XCTAssertEqual(run.rows.map(\.title), ["轮次", "连接", "失败", "中断", "握手中位数", "TCP 切换", "中转测速中位数", "天数"])
    }

    /// Fixed instants and fixed time zones: nothing depends on the runner's clock or zone.
    func testDayNumbersAreConsecutiveAcrossDaylightSaving() throws {
        func day(_ iso: String, _ zone: String) throws -> Int {
            var calendar = Calendar(identifier: .gregorian)
            calendar.timeZone = try XCTUnwrap(TimeZone(identifier: zone))
            let date = try XCTUnwrap(ISO8601DateFormatter().date(from: iso))
            return ComparisonRun.day(of: date, calendar: calendar)
        }
        // London, 2026-03-29: clocks go forward at 01:00 UTC; 2026-10-25: back.
        XCTAssertEqual(try day("2026-03-29T12:00:00Z", "Europe/London") - day("2026-03-28T12:00:00Z", "Europe/London"), 1)
        XCTAssertEqual(try day("2026-03-29T00:30:00Z", "Europe/London") - day("2026-03-28T23:30:00Z", "Europe/London"), 1)
        XCTAssertEqual(try day("2026-10-25T23:30:00Z", "Europe/London") - day("2026-10-25T00:30:00Z", "Europe/London"), 0,
                       "the 25-hour day is one day")
        // Santiago changes at midnight: 2026-09-06 00:00 local does not exist.
        XCTAssertEqual(try day("2026-09-06T12:00:00Z", "America/Santiago") - day("2026-09-05T12:00:00Z", "America/Santiago"), 1)
        // The local date, not UTC's: 23:30 UTC is already the next day in Shanghai.
        XCTAssertEqual(try day("2026-12-31T23:30:00Z", "Asia/Shanghai") - day("2026-12-31T12:00:00Z", "Asia/Shanghai"), 1)
        // Leap day and year boundary.
        XCTAssertEqual(try day("2028-03-01T12:00:00Z", "UTC") - day("2028-02-28T12:00:00Z", "UTC"), 2)
        // Pinned numbers (Foundation's Gregorian ordinal in the era on Linux gives the same).
        XCTAssertEqual(try day("2001-01-01T12:00:00Z", "UTC"), 730_486)
        XCTAssertEqual(try day("1970-01-01T12:00:00Z", "UTC"), 719_163)
        XCTAssertEqual(try day("2026-03-29T12:00:00Z", "UTC"), 739_704)
    }

    // MARK: Start option and saved list

    func testStartOptionIDs() {
        XCTAssertEqual(ExperimentalStart.ids(fromOption: "hop, rot,hop,,bad id,ünicode,x-1"), ["hop", "rot", "x-1"])
        XCTAssertEqual(ExperimentalStart.ids(fromOption: ""), [])
        XCTAssertEqual(ExperimentalStart.ids(fromOption: nil), [])
        XCTAssertEqual(ExperimentalStart.ids(fromOption: 7), [])
        XCTAssertEqual(ExperimentalStart.ids(fromOption: String(repeating: "a,", count: 300)), [], "too long")
    }

    func testCoreArgumentsAndConditions() throws {
        let hy2 = try VPNProfile(host: "203.0.113.1", experiments: ["hop", "rot"])
        let args = ExperimentalStart.coreArguments(profile: hy2, option: "x-1,bad id")
        XCTAssertEqual(args.saved, "hop,rot")
        XCTAssertEqual(args.arm, "x-1", "arm ids stay apart for the core's stricter rule")
        XCTAssertEqual(args.conditions, "hy2")
        XCTAssertEqual(ExperimentalStart.coreArguments(profile: hy2, option: nil).arm, "")
        XCTAssertEqual(ExperimentalStart.conditions(transport: .cuvenWG, smartMode: true, https3: false),
                       ["cuven", "https3", "smart"], "smart mode always uses HTTPS/3")
        XCTAssertEqual(ExperimentalStart.conditions(transport: .cuvenWG, smartMode: false, https3: true), ["cuven", "https3"])
        XCTAssertEqual(ExperimentalStart.conditions(transport: .cuvenWG, smartMode: false, https3: false), ["cuven", "rawudp"])
        XCTAssertEqual(ExperimentalStart.conditions(transport: .hy2, smartMode: true, https3: false), ["hy2", "smart"])
    }

    /// 连接前先确认目标 (D17-A2b): Hysteria 2 only, 高安全模式 included; the extension reads it from the
    /// core's result.
    func testDialFirstNeedsHysteria2() {
        let dialFirst = Self.feature("dial-first", requires: ["hy2"])
        typealias C = ExperimentalCatalog.Configuration
        XCTAssertNil(ExperimentalCatalog.unavailableReason(dialFirst, in: C(transport: .hy2, smartMode: false)))
        XCTAssertNil(ExperimentalCatalog.unavailableReason(dialFirst, in: C(transport: .hy2, smartMode: false,
                                                                             highSecurity: true)))
        XCTAssertEqual(ExperimentalCatalog.unavailableReason(dialFirst, in: C(transport: .cuvenWG, smartMode: false)),
                       "需要 Hysteria 2。")
        XCTAssertTrue(ExperimentalStart.isOn(ExperimentalStart.dialFirst, in: "ack-thinning, dial-first"))
        XCTAssertFalse(ExperimentalStart.isOn(ExperimentalStart.dialFirst, in: "dial-first-v2,ack-thinning"))
        XCTAssertFalse(ExperimentalStart.isOn(ExperimentalStart.dialFirst, in: ""))
    }

    func testAppProcessArgumentsFollowTheExtensionsPath() throws {
        XCTAssertTrue(ExperimentalStart.appArguments(nil, arm: "x") == ("", "", ""), "nothing without a configuration")
        let profile = try VPNProfile(host: "203.0.113.1", experiments: ["hop"])
        let args = ExperimentalStart.appArguments(profile, arm: "ack-thinning,bad id")
        XCTAssertEqual(args.arm, "ack-thinning", "the arm is cleaned exactly as for the extension")
        XCTAssertEqual(args.saved, "hop")
    }

    func testArmOptionOnlyOnAppStarts() {
        let app = TunnelConfiguration.appStartOrigin
        XCTAssertEqual(ExperimentalStart.armOption([TunnelConfiguration.startOriginKey: app,
                                                    TunnelConfiguration.experimentsKey: "ack-thinning"]), "ack-thinning")
        XCTAssertNil(ExperimentalStart.armOption(nil), "on demand or from iOS Settings: no options")
        XCTAssertNil(ExperimentalStart.armOption(["is-on-demand": true, TunnelConfiguration.experimentsKey: "ack-thinning"]))
        XCTAssertNil(ExperimentalStart.armOption([TunnelConfiguration.startOriginKey: "other",
                                                  TunnelConfiguration.experimentsKey: "ack-thinning"]))
        XCTAssertNil(ExperimentalStart.armOption([TunnelConfiguration.startOriginKey: app]))
    }

    func testCarrierRequirements() {
        typealias C = ExperimentalCatalog.Configuration
        let persona = Self.feature("p", requires: ["cuven", "https3"])
        XCTAssertNil(ExperimentalCatalog.unavailableReason(persona, in: C(transport: .cuvenWG, smartMode: false, https3: true)))
        XCTAssertEqual(ExperimentalCatalog.unavailableReason(persona, in: C(transport: .cuvenWG, smartMode: false)),
                       "需要 HTTPS/3 通道。")
        XCTAssertEqual(ExperimentalCatalog.unavailableReason(persona, in: C(transport: .hy2, smartMode: false)),
                       "需要 HTTPS/3 通道。", "Cuven Solomon is implied by its carrier")
        let pq = Self.feature("q", requires: ["cuven", "rawudp"])
        XCTAssertNil(ExperimentalCatalog.unavailableReason(pq, in: C(transport: .cuvenWG, smartMode: false)))
        XCTAssertEqual(ExperimentalCatalog.unavailableReason(pq, in: C(transport: .cuvenWG, smartMode: true)), "需要 UDP 通道。")
    }

    func testProfileKeepsAValidSortedList() throws {
        let profile = try VPNProfile(host: "203.0.113.1", experiments: ["rot", "hop", "rot", "bad id", ""])
        XCTAssertEqual(profile.experiments, ["hop", "rot"])
        let decoded = try VPNProfile.decode(JSONEncoder().encode(profile))
        XCTAssertEqual(decoded.experiments, ["hop", "rot"])
        XCTAssertEqual(decoded, profile)
        XCTAssertEqual(try profile.withAlwaysOn(true).experiments, ["hop", "rot"])
        let alternate = try VPNProfile(host: "203.0.113.2", transport: .hy2)
        XCTAssertEqual(try alternate.withSwitches(of: profile).experiments, ["hop", "rot"],
                       "the alternate protocol inherits the list; the core drops what it cannot use")
        let many = (0..<50).map { "f\($0)" }
        XCTAssertEqual(try VPNProfile(host: "203.0.113.1", experiments: many).experiments.count, VPNProfile.maxExperiments)
    }

    func testOldProfilesLoadWithoutExperiments() throws {
        var fields = try XCTUnwrap(JSONSerialization.jsonObject(
            with: JSONEncoder().encode(VPNProfile(host: "203.0.113.1", experiments: ["hop"]))
        ) as? [String: Any])
        fields.removeValue(forKey: "experiments")
        XCTAssertEqual(try VPNProfile.decode(JSONSerialization.data(withJSONObject: fields)).experiments, [])
        fields["experiments"] = "not a list"
        XCTAssertEqual(try VPNProfile.decode(JSONSerialization.data(withJSONObject: fields)).experiments, [],
                       "a malformed list never makes the profile unreadable")
    }

    func testSettingsChangesCountExperiments() throws {
        let saved = try SettingsValues(profile: VPNProfile(host: "203.0.113.1", experiments: ["hop"]))
        var draft = saved
        draft.experiments = ["rot"]
        XCTAssertEqual(SettingsChanges.fields(draft: draft, saved: saved, draftDiffers: true), [.experiments])
        XCTAssertEqual(SettingsChanges.experimentIDs(draft: draft, saved: saved, draftDiffers: true), ["hop", "rot"])
        XCTAssertEqual(SettingsChanges.experimentIDs(draft: draft, saved: nil, draftDiffers: true), [])
    }
}
