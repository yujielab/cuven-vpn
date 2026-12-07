import XCTest
@testable import Cuven

/// DESIGN17 E7, A7d and A5 in the app: the 隧道拥塞控制 picker and the TCP 分段适配 row of 实验性功能
/// (exclusions with their locked text, one choice at a time, the engine mode), 对比测试 counting a
/// picker's arms only on HTTP/3, and 监控's 拥塞控制 line.
@MainActor
final class TunnelCCTests: XCTestCase {
    typealias C = ExperimentalCatalog.Configuration

    /// The rows as core/mobile/experimental_tunnelcc.go and experimental_segmentfit.go write them.
    private static let catalogue = ExperimentalCatalog.decode("""
    [{"id":"tunnel-cc","title":"隧道拥塞控制","detail":"HTTP/3 通道外层的拥塞控制算法","info":"只用于 HTTP/3 通道。",\
    "memory":"内存。","section":"连接","requires":["cuven","https3"],"relayBit":-1,"failsClosed":false,\
    "comparable":true,"profile":false,"excludes":["high"],"locked":"高安全模式下不可用：始终使用默认算法。",\
    "choices":[{"id":"","title":"NewReno（默认）"},{"id":"tunnel-cc-breaker","title":"断路器（实验性）"},\
    {"id":"tunnel-cc-bbr3","title":"BBRv3（实验性）"},{"id":"tunnel-cc-auto","title":"自动（实验性）"}]},\
    {"id":"segment-fit","title":"TCP 分段适配","detail":"一行","info":"说明。","memory":"内存。","section":"连接",\
    "requires":["cuven","https3"],"relayBit":-1,"failsClosed":false,"comparable":true,"profile":false,\
    "excludes":["high","smart"],"locked":"高安全模式和智能模式下不可用：网站可能从分段大小看出你的网络特征，并可能看出你在使用本功能。",\
    "choices":null},\
    {"id":"hop","title":"端点跳跃","detail":"一行","info":"说明。","memory":"内存。","section":"连接",\
    "requires":[],"relayBit":7,"failsClosed":false,"comparable":true,"profile":false}]
    """)

    private var picker: ExperimentalFeature { Self.catalogue[0] }
    private var segmentFit: ExperimentalFeature { Self.catalogue[1] }

    // MARK: Catalogue

    func testDecodesPickersExclusionsAndOlderRows() {
        XCTAssertEqual(Self.catalogue.count, 3)
        XCTAssertTrue(picker.isPicker)
        XCTAssertEqual(picker.choices?.map(\.title), ["NewReno（默认）", "断路器（实验性）", "BBRv3（实验性）", "自动（实验性）"])
        XCTAssertEqual(picker.choiceIDs, ExperimentalStart.tunnelCCChoices, "the engine's modes in the picker's order")
        XCTAssertFalse(segmentFit.isPicker)
        let hop = Self.catalogue[2]
        XCTAssertNil(hop.excludes, "a row from an older core has no exclusions")
        XCTAssertNil(hop.choices)
    }

    func testExclusionsLockTheRowWithItsOwnText() {
        let standard = C(transport: .cuvenWG, smartMode: false, https3: true)
        XCTAssertNil(ExperimentalCatalog.unavailableReason(picker, in: standard))
        XCTAssertNil(ExperimentalCatalog.unavailableReason(segmentFit, in: standard))
        let high = C(transport: .cuvenWG, smartMode: false, https3: true, highSecurity: true)
        XCTAssertEqual(ExperimentalCatalog.unavailableReason(picker, in: high), "高安全模式下不可用：始终使用默认算法。")
        let smart = C(transport: .cuvenWG, smartMode: true)
        XCTAssertNil(ExperimentalCatalog.unavailableReason(picker, in: smart), "智能模式 runs HTTP/3")
        XCTAssertEqual(ExperimentalCatalog.unavailableReason(segmentFit, in: smart),
                       "高安全模式和智能模式下不可用：网站可能从分段大小看出你的网络特征，并可能看出你在使用本功能。")
        // The mode is named first: no other change would make it available.
        let highUDP = C(transport: .cuvenWG, smartMode: false, https3: false, highSecurity: true)
        XCTAssertEqual(ExperimentalCatalog.unavailableReason(segmentFit, in: highUDP),
                       "高安全模式和智能模式下不可用：网站可能从分段大小看出你的网络特征，并可能看出你在使用本功能。")
        XCTAssertEqual(ExperimentalCatalog.unavailableReason(picker, in: C(transport: .cuvenWG, smartMode: false)),
                       "需要 HTTPS/3 通道。")
    }

    func testOneChoiceAtATime() {
        XCTAssertNil(ExperimentalCatalog.choice(picker, in: []))
        XCTAssertEqual(ExperimentalCatalog.choice(picker, in: ["hop", "tunnel-cc-bbr3"]), "tunnel-cc-bbr3")
        XCTAssertNil(ExperimentalCatalog.choice(picker, in: ["tunnel-cc-bbr3", "tunnel-cc-auto"]),
                     "two saved choices are today's behaviour, as in the core")
        XCTAssertEqual(ExperimentalCatalog.choosing("tunnel-cc-auto", of: picker, in: ["hop", "tunnel-cc-bbr3"]),
                       ["hop", "tunnel-cc-auto"])
        XCTAssertEqual(ExperimentalCatalog.choosing("", of: picker, in: ["hop", "tunnel-cc-bbr3", "tunnel-cc-auto"]),
                       ["hop"], "NewReno saves no id")
        XCTAssertEqual(ExperimentalCatalog.choosing("withdrawn", of: picker, in: ["tunnel-cc-bbr3"]), [])
        let standard = C(transport: .cuvenWG, smartMode: false, https3: true)
        XCTAssertEqual(ExperimentalCatalog.onCount(Self.catalogue, experiments: ["tunnel-cc-bbr3"], shaping: false,
                                                   in: standard), 1)
        XCTAssertEqual(ExperimentalCatalog.onCount(Self.catalogue, experiments: ["tunnel-cc-bbr3"], shaping: false,
                                                   in: C(transport: .cuvenWG, smartMode: false, https3: true,
                                                         highSecurity: true)), 0)
        XCTAssertEqual(VPNProfile.experimentIDs(ExperimentalStart.tunnelCCChoices), ExperimentalStart.tunnelCCChoices.sorted(),
                       "the choice ids are tokens a profile keeps")
    }

    func testEngineMode() {
        XCTAssertEqual(ExperimentalStart.tunnelCCMode(on: ""), 0)
        XCTAssertEqual(ExperimentalStart.tunnelCCMode(on: "ack-thinning"), 0)
        XCTAssertEqual(ExperimentalStart.tunnelCCMode(on: "tunnel-cc-breaker"), 1)
        XCTAssertEqual(ExperimentalStart.tunnelCCMode(on: "ack-thinning,tunnel-cc-bbr3"), 2)
        XCTAssertEqual(ExperimentalStart.tunnelCCMode(on: "tunnel-cc-auto,segment-fit"), 3)
        XCTAssertEqual(ExperimentalStart.tunnelCCMode(on: "tunnel-cc-bbr3,tunnel-cc-auto"), 0, "never two")
        XCTAssertEqual(ExperimentalStart.tunnelCCMode(on: "tunnel-cc"), 0)
    }

    func testComparisonOffersEachChoiceFromNewRenoOnly() {
        let standard = C(transport: .cuvenWG, smartMode: false, https3: true)
        let offered = ExperimentalCatalog.comparable(Self.catalogue, saved: standard, savedOn: [])
        XCTAssertEqual(offered.map(\.id), ["tunnel-cc-breaker", "tunnel-cc-bbr3", "tunnel-cc-auto", "segment-fit", "hop"])
        XCTAssertEqual(offered[1].title, "隧道拥塞控制：BBRv3（实验性）")
        XCTAssertEqual(offered[1].alternatives, ExperimentalStart.tunnelCCChoices)
        XCTAssertEqual(ExperimentalCatalog.comparable(Self.catalogue, saved: standard, savedOn: ["tunnel-cc-auto"]).map(\.id),
                       ["segment-fit", "hop"], "arm A must be today's behaviour: no choice of the picker saved")
        XCTAssertEqual(ExperimentalCatalog.comparable(Self.catalogue, saved: C(transport: .cuvenWG, smartMode: true),
                                                      savedOn: []).map(\.id),
                       ["tunnel-cc-breaker", "tunnel-cc-bbr3", "tunnel-cc-auto", "hop"], "TCP 分段适配 is 标准 only")
    }

    // MARK: 对比测试 on HTTP/3 only (A7d)

    private let t0 = Date(timeIntervalSinceReferenceDate: 800_000_000)

    /// A choice the core marks not armable (gated: it runs NewReno anyway) is never a 对比测试 candidate,
    /// though it stays a choice of the picker.
    func testGatedChoicesAreNotCandidates() throws {
        let gated = ExperimentalCatalog.decode("""
        [{"id":"tunnel-cc","title":"隧道拥塞控制","detail":"一行","info":"说明。","memory":"内存。","section":"连接",\
        "requires":["cuven","https3"],"relayBit":-1,"failsClosed":false,"comparable":true,"profile":false,\
        "excludes":["high"],"locked":"不可用。","choices":[{"id":"","title":"NewReno（默认）","armable":false},\
        {"id":"tunnel-cc-breaker","title":"断路器（实验性）","armable":false},\
        {"id":"tunnel-cc-bbr3","title":"BBRv3（实验性）","armable":true},\
        {"id":"tunnel-cc-auto","title":"自动（实验性）","armable":false}]}]
        """)
        XCTAssertEqual(gated.first?.choices?.count, 4, "every choice stays on the page")
        XCTAssertEqual(ExperimentalCatalog.candidates(gated).map(\.id), ["tunnel-cc-bbr3"])
    }

    private var bbr3: ExperimentalFeature {
        ExperimentalCatalog.candidates(Self.catalogue).first { $0.id == "tunnel-cc-bbr3" }!
    }

    func testAPickerRunCountsOnlyOnHTTP3() {
        var run = ComparisonRun(feature: bbr3)
        XCTAssertEqual(run.carrierOnly, "https3")
        XCTAssertNil(ComparisonRun(feature: Self.catalogue[2]).carrierOnly)
        XCTAssertEqual(ComparisonRun(feature: segmentFit).carrierOnly, "https3")
        // QUIC 握手伪装 needs HTTPS/3 too, but its failures show as TCP connections: those must count.
        let persona = ExperimentalCatalog.decode("""
        [{"id":"quic-persona","title":"QUIC 握手伪装","detail":"一行","info":"说明。","memory":"内存。",\
        "section":"连接","requires":["cuven","https3"],"relayBit":-1,"failsClosed":false,"comparable":true,\
        "profile":false}]
        """)[0]
        XCTAssertNil(ComparisonRun(feature: persona).carrierOnly)

        // Up on the TCP carrier: nothing counts, and the connection leaves the table.
        XCTAssertEqual(run.start(at: t0), .a)
        run.connected(at: t0 + 1, day: "d1")
        run.observe(carrier: "tcp")
        run.observe(relayMbps: 40)
        XCTAssertEqual(run.tally(.a).periods, 0)
        XCTAssertEqual(run.tally(.a).dayCount, 0)
        XCTAssertEqual(run.tally(.a).relayMbps, [])
        run.end(at: t0 + 2, requestedByApp: false)
        XCTAssertEqual(run.tally(.a).connections, 0)
        XCTAssertEqual(run.tally(.a).drops, 0)

        // Up, then seen on HTTP/3: the period, the day and the handshake of when it came up count.
        _ = run.start(at: t0 + 10)
        run.connected(at: t0 + 12, day: "d1")
        XCTAssertEqual(run.tally(.a).periods, 0, "not before a reading shows the carrier")
        XCTAssertEqual(run.tally(.a).connections, 0, "nor the connection")
        run.observe(carrier: "https3", transport: "cuvenWG")
        XCTAssertEqual(run.tally(.a).periods, 1)
        XCTAssertEqual(run.tally(.a).dayCount, 1)
        XCTAssertEqual(run.tally(.a).handshakeMillis, [2000])
        run.observe(carrier: "https3", transport: "cuvenWG")
        XCTAssertEqual(run.tally(.a).periods, 1, "once")
        run.observe(relayMbps: 45)
        XCTAssertEqual(run.tally(.a).relayMbps, [], "no reading from before the test")
        run.relayStarted()
        run.observe(relayMbps: 50)
        run.relayStarted()
        run.observe(relayMbps: 70, startedAt: t0)
        XCTAssertEqual(run.tally(.a).relayMbps, [50], "a reply about an earlier connection is dropped")
        // A speed test after the carrier fell back to TCP is not kept.
        run.relayStarted()
        run.observe(switches: 1)
        run.observe(carrier: "tcp")
        run.observe(carrier: "https3", transport: "cuvenWG")
        run.observe(relayMbps: 4)
        XCTAssertEqual(run.tally(.a).relayMbps, [50], "the carrier switched during the test")
        run.relayStarted()
        run.observe(carrier: "tcp")
        run.observe(relayMbps: 5)
        XCTAssertEqual(run.tally(.a).relayMbps, [50])
        run.end(at: t0 + 20, requestedByApp: false)
        XCTAssertEqual(run.tally(.a).connections, 1)
        XCTAssertEqual(run.tally(.a).drops, 1)

        // A failure never came up, on any carrier: it still counts against its arm.
        _ = run.start(at: t0 + 30)
        run.end(at: t0 + 31, requestedByApp: false)
        XCTAssertEqual(run.tally(.a).failures, 1)
        XCTAssertEqual(run.tally(.a).connections, 2, "a failure is a connection of its arm")
        _ = run.start(at: t0 + 40)
        run.end(at: t0 + 41, requestedByApp: true)
        XCTAssertEqual(run.tally(.a).connections, 2, "a start the app cancelled is not")

        // Killed while up and not yet seen on HTTP/3: the stored record holds no trace of it.
        _ = run.start(at: t0 + 50)
        run.connected(at: t0 + 51, day: "d1")
        let restored = try! XCTUnwrap(ComparisonRun(record: run.record, feature: bbr3, now: t0 + 60))
        XCTAssertEqual(restored.tally(.a), run.tally(.a))
        XCTAssertEqual(restored.tally(.a).connections, 2)
        XCTAssertTrue(run.report(appVersion: "1").contains("只计入在 HTTP/3 通道上的连接"))
    }

    func testAnArmChangesOnlyAfterAnHTTP3Connection() {
        var run = ComparisonRun(feature: bbr3)
        _ = run.start(at: t0)
        run.connected(at: t0 + 1, day: "d1")
        run.observe(carrier: "tcp")
        run.end(at: t0 + 2, requestedByApp: true)
        XCTAssertEqual(run.start(at: t0 + ComparisonRun.minimumArmInterval + 5), .a,
                       "arm A never ran on HTTP/3, so it has not had its period")
    }

    func testRecorderReadsTheCarrierWhenUpAndBeforeKeepingASpeedTest() async throws {
        var clock = t0
        let recorder = ComparisonRecorder(dayKeys: MemoryDayKeys())
        recorder.now = { clock }
        var carrier: String? = "https3"
        var reads = 0
        var unanswered = false
        recorder.statsRequest = {
            reads += 1
            return unanswered ? nil : Self.snapshot(carrier: carrier)
        }
        let saved = try VPNProfile(host: "203.0.113.1", transport: .hy2)
        recorder.begin(bbr3, saved: saved)
        XCTAssertEqual(recorder.experimentsForAppStart(saved: saved), "")
        recorder.connected(since: clock)
        try await waitUntil { recorder.run?.tally(.a).periods == 1 }
        XCTAssertEqual(reads, 1)

        carrier = "tcp"
        recorder.relayStarted()
        recorder.observe(relayMbps: 30)
        try await waitUntil { reads == 2 }
        await Task.yield()
        XCTAssertEqual(recorder.run?.tally(.a).relayMbps, [], "taken on TCP")
        carrier = "https3"
        recorder.observe(Self.snapshot(carrier: "https3"))
        recorder.relayStarted()
        recorder.observe(relayMbps: 60)
        try await waitUntil { recorder.run?.tally(.a).relayMbps == [60] }

        // A stats request that times out (nil) leaves the carrier after the test unknown: dropped.
        recorder.observe(Self.snapshot(carrier: "https3"))
        unanswered = true
        recorder.relayStarted()
        recorder.observe(relayMbps: 70)
        try await waitUntil { reads == 4 }
        for _ in 0..<20 { await Task.yield() }
        XCTAssertEqual(recorder.run?.tally(.a).relayMbps, [60], "no fresh reading after the test")
        unanswered = false

        // A saved choice of the same picker means arm A is not NewReno: the run pauses.
        recorder.ended(requestedByApp: true)
        clock += 1
        XCTAssertNil(recorder.experimentsForAppStart(saved: try VPNProfile(host: "203.0.113.1", transport: .hy2,
                                                                         experiments: ["tunnel-cc-auto"])))
        XCTAssertTrue(recorder.paused)
    }

    private func waitUntil(_ condition: () -> Bool) async throws {
        for _ in 0..<200 where !condition() {
            await Task.yield()
        }
        XCTAssertTrue(condition())
    }

    private static func snapshot(carrier: String?, mode: Int64 = 0, live: CoreStatsValues? = nil) -> TunnelStatsSnapshot {
        let facts = TunnelStatsFacts(
            session: UUID(uuidString: "5E0F2C9A-6A0B-4C1E-9D1B-2C3D4E5F6A7B")!,
            phase: .connected, phaseSeconds: 1, connectedSeconds: 1, transport: .cuvenWG,
            reconnects: 0, transportSwitches: 0, alwaysOn: false, includeAllNetworks: true,
            systemServices: false, blockLAN: true, strictInbound: false, dnsPath: .osDoH,
            requirePostQuantum: false, ipv4Tunneled: true, ipv6Tunneled: false, tunnelCC: mode
        )
        var values = live ?? CoreStatsValues()
        values.carrier = carrier ?? ""
        return TunnelStatsSnapshot.make(facts: facts, retired: CoreTotals(), live: values, uptimeMillis: 1)
    }

    // MARK: 监控's 拥塞控制 line

    func testSnapshotCarriesTheControllerOnlyForAnExperimentalChoice() throws {
        XCTAssertNil(Self.snapshot(carrier: "https3").tunnelCC, "NewReno: nothing to show")
        var live = CoreStatsValues()
        live.tunnelCCUpload = "bbr3"
        live.tunnelCCDownload = "none"
        live.tunnelCCAutoSwitches = 2
        live.tunnelCCFallbacks = 0
        let cc = try XCTUnwrap(Self.snapshot(carrier: "https3", mode: 3, live: live).tunnelCC)
        XCTAssertEqual(cc, TunnelStatsSnapshot.TunnelCC(mode: 3, live: live))
        XCTAssertEqual(cc.upload, "bbr3")
        XCTAssertEqual(cc.download, "none")
        XCTAssertEqual(TunnelCCLine.value(cc, carrier: "https3"), "上传 BBRv3 · 下载 服务器未启用")
        XCTAssertEqual(TunnelCCLine.footnote(cc), "已选自动 · 切换 2 次 · 回退 0 次")
        XCTAssertEqual(TunnelCCLine.value(cc, carrier: "tcp"), "仅用于 HTTP/3 通道")

        // Values the app does not know are not shown; -1 is unknown.
        var odd = CoreStatsValues()
        odd.tunnelCCUpload = "cubic"
        odd.tunnelCCDownload = ""
        let unknown = try XCTUnwrap(TunnelStatsSnapshot.TunnelCC(mode: 2, live: odd))
        XCTAssertNil(unknown.upload)
        XCTAssertNil(unknown.download)
        XCTAssertNil(unknown.switches)
        XCTAssertEqual(TunnelCCLine.value(unknown, carrier: "https3"), "—", "nothing known, nothing claimed")
        XCTAssertEqual(TunnelCCLine.value(cc, carrier: nil), "—", "reconnecting")
        var asked = CoreStatsValues()
        asked.tunnelCCUpload = "bbr3"
        XCTAssertEqual(TunnelCCLine.value(try XCTUnwrap(TunnelStatsSnapshot.TunnelCC(mode: 2, live: asked)),
                                          carrier: "https3"), "上传 BBRv3 · 下载 —")
        XCTAssertEqual(TunnelCCLine.footnote(unknown), "已选BBRv3")
        // BBRv3 has not passed its gate: NewReno uploads, and 监控 says why.
        var gated = CoreStatsValues()
        gated.tunnelCCUpload = "newreno"
        gated.tunnelCCDownload = "none"
        gated.tunnelCCBBR3Unavailable = true
        let ungated = try XCTUnwrap(TunnelStatsSnapshot.TunnelCC(mode: 2, live: gated))
        XCTAssertEqual(TunnelCCLine.value(ungated, carrier: "https3"), "上传 NewReno（BBRv3 未启用） · 下载 服务器未启用")
        XCTAssertNil(cc.bbr3Unavailable, "absent unless the core says so")
        // 断路器 without the server's grant: NewReno both ways, and 监控 says why.
        var refused = CoreStatsValues()
        refused.tunnelCCUpload = "newreno"
        refused.tunnelCCDownload = "none"
        let breakerOff = try XCTUnwrap(TunnelStatsSnapshot.TunnelCC(mode: 1, live: refused))
        XCTAssertEqual(TunnelCCLine.value(breakerOff, carrier: "https3"), "上传 NewReno（服务器未启用断路器） · 下载 服务器未启用")
        XCTAssertEqual(TunnelCCLine.value(try XCTUnwrap(TunnelStatsSnapshot.TunnelCC(mode: 3, live: refused)),
                                          carrier: "https3"), "上传 NewReno · 下载 服务器未启用", "自动 chose NewReno: no reason")
        // 自动 picked 断路器 without the server's grant: the same reason.
        var autoBreaker = refused
        autoBreaker.tunnelCCRequested = "breaker"
        XCTAssertEqual(TunnelCCLine.value(try XCTUnwrap(TunnelStatsSnapshot.TunnelCC(mode: 3, live: autoBreaker)),
                                          carrier: "https3"), "上传 NewReno（服务器未启用断路器） · 下载 服务器未启用")
        var breakerRequestedNewReno = refused
        breakerRequestedNewReno.tunnelCCRequested = "newreno"
        XCTAssertEqual(TunnelCCLine.value(try XCTUnwrap(TunnelStatsSnapshot.TunnelCC(mode: 1, live: breakerRequestedNewReno)),
                                          carrier: "https3"), "上传 NewReno · 下载 服务器未启用",
                       "the requested controller decides when known")
        var granted = CoreStatsValues()
        granted.tunnelCCUpload = "breaker"
        granted.tunnelCCDownload = "breaker"
        granted.tunnelCCFallbacks = 1
        let breaker = try XCTUnwrap(TunnelStatsSnapshot.TunnelCC(mode: 1, live: granted))
        XCTAssertEqual(TunnelCCLine.value(breaker, carrier: "https3"), "上传 断路器 · 下载 断路器")
        XCTAssertEqual(TunnelCCLine.footnote(breaker), "已选断路器 · 回退 1 次")
        XCTAssertNil(TunnelStatsSnapshot.TunnelCC(mode: 4, live: granted), "an unknown mode shows nothing")

        // An extension that predates the field: the snapshot still decodes.
        var older = try JSONSerialization.jsonObject(with: JSONEncoder().encode(Self.snapshot(carrier: "https3")))
            as! [String: Any]
        older.removeValue(forKey: "tunnelCC")
        let decoded = try JSONDecoder().decode(TunnelStatsSnapshot.self,
                                               from: JSONSerialization.data(withJSONObject: older))
        XCTAssertNil(decoded.tunnelCC)
    }

    /// TCP 加速 with the loss-tolerant upload (r17, core "losstol"): pinned like BBRv1 and named
    /// 「BBRv1（耐丢包）」.
    func testTCPTermsLossTolReachesTheLine() throws {
        var live = CoreStatsValues()
        live.carrier = "https3"
        live.tunnelCCUpload = "losstol"
        live.tunnelCCDownload = "trm"
        let pinned = try XCTUnwrap(TunnelStatsSnapshot.TunnelCC(mode: 0, live: live))
        XCTAssertEqual(pinned.upload, "losstol")
        XCTAssertEqual(TunnelCCLine.value(pinned, carrier: "https3"), "上传 BBRv1（耐丢包） · 下载 能容忍丢包（服务器）")
        XCTAssertEqual(TunnelCCLine.footnote(pinned), "已选NewReno · TCP 加速期间固定为 BBRv1（耐丢包）")
    }

    /// TCP 加速 (TCP-TERM) pins the upload to BBRv1: the reply carries it through the parser, also
    /// with the picker at NewReno (mode 0), and 监控 names it.
    func testTCPTermsBBRv1ReachesTheLine() throws {
        var live = CoreStatsValues()
        live.carrier = "https3"
        live.tunnelCCUpload = "bbr1"
        live.tunnelCCDownload = "none"
        let pinned = try XCTUnwrap(TunnelStatsSnapshot.TunnelCC(mode: 0, live: live))
        XCTAssertEqual(pinned.upload, "bbr1")
        XCTAssertEqual(TunnelCCLine.value(pinned, carrier: "https3"), "上传 BBRv1 · 下载 服务器未启用")
        XCTAssertEqual(TunnelCCLine.footnote(pinned), "已选NewReno · TCP 加速期间固定为 BBRv1")
        let chosen = try XCTUnwrap(TunnelStatsSnapshot.TunnelCC(mode: 2, live: live))
        XCTAssertEqual(TunnelCCLine.value(chosen, carrier: "https3"), "上传 BBRv1 · 下载 服务器未启用")
        live.tunnelCCDownload = "trm"
        let both = try XCTUnwrap(TunnelStatsSnapshot.TunnelCC(mode: 0, live: live))
        XCTAssertEqual(TunnelCCLine.value(both, carrier: "https3"), "上传 BBRv1 · 下载 能容忍丢包（服务器）")
        live.tunnelCCUpload = "newreno"
        XCTAssertNil(TunnelStatsSnapshot.TunnelCC(mode: 0, live: live), "NewReno without TCP 加速: nothing to show")
        let decoded = try JSONDecoder().decode(TunnelStatsSnapshot.TunnelCC.self, from: JSONEncoder().encode(pinned))
        XCTAssertEqual(decoded, pinned)
    }
}
