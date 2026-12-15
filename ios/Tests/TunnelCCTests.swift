import XCTest
@testable import Cuven

/// The engine's tunnel congestion control mode and 监控's 拥塞控制 line.
@MainActor
final class TunnelCCTests: XCTestCase {
    func testEngineMode() {
        XCTAssertEqual(ExperimentalStart.tunnelCCMode(on: ""), 0)
        XCTAssertEqual(ExperimentalStart.tunnelCCMode(on: "ack-thinning"), 0)
        XCTAssertEqual(ExperimentalStart.tunnelCCMode(on: "tunnel-cc-breaker"), 1)
        XCTAssertEqual(ExperimentalStart.tunnelCCMode(on: "ack-thinning,tunnel-cc-bbr3"), 2)
        XCTAssertEqual(ExperimentalStart.tunnelCCMode(on: "tunnel-cc-auto,segment-fit"), 3)
        XCTAssertEqual(ExperimentalStart.tunnelCCMode(on: "tunnel-cc-bbr3,tunnel-cc-auto"), 0, "never two")
        XCTAssertEqual(ExperimentalStart.tunnelCCMode(on: "tunnel-cc"), 0)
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
