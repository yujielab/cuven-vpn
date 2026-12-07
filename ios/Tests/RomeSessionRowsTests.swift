import XCTest
@testable import Cuven

/// Cuven Rome's 监控/诊断 rows: counters and the carrier only, and 0-RTT says what it gives up.
final class RomeSessionRowsTests: XCTestCase {
    func testTheSnapshotCarriesRomeCountersOnly() {
        var live = CoreStatsValues()
        live.carrier = "rome"
        live.romeCarrier = "q"
        live.romeEarly = true
        live.romeResumed = 2
        live.romeFlowsResumed = 5
        live.romeFlowsLost = -1
        let rome = TunnelStatsSnapshot.Rome(live: live)
        XCTAssertEqual(rome, TunnelStatsSnapshot.Rome(live: live))
        XCTAssertEqual(rome?.flowsLost, 0, "a negative counter reads as 0")
        XCTAssertEqual(TunnelStatsSnapshot.Rome.carrier("q"), "rome-q")
        XCTAssertEqual(TunnelStatsSnapshot.Rome.carrier("t"), "rome-t")
        XCTAssertEqual(TunnelStatsSnapshot.Rome.carrier(""), "rome")
        live.carrier = "https3"
        XCTAssertNil(TunnelStatsSnapshot.Rome(live: live), "other transports have none")
    }

    func testRows() throws {
        var live = CoreStatsValues()
        live.carrier = "rome"
        live.romeEarly = true
        live.romeResumed = 1
        live.romeFlowsResumed = 3
        live.romeFlowsLost = 1
        let rome = try XCTUnwrap(TunnelStatsSnapshot.Rome(live: live))
        let rows = RomeSessionRows.rows(transport: "rome", carrier: "rome-t", rome: rome)
        XCTAssertEqual(rows.map(\.title), ["Rome 通道", "0-RTT", "会话恢复", "跨重连保留的连接", "重连时重置的连接"])
        XCTAssertEqual(rows.map(\.value), ["HTTP/2（TCP）", "本次连接已使用", "1 次", "3", "1"])
        XCTAssertEqual(rows[1].footnote, RomeSessionRows.earlyFootnote)
        XCTAssertTrue(RomeSessionRows.earlyFootnote.contains("不具备前向安全"))
        XCTAssertEqual(RomeSessionRows.rows(transport: "rome", carrier: "rome", rome: rome).first?.value, "重新连接中")
        XCTAssertTrue(RomeSessionRows.rows(transport: "cuvenWG", carrier: "https3", rome: rome).isEmpty)
        XCTAssertTrue(RomeSessionRows.rows(transport: "rome", carrier: "rome-q", rome: nil).isEmpty)
        XCTAssertNil(rows.first { $0.value.contains(".") && $0.value.contains(":") }, "no addresses")
        XCTAssertEqual(CarrierLabel.chip("rome-q"), "HTTP/3 · QUIC")
        XCTAssertEqual(CarrierLabel.route(.rome, carrier: "rome-t"), "Cuven Rome · TCP")
    }
}
