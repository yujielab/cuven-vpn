import XCTest
@testable import Cuven

/// DESIGN19 PRIV-A: 监控's key exchange per layer. Only the TLS group is measured; the other rows
/// state what the layer does and never claim a post-quantum exchange it does not make.
final class KeyExchangeRowsTests: XCTestCase {
    func testCuvenSolomonShowsEveryLayer() {
        let rows = KeyExchangeRows.rows(transport: "cuvenWG", carrier: "https3", tlsGroup: "X25519MLKEM768")
        XCTAssertEqual(rows.map(\.title), ["密钥交换 · TLS", "密钥交换 · 信封", "密钥交换 · WireGuard"])
        XCTAssertEqual(rows[0].value, "X25519MLKEM768（混合后量子）")
        XCTAssertEqual(rows[1].value, "无交换（由服务器码中的密钥派生）")
        XCTAssertEqual(rows[2].value, "X25519（Noise IK）")
        XCTAssertFalse(rows[1...].contains { $0.value.contains("后量子") }, "no unmeasured post-quantum claim")
        XCTAssertEqual(KeyExchangeRows.rows(transport: "cuvenWG", carrier: "tcp", tlsGroup: "X25519")[0].value, "X25519")
        XCTAssertEqual(KeyExchangeRows.rows(transport: "cuvenWG", carrier: "udp", tlsGroup: nil)[0].value,
                       "无（UDP 通道不用 TLS）")
        XCTAssertEqual(KeyExchangeRows.rows(transport: "cuvenWG", carrier: nil, tlsGroup: nil)[0].value, "—",
                       "reconnecting: unknown")
    }

    func testHysteria2AndUnknownTransports() {
        XCTAssertEqual(KeyExchangeRows.rows(transport: "hy2", carrier: "hy2", tlsGroup: "X25519MLKEM768"),
                       [.init(title: "密钥交换 · TLS", value: "X25519MLKEM768（混合后量子）")])
        XCTAssertEqual(KeyExchangeRows.rows(transport: nil, carrier: nil, tlsGroup: nil),
                       [.init(title: "密钥交换", value: "—")])
        XCTAssertEqual(KeyExchangeRows.group(""), "—")
        XCTAssertEqual(KeyExchangeRows.group("CurveP256"), "CurveP256")
    }
}
