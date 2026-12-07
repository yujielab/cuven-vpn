import XCTest
@testable import Cuven

/// DESIGN19 PRIV-A: 监控's key exchange per layer. Only the TLS group is measured; the other rows
/// state what the layer does and never claim a post-quantum exchange it does not make.
final class KeyExchangeRowsTests: XCTestCase {
    func testCuvenSolomonShowsEveryLayer() {
        let rows = KeyExchangeRows.rows(transport: "cuvenWG", carrier: "https3", tlsGroup: "X25519MLKEM768")
        XCTAssertEqual(rows.map(\.title), ["密钥交换 · TLS", "密钥交换 · 信封", "密钥交换 · WireGuard"])
        XCTAssertEqual(rows[0].value, "X25519MLKEM768（混合后量子）")
        XCTAssertEqual(rows[1].value, "无独立交换（由服务器码中的密钥和 TLS 会话共同派生）", "bound to the TLS exchange")
        XCTAssertEqual(rows[2].value, "X25519（Noise IK）")
        XCTAssertFalse(rows[1...].contains { $0.value.contains("后量子") }, "no unmeasured post-quantum claim")
        func envelope(_ carrier: String?) -> String {
            KeyExchangeRows.rows(transport: "cuvenWG", carrier: carrier, tlsGroup: "X25519MLKEM768")[1].value
        }
        XCTAssertEqual(envelope("tcp"), "无独立交换（由服务器码中的密钥和 TLS 会话共同派生）")
        XCTAssertEqual(envelope("udp"), "无交换（由服务器码中的密钥派生）", "raw UDP: the server code's key alone")
        XCTAssertEqual(envelope(nil), "—", "reconnecting: unknown")
        for carrier in ["https3", "tcp", "udp", nil] {
            XCTAssertFalse(envelope(carrier).contains("后量子"), "the envelope row never claims post-quantum itself")
        }
        XCTAssertEqual(KeyExchangeRows.rows(transport: "cuvenWG", carrier: "tcp", tlsGroup: "X25519")[0].value, "X25519")
        XCTAssertEqual(KeyExchangeRows.rows(transport: "cuvenWG", carrier: "udp", tlsGroup: nil)[0].value,
                       "无（UDP 通道不用 TLS）")
        XCTAssertEqual(KeyExchangeRows.rows(transport: "cuvenWG", carrier: nil, tlsGroup: nil)[0].value, "—",
                       "reconnecting: unknown")
    }

    /// 后量子前向安全, once wired: raw UDP's envelope exchange and WireGuard's rotated preshared key.
    func testPostQuantumForwardSecrecyRows() {
        // A raw-UDP-only profile: the envelope exchange, no PSK rotation.
        let udp = KeyExchangeRows.rows(transport: "cuvenWG", carrier: "udp", tlsGroup: nil, pqEnvelope: true)
        XCTAssertEqual(udp[1].value, "X25519 + ML-KEM-768（混合后量子，每次连接）")
        XCTAssertEqual(udp[2].value, "X25519（Noise IK）", "no rotation ran: the switch alone claims nothing")
        // An HTTPS/3 profile with the relay's pqr grant, once a rotation ran.
        let https3 = KeyExchangeRows.rows(transport: "cuvenWG", carrier: "https3", tlsGroup: "X25519", pskRotated: true)
        XCTAssertEqual(https3[1].value, "无独立交换（由服务器码中的密钥和 TLS 会话共同派生）")
        XCTAssertEqual(https3[2].value, "X25519（Noise IK）+ 预共享密钥每次连接及每 2 小时以 ML-KEM-768 更换")
    }

    func testHysteria2AndUnknownTransports() {
        XCTAssertEqual(KeyExchangeRows.rows(transport: "hy2", carrier: "hy2", tlsGroup: "X25519MLKEM768"),
                       [.init(title: "密钥交换", value: "X25519MLKEM768（混合后量子）")],
                       "an older extension's Hysteria 2: the generic row")
        XCTAssertEqual(KeyExchangeRows.rows(transport: nil, carrier: nil, tlsGroup: nil),
                       [.init(title: "密钥交换", value: "—")])
        XCTAssertEqual(KeyExchangeRows.group(""), "—")
        XCTAssertEqual(KeyExchangeRows.group("CurveP256"), "CurveP256")
    }
}
