import Foundation

/// 监控 › 连接's key exchange per layer (DESIGN19 PRIV-A). TLS is the group the outer handshake
/// negotiated, as the core reports it; the envelope and WireGuard rows state what those layers
/// do, since neither negotiates a group. The envelope key is HKDF over the server code's relay key,
/// salted on a TLS carrier (HTTPS/3, TCP) with the TLS session's exporter, so it is bound to that
/// exchange (cuventransport connect_udp.go, h2_carrier.go); on raw UDP it comes from the server
/// code's key alone. WireGuard's handshake is Noise IK over X25519. 后量子前向安全 (pq-forward), once
/// wired, adds an X25519 + ML-KEM-768 envelope exchange on raw UDP (I12a: `pqEnvelope`) and, on an
/// HTTPS/3 profile with the relay's pqr grant, rotates WireGuard's preshared key with ML-KEM-768 before
/// the first handshake of every connection and every 2 h (I12b: `pskRotated`, only once a rotation
/// ran; a raw-UDP-only profile gets the envelope exchange but no rotation).
/// Nothing here is kept. Foundation only, so the Linux XCTests run it (Tests/KeyExchangeRowsTests.swift).
enum KeyExchangeRows {
    struct Row: Equatable, Sendable {
        let title: String
        let value: String
    }

    /// 「X25519MLKEM768（混合后量子）」 for a hybrid group, the group's name otherwise, 「—」 unknown.
    static func group(_ name: String?) -> String {
        guard let name, !name.isEmpty else { return "—" }
        return name.uppercased().contains("MLKEM") ? "\(name)（混合后量子）" : name
    }

    /// The envelope row's value on `carrier`: 「—」 while unknown (reconnecting).
    static func envelope(carrier: String?, pqEnvelope: Bool) -> String {
        switch carrier {
        case "https3", "tcp": "无独立交换（由服务器码中的密钥和 TLS 会话共同派生）"
        case "udp": pqEnvelope ? "X25519 + ML-KEM-768（混合后量子，每次连接）" : "无交换（由服务器码中的密钥派生）"
        default: "—"
        }
    }

    /// The rows for `transport` ("cuvenWG" | "hy2") on `carrier` ("https3" | "tcp" | "udp" | "hy2").
    /// `pqEnvelope`: this connection made 后量子前向安全's envelope exchange on raw UDP; `pskRotated`:
    /// its WireGuard preshared key was rotated with ML-KEM-768. Both false until pq-forward is wired.
    static func rows(transport: String?, carrier: String?, tlsGroup: String?,
                     pqEnvelope: Bool = false, pskRotated: Bool = false) -> [Row] {
        switch transport {
        case "hy2":
            return [Row(title: "密钥交换 · TLS", value: group(tlsGroup))]
        case "cuvenWG":
            let tls = carrier == "udp" ? "无（UDP 通道不用 TLS）" : group(tlsGroup)
            let wireGuard = pskRotated ? "X25519（Noise IK）+ 预共享密钥每次连接及每 2 小时以 ML-KEM-768 更换" : "X25519（Noise IK）"
            return [
                Row(title: "密钥交换 · TLS", value: tls),
                Row(title: "密钥交换 · 信封", value: envelope(carrier: carrier, pqEnvelope: pqEnvelope)),
                Row(title: "密钥交换 · WireGuard", value: wireGuard),
            ]
        default:
            return [Row(title: "密钥交换", value: group(tlsGroup))]
        }
    }
}
