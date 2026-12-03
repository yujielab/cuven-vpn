import Foundation

/// 监控 › 连接's key exchange per layer (DESIGN19 PRIV-A). TLS is the group the outer handshake
/// negotiated, as the core reports it; the envelope and WireGuard rows state what those layers
/// do, since neither negotiates a group: the envelope's keys are derived from the server code's key
/// (HKDF), and WireGuard's handshake is Noise IK over X25519. Nothing here is kept. Foundation only,
/// so the Linux XCTests run it (Tests/KeyExchangeRowsTests.swift).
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

    /// The rows for `transport` ("cuvenWG" | "hy2") on `carrier` ("https3" | "tcp" | "udp" | "hy2").
    static func rows(transport: String?, carrier: String?, tlsGroup: String?) -> [Row] {
        switch transport {
        case "hy2":
            return [Row(title: "密钥交换 · TLS", value: group(tlsGroup))]
        case "cuvenWG":
            let tls = carrier == "udp" ? "无（UDP 通道不用 TLS）" : group(tlsGroup)
            return [
                Row(title: "密钥交换 · TLS", value: tls),
                Row(title: "密钥交换 · 信封", value: "无交换（由服务器码中的密钥派生）"),
                Row(title: "密钥交换 · WireGuard", value: "X25519（Noise IK）"),
            ]
        default:
            return [Row(title: "密钥交换", value: group(tlsGroup))]
        }
    }
}
