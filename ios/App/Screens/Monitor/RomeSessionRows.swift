import Foundation

/// 监控 › 连接 and 诊断's Cuven Rome rows (ROME-CLIENT §8): the current carrier, whether this
/// connection used 0-RTT, and the session's resumption counters. Counters only, no addresses;
/// nothing is kept. Foundation only, so the Linux XCTests run it (Tests/RomeSessionRowsTests.swift).
enum RomeSessionRows {
    struct Row: Equatable, Sendable {
        let title: String
        let value: String
        var footnote: String? = nil
    }

    /// What 0-RTT gives up, stated wherever it is reported as used.
    static let earlyFootnote = "0-RTT 发送的会话请求和每个连接最多 16 KiB 的首批数据不具备前向安全，且可能被重放；只在标准模式、服务器允许时使用。"

    /// The rows for a snapshot of `transport` ("rome") on `carrier` ("rome-q" | "rome-t" | "rome");
    /// none for other transports or without Rome's counters.
    static func rows(transport: String?, carrier: String?, rome: TunnelStatsSnapshot.Rome?) -> [Row] {
        guard transport == VPNTransport.rome.rawValue, let rome else { return [] }
        let channel: String
        switch carrier {
        case "rome-q": channel = "HTTP/3（QUIC）"
        case "rome-t": channel = "HTTP/2（TCP）"
        default: channel = "重新连接中"
        }
        return [
            Row(title: "Rome 通道", value: channel),
            Row(title: "0-RTT", value: rome.early ? "本次连接已使用" : "未使用",
                footnote: rome.early ? earlyFootnote : nil),
            Row(title: "会话恢复", value: "\(rome.resumed) 次"),
            Row(title: "跨重连保留的连接", value: "\(rome.flowsResumed)"),
            Row(title: "重连时重置的连接", value: "\(rome.flowsLost)"),
        ]
    }
}
