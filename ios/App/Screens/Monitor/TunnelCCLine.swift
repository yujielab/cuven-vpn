import Foundation

/// 监控's 拥塞控制 line (DESIGN17 E7): the upload controller in effect, the download controller the
/// server granted (or 「服务器未启用」), 自动's switches and the fallbacks to NewReno. Shown only
/// while 隧道拥塞控制 (实验性) runs another choice than NewReno. Foundation only, so the Linux
/// XCTests run it (Tests/TunnelCCTests.swift).
enum TunnelCCLine {
    typealias Stats = TunnelStatsSnapshot.TunnelCC

    static let title = "拥塞控制"

    static func name(_ controller: String) -> String? {
        switch controller {
        case "newreno": "NewReno"
        case "breaker": "断路器"
        case "bbr3": "BBRv3"
        case "bbr1": "BBRv1"
        // TCP 加速's loss-tolerant upload: BBRv1 that makes up for measured random loss (r17).
        case "losstol": "BBRv1（耐丢包）"
        // TCP 加速's download: the server's loss-tolerant controller (hs 8dc609ef).
        case "trm": "能容忍丢包（服务器）"
        default: nil
        }
    }

    /// The choice the session runs: NewReno (默认), 断路器, BBRv3 or 自动.
    static func choice(_ mode: Int64) -> String {
        switch mode {
        case 0: "NewReno"
        case 1: "断路器"
        case 2: "BBRv3"
        default: "自动"
        }
    }

    /// 「上传 BBRv3 · 下载 服务器未启用」, 「上传 NewReno（BBRv3 未启用） · 下载 服务器未启用」,
    /// 「上传 NewReno（服务器未启用断路器） · 下载 服务器未启用」; off HTTPS/3
    /// the picker does not apply.
    static func value(_ stats: Stats, carrier: String?) -> String {
        if let carrier, carrier != "https3" { return "仅用于 HTTP/3 通道" }
        // Reconnecting, or a core that does not say: nothing is known about either direction.
        guard carrier != nil, let upload = stats.upload.flatMap(name) else { return "—" }
        let download: String
        switch stats.download {
        case "none": download = "服务器未启用"
        case let granted?: download = name(granted) ?? "—"
        case nil: download = "—"
        }
        // Why the choice is not in effect: BBRv3 not past its gate, or 断路器 without the server's
        // grant (both directions need it, wg/https3_cc.go), so NewReno uploads.
        let reason: String
        if stats.bbr3Unavailable == true {
            reason = "（BBRv3 未启用）"
        } else if stats.requested == "breaker" || (stats.requested == nil && stats.mode == 1),
                  stats.upload == "newreno", stats.download == "none" {
            // 断路器 asked for (chosen, or 自动's pick) without the server's grant.
            reason = "（服务器未启用断路器）"
        } else {
            reason = ""
        }
        return "上传 \(upload)\(reason) · 下载 \(download)"
    }

    /// 「已选自动 · 切换 2 次 · 回退 0 次」: what the user chose, then the counters the core reports.
    static func footnote(_ stats: Stats) -> String {
        var parts = ["已选\(choice(stats.mode))"]
        if stats.mode == 3, let switches = stats.switches { parts.append("切换 \(switches) 次") }
        if let fallbacks = stats.fallbacks { parts.append("回退 \(fallbacks) 次") }
        // TCP 加速 (TCP-TERM) pins the upload controller whatever the choice.
        if let upload = stats.upload, upload == "bbr1" || upload == "losstol", let pinned = name(upload) {
            parts.append("TCP 加速期间固定为 \(pinned)")
        }
        return parts.joined(separator: " · ")
    }
}
