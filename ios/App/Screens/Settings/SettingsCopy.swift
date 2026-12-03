import Foundation

// The words of 设置's in-place choices. 自动连接, DNS and 外观 are menu rows, 传输方式 a segmented
// control and 混淆强度 a step slider (SPEC11 §2.2), so their former picker pages are gone; their
// option lines became menu subtitles and their footers the ⓘ explanations. The texts are the
// pickers' own, unchanged. Plain values only, so the tests check the words on every platform.

/// 设置 › 连接 › 自动连接.
enum AutoConnectCopy {
    static func detail(_ mode: AutoConnect) -> String {
        switch mode {
        case .off: "只在你点「连接」时连接。"
        case .all: "在任何网络上自动连接。"
        case .wifi: "连接 Wi-Fi 时自动连接，其他网络上断开。"
        case .cellular: "使用蜂窝网络时自动连接，其他网络上断开。"
        }
    }
}

/// 设置 › 连接 › DNS. 「已保存的自定义 DNS」 is offered only while a profile from an earlier version
/// carries it; choosing a preset replaces it for good.
enum DNSCopy {
    /// The row's subtitle: how the draft's next connection resolves, as 监控 reports it
    /// (D13-TRUTH). With the 例外网络 resolver installed (`ExemptionGate.installsResolver`) DNS is
    /// plain in every mode that allows it, 智能模式 included, so the row never claims HTTPS then.
    static func rowDescription(strict: Bool, exemptionResolver: Bool) -> String {
        if exemptionResolver { return "例外网络开启：例外网站直接解析，其他经隧道以明文查询所选服务" }
        // Here 例外网络 is off, not allowed or without IPv4 to work on, so either strict mode does
        // bring DNS over HTTPS.
        return strict ? "经隧道以 HTTPS 查询所选服务" : "经隧道以明文查询；智能和高安全模式改用 HTTPS"
    }

    static func detail(_ preset: DNSPreset) -> String {
        switch preset {
        case .cloudflare: "1.1.1.1 · 默认"
        case .quad9: "9.9.9.9 · 拦截已知恶意域名"
        case .google: "8.8.8.8"
        }
    }

    static let savedCustomTitle = "已保存的自定义 DNS"
    static let savedCustomDetail = "早期版本保存的设置。选择其他服务后无法恢复。"
}

/// 设置 › 隐私与流量 › 混淆强度 (SPEC4 §8.2): the draft's level; the floating bar saves it like any
/// other switch.
enum ObfuscationCopy {
    static let hysteria2Note = "Hysteria 2 只随机化保活时间。"

    /// Each level in full, for ⓘ.
    static func detail(_ level: ObfuscationLevel) -> String {
        switch level {
        case .off: "固定保活间隔，不加入掩护流量，流量最少。"
        case .balanced: "随机保活时间，在连接开始、空闲之后和新连接建立时加入少量掩护流量。约多用 10%–15% 流量，延迟几乎不变。"
        case .strong: "另外持续填补流量间隙，并让每个报文随机延迟最多 20 毫秒。可多用 50% 以上流量，通话和游戏的延迟会增加。低数据模式下按“平衡”运行。"
        }
    }

    /// The ⓘ text: what obfuscation does and does not hide, then each level.
    static var explanation: String {
        let levels = ObfuscationLevel.allCases.map { "\($0.title)：\(detail($0))" }.joined(separator: "\n")
        return "流量混淆使流量分析更难判断访问的内容和连接时机，但不能隐藏服务器地址、连接时长和总流量。下行混淆需要已升级的 Cuven Solomon 服务器。\(hysteria2Note)\n\n\(levels)"
    }

    /// The step slider's hint line: the cost of a level in one line.
    static func hint(_ level: ObfuscationLevel, transport: VPNTransport) -> String {
        if transport == .hy2 {
            return level == .off ? "固定保活间隔" : hysteria2Note
        }
        switch level {
        case .off: return "固定保活间隔，不加入掩护流量，流量最少"
        case .balanced: return "约多用 10%–15% 流量，延迟几乎不变"
        case .strong: return "可多用 50% 以上流量，通话和游戏延迟会增加"
        }
    }

    static func symbol(_ level: ObfuscationLevel) -> String {
        switch level {
        case .off: "gauge.with.dots.needle.0percent"
        case .balanced: "gauge.with.dots.needle.33percent"
        case .strong: "gauge.with.dots.needle.67percent"
        }
    }
}

/// 设置 › 连接 › 传输方式 (SPEC8-transport §3): the draft's preference; the floating bar saves it, and a
/// running always-on tunnel restarts with it. Only Cuven Solomon over HTTPS/3 uses it.
enum TransportPreferenceCopy {
    static let onlyHTTPS3Reason = "只适用于 Cuven Solomon · HTTPS/3。"

    /// The ⓘ text.
    static let explanation = "Cuven Solomon 可经 HTTPS/3（QUIC）或 TCP 443 上的 TLS 传输，两者同样加密。默认「自动」适合大多数网络：HTTPS/3 通常更快，网络限速或阻断 UDP 时才比较 TCP。运营商长期限速或阻断 UDP 时，可选「优先 TCP」。"
}
