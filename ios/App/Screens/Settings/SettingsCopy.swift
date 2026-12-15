import Foundation

// The words of 设置's in-place choices (all in 高级). DNS and 外观 are menu rows, 传输方式 a segmented
// control and 混淆强度 a step slider (SPEC11 §2.2); option lines are menu subtitles and longer text
// sits behind ⓘ. They follow APP.md's copy rules. Plain values only, so the tests check the words on
// every platform.

/// 设置 › 高级 › 自动连接, shown only for a profile from before that still uses it.
enum AutoConnectCopy {
    static func detail(_ mode: AutoConnect) -> String {
        switch mode {
        case .off: "只在你点「连接」时连接。"
        case .all: "在任何网络上自动连接。"
        case .wifi: "连上 Wi-Fi 时自动连接，其他网络上断开。"
        case .cellular: "用蜂窝网络时自动连接，其他网络上断开。"
        }
    }
}

/// 设置 › 高级 › DNS. 「已保存的自定义 DNS」 is offered only while a profile from an earlier version
/// carries it; choosing a preset replaces it for good.
enum DNSCopy {
    /// The row's subtitle: how the draft's next connection resolves, as 监控 reports it
    /// (D13-TRUTH). With the 例外网络 resolver installed (`ExemptionGate.installsResolver`) DNS is
    /// plain in every mode that allows it, 智能模式 included, so the row never claims HTTPS then.
    static func rowDescription(strict: Bool, exemptionResolver: Bool) -> String {
        if exemptionResolver { return "例外网络开启：例外网站直接解析，其他经 VPN 明文查询" }
        // Here 例外网络 is off, not allowed or without IPv4 to work on, so either strict mode does
        // bring DNS over HTTPS.
        return strict ? "经 VPN 加密查询（HTTPS）" : "经 VPN 明文查询；智能和高安全模式会加密"
    }

    static func detail(_ preset: DNSPreset) -> String {
        switch preset {
        case .cloudflare: "1.1.1.1 · 默认"
        case .quad9: "9.9.9.9 · 拦截已知恶意域名"
        case .google: "8.8.8.8"
        }
    }

    static let savedCustomTitle = "已保存的自定义 DNS"
    static let savedCustomDetail = "旧版本保存的设置。换成其他服务后无法恢复。"
}

/// 设置 › 高级 › 混淆强度 (SPEC4 §8.2): the draft's level; the floating bar saves it like any
/// other switch.
enum ObfuscationCopy {

    /// Each level in full, for ⓘ.
    static func detail(_ level: ObfuscationLevel) -> String {
        switch level {
        case .off: "不加掩护流量，最省流量。"
        case .balanced: "在连接开始和空闲后加入少量掩护流量。多用约 10%–15% 流量，几乎不影响速度。"
        case .strong: "持续加入掩护流量并随机延迟。多用 50% 以上流量，通话和游戏会变慢。低数据模式下按「平衡」运行。"
        }
    }

    /// The ⓘ text: what obfuscation does and does not hide, then each level.
    static var explanation: String {
        let levels = ObfuscationLevel.allCases.map { "\($0.title)：\(detail($0))" }.joined(separator: "\n")
        return "让别人更难从流量规律看出你在做什么，但藏不住服务器地址、连接时长和总流量。部分效果需要服务器也已更新。\n\n\(levels)"
    }

    /// The step slider's hint line: the cost of a level in one line.
    static func hint(_ level: ObfuscationLevel, transport: VPNTransport) -> String {
        switch level {
        case .off: return "不加掩护流量，最省流量"
        case .balanced: return "多用约 10%–15% 流量"
        case .strong: return "多用 50% 以上流量，延迟增加"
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

/// 设置 › Cuven Solomon / Cuven Rome › 传输方式 (SPEC8-transport §3): the draft's preference; the floating bar saves it, and a
/// running always-on tunnel restarts with it. Only Cuven Solomon over HTTPS/3 uses it.
enum TransportPreferenceCopy {
    static let onlyHTTPS3Reason = "这台服务器用不到这项设置。"

    /// The ⓘ text.
    static let explanation = "两种方式同样加密。「自动」适合大多数网络。如果运营商经常限速或阻断连接，可选「优先 TCP」。"
}
