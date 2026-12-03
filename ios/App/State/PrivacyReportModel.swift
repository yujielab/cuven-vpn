import Foundation

// 隐私报告 (DESIGN13 §3.6, shield's handoff §3): what the 监控 card and the report page show, from
// the extension's report and the user's settings. Pure and Foundation only, so the Linux XCTests
// run it.

enum PrivacyCategory {
    /// The order of the category line.
    static let order = ["ads", "analytics", "attribution", "fingerprint", "cloaked", "lookalike", "suspect"]

    /// The category's name; unknown codes read 其他.
    static func title(_ id: String) -> String {
        switch id {
        case "ads": "广告"
        case "analytics": "统计分析"
        case "attribution": "归因"
        case "fingerprint": "指纹与数据平台"
        case "cloaked": "伪装"
        case "lookalike": "仿冒域名"
        case "suspect": "疑似未列名追踪"
        default: "其他"
        }
    }
}

struct PrivacyReportCard: Equatable {
    enum State: Equatable {
        /// No tunnel: nothing to count.
        case disconnected
        /// 追踪器拦截 is off.
        case off
        /// Connected, the first report not read yet.
        case reading
        /// Paused; seconds left.
        case paused(seconds: Int)
        /// The shield failed this connection; everything passes.
        case fault
        /// Running.
        case on
    }

    struct ServiceRow: Equatable {
        let id: Int
        let name: String
        let blocked: Int64
        /// The user lets it through (remembered or for this connection).
        let allowed: Bool
    }

    let state: State
    /// 「已拦截 12 次」, or the state's line.
    let headline: String
    /// 「广告 5 · 统计分析 4 · 归因 3」; nil when nothing was blocked.
    let categoryLine: String?
    /// 「暂停 10 分钟」 is offered (never in 高安全模式).
    let canPause: Bool
    /// 高安全模式: 放行 lasts this connection only (「仅本次连接」).
    let strict: Bool
    let services: [ServiceRow]
    /// 「核对比例：TLS 97% · QUIC 95% · DNS 99%」; nil without figures.
    let coverageLine: String?
    /// 「未核对 3 次」.
    let uncheckedLine: String?
    /// 「疑似 ECH 隐藏 2 次」.
    let echLine: String?
    /// 「疑似追踪（未核实）N 次：…」.
    let observedLine: String?
    /// 「应用自带加密 DNS 2 次」.
    let ownDNSLine: String?
    /// 「系统 DNS 经本机解析」's value.
    let dnsPathValue: String
    /// The hint under the card when blocked uploads may be retried after the VPN drops.
    let hint: String?

    static let retryHint = "被拦截的上报可能在 VPN 断开后补传；开启「始终开启」可大幅减少"
    static let limits = "次数是被重置的连接和被拒绝的查询的次数：应用重试会多计，系统缓存会少计；它不是“被阻止的追踪器数量”，零次也不代表没有追踪。"

    /// - Parameters:
    ///   - enabled: the saved 追踪器拦截 switch.
    ///   - dnsPath: `TunnelStats`' DNS path (core-doh, core-plain, os-doh, plain).
    static func make(report: PrivacyReport?, connected: Bool, enabled: Bool, settings: TrackerSettings,
                     session: Set<Int> = [], strict strictMode: Bool, alwaysOn: Bool, dnsPath: String? = nil,
                     name: (Int) -> String?) -> PrivacyReportCard {
        let counting = connected && enabled ? report : nil
        let strict = strictMode || counting?.strict == true
        let state: State
        if !enabled {
            state = .off
        } else if !connected {
            state = .disconnected
        } else if let report {
            switch report.state {
            case .fault: state = .fault
            case .paused: state = .paused(seconds: report.pauseSeconds)
            case .on: state = .on
            }
        } else {
            state = .reading
        }
        let blocked = counting?.blocked ?? 0
        let headline: String
        switch state {
        case .disconnected: headline = "未连接"
        case .off: headline = "已关闭"
        case .reading: headline = "正在读取…"
        case .fault: headline = "出现故障，已全部放行"
        case .paused(let seconds): headline = "已暂停（剩余 \(seconds) 秒）"
        case .on: headline = blocked == 0 ? "本次连接尚未拦截" : "已拦截 \(blocked) 次"
        }
        let categories = counting?.categories ?? [:]
        let known = PrivacyCategory.order.compactMap { id in categories[id].map { (id, $0) } }
        let others = PrivacyReport.sum(categories.filter { !PrivacyCategory.order.contains($0.key) }.values)
        let parts = (known + (others > 0 ? [("other", others)] : [])).filter { $0.1 > 0 }
        let categoryLine = parts.isEmpty ? nil
            : parts.map { "\(PrivacyCategory.title($0.0)) \($0.1)" }.joined(separator: " · ")
        let remembered = Set(settings.allowedIDs)
        let services = (counting?.byService ?? []).sorted { ($0.blocked, -$0.id) > ($1.blocked, -$1.id) }.map {
            ServiceRow(id: $0.id, name: name($0.id) ?? "服务商 #\($0.id)", blocked: $0.blocked,
                       allowed: session.contains($0.id) || (!strict && remembered.contains($0.id)))
        }
        func line(_ value: Int64?, _ text: (Int64) -> String) -> String? {
            guard let value, value > 0 else { return nil }
            return text(value)
        }
        return PrivacyReportCard(
            state: state, headline: headline, categoryLine: categoryLine,
            canPause: !strict && state == .on, strict: strict, services: services,
            coverageLine: counting.flatMap { coverage($0.gates) },
            uncheckedLine: line(counting?.unchecked) { "未核对 \($0) 次" },
            echLine: line(counting?.uncheckedECH) { "疑似 ECH 隐藏 \($0) 次" },
            observedLine: line(counting?.observed) { "疑似追踪（未核实）\($0) 次：名单内、但证据尚未经实验室核实的地址，只计数，不拦截。" },
            ownDNSLine: line(counting?.ownDNS) { "应用自带加密 DNS \($0) 次" },
            dnsPathValue: dnsPathValue(dnsPath, connected: connected),
            hint: state == .on && blocked > 0 && !alwaysOn ? retryHint : nil
        )
    }

    /// checked ÷ (checked + unchecked) per layer that saw anything.
    static func coverage(_ gates: [String: PrivacyReport.Gate]) -> String? {
        let layers = [("tls", "TLS"), ("quic", "QUIC"), ("http", "HTTP"), ("dns", "DNS")]
        let parts = layers.compactMap { key, label -> String? in
            guard let gate = gates[key], gate.checked + gate.unchecked > 0 else { return nil }
            let share = Double(gate.checked) / Double(gate.checked + gate.unchecked)
            return "\(label) \(Int((share * 100).rounded(.down)))%"
        }
        return parts.isEmpty ? nil : "核对比例：" + parts.joined(separator: " · ")
    }

    static func dnsPathValue(_ path: String?, connected: Bool) -> String {
        guard connected, let path else { return "不适用" }
        switch path {
        case "core-doh", "core-plain": return "是"
        case "os-doh", "plain": return "否（另有 DNS 配置优先）"
        default: return "不适用"
        }
    }
}

/// Whether a settings change reached the running extension: it echoes the highest revision it
/// applied in its report.
enum PrivacyDelivery: Equatable {
    case delivered
    /// 「未送达，下次连接生效」.
    case pending

    static func state(sent: Int64, reported: Int64?) -> PrivacyDelivery {
        guard let reported, reported >= sent else { return .pending }
        return .delivered
    }

    var text: String? { self == .pending ? "未送达，下次连接生效" : nil }
}
