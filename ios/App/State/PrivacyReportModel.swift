import Foundation

// 隐私报告 (DESIGN13 §3.6): what the 监控 card and the report page show, from the extension's
// report and the user's settings. Pure and Foundation only, so the Linux XCTests run it.

enum PrivacyCategory {
    /// The category's name; unknown codes read 其他.
    static func title(_ id: String) -> String {
        switch id {
        case "ads": "广告"
        case "analytics": "统计"
        case "attribution": "归因"
        case "fingerprinting": "指纹"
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
        /// Paused; whole minutes left, at least 1.
        case paused(minutes: Int)
        /// The shield failed this connection; traffic passes as without it.
        case fault
        /// Running.
        case on
        /// Connected, the first report not read yet.
        case reading
    }

    struct ServiceRow: Equatable {
        let id: Int
        let name: String
        let category: String
        let blocked: Int64
        /// The user lets it through (remembered or for this connection).
        let allowed: Bool
    }

    let state: State
    /// 「已拦截 12 次」, or the state's line.
    let headline: String
    /// 「广告 5 · 统计 4 · 归因 3」; nil when nothing was blocked.
    let categoryLine: String?
    /// 「暂停 10 分钟」 is offered (never in 高安全模式).
    let canPause: Bool
    /// 放行 is remembered across connections (never in 高安全模式, where it lasts this connection).
    let remembersAllowed: Bool
    let services: [ServiceRow]
    /// 「核对比例：DNS 99% · TLS 97% · QUIC 95%」; nil without figures.
    let coverageLine: String?
    /// 「未核对 3 次」 when some connections could not be checked.
    let uncheckedLine: String?
    /// 「应用自带加密 DNS 2 次」.
    let ownDNSLine: String?
    /// 「系统 DNS 经本机解析」's value.
    let dnsPathValue: String
    /// The hint under the card when blocked uploads may be retried after the VPN drops.
    let hint: String?

    static let retryHint = "被拦截的上报可能在 VPN 断开后补传；开启「始终开启」可大幅减少"

    static func make(report: PrivacyReport?, connected: Bool, settings: TrackerSettings, session: Set<Int> = [],
                     strict: Bool, alwaysOn: Bool, name: (Int) -> String?) -> PrivacyReportCard {
        let state: State
        if !connected {
            state = settings.enabled ? .disconnected : .off
        } else if let report {
            switch report.state {
            case .off: state = .off
            case .fault: state = .fault
            case .paused: state = .paused(minutes: max(1, ((report.pausedFor ?? 0) + 59) / 60))
            case .on: state = .on
            }
        } else {
            state = settings.enabled ? .reading : .off
        }
        let counting = connected ? report : nil
        let blocked = counting?.blocked ?? 0
        let headline: String
        switch state {
        case .disconnected: headline = "连接 VPN 后开始统计"
        case .reading: headline = "正在读取…"
        case .off: headline = "追踪器拦截已关闭"
        case .fault: headline = "拦截出错，本次连接暂不拦截"
        case .paused(let minutes): headline = "已暂停，约 \(minutes) 分钟后恢复"
        case .on: headline = blocked == 0 ? "本次连接还没有拦截" : "已拦截 \(blocked) 次"
        }
        let categories = (counting?.categories ?? []).filter { $0.blocked > 0 }.sorted { $0.blocked > $1.blocked }
        let categoryLine = categories.isEmpty ? nil
            : categories.map { "\(PrivacyCategory.title($0.id)) \($0.blocked)" }.joined(separator: " · ")
        let remembered = Set(settings.allowed)
        let services = (counting?.services ?? []).sorted { ($0.blocked, -$0.id) > ($1.blocked, -$1.id) }.map {
            ServiceRow(id: $0.id, name: name($0.id) ?? "服务商 #\($0.id)", category: PrivacyCategory.title($0.category),
                       blocked: $0.blocked,
                       allowed: session.contains($0.id) || (!strict && remembered.contains($0.id)))
        }
        return PrivacyReportCard(
            state: state, headline: headline, categoryLine: categoryLine,
            canPause: !strict && state == .on, remembersAllowed: !strict, services: services,
            coverageLine: counting?.coverage.flatMap(coverage),
            uncheckedLine: (counting?.unchecked ?? 0) > 0 ? "未核对 \(counting!.unchecked) 次" : nil,
            ownDNSLine: (counting?.ownDNS ?? 0) > 0 ? "应用自带加密 DNS \(counting!.ownDNS!) 次" : nil,
            dnsPathValue: dnsPath(counting?.dnsPath, connected: connected),
            hint: state == .on && blocked > 0 && !alwaysOn ? retryHint : nil
        )
    }

    static func coverage(_ c: PrivacyReport.Coverage) -> String? {
        let parts = [("DNS", c.dns), ("TLS", c.tls), ("QUIC", c.quic)].compactMap { label, value -> String? in
            guard let value, value.isFinite else { return nil }
            return "\(label) \(Int((min(max(value, 0), 1) * 100).rounded(.down)))%"
        }
        return parts.isEmpty ? nil : "核对比例：" + parts.joined(separator: " · ")
    }

    static func dnsPath(_ path: String?, connected: Bool) -> String {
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
