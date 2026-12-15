import SwiftUI

// 隐私报告 and 追踪器拦截 (DESIGN13 §3.6, ROADMAP16 W3): the report page (opened from 监控's 保护
// card, MonitorCards.swift) and the 设置 row. They show `PrivacyReportCard`
// (State/PrivacyReportModel.swift) and call back for pause and 放行; the controller delivers those
// to the extension. Shown only while `CoreFeatures.trackerShield`
// is on, which waits for shield's core and the extension wiring.

/// The report page: services by blocks with 放行, then the checks and the limits.
struct PrivacyReportView: View {
    let card: PrivacyReportCard
    /// 「未送达，下次连接生效」 after a change the extension has not confirmed.
    var deliveryNote: String?
    /// 「暂停 10 分钟」, offered while blocking runs outside 高安全模式.
    var onPause: (() -> Void)?
    /// Lets a service through (or blocks it again); remembered unless in 高安全模式.
    let onAllow: (_ service: Int, _ allowed: Bool) -> Void

    private static let limits = "次数只保存在隧道扩展的内存里，断开即清零，不记录你访问的域名。" + PrivacyReportCard.limits
        + "应用无法知道请求来自哪个 App。"

    /// The retry hint and the delivery note, under the category line.
    private var notes: String? {
        let lines = [card.hint, deliveryNote].compactMap { $0 }
        return lines.isEmpty ? nil : lines.joined(separator: "\n")
    }

    var body: some View {
        PanelPage("隐私报告", description: card.headline) {
            EmptyView()
        } content: {
            if let categoryLine = card.categoryLine {
                PanelSection(footnote: notes) {
                    PanelCard {
                        PanelRow(PanelRowText(title: categoryLine))
                    }
                }
            } else if let notes {
                PanelFootnote(notes)
            }
            if card.canPause, let onPause {
                Button(action: onPause) {
                    PanelPillLabel("暂停 10 分钟", systemImage: "pause")
                }
                .buttonStyle(PanelButtonStyle(kind: .grey))
            }
            if !card.services.isEmpty {
                PanelSection("服务商", footnote: card.strict
                             ? "高安全模式下，放行只对本次连接有效。"
                             : "放行会被记住，约一分钟内生效。") {
                    PanelCard {
                        ForEach(card.services, id: \.id) { service in
                            PanelToggleRow(
                                service.name,
                                description: card.strict ? "\(service.blocked) 次 · 放行仅本次连接" : "\(service.blocked) 次",
                                isOn: Binding(get: { service.allowed }, set: { onAllow(service.id, $0) })
                            )
                            .accessibilityLabel("放行 \(service.name)")
                        }
                    }
                }
            }
            PanelSection("核对", footnote: Self.limits) {
                PanelCard {
                    PanelRow(PanelRowText(title: "系统 DNS 经本机解析")) {
                        PanelValueText(card.dnsPathValue)
                    }
                    if let line = card.coverageLine {
                        PanelRow(PanelRowText(title: line))
                    }
                    ForEach([card.uncheckedLine, card.echLine, card.observedLine].compactMap { $0 }, id: \.self) { line in
                        PanelRow(PanelRowText(title: line))
                    }
                    if let line = card.ownDNSLine {
                        PanelRow(PanelRowText(title: line))
                    }
                }
            }
        }
    }
}

/// 设置 › 隐私与流量 › 追踪器拦截: one switch (DESIGN13 §3.6), a staged VPN setting saved through the
/// floating bar; its EXP companions live on 实验性功能. Labelled 实验 in profiles without
/// 防止应用绕过 VPN until device gate G1 (D-11).
struct TrackerShieldRow: View {
    @Binding var isOn: Bool
    var lock: PanelRowLock = .none
    var changed = false
    /// 防止应用绕过 VPN is off in this profile.
    var experimental = false

    static let info = "开启后，VPN 连接期间按名称拦截名单内的第三方广告、统计、归因和指纹服务器，系统 DNS 经隧道发出（可用时加密），全部在本机完成。"
        + "它看不到 HTTPS 的内容，拦不住网站或应用经自己的服务器进行的追踪；使用 ECH、固定 IP 或名单之外的服务器的连接不会被拦截。VPN 断开后不再生效。"

    var body: some View {
        PanelToggleRow("追踪器拦截", description: "拦截名单内的广告、统计、归因和指纹服务器",
                       badge: experimental ? .experimental : nil, info: Self.info, isOn: $isOn, lock: lock,
                       changed: changed)
    }
}
