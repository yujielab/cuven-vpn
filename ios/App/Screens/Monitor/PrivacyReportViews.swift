import SwiftUI

// 隐私报告 and 追踪器拦截 (DESIGN13 §3.6, ROADMAP16 W3): the 监控 card, the report page and the 设置
// row. They show `PrivacyReportCard` (State/PrivacyReportModel.swift) and call back for pause and
// 放行; the controller delivers those to the extension. Shown only while `CoreFeatures.trackerShield`
// is on, which waits for shield's core and the extension wiring.

/// 监控 › 隐私报告: the count, the category line, 「暂停 10 分钟」 and the way into the page.
struct PrivacyReportCardView: View {
    let card: PrivacyReportCard
    /// 「未送达，下次连接生效」 after a change the extension has not confirmed.
    var deliveryNote: String?
    let onPause: () -> Void
    let onOpen: () -> Void

    var body: some View {
        CuvenCard("隐私报告", accessory: {
            MonitorStatePill(text: pillText, tone: tone, glyph: glyph)
        }) {
            Button(action: onOpen) {
                VStack(alignment: .leading, spacing: Space.xxs) {
                    Text(card.headline)
                        .font(.title3.weight(.semibold))
                        .monospacedDigit()
                        .foregroundStyle(CuvenColor.panelText)
                        .contentTransition(.numericText())
                    if let line = card.categoryLine {
                        Text(line)
                            .font(.subheadline)
                            .monospacedDigit()
                            .foregroundStyle(CuvenColor.panelTextSecondary)
                    }
                }
                .frame(maxWidth: .infinity, alignment: .leading)
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            .accessibilityHint("查看按服务商的拦截次数")
            if let hint = card.hint {
                PanelFootnote(hint)
            }
            if let deliveryNote {
                PanelFootnote(deliveryNote)
            }
            if card.canPause {
                Button(action: onPause) {
                    PanelPillLabel("暂停 10 分钟", systemImage: "pause")
                }
                .buttonStyle(PanelButtonStyle(kind: .grey))
                .padding(.top, Space.xs)
            }
        }
    }

    private var pillText: String {
        switch card.state {
        case .on: "拦截中"
        case .off: "已关闭"
        case .paused: "已暂停"
        case .fault: "出错"
        case .disconnected: "未连接"
        case .reading: "读取中"
        }
    }

    private var tone: StatusTone {
        switch card.state {
        case .on: .success
        case .paused: .warning
        case .fault: .critical
        case .off, .disconnected, .reading: .neutral
        }
    }

    private var glyph: GlyphState? {
        switch card.state {
        case .on: .done
        case .paused: .paused
        case .fault: .failed
        case .reading: .progress(nil)
        case .off, .disconnected: nil
        }
    }
}

/// The report page: services by blocks with 放行, then the checks and the limits.
struct PrivacyReportView: View {
    let card: PrivacyReportCard
    /// Lets a service through (or blocks it again); remembered unless in 高安全模式.
    let onAllow: (_ service: Int, _ allowed: Bool) -> Void

    private static let limits = "次数只保存在隧道扩展的内存里，断开即清零，不记录你访问的域名。" + PrivacyReportCard.limits
        + "应用无法知道请求来自哪个 App。"

    var body: some View {
        PanelPage("隐私报告", description: card.headline) {
            EmptyView()
        } content: {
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

/// 监控's 隐私报告 card for the running tunnel, with the report page as a sheet. Reads the report
/// from `cuven.stats.v1` (TunnelStatsModel) and the names from the shield's reply.
struct MonitorPrivacySection: View {
    @EnvironmentObject private var vpn: VPNController
    @State private var showsReport = false

    private var model: PrivacyShieldModel { PrivacyShieldModel.shared }

    private var connected: Bool { vpn.status == .connected || vpn.status == .reasserting }

    private var card: PrivacyReportCard {
        let profile = vpn.configuredProfile
        let snapshot = TunnelStatsModel.shared.snapshot
        return .make(report: snapshot?.privacy, connected: connected, enabled: profile?.trackerBlocking ?? false,
                     settings: vpn.trackerSettings, session: model.sessionAllowed,
                     strict: profile?.highSecurity ?? false, alwaysOn: profile?.alwaysOn ?? false,
                     dnsPath: snapshot?.protection.dnsPath, name: model.name)
    }

    var body: some View {
        let card = card
        PrivacyReportCardView(card: card, deliveryNote: model.deliveryNote,
                              onPause: { Task { await model.pause(vpn: vpn) } },
                              onOpen: { showsReport = true })
            .task(id: connected) {
                // The names of the shield's catalogue, once per connection.
                if connected { await model.refresh(vpn: vpn) }
            }
            .sheet(isPresented: $showsReport) {
                NavigationStack {
                    PrivacyReportView(card: self.card) { id, allowed in
                        Task { await model.setAllowed(id, allowed, strict: self.card.strict, vpn: vpn) }
                    }
                    .toolbar {
                        ToolbarItem(placement: .confirmationAction) {
                            Button("完成") { showsReport = false }
                        }
                    }
                }
            }
    }
}
