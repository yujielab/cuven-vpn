import SwiftUI

/// 设置 › 隐私与流量 › 例外网络 (DESIGN6-capture §11.3, SPEC11 §2.2): the master switch, the rules
/// (R5 letter-tile rows, 「+N 条更多」), 自动采集 and what an exemption means. Not part of the VPN
/// draft: nothing here needs the floating bar, and a QR code never locks it. In 高安全模式 the
/// switch is off and disabled, and the rules stay but do nothing.
struct ExemptionsView: View {
    @EnvironmentObject private var vpn: VPNController
    @Environment(AppRouter.self) private var router
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @ObservedObject private var capture = ExemptionCapture.shared
    /// The rules' domains are hidden while the screen is recorded or mirrored (DESIGN13 H3).
    @SceneRedaction private var redaction

    /// Confirmation before a switch change restarts the running tunnel.
    @State private var confirmsRestart: Bool?

    /// Rules shown before 「+N 条更多」.
    private static let previewCount = 3

    var body: some View {
        PanelPage("例外网络", description: "这些网站和应用不经过 VPN，直接连接。") {
            banners
        } content: {
            PanelCard {
                PanelToggleRow(
                    "例外网络",
                    description: "开启后，规则里的域名直接连接；其他流量照常经过 VPN",
                    isOn: switchBinding,
                    lock: vpn.exemptionsUpdating ? .busy : .none,
                    disabledReason: vpn.exemptionsSwitchBlockReason
                )
            }
            rulesSection
            captureSection
            PanelSection("须知") {
                PanelCard {
                    ForEach(Self.facts, id: \.self) { fact in
                        Text(fact)
                            .font(.subheadline)
                            .foregroundStyle(CuvenColor.panelTextSecondary)
                            .fixedSize(horizontal: false, vertical: true)
                            .padding(.vertical, PanelMetrics.rowPaddingSingle)
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .panelRow()
                    }
                }
            }
        }
        .animation(PanelMotion.adaptive(PanelMotion.grow, reduceMotion), value: vpn.exemptionsNotice)
        .animation(PanelMotion.adaptive(PanelMotion.grow, reduceMotion), value: vpn.exemptionsDeliveryDeferred)
        .animation(PanelMotion.adaptive(PanelMotion.grow, reduceMotion), value: capture.phase)
        .alert(
            confirmsRestart == true ? "开启例外网络？" : "关闭例外网络？",
            isPresented: Binding(get: { confirmsRestart != nil }, set: { if !$0 { confirmsRestart = nil } })
        ) {
            Button(confirmsRestart == true ? "开启" : "关闭") {
                let enabled = confirmsRestart == true
                confirmsRestart = nil
                Task { await vpn.setExemptionsEnabled(enabled) }
            }
            Button("取消", role: .cancel) { confirmsRestart = nil }
        } message: {
            Text("VPN 会重新连接一次以切换 DNS，期间流量保持拦截。")
        }
    }

    // MARK: Banners

    @ViewBuilder
    private var banners: some View {
        if vpn.exemptionsDeliveryDeferred || vpn.mirroredChangesAwaitReconnect {
            ExemptionsDeferredCallout()
                .transition(.opacity)
        }
        if let notice = vpn.exemptionsNotice {
            PanelStrip(notice, tone: .neutral, actionTitle: "知道了") {
                vpn.dismissExemptionsNotice()
            }
            .transition(.opacity)
        }
        if !vpn.exemptionsAllowed {
            PanelBanner("高安全模式下例外网络不生效：所有流量都必须经过 VPN。规则会保留，离开高安全模式后可以重新开启。",
                        glyph: .symbol("lock.fill"))
        } else if vpn.exemptions.enabled && vpn.exemptions.rules.isEmpty {
            PanelStrip("还没有规则。添加规则后，规则里的域名才会直接连接。", tone: .accent, systemImage: "plus.circle")
        }
        if !vpn.exemptions.rules.isEmpty {
            RedactionNotice(hiding: "域名")
        }
    }

    // MARK: Rules (R5)

    private var rulesSection: some View {
        let rules = vpn.exemptions.rules
        return VStack(alignment: .leading, spacing: PanelMetrics.labelToCard) {
            PanelSectionLabel("例外规则") {
                if !rules.isEmpty {
                    Text("\(rules.count) 条")
                        .font(.subheadline)
                        .monospacedDigit()
                        .foregroundStyle(CuvenColor.panelTextSecondary)
                }
            }
            PanelCard {
                if rules.isEmpty {
                    PanelLinkRow("添加规则", description: "添加、修改或删除直接连接的域名", route: SettingsRoute.exemptionRules)
                } else {
                    ForEach(rules.prefix(Self.previewCount)) { rule in
                        NavigationLink(value: SettingsRoute.exemptionRules) {
                            IconTileRow(redaction.domain(rule.domain), subtitle: ExemptionCopy.scope(rule),
                                        tile: .letter(redaction.hides ? "·" : LetterTile.letter(for: rule.domain))) {
                                PanelRowChevron(kind: .push)
                            }
                        }
                        .buttonStyle(PanelRowButtonStyle())
                        .accessibilityHint("管理例外规则")
                    }
                    NavigationLink(value: SettingsRoute.exemptionRules) {
                        PanelMoreRow(text: rules.count > Self.previewCount
                            ? "+\(rules.count - Self.previewCount) 条更多"
                            : "管理规则")
                    }
                    .buttonStyle(PanelRowButtonStyle())
                }
            }
        }
    }

    // MARK: 自动采集 (DESIGN6-capture §11.3)

    /// Start a capture, use the app or site that fails over the VPN, then stop; the cleaned
    /// names come up for review.
    private var captureSection: some View {
        PanelSection("自动采集") {
            PanelCard(.content) {
                VStack(alignment: .leading, spacing: Space.s) {
                    Text(captureText)
                        .font(.subheadline)
                        .foregroundStyle(CuvenColor.panelTextSecondary)
                        .monospacedDigit()
                        .fixedSize(horizontal: false, vertical: true)
                    if case .failed(let text) = capture.phase {
                        if text == ExemptionCapture.signatureText {
                            PanelStrip(text, tone: .warning, actionTitle: "查看诊断") {
                                capture.dismissFailure()
                                router.openDiagnosticsFromSettings()
                            }
                        } else {
                            PanelStrip(text, tone: .warning, actionTitle: "知道了") { capture.dismissFailure() }
                        }
                    }
                    HStack(spacing: Space.s) {
                        if capture.capturing {
                            Button {
                                Task { await capture.stop(vpn) }
                            } label: {
                                PanelPillLabel("停止采集", systemImage: "stop.fill")
                            }
                            .buttonStyle(PanelButtonStyle(kind: .primary))
                            .disabled(capture.phase != .capturing)
                            Button("取消") { Task { await capture.cancel(vpn) } }
                                .buttonStyle(PanelButtonStyle(kind: .secondary))
                        } else {
                            Button {
                                Task { await capture.start(vpn) }
                            } label: {
                                PanelPillLabel("开始采集", systemImage: "dot.radiowaves.left.and.right")
                            }
                            .buttonStyle(PanelButtonStyle(kind: .primary))
                            .disabled(capture.startBlockReason(vpn) != nil)
                        }
                    }
                    .padding(.top, Space.xxs)
                    if !capture.capturing, let reason = capture.startBlockReason(vpn) {
                        Text(reason)
                            .font(.footnote)
                            .foregroundStyle(CuvenColor.panelTextSecondary)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                }
            }
        }
    }

    private var captureText: String {
        switch capture.phase {
        case .capturing, .starting:
            let count = capture.status?.names ?? 0
            return "正在采集：已记录 \(count) 个域名。现在去打开在 VPN 下无法使用的应用或网站，操作完成后回来点「停止采集」。"
        case .stopping:
            return "正在整理采集结果…"
        default:
            return "开始后，打开在 VPN 下无法使用的应用或网站并正常操作，再回来停止。Cuven Solomon 会整理出它们用到的域名，过滤可疑域名后请你确认。域名只保存在本机内存中，最长采集 15 分钟。"
        }
    }

    // MARK: Switch

    private var switchBinding: Binding<Bool> {
        Binding(
            get: { vpn.exemptions.enabled },
            set: { enabled in
                if vpn.tunnelRunning {
                    confirmsRestart = enabled
                } else {
                    Task { await vpn.setExemptionsEnabled(enabled) }
                }
            }
        )
    }

    private static let facts = [
        "例外网站会看到你的真实 IP，网络运营商也能看到你访问了它们。",
        "开启后，其他网站的 DNS 经隧道发往你选的 DNS 服务，以明文出隧道（智能模式也不再用加密 DNS）。",
        "VPN 重连或断网保护拦截期间，例外网站仍可直接连接；其他流量照常被拦截。",
        "规则的增删改即时生效；没能即时送达隧道扩展时，页面顶部会说明。应用已缓存的地址可能要几分钟才切换。",
        "HTTP/3（QUIC）会改用 TCP；公共 DNS、STUN 和查询 IP 的服务不能设为例外，也不会被例外规则带出 VPN。",
    ]
}

/// A rule change did not reach the running extension (`VPNController.exemptionsDeliveryDeferred`):
/// the tunnel keeps the old rules until the next connection. Shown on 例外网络 and 例外规则, where
/// rules are changed; links to 诊断 when the signature is why.
struct ExemptionsDeferredCallout: View {
    @EnvironmentObject private var vpn: VPNController
    @Environment(AppRouter.self) private var router

    var body: some View {
        if vpn.mirroredChangesAwaitReconnect {
            MirroredChangesCallout()
        } else if SigningState.shared.blocksMessages {
            PanelStrip(VPNController.exemptionsDeferredNotice, tone: .warning,
                       detail: "当前签名不允许应用与隧道扩展通信。", actionTitle: "查看诊断") {
                router.openDiagnosticsFromSettings()
            }
        } else {
            PanelStrip(VPNController.exemptionsDeferredNotice, tone: .warning, actionTitle: "知道了") {
                vpn.dismissExemptionsDeferral()
            }
        }
    }
}

/// A re-signed install (`VPNController.configurationFromMirror`): a change saved while the tunnel
/// runs reaches the extension only through the keychain mirror it reads at start, so it applies
/// after reconnecting. 重新连接 writes the configuration and its mirror, then restarts the tunnel.
/// Shown where such changes are made: 例外网络, 例外规则 and 通知.
struct MirroredChangesCallout: View {
    @EnvironmentObject private var vpn: VPNController

    var body: some View {
        PanelStrip(VPNController.mirroredChangesNotice, tone: .warning,
                   detail: "签名把应用和隧道扩展设成了同一个 App ID，iOS 拒收两者之间的消息。", actionTitle: "重新连接") {
            Task { await vpn.reconnectToApplyMirroredChanges() }
        }
    }
}
