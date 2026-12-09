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
        PanelPage("例外网络", description: "这些网站和应用不走 VPN。") {
            banners
        } content: {
            PanelCard {
                PanelToggleRow(
                    "例外网络",
                    description: "其他流量照常走 VPN",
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
            Text("VPN 会重新连接一次，期间流量暂停。")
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
            PanelBanner("高安全模式下，所有流量都必须走 VPN。规则会保留，关闭高安全模式后可再开启。",
                        glyph: .symbol("lock.fill"))
        } else if vpn.exemptions.enabled && vpn.exemptions.rules.isEmpty {
            PanelStrip("还没有规则。添加网站后才会生效。", tone: .accent, systemImage: "plus.circle")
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
                    PanelLinkRow("添加规则", description: "管理不走 VPN 的网站", route: SettingsRoute.exemptionRules)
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
            return "已记录 \(count) 个网站。去打开在 VPN 下用不了的应用，用完回来点「停止采集」。"
        case .stopping:
            return "正在整理采集结果…"
        default:
            return "开始后，打开在 VPN 下用不了的应用，再回来停止。应用会列出它用到的网站，请你确认后再添加。记录只在内存中，最长 15 分钟。"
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
        "例外网站能看到你的真实 IP，运营商也能看到你访问了它们。",
        "开启后，其他网站的 DNS 查询不再加密（仍走 VPN）。",
        "VPN 重连期间，例外网站仍能直接打开；其他流量照常暂停。",
        "改动立即生效，个别应用可能要几分钟才切换。",
        "公共 DNS 和查询 IP 的服务不能设为例外。",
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
                       detail: "这个安装包的签名有问题。", actionTitle: "查看诊断") {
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
                   detail: "这个安装包是重新签名的。", actionTitle: "重新连接") {
            Task { await vpn.reconnectToApplyMirroredChanges() }
        }
    }
}
