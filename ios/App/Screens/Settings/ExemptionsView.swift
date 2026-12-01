import SwiftUI

/// 设置 › 隐私与流量 › 例外网络 (DESIGN6-capture §11.3): the master switch, the rules link and what an
/// exemption means. Not part of the VPN draft: nothing here needs the SaveBar, and a QR code never
/// locks it. In 高安全模式 the switch is off and disabled, and the rules stay but do nothing.
struct ExemptionsView: View {
    @EnvironmentObject private var vpn: VPNController
    @Environment(AppRouter.self) private var router
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    /// Confirmation before a switch change restarts the running tunnel.
    @State private var confirmsRestart: Bool?

    var body: some View {
        SettingsPage("例外网络") {
            PageLead("例外网络里的网站和应用不经过 VPN，直接连接。适合在 VPN 下无法使用的银行、支付或本地服务。")
            callouts
            CardSection {
                CuvenCard {
                    SettingToggleRow(
                        "例外网络",
                        description: "开启后，规则里的域名直接连接；其他流量照常经过 VPN。",
                        isOn: switchBinding,
                        reason: vpn.exemptionsSwitchBlockReason
                    )
                    .disabled(vpn.exemptionsSwitchBlockReason != nil || vpn.exemptionsUpdating)
                    SettingLinkRow(
                        "例外规则",
                        description: rulesDescription,
                        chip: ValueChip(vpn.exemptions.rules.isEmpty ? "无" : "\(vpn.exemptions.rules.count) 条",
                                        tone: vpn.exemptions.rules.isEmpty ? .off : .neutral),
                        value: SettingsRoute.exemptionRules
                    )
                }
            }
            captureSection
            CardSection("须知") {
                CuvenCard {
                    ForEach(Self.facts, id: \.self) { fact in
                        CardNoteRow(fact)
                    }
                }
            }
        }
        .animation(Motion.adaptive(Motion.standard, reduceMotion: reduceMotion), value: vpn.exemptionsNotice)
        .animation(Motion.adaptive(Motion.standard, reduceMotion: reduceMotion), value: vpn.exemptionsDeliveryDeferred)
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

    @ObservedObject private var capture = ExemptionCapture.shared

    /// 自动采集 (DESIGN6-capture §11.3): start a capture, use the app or site that fails over the VPN, then stop;
    /// the cleaned names come up for review.
    private var captureSection: some View {
        CardSection("自动采集") {
            CuvenCard {
                VStack(alignment: .leading, spacing: Space.s) {
                    Text(captureText)
                        .cuvenFont(.rowDetail)
                        .fixedSize(horizontal: false, vertical: true)
                    if case .failed(let text) = capture.phase {
                        if text == ExemptionCapture.signatureText {
                            Callout(text, tone: .warning, actionTitle: "查看诊断") {
                                capture.dismissFailure()
                                router.open(.diagnostics)
                            }
                        } else {
                            Callout(text, tone: .warning, actionTitle: "知道了") { capture.dismissFailure() }
                        }
                    }
                    HStack(spacing: Space.s) {
                        if capture.capturing {
                            Button("停止采集") { Task { await capture.stop(vpn) } }
                                .buttonStyle(CuvenPrimaryButtonStyle())
                                .disabled(capture.phase != .capturing)
                            Button("取消") { Task { await capture.cancel(vpn) } }
                                .buttonStyle(CuvenOutlineButtonStyle())
                        } else {
                            Button("开始采集") { Task { await capture.start(vpn) } }
                                .buttonStyle(CuvenPrimaryButtonStyle())
                                .disabled(capture.startBlockReason(vpn) != nil)
                        }
                    }
                    if !capture.capturing, let reason = capture.startBlockReason(vpn) {
                        Text(reason)
                            .cuvenFont(.reason)
                    }
                }
                .padding(.vertical, Layout.rowPaddingV)
                .cuvenCardRow()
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

    @ViewBuilder
    private var callouts: some View {
        if vpn.exemptionsDeliveryDeferred {
            ExemptionsDeferredCallout()
                .transition(Motion.insert(reduceMotion))
        }
        if let notice = vpn.exemptionsNotice {
            Callout(notice, tone: .neutral, systemImage: "info.circle", actionTitle: "知道了") {
                vpn.dismissExemptionsNotice()
            }
            .transition(Motion.insert(reduceMotion))
        }
        if !vpn.exemptionsAllowed {
            Callout(
                "高安全模式下例外网络不生效：所有流量都必须经过 VPN。规则会保留，离开高安全模式后可以重新开启。",
                tone: .neutral, systemImage: "lock"
            )
        } else if vpn.exemptions.enabled && vpn.exemptions.rules.isEmpty {
            Callout("还没有规则。添加规则后，规则里的域名才会直接连接。", tone: .accent, systemImage: "plus.circle")
        }
    }

    private var rulesDescription: String {
        if vpn.exemptions.rules.isEmpty {
            return "添加、修改或删除直接连接的域名。"
        }
        let shown = vpn.exemptions.rules.prefix(3).map(\.domain).joined(separator: "、")
        return vpn.exemptions.rules.count > 3 ? "\(shown) 等" : shown
    }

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
        if SigningState.shared.blocksMessages {
            Callout(VPNController.exemptionsDeferredNotice, tone: .warning, detail: "当前签名不允许应用与隧道扩展通信。",
                    actionTitle: "查看诊断") {
                router.open(.diagnostics)
            }
        } else {
            Callout(VPNController.exemptionsDeferredNotice, tone: .warning, actionTitle: "知道了") {
                vpn.dismissExemptionsDeferral()
            }
        }
    }
}
