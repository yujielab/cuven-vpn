import SwiftUI

/// 设置 › 协议 › 协议说明 (ST2): the transports the scanned codes allow, plus 自动, each with its
/// one-line description and a trailing ✓ on the selected one. The 协议 menu on 设置 offers the
/// same choices; this page holds their full descriptions. Choosing a row changes the draft at
/// once; the floating bar saves it. Nothing here loosens a code: every profile keeps its own
/// carrier and pin, and fallback still needs both profiles to pair
/// (`VPNController.protocolOptions` decides what is offered and why).
struct ProtocolPickerView: View {
    @EnvironmentObject private var vpn: VPNController
    @Environment(AppRouter.self) private var router
    /// Counts taps on options, so the selection haptic follows the user's choice only.
    @State private var userSelections = 0

    var body: some View {
        let options = vpn.protocolOptions
        let selected: ProtocolChoice? = vpn.server == nil ? nil : vpn.protocolChoice
        PanelPage("协议", description: "选择本机与 Cuven Solomon 服务器之间的传输方式。") {
            if let reason = settingsDraftBlockReason(vpn) {
                PanelBanner(reason, glyph: .symbol("lock.fill"))
            }
        } content: {
            PanelSection(footnote: footer) {
                PanelCard {
                    ForEach(options) { option in
                        PanelOptionRow(
                            Self.title(option.choice),
                            badge: option.choice == .automatic ? .recommended : nil,
                            detail: option.detail,
                            note: option.activeNote,
                            reason: option.reason,
                            isSelected: option.choice == selected
                        ) {
                            let changed = option.choice != selected
                            vpn.selectProtocol(option.choice)
                            if changed { userSelections += 1 }
                        }
                        .disabled(!vpn.canEdit || vpn.server == nil || !option.isEnabled)
                    }
                }
            }
            if showsAddAlternate {
                PanelSection(footnote: vpn.alternateScanBlockReason ?? Self.alternateHint) {
                    Button {
                        router.scan(.alternate)
                    } label: {
                        PanelPillLabel("添加另一种协议", systemImage: "qrcode.viewfinder")
                    }
                    .buttonStyle(PanelButtonStyle(kind: .grey, height: PanelMetrics.largePillHeight, fullWidth: true))
                    .disabled(!vpn.canScanAlternate)
                    .accessibilityHint(vpn.alternateScanBlockReason ?? Self.alternateHint)
                }
            }
        }
        .sensoryFeedback(.selection, trigger: userSelections)
    }

    private static let alternateHint = "扫描另一种协议的二维码，连接受阻时可自动切换。"

    /// The option's title without 「（推荐）」, which shows as a badge (VISUAL11 §3.3).
    static func title(_ choice: ProtocolChoice) -> String {
        choice.title.replacingOccurrences(of: "（推荐）", with: "")
    }

    private var footer: String {
        var text = "选项取决于已扫描的二维码。"
        if let note = vpn.protocolPickerNote {
            text += note
        }
        return text
    }

    /// Only one protocol is saved, so 自动 has nothing to switch to yet.
    private var showsAddAlternate: Bool {
        guard vpn.server != nil else { return false }
        return Set(vpn.savedServers.map(\.transport)).count < 2
    }
}

/// Why the VPN draft cannot change now: the controller's reason, or the missing server.
@MainActor
func settingsDraftBlockReason(_ vpn: VPNController) -> String? {
    if let reason = vpn.editBlockReason { return reason }
    return vpn.server == nil ? "扫描二维码后可修改连接设置。" : nil
}
