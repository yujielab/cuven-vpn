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
        PanelPage("协议", description: vpn.server?.hasBothProtocols == true
                  ? "这台服务器同时支持 Cuven Solomon 和 Cuven Rome，可随时切换。" + ProtocolSwitch.explanation
                  : "选择本机与服务器之间的传输方式。") {
            if let reason = settingsDraftBlockReason(vpn) {
                PanelBanner(reason, glyph: .symbol("lock.fill"))
            }
            // Re-sign mode: iOS refuses the messages a live switch needs, so it applies at 重新连接.
            if vpn.mirroredChangesAwaitReconnect {
                MirroredChangesCallout()
            }
        } content: {
            PanelSection(footnote: footer) {
                PanelCard {
                    ForEach(options) { option in
                        PanelOptionRow(
                            Self.title(option.choice),
                            badge: nil,
                            detail: option.detail,
                            note: option.activeNote,
                            reason: option.reason,
                            isSelected: option.choice == selected
                        ) {
                            let changed = option.choice != selected
                            vpn.selectProtocol(option.choice)
                            if changed { userSelections += 1 }
                        }
                        .disabled(!(vpn.canEdit || vpn.canSwitchProtocol) || vpn.server == nil || !option.isEnabled)
                    }
                }
            }
        }
        .sensoryFeedback(.selection, trigger: userSelections)
    }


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

}

/// Why the VPN draft cannot change now: the controller's reason, or the missing server.
@MainActor
func settingsDraftBlockReason(_ vpn: VPNController) -> String? {
    if let reason = vpn.editBlockReason { return reason }
    return vpn.server == nil ? "扫描二维码后可修改连接设置。" : nil
}
