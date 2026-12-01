import SwiftUI

/// 设置 › 协议 (DESIGN-UI §2.4.1, SPEC-UI §8.9): the transports the scanned codes allow, plus
/// 自动. Choosing a row changes the draft at once; the SaveBar saves it. Nothing here loosens a
/// code: every profile keeps its own carrier and pin, and fallback still needs both profiles to
/// pair (`VPNController.protocolOptions` decides what is offered and why).
struct ProtocolPickerView: View {
    @EnvironmentObject private var vpn: VPNController
    @Environment(AppRouter.self) private var router
    /// Counts taps on options, so the selection haptic follows the user's choice only.
    @State private var userSelections = 0

    var body: some View {
        let options = vpn.protocolOptions
        let selected: ProtocolChoice? = vpn.server == nil ? nil : vpn.protocolChoice
        SettingsPage("协议") {
            VStack(alignment: .leading, spacing: Space.m) {
                PageLead("选择本机与 Cuven Solomon 服务器之间的传输方式。")
                if let reason = settingsDraftBlockReason(vpn) {
                    Callout(reason, tone: .neutral, systemImage: "lock")
                }
                VStack(alignment: .leading, spacing: Space.xs) {
                    CuvenCard {
                        ForEach(options) { option in
                            OptionRow(title: option.title, detail: option.detail, note: option.activeNote,
                                      reason: option.reason, isSelected: option.choice == selected) {
                                let changed = option.choice != selected
                                vpn.selectProtocol(option.choice)
                                if changed { userSelections += 1 }
                            }
                            .disabled(!vpn.canEdit || vpn.server == nil || !option.isEnabled)
                        }
                    }
                    SettingsFootnote(footer)
                }
            }
            if showsAddAlternate {
                addAlternate
            }
        }
        .sensoryFeedback(.selection, trigger: userSelections)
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

    private var addAlternate: some View {
        VStack(alignment: .leading, spacing: Space.xs) {
            Button {
                router.scan(.alternate)
            } label: {
                Label("添加另一种协议", systemImage: "plus.circle")
            }
            .buttonStyle(CuvenOutlineButtonStyle(iconLeading: true))
            .disabled(!vpn.canScanAlternate)
            .accessibilityHint(vpn.alternateScanBlockReason ?? "扫描另一种协议的二维码，连接受阻时可自动切换。")
            SettingsFootnote(vpn.alternateScanBlockReason ?? "扫描另一种协议的二维码，连接受阻时可自动切换。")
        }
    }
}
