import NetworkExtension
import SwiftUI

// The connect control's decisions (DESIGN-UI §2.1 table, SPEC-UI §7.4 decision tree): what the one
// main action of 主屏幕's connection card does, says and whether it is enabled. ConnectionCard
// draws it as a pill: the near-black primary pill when it offers 连接 / 保存并连接 / 扫描二维码, a
// grey pill for 断开连接 and 重新读取配置 (VISUAL11 §3.1: no red disconnect button). A disabled
// control shows why under it and as its VoiceOver hint. Disconnecting with 始终开启 saved is
// confirmed by a dialog anchored to that pill (GUIDELINES-UI §6.3).

/// What the connect control does when tapped.
enum HeroConnectAction: Equatable {
    case reload
    case disconnect
    case scan
    case connect
}

extension HeroConnectAction {
    /// The default behaviour of each action. Disconnecting goes through the router, which asks
    /// for confirmation first when 始终开启 is saved.
    @MainActor
    func run(vpn: VPNController, router: AppRouter) {
        switch self {
        case .reload:
            Task { await vpn.load() }
        case .disconnect:
            router.requestDisconnect()
        case .scan:
            router.scan(.primary)
        case .connect:
            Task { await vpn.save(connect: true) }
        }
    }
}

/// The connect control for a controller state (SPEC-UI §7.4, first match wins).
struct HeroConnectModel: Equatable {
    enum Style: Equatable {
        /// The primary pill: 连接, 保存并连接, 扫描二维码.
        case prominent
        /// A grey pill: 断开连接.
        case critical
        /// A grey pill: 重新读取配置.
        case plain
    }

    let action: HeroConnectAction
    let title: String
    let glyph: GlyphState
    let style: Style
    let enabled: Bool
    /// The line under the control: the reason while disabled, else a hint such as
    /// 「始终开启 · 断开前会确认」.
    let footnote: String?

    @MainActor
    static func make(_ vpn: VPNController, heroGlyph: GlyphState) -> HeroConnectModel {
        // While saving or reading, the label stays and the glyph shows progress, so nothing jumps.
        let working = vpn.busy || vpn.reloading
        if !vpn.loaded && !vpn.busy {
            return HeroConnectModel(action: .reload, title: "重新读取配置", glyph: .failed, style: .plain,
                                    enabled: true, footnote: nil)
        }
        if vpn.tunnelRunning {
            let enabled = vpn.canStop
            let footnote: String?
            if !enabled {
                footnote = stopBlockReason(vpn)
            } else if vpn.savedAlwaysOn {
                footnote = "始终开启 · 断开前会确认"
            } else if pausesAutoConnectOnDisconnect(vpn) {
                footnote = "断开后暂停自动连接"
            } else {
                footnote = nil
            }
            return HeroConnectModel(action: .disconnect, title: "断开连接",
                                    glyph: working ? .progress(nil) : heroGlyph, style: .critical,
                                    enabled: enabled, footnote: footnote)
        }
        if vpn.server == nil {
            let enabled = vpn.canEdit
            return HeroConnectModel(action: .scan, title: "扫描二维码", glyph: working ? .progress(nil) : .idle,
                                    style: .prominent, enabled: enabled,
                                    footnote: enabled ? nil : vpn.editBlockReason)
        }
        let enabled = vpn.canStart
        let settling = working || vpn.status == .disconnecting
        return HeroConnectModel(action: .connect, title: vpn.canSave ? "保存并连接" : "连接",
                                glyph: settling ? .progress(nil) : .idle, style: .prominent,
                                enabled: enabled,
                                footnote: enabled ? firstSaveNote(vpn) : vpn.startBlockReason)
    }

    /// Before the first save iOS asks to add the VPN; say so, so the prompt is expected.
    static let firstSaveText = "iOS 会请你允许添加 VPN，点「允许」即可。"

    @MainActor
    private static func firstSaveNote(_ vpn: VPNController) -> String? {
        vpn.configuredProfile == nil ? firstSaveText : nil
    }

    /// The saved configuration connects on demand, so a manual disconnect pauses it.
    @MainActor
    private static func pausesAutoConnectOnDisconnect(_ vpn: VPNController) -> Bool {
        vpn.configuredProfile?.connectsOnDemand == true && !vpn.autoConnectPaused && !vpn.savedAlwaysOn
    }

    /// Why 断开连接 is disabled: the controller is saving, applying or reading.
    @MainActor
    private static func stopBlockReason(_ vpn: VPNController) -> String? {
        if vpn.applyingSettings { return "正在应用设置…" }
        if vpn.busy { return "正在保存…" }
        if vpn.reloading { return "正在读取 VPN 配置…" }
        return nil
    }
}
