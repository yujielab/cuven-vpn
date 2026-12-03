import Foundation
import NetworkExtension

// Presentation helpers for the screens (DESIGN-UI §2.1, §2.6). They only read controller state;
// every decision the controller enforces stays in VPNController.swift.

extension VPNController {
    /// The save button's title. Saving restarts a running always-on tunnel with the new settings.
    var saveTitle: String {
        if tunnelRunning { return "保存并重新连接" }
        guard autoConnectPaused else { return "保存设置" }
        if alwaysOn { return "保存并恢复始终开启" }
        return autoConnect != .off ? "保存并恢复自动连接" : "保存设置"
    }

    // MARK: Disabled-state reasons (§2.6)

    /// Why settings and codes cannot change now, or nil when `canEdit`.
    var editBlockReason: String? {
        if canEdit { return nil }
        if !loaded { return busy ? "正在读取 VPN 配置…" : "无法读取 VPN 配置。在“主屏幕”重新读取。" }
        if deviceRegistration?.isRunning == true { return "正在登记设备…" }
        if applyingSettings { return "正在应用设置…" }
        if busy { return "正在保存…" }
        if reloading { return "正在读取 VPN 配置…" }
        if syncingNotifications { return "正在更新通知设置…" }
        if status == .disconnecting { return "正在断开连接…" }
        if tunnelRunning && !savedAlwaysOn {
            return "连接期间不能修改。先断开连接；开启并保存“始终开启”后，连接期间也可以修改和扫描。"
        }
        return nil
    }

    /// Why an alternate server cannot be scanned now, or nil when `canScanAlternate`.
    var alternateScanBlockReason: String? {
        if canScanAlternate { return nil }
        if let reason = editBlockReason { return reason }
        if hasNewCredential { return "先保存新扫描的主服务器。" }
        if configuredProfile == nil { return "先扫描并保存主服务器。" }
        return nil
    }

    /// Why the configuration cannot be deleted now, or nil when `canDelete`.
    var deleteBlockReason: String? {
        if canDelete { return nil }
        if tunnelRunning || status == .disconnecting { return "需要先断开连接。" }
        return editBlockReason
    }

    /// Why the connect control is disabled, or nil when `canStart`.
    var startBlockReason: String? {
        if canStart { return nil }
        if let reason = editBlockReason { return reason }
        if server != nil && !hasCredential && !hasNewCredential {
            return "读不到钥匙串中的连接密钥，请重新扫描二维码。"
        }
        return nil
    }

    // MARK: Hero (§2.1)

    /// The connection state as the 连接 hero shows it. `reassertingSince` defaults to when the
    /// controller saw the status change.
    var heroState: HeroState { makeHeroState(reassertingSince: nil, now: Date()) }

    /// The hero state at `now`. Reconnecting turns into 断网保护拦截中 after
    /// `HeroState.blockedAfter` seconds.
    func heroState(reassertingSince: Date?, now: Date = Date()) -> HeroState {
        makeHeroState(reassertingSince: reassertingSince, now: now)
    }

    private func makeHeroState(reassertingSince: Date?, now: Date) -> HeroState {
        if !loaded {
            if busy {
                return HeroState(title: "读取 VPN 配置", subtitle: "正在读取系统 VPN 配置…", glyph: .progress(nil),
                                 pill: nil, tone: .neutral)
            }
            return HeroState(title: "无法读取配置", subtitle: error ?? "无法读取系统 VPN 配置。", glyph: .failed,
                             pill: nil, tone: .critical)
        }
        if applyingSettings {
            return HeroState(title: "正在应用设置", subtitle: "始终开启时由 iOS 拦截流量，直到隧道重新连接",
                             glyph: .progress(applyingFraction), pill: "应用设置中", tone: .neutral, halo: true)
        }
        guard server != nil else {
            return HeroState(title: "未配置", subtitle: "扫描服务器提供的二维码开始使用", glyph: .idle,
                             pill: "未配置", tone: .neutral)
        }
        switch status {
        case .connected:
            // Without an answer from the extension and with fallback saved, the protocol is unknown.
            let subtitle = activeTransportUnknown
                ? "流量经加密隧道传输，当前协议未知"
                : "流量经 \(displayedServer?.protocolTitle ?? transport.title) 加密传输"
            return HeroState(title: "已连接", subtitle: subtitle, glyph: .done, pill: "受保护", tone: .success)
        case .connecting:
            return HeroState(title: "正在连接", subtitle: "正在建立加密通道", glyph: .connecting,
                             pill: "连接中", tone: .neutral, halo: true)
        case .reasserting:
            let since = reassertingSince ?? statusChangedAt
            if now.timeIntervalSince(since) >= HeroState.blockedAfter {
                // The block is lasting: no more breathing, only the steady blocked glyph.
                return HeroState(title: "断网保护拦截中", subtitle: "连接恢复前，流量保持阻断", glyph: .blocked,
                                 pill: "已阻断", tone: .warning)
            }
            return HeroState(title: "正在重新连接", subtitle: "流量已阻断，不会绕过 VPN 发出", glyph: .progress(nil),
                             pill: "已阻断", tone: .warning, halo: true)
        case .disconnecting:
            return HeroState(title: "正在断开", subtitle: nil, glyph: .progress(nil), pill: nil, tone: .neutral)
        default:
            break
        }
        if alwaysOnPaused {
            return HeroState(title: "始终开启已暂停", subtitle: "iOS 关闭了按需连接。恢复前流量不经 VPN",
                             glyph: .paused, pill: "未受保护", tone: .critical)
        }
        if let error {
            return HeroState(title: "连接失败", subtitle: error, glyph: .failed, pill: "未受保护", tone: .critical,
                             showsError: true)
        }
        if savedAlwaysOn {
            return HeroState(title: "等待自动连接", subtitle: "iOS 将在网络可用时自动连接", glyph: .idle,
                             pill: "按需连接", tone: .neutral)
        }
        return HeroState(title: "未连接", subtitle: "流量未经 VPN 直接发出", glyph: .idle, pill: "未受保护",
                         tone: .critical)
    }

    /// Progress of a settings restart: disconnecting ⅓, down ½, connecting again ⅔.
    private var applyingFraction: Double? {
        switch status {
        case .disconnecting: return 1.0 / 3.0
        case .disconnected, .invalid: return 0.5
        case .connecting, .reasserting, .connected: return 2.0 / 3.0
        @unknown default: return nil
        }
    }

    /// The footnote under the connect control while it is enabled.
    var connectFootnote: String? {
        guard status == .connected || status == .reasserting else { return nil }
        if savedAlwaysOn { return "始终开启 · 断开前会确认" }
        if autoConnect != .off { return "断开后暂停自动连接" }
        return nil
    }
}

/// What the 连接 hero shows for a controller state (DESIGN-UI §2.1 table, with the review's
/// changes: applying settings is neutral, and the halo stops once the block lasts).
struct HeroState: Equatable {
    /// Seconds of reconnecting after which the hero shows the steady blocked state.
    static let blockedAfter: TimeInterval = 8

    let title: String
    /// nil when the state needs no second line.
    let subtitle: String?
    let glyph: GlyphState
    /// The StatusPill text, or nil for no pill.
    let pill: String?
    let tone: StatusTone
    /// The breathing halo behind the glyph: connecting and short reconnects only.
    var halo: Bool = false
    /// The subtitle is `VPNController.error`, so the screen need not repeat it in a callout.
    var showsError: Bool = false

    /// The rail, toolbar and announcements use the title.
    var accessibilityLabel: String {
        guard let subtitle else { return title }
        return "\(title)，\(subtitle)"
    }
}
