import SwiftUI

/// 设置 › Cuven Solomon and 设置 › Cuven Rome: one protocol's own page. What one page changes never
/// touches the other protocol's settings (`ProtocolSettings`).
///
/// - 模式: 智能 · 标准 · 高安全, one choice with one plain line per mode. 「推荐」 and the starting mode are
///   `ModeChoice.recommended`, or 标准 where the code does not allow it. A domain host turns 智能 and 高安全
///   off with the reason.
/// - 传输方式 and 混淆强度 have no row at their defaults; each shows while it is not the default (in the draft
///   or in the saved profile), so a setting that is on is never hidden.
///
/// Cuven Rome shows 模式 without 智能 and 混淆强度 (while not default). It has no 传输方式: it races its two
/// carriers itself. Its server sees every destination in every mode, and its copy says so.
struct ProtocolSettingsView: View {
    /// Cuven Solomon's page (false: Cuven Rome's).
    let solomon: Bool

    @EnvironmentObject private var vpn: VPNController
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @SceneRedaction private var redaction
    @State private var selectionHaptics = 0

    private var title: String { solomon ? "Cuven Solomon" : "Cuven Rome" }

    private var settings: Binding<ProtocolSettings> {
        solomon ? $vpn.solomonSettings : $vpn.romeSettings
    }

    private var savedSettings: ProtocolSettings? {
        vpn.configuredProfile.map { solomon ? $0.solomonSettings : $0.romeSettings }
    }

    private var lock: PanelRowLock { vpn.settingsRowLock }
    private var changes: Set<SettingsField> { vpn.settingsChanges }

    private var modeField: SettingsField { solomon ? .solomonMode : .romeMode }
    private var transportField: SettingsField { .solomonTransport }
    private var obfuscationField: SettingsField { solomon ? .solomonObfuscation : .romeObfuscation }

    private var hostIsIP: Bool {
        guard let server = vpn.server else { return true }
        return VPNProfile.isIP(server.host) || server.host == VPNProfile.romeHost
    }

    var body: some View {
        PanelPage(title, eyebrow: vpn.server.map { redaction.serverName($0.displayName) }) {
            banners
        } content: {
            PanelSection {
                PanelCard {
                    modeRow
                    if solomon && showsTransport { transportRow }
                    if showsObfuscation { obfuscationSlider }
                }
            }
        }
        .sensoryFeedback(.selection, trigger: selectionHaptics)
    }

    // MARK: Banners

    @ViewBuilder
    private var banners: some View {
        if let reason = vpn.editBlockReason {
            let (head, text) = SettingsView.splitFirstSentence(reason)
            PanelBanner(text, title: head, glyph: lock == .locked ? .symbol("lock.fill") : .progress)
        }
        if vpn.loaded && vpn.server == nil {
            PanelBanner("在主屏幕扫描二维码后，才能改这些设置。", title: "还没有服务器", glyph: .symbol("qrcode"))
        }
    }

    // MARK: 模式

    private var allowed: Set<ModeChoice> {
        guard let server = vpn.server else { return [.standard] }
        return server.allowedModes(solomon: solomon)
    }

    private var selectedMode: ModeChoice { ModeChoice(settings.wrappedValue) }

    private var modeRow: some View {
        let selected = selectedMode
        let recommended = ModeChoice.recommended(allowing: allowed)
        return PanelMenuRow(
            "模式",
            description: selected.line(solomon: solomon),
            value: selected == recommended ? selected.title + " · 推荐" : selected.title,
            lock: lock,
            changed: changes.contains(modeField)
        ) {
            ForEach(ModeChoice.allCases) { mode in
                let reason = reason(for: mode)
                Toggle(isOn: Binding(
                    get: { mode == selected },
                    set: { isOn in
                        guard isOn, mode != selected else { return }
                        settings.wrappedValue = mode.applying(to: settings.wrappedValue)
                        selectionHaptics += 1
                    }
                )) {
                    Text(mode == recommended ? mode.title + "（推荐）" : mode.title)
                    Text(reason ?? mode.line(solomon: solomon))
                }
                // The mode in use stays selectable: a setting that is on is never locked away.
                .disabled(reason != nil && mode != selected)
            }
        }
    }

    private func reason(for mode: ModeChoice) -> String? {
        guard !allowed.contains(mode), vpn.server != nil else { return nil }
        return ModeChoice.reason(for: mode, solomon: solomon, hostIsIP: hostIsIP, https3: vpn.server?.https3 == true)
    }

    // MARK: 传输方式

    private var showsTransport: Bool {
        SettingsChanges.showsUnlessDefault(draft: settings.wrappedValue.transportPreference,
                                           saved: savedSettings?.transportPreference, default: .auto)
    }

    /// 传输方式: Cuven Solomon over HTTPS/3 and a Cuven Rome link with both carriers use it; otherwise
    /// the control stays visible, disabled, with the reason on its line.
    private var transportRow: some View {
        let applies = vpn.server == nil || vpn.transportPreferenceApplies(solomon: solomon)
        let preference = settings.wrappedValue.transportPreference
        let detail = applies ? preference.detail : TransportPreferenceCopy.onlyHTTPS3Reason
        return VStack(alignment: .leading, spacing: Space.xs) {
            HStack(alignment: .firstTextBaseline, spacing: 6) {
                Text("传输方式")
                    .font(.body)
                    .foregroundStyle(CuvenColor.panelText)
                    .accessibilityHidden(true)
                PanelInfoButton("传输方式", text: TransportPreferenceCopy.explanation)
                    .cuvenCenterOnFirstLine(of: .body)
                Spacer(minLength: 0)
                if lock == .locked {
                    PanelLockGlyph()
                }
            }
            PillSegmentedControl(
                "传输方式",
                items: TransportPreference.allCases.map { PanelPillItem($0, title: $0.title) },
                selection: Binding(
                    get: { settings.wrappedValue.transportPreference },
                    set: { settings.wrappedValue.transportPreference = $0 }
                )
            )
            .disabled(!applies || lock != .none)
            .panelChangedDot(changes.contains(transportField))
            .accessibilityHint(detail)
            Text(detail)
                .font(.footnote)
                .foregroundStyle(CuvenColor.panelTextSecondary)
                .fixedSize(horizontal: false, vertical: true)
                .id(detail)
                .transition(.opacity)
                .animation(PanelMotion.adaptive(PanelMotion.quick, reduceMotion), value: detail)
                .accessibilityHidden(true)
        }
        .padding(.vertical, PanelMetrics.rowPaddingDouble)
        .frame(maxWidth: .infinity, alignment: .leading)
        .panelRow()
    }

    // MARK: 混淆强度

    private var showsObfuscation: Bool {
        SettingsChanges.showsUnlessDefault(draft: settings.wrappedValue.obfuscationLevel,
                                           saved: savedSettings?.obfuscationLevel, default: .balanced)
    }

    private var obfuscationSlider: some View {
        StepSlider(
            "混淆强度",
            stops: ObfuscationLevel.allCases.map { level in
                StepSliderStop(level, title: level.title, hint: ObfuscationCopy.hint(level, transport: solomon ? .cuvenWG : .rome),
                               hintSymbol: ObfuscationCopy.symbol(level))
            },
            selection: Binding(
                get: { settings.wrappedValue.obfuscationLevel },
                set: { settings.wrappedValue.obfuscationLevel = $0 }
            ),
            recommended: .balanced,
            info: ObfuscationCopy.explanation,
            lock: lock,
            changed: changes.contains(obfuscationField)
        )
        .disabled(lock == .busy)
    }
}
