import SwiftUI

// The one screen's controls (APP.md 「What the app must be」): 协议, 安全性, 速度, 隐私保护 and 「智能模式」, under
// the connect control. They edit the same draft as before; the save bar saves it. The mapping onto settings is
// ScreenControls.swift.

/// 协议: Cuven Solomon | Cuven Rome, shown when the server has both.
struct ProtocolSwitchCard: View {
    @EnvironmentObject private var vpn: VPNController

    var body: some View {
        if vpn.server?.hasBothProtocols == true {
            let options = vpn.protocolOptions
            PanelCard {
                PillSegmentedControl(
                    "协议",
                    items: options.map { PanelPillItem($0.choice, title: OtherSection.protocolValue($0.choice)) },
                    selection: Binding(
                        get: { vpn.protocolChoice },
                        set: { choice in
                            guard let option = options.first(where: { $0.choice == choice }), option.isEnabled else { return }
                            vpn.selectProtocol(choice)
                        }
                    )
                )
                .disabled(!(vpn.canEdit || vpn.canSwitchProtocol))
            }
        }
    }
}

/// The three sliders and 「智能模式」, for the selected protocol's own settings.
struct ScreenControlsSection: View {
    @EnvironmentObject private var vpn: VPNController
    /// Cuven Rome's 「智能模式」: "on", "off", or "" (never chosen: on while Rome keeps its defaults).
    @AppStorage("screen.romeAutomatic") private var romeAutomaticChoice = ""

    private var solomon: Bool { vpn.protocolChoice != .cuvenRome }

    private var settings: Binding<ProtocolSettings> {
        solomon ? $vpn.solomonSettings : $vpn.romeSettings
    }

    private var allowedModes: Set<ModeChoice> {
        vpn.server?.allowedModes(solomon: solomon) ?? [.standard]
    }

    private var lock: PanelRowLock { vpn.settingsRowLock }

    private var romeChoice: Bool? {
        switch romeAutomaticChoice {
        case "on": true
        case "off": false
        default: nil
        }
    }

    private var automatic: Bool {
        ScreenControlsMap.automatic(solomon: solomon, settings: settings.wrappedValue, romeChoice: romeChoice)
    }

    private var shown: ScreenControls {
        ScreenControls(settings.wrappedValue, blockLAN: vpn.blockLAN)
    }

    var body: some View {
        PanelCard {
            slider(.security)
            slider(.speed)
            slider(.privacy)
            if automatic {
                Text(ScreenControlsMap.automaticLine)
                    .font(.footnote)
                    .foregroundStyle(CuvenColor.panelTextSecondary)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .panelRow()
            }
            automaticRow
        }
    }

    // MARK: Sliders

    private func slider(_ kind: ScreenSlider) -> some View {
        let limit = ScreenControlsMap.limit(kind, allowedModes: allowedModes,
                                            transportApplies: vpn.server == nil || vpn.transportPreferenceApplies(solomon: solomon))
        let reachable = limit?.reachable ?? (ScreenStop.low.rawValue...ScreenStop.high.rawValue)
        let current = shown.stop(kind)
        let stops = ScreenStop.allCases.filter { reachable.contains($0.rawValue) || $0 == current }.map { stop in
            StepSliderStop(stop, title: kind.stopTitle(stop),
                           hint: stop == current ? (limit?.reason ?? kind.line(stop)) : kind.line(stop))
        }
        return StepSlider(
            kind.title,
            stops: stops,
            selection: Binding(get: { current }, set: { apply($0, to: kind) }),
            recommended: .mid,
            lock: automatic ? .locked : lock
        )
        .disabled(automatic || lock == .busy)
        .accessibilityHint(automatic ? ScreenControlsMap.automaticLine : "")
    }

    private func apply(_ stop: ScreenStop, to kind: ScreenSlider) {
        guard !automatic else { return }
        switch kind {
        case .security:
            let next = ScreenControlsMap.applying(security: stop, to: settings.wrappedValue, blockLAN: vpn.blockLAN)
            settings.wrappedValue = next.settings
            vpn.blockLAN = next.blockLAN
        case .speed:
            settings.wrappedValue = ScreenControlsMap.applying(speed: stop, to: settings.wrappedValue)
        case .privacy:
            let next = ScreenControlsMap.applying(privacy: stop, to: settings.wrappedValue,
                                                  trackerBlocking: vpn.trackerBlocking)
            settings.wrappedValue = next.settings
            vpn.trackerBlocking = next.trackerBlocking
        }
    }

    // MARK: 智能模式

    private var automaticRow: some View {
        let reason = ScreenControlsMap.automaticReason(solomon: solomon, allowedModes: allowedModes)
        return PanelToggleRow(
            "智能模式",
            description: "按当前网络自动设置",
            badge: .recommended,
            isOn: Binding(get: { automatic }, set: { setAutomatic($0) }),
            lock: lock,
            disabledReason: reason.flatMap { automatic ? nil : $0 }
        )
    }

    private func setAutomatic(_ on: Bool) {
        let next = ScreenControlsMap.settingAutomatic(on, solomon: solomon, settings: settings.wrappedValue,
                                                     blockLAN: vpn.blockLAN)
        settings.wrappedValue = next.settings
        vpn.blockLAN = next.blockLAN
        if !solomon { romeAutomaticChoice = on ? "on" : "off" }
    }
}

/// One folded row of 「其它」: its title (and a value) opens its content in place.
struct FoldedGroup<Content: View>: View {
    private let title: String
    private let value: String?
    private let content: Content
    @State private var expanded = false
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    init(_ title: String, value: String? = nil, @ViewBuilder content: () -> Content) {
        self.title = title
        self.value = value
        self.content = content()
    }

    var body: some View {
        Button {
            withAnimation(reduceMotion ? nil : PanelMotion.expand) { expanded.toggle() }
        } label: {
            PanelRow(PanelRowText(title: title)) {
                HStack(spacing: Space.xs) {
                    if let value { PanelValueText(value) }
                    PanelDisclosureChevron(expanded: expanded)
                }
            }
        }
        .buttonStyle(.plain)
        .accessibilityValue(expanded ? "已展开" : "已收起")
        if expanded {
            content
        }
    }
}

/// One of 「其它」's pages opened in place: a card with its title, and when open the page's own banners and sections
/// below it (`PanelPage` in its inline form), so no card sits inside another.
struct FoldedPage<Content: View>: View {
    private let title: String
    private let value: String?
    private let content: Content
    @State private var expanded = false
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    init(_ title: String, value: String? = nil, @ViewBuilder content: () -> Content) {
        self.title = title
        self.value = value
        self.content = content()
    }

    var body: some View {
        VStack(alignment: .leading, spacing: PanelMetrics.sectionGap) {
            PanelCard {
                Button {
                    withAnimation(reduceMotion ? nil : PanelMotion.expand) { expanded.toggle() }
                } label: {
                    PanelRow(PanelRowText(title: title)) {
                        HStack(spacing: Space.xs) {
                            if let value { PanelValueText(value) }
                            PanelDisclosureChevron(expanded: expanded)
                        }
                    }
                }
                .buttonStyle(.plain)
                .accessibilityValue(expanded ? "已展开" : "已收起")
            }
            if expanded {
                content
                    .environment(\.panelPageInline, true)
            }
        }
    }
}
