import SwiftUI

/// 设置 › 通用 › 实验性功能 (ROADMAP16 decision 30, D-05): every switch whose only evidence is a
/// lab oracle, off by default, grouped 连接 / 隐私 / 诊断, then 对比测试. The rows edit the same
/// draft as 设置 and the floating bar saves them exactly as there (SaveBar.swift); a modified row
/// carries the changed dot and a locked configuration shows one banner and small locks.
///
/// The core lists the features (`ExperimentalList`); the page adds none of its own, so it never
/// shows a switch this build cannot honour. Each row's ⓘ says what it costs, what it does not do
/// and what it keeps in memory.
struct ExperimentalView: View {
    @EnvironmentObject private var vpn: VPNController

    private var features: [ExperimentalFeature] { ExperimentalCatalog.current }

    var body: some View {
        PanelPage("实验性功能",
                  description: "尚在验证的功能，默认全部关闭，效果尚未在实际网络中验证。每项的 ⓘ 说明它在内存里保留什么。") {
            if vpn.loaded && vpn.server == nil {
                PanelBanner("扫描二维码后可开启实验性功能。", title: "尚未添加服务器", glyph: .symbol("qrcode"))
            } else if let reason = vpn.editBlockReason, vpn.settingsRowLock != .none {
                let (title, text) = SettingsView.splitFirstSentence(reason)
                PanelBanner(text, title: title,
                            glyph: vpn.settingsRowLock == .locked ? .symbol("lock.fill") : .progress)
            }
        } content: {
            let sections = ExperimentalCatalog.sections(features)
            if sections.isEmpty {
                PanelCard {
                    PanelRow(PanelRowText(title: "暂无实验性功能", description: "新的功能完成实验室检验后会出现在这里。"))
                }
            }
            ForEach(sections, id: \.title) { section in
                PanelSection(section.title) {
                    PanelCard {
                        ForEach(section.features) { feature in
                            row(feature)
                        }
                    }
                }
            }
            PanelSection("对比", footnote: "只保存次数和时长，留在本机，不会上传。") {
                PanelCard {
                    PanelLinkRow("对比测试", description: "轮流使用现状和所选功能，比较连接结果",
                                 value: comparisonValue, route: SettingsRoute.comparison)
                }
            }
        }
    }

    private var comparisonValue: String {
        guard let run = ComparisonRecorder.shared.run else { return "未开始" }
        return run.isComplete ? "已完成" : "进行中"
    }

    private var configuration: ExperimentalCatalog.Configuration {
        ExperimentalCatalog.Configuration(transport: vpn.server == nil ? nil : vpn.transport, smartMode: vpn.smartMode,
                                          https3: vpn.server?.https3 == true, highSecurity: vpn.highSecurity,
                                          fallback: vpn.automaticFallback)
    }

    private var changedIDs: Set<String> {
        SettingsChanges.experimentIDs(
            draft: vpn.settingsDraftValues,
            saved: vpn.configuredProfile.map(SettingsValues.init(profile:)),
            draftDiffers: vpn.hasUnsavedChanges
        )
    }

    @ViewBuilder
    private func row(_ feature: ExperimentalFeature) -> some View {
        if let choices = feature.choices {
            pickerRow(feature, choices: choices)
        } else {
            toggleRow(feature)
        }
    }

    /// A picker (隧道拥塞控制): the menu sits on the value, so the title keeps its ⓘ. While the
    /// configuration rules it out, the row shows today's behaviour and why.
    @ViewBuilder
    private func pickerRow(_ feature: ExperimentalFeature, choices: [ExperimentalFeature.Choice]) -> some View {
        let lock = vpn.settingsRowLock
        let reason = ExperimentalCatalog.unavailableReason(feature, in: configuration)
        let current = reason == nil ? ExperimentalCatalog.choice(feature, in: vpn.experiments) ?? "" : ""
        let value = choices.first { $0.id == current }?.title ?? choices.first?.title ?? "—"
        PanelRow(PanelRowText(title: feature.title, description: lock == .none ? (reason ?? feature.detail) : feature.detail,
                              info: feature.infoText, hidesTextFromAccessibility: lock == .none && reason == nil),
                 changed: changed(feature)) {
            if lock == .locked {
                PanelLockedValue(value: value)
            } else if reason != nil {
                PanelValueText(value)
            } else {
                Menu {
                    ForEach(choices) { choice in
                        Button {
                            vpn.experiments = ExperimentalCatalog.choosing(choice.id, of: feature, in: vpn.experiments)
                        } label: {
                            if choice.id == current {
                                Label(choice.title, systemImage: "checkmark")
                            } else {
                                Text(choice.title)
                            }
                        }
                    }
                } label: {
                    HStack(spacing: 6) {
                        PanelValueText(value)
                        PanelRowChevron(kind: .menu)
                    }
                }
                .menuStyle(.button)
                .disabled(lock == .busy)
                .accessibilityLabel(feature.title)
                .accessibilityValue(value)
                .accessibilityHint(changed(feature) ? "未保存的更改。\(feature.detail)" : feature.detail)
            }
        }
    }

    @ViewBuilder
    private func toggleRow(_ feature: ExperimentalFeature) -> some View {
        let lock = vpn.settingsRowLock
        let reason = ExperimentalCatalog.unavailableReason(feature, in: configuration)
        let binding = self.binding(feature)
        PanelToggleRow(
            feature.title,
            description: feature.detail,
            info: feature.infoText,
            isOn: binding == nil || reason != nil ? .constant(false) : binding!,
            lock: binding == nil ? .locked : lock,
            disabledReason: lock == .none ? (binding == nil ? "需要更新应用。" : reason) : nil,
            changed: changed(feature)
        )
    }

    /// The draft value the row edits; nil for a feature with a field this app does not know.
    private func binding(_ feature: ExperimentalFeature) -> Binding<Bool>? {
        if feature.profile {
            switch feature.id {
            case "shaping": return $vpn.experimentalShaping
            default: return nil
            }
        }
        return Binding(
            get: { ExperimentalCatalog.isOn(feature, in: vpn.experiments) },
            set: { isOn in
                vpn.experiments = ExperimentalCatalog.setting(isOn, feature, in: vpn.experiments)
            }
        )
    }

    private func changed(_ feature: ExperimentalFeature) -> Bool {
        if feature.profile { return feature.id == "shaping" && vpn.settingsChanges.contains(.shaping) }
        if feature.isPicker { return feature.choiceIDs.contains(where: changedIDs.contains) }
        return changedIDs.contains(feature.id)
    }
}
