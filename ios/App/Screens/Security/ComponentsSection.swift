import SwiftUI

// 诊断与安全 › 安全组件 (SPEC11 §3.5, VISUAL11 §3.2, refs R4, SD3, SD4, M6, M11): a quiet 「n / m 项已
// 启用」 for the mode in use, then the read-only permission matrix: the components by group in rows,
// 标准 / 智能 / 高安全 in columns, grey checks where a mode (or the app itself) enforces a protection,
// blue checks where the user's own settings turn it on. Tapping a row pushes its detail. Editing
// stays in 设置; the matrix says so. No score ring, no zebra rows, one banner at most.

/// The pages 诊断与安全 pushes.
enum SecurityRoute: Hashable {
    /// A security component or module, by its core id.
    case component(String)
    /// 诊断 › 详细信息: the raw diagnostics blocks and 复制诊断信息.
    case diagnosticsDetails
    /// 诊断 › 本机保存的内容: the storage audit (DESIGN13 H12).
    case storedData
    /// 诊断 › 扩展资源: the tunnel extension's memory (ROADMAP16 §1.7).
    case extensionResources
}

struct ComponentsSection: View {
    @EnvironmentObject private var vpn: VPNController
    @EnvironmentObject private var router: AppRouter

    private var modules: ModuleUpdater { ModuleUpdater.shared }

    var body: some View {
        VStack(alignment: .leading, spacing: PanelMetrics.sectionGap) {
            if let profile = vpn.configuredProfile, !modules.modules.isEmpty {
                let groups = SecurityMatrix.groups(entries: modules.modules, profile: profile)
                let mode = SecurityMode(profile: profile)
                if let banner = fallbackBanner {
                    banner
                }
                summary(groups, mode: mode)
                PermissionMatrix(
                    "安全组件",
                    subtitle: "各模式下的保护 · 在设置中修改",
                    model: SecurityMatrix.model(groups),
                    currentColumn: mode.rawValue,
                    onSelectRow: { id in router.securityPath.append(SecurityRoute.component(id)) }
                )
            } else if vpn.configuredProfile == nil {
                emptyState
            } else if modules.loaded {
                // The registry answered, but with nothing the matrix can show.
                PanelStatusCard(modules.setupProblem ?? "模块目录无法读取，重新打开应用后再试。",
                                title: "无法读取安全组件", glyph: .symbol("exclamationmark.triangle"))
            } else {
                PanelStatusCard("正在读取安全组件…")
            }
        }
        .task { await modules.load() }
    }

    // MARK: Pieces

    /// 「11 / 12 项已启用」 (VISUAL11 §3.2, SD1): only the number is coloured, and only in success
    /// when every protection is on; then the mode it counts.
    private func summary(_ groups: [SecurityMatrixGroup], mode: SecurityMode) -> some View {
        let count = SecurityMatrix.summary(groups, mode: mode)
        return VStack(alignment: .leading, spacing: Space.xxs) {
            (Text(verbatim: "\(count.on) / \(count.total)")
                .foregroundStyle(count.on == count.total ? CuvenColor.successText : CuvenColor.panelText)
                + Text(" 项已启用").foregroundStyle(CuvenColor.panelText))
                .font(.headline.monospacedDigit())
            Text("当前模式：\(mode.title)")
                .font(.footnote)
                .foregroundStyle(CuvenColor.panelTextSecondary)
        }
        .padding(.horizontal, PanelMetrics.cardPadding)
        .accessibilityElement(children: .combine)
    }

    /// One banner, only when a downloaded module failed verification and the built-in one is in
    /// use: the protection is weaker than what was activated (M7, never one per row).
    private var fallbackBanner: PanelBanner? {
        let fallbacks = SecurityMatrix.fallbacks(modules.modules)
        guard !fallbacks.isEmpty else { return nil }
        let title = fallbacks.count == 1 ? "\(fallbacks[0].title)已回落到内置版本" : "\(fallbacks.count) 个模块已回落到内置版本"
        return PanelBanner(
            "启用的版本未通过本机校验，正在使用内置版本。",
            title: title,
            glyph: .symbol("exclamationmark.triangle.fill"),
            actionTitle: "查看模型",
            action: { router.showSecurity(.models) }
        )
    }

    private var emptyState: some View {
        VStack(alignment: .leading, spacing: Space.xs) {
            Text("尚未添加服务器")
                .font(.headline)
                .foregroundStyle(CuvenColor.panelText)
            Text("扫描服务器二维码后，这里显示各模式下的保护。")
                .font(.subheadline)
                .foregroundStyle(CuvenColor.panelTextSecondary)
                .fixedSize(horizontal: false, vertical: true)
            Button {
                router.scan(.primary)
            } label: {
                PanelPillLabel("扫描二维码", systemImage: "qrcode.viewfinder")
            }
            .buttonStyle(PanelButtonStyle(kind: .grey))
            .padding(.top, Space.xs)
        }
        .padding(PanelMetrics.cardPadding)
        .frame(maxWidth: .infinity, alignment: .leading)
        .panelSurface(PanelRadius.cardShape)
    }

}

// MARK: - Detail

/// A component's page (VISUAL11 §3.2): its description, its version (the app build for a fixed
/// component; 内置 / 已启用 for a module), what each mode does with it, and for 限速检测参数 each
/// parameter inside its allowed range, read-only (R7).
struct ComponentDetailView: View {
    let id: String

    @EnvironmentObject private var vpn: VPNController
    @EnvironmentObject private var router: AppRouter

    private var modules: ModuleUpdater { ModuleUpdater.shared }
    private var entry: ModuleEntry? { modules.modules.first { $0.id == id } }

    var body: some View {
        if let entry {
            PanelPage(entry.title, eyebrow: entry.group, description: entry.notes, level: .sub) {
                if entry.status == .fallback {
                    PanelStrip(entry.notice.isEmpty ? "启用的版本未通过本机校验，正在使用内置版本" : entry.notice,
                               tone: .warning)
                }
            } content: {
                PanelSection("版本") {
                    PanelCard {
                        if entry.isReplaceable {
                            PanelRow(PanelRowText(title: "使用中")) { PanelValueText(inUse(entry)) }
                            if entry.isOnDownloadedVersion {
                                PanelRow(PanelRowText(title: "内置版本")) { PanelValueText("v\(entry.builtinVersion)") }
                            }
                        } else {
                            PanelRow(PanelRowText(title: "版本")) { PanelValueText("随应用版本 \(Self.appVersion)") }
                        }
                    }
                }
                if let profile = vpn.configuredProfile {
                    PanelSection("各模式", footnote: "在设置中修改。") {
                        PanelCard {
                            ForEach(SecurityMode.allCases) { mode in
                                let state = SecurityMatrix.cell(entry, mode: mode, profile: profile)
                                PanelRow(PanelRowText(title: mode.title)) {
                                    HStack(spacing: Space.xs) {
                                        Text(Self.word(state))
                                            .font(.body)
                                            .foregroundStyle(CuvenColor.panelTextSecondary)
                                        if state.applies {
                                            PanelCheckbox(state)
                                        }
                                    }
                                }
                                .accessibilityElement(children: .combine)
                            }
                        }
                    }
                }
                if !entry.params.isEmpty {
                    PanelSection(footnote: "更新只能在这些范围内调整参数。") {
                        InspectorCard("参数范围") {
                            ForEach(entry.params) { param in
                                FillSliderRow(param.title, readOnlyValue: param.value, in: Self.range(param)) {
                                    ParamFormat.value($0, unit: param.unit)
                                }
                            }
                        }
                    }
                }
                if entry.isReplaceable {
                    PanelCard {
                        PanelButtonRow("在「模型」中检查更新", description: "下载、评测、启用或恢复内置版本") {
                            router.showSecurity(.models)
                        }
                    }
                }
            }
        } else {
            PanelPage("安全组件", level: .sub) {
                Text("找不到这个组件。")
                    .font(.subheadline)
                    .foregroundStyle(CuvenColor.panelTextSecondary)
            }
        }
    }

    private func inUse(_ entry: ModuleEntry) -> String {
        switch entry.status {
        case .fallback: "内置 v\(entry.builtinVersion)（已回落）"
        default: entry.versionChip
        }
    }

    private static func word(_ state: MatrixCellState) -> String {
        switch state {
        case .locked: "已强制"
        case .on: "已开启"
        case .off: "未开启"
        case .unavailable: "不适用"
        }
    }

    /// The allowed range; a degenerate one still draws.
    private static func range(_ param: ModuleParam) -> ClosedRange<Double> {
        param.max > param.min ? param.min...param.max : param.min...(param.min + 1)
    }

    private static var appVersion: String {
        Bundle.main.infoDictionary?["CFBundleShortVersionString"] as? String ?? "—"
    }
}
