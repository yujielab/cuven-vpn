import SwiftUI

// 诊断与安全 (SPEC11 §1, VISUAL11 §3.2): the panel page header (a 28 pt title and one line of
// description; the inline bar title fades in once it scrolls away), 16 pt, then the pill segmented
// control (ref R1: a grey track with a white selected pill that slides) over four sections —
// 监控, 诊断, 安全组件 and 模型. The last section is remembered per scene (`@SceneStorage`).
// Switching sections cross-fades (no horizontal slide); 监控 polls the tunnel only while it is the
// visible section.

struct SecurityView: View {
    @EnvironmentObject private var vpn: VPNController
    @EnvironmentObject private var router: AppRouter
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    @SceneStorage("cuven.security.section") private var storedSection = SecuritySection.initial.rawValue
    @State private var contentWidth: CGFloat = 0
    @State private var diagnostics = DiagnosticsModel()
    @State private var toast: PanelToastContent?
    @State private var titleUnderBar = false
    @State private var barBottom: CGFloat = 0

    private var section: SecuritySection { SecuritySection.restored(storedSection) }
    private var modules: ModuleUpdater { ModuleUpdater.shared }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: Space.xl) {
                VStack(alignment: .leading, spacing: Space.m) {
                    PanelPageHeader("诊断与安全", description: "连接、诊断、安全组件和模型",
                                    level: .root)
                        .panelTracksHeader(barBottom: barBottom, $titleUnderBar)
                    PillSegmentedControl(
                        "分区",
                        items: SecuritySection.allCases.map { item in
                            PanelPillItem(item, title: item.title, count: count(for: item))
                        },
                        selection: Binding(get: { section }, set: { storedSection = $0.rawValue })
                    )
                }
                sectionContent
            }
            .padding(.top, Space.xs)
            .padding(.bottom, Layout.pageBottom)
            .frame(maxWidth: Layout.dashboardWidth, alignment: .leading)
            .cuvenReadWidth($contentWidth)
            .frame(maxWidth: .infinity)
        }
        .cuvenScreenMargins()
        .panelReportsBarBottom($barBottom)
        .background(PageColor.canvas.ignoresSafeArea())
        .cuvenSoftScrollEdges()
        .modifier(PanelInlineTitle(title: "诊断与安全", shown: titleUnderBar))
        .panelToast($toast)
        .onChange(of: modules.applied?.serial) { _, _ in
            showApplied()
        }
        .navigationDestination(for: SecurityRoute.self) { route in
            switch route {
            case .component(let id): ComponentDetailView(id: id)
            case .diagnosticsDetails: DiagnosticsDetailView(model: diagnostics)
            case .storedData: StoredDataView()
            case .extensionResources: ExtensionResourcesView()
            }
        }
        .onAppear(perform: takeRequestedSection)
        .onChange(of: router.requestedSecuritySection) { _, _ in
            takeRequestedSection()
        }
    }

    @ViewBuilder
    private var sectionContent: some View {
        ZStack(alignment: .topLeading) {
            switch section {
            case .monitor:
                MonitorSection(availableWidth: contentWidth, visible: router.selection == .security)
                    .transition(.opacity)
            case .diagnostics:
                DiagnosticsSection(model: diagnostics)
                    .transition(.opacity)
            case .components:
                ComponentsSection()
                    .transition(.opacity)
            case .models:
                ModelsSection()
                    .transition(.opacity)
            }
        }
        .frame(maxWidth: .infinity, alignment: .topLeading)
        .animation(PageMotion.adaptive(PageMotion.quick, reduceMotion), value: section)
    }

    /// Neutral counts only where something waits: 诊断's problems and 模型's undecided candidates
    /// (VISUAL11 §3.2).
    private func count(for item: SecuritySection) -> Int? {
        switch item {
        case .diagnostics:
            let problems = diagnostics.document.map(DiagnosticsSection.problems)?.count ?? 0
            return problems > 0 ? problems : nil
        case .models:
            return modules.pendingCount > 0 ? modules.pendingCount : nil
        case .monitor, .components:
            return nil
        }
    }

    /// After 启用 or 撤销 on 模型: a floating toast (VISUAL11 M10) 「已启用 … v2 · 下次连接生效」, with
    /// 「立即重新连接」 when the controller can restart the tunnel with traffic blocked. When the
    /// keychain refused the export, a warning toast that stays, with 「重试」; the module card keeps
    /// the same warning until a delivery succeeds.
    private func showApplied() {
        guard let applied = modules.applied else { return }
        modules.dismissApplied()
        if applied.delivery == .failed {
            let updater = modules
            toast = PanelToastContent(
                "\(applied.headline) · \(applied.detail)",
                tone: .warning,
                actionTitle: "重试",
                action: { Task { await updater.syncExtension() } }
            )
            return
        }
        let reconnect = applied.delivery == .delivered ? vpn.moduleReconnect : nil
        toast = PanelToastContent(
            "\(applied.headline) · \(applied.detail)",
            actionTitle: reconnect == nil ? nil : "立即重新连接",
            action: reconnect.map { restart in { Task { await restart() } } }
        )
    }

    /// A link from elsewhere (「查看诊断」) chose a section.
    private func takeRequestedSection() {
        guard let requested = router.requestedSecuritySection else { return }
        storedSection = requested.rawValue
        router.requestedSecuritySection = nil
    }
}
