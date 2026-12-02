import SwiftUI

// 诊断与安全 (SPEC11 §1, VISUAL11 §3.2): a title with one line of description, then a pill
// segmented control (ref R1: a grey track with a white selected pill that slides) over four
// sections — 监控, 诊断, 安全组件 and 模型. The last section is remembered per scene
// (`@SceneStorage`). Switching sections cross-fades (no horizontal slide); 监控 polls the tunnel
// only while it is the visible section.

struct SecurityView: View {
    @EnvironmentObject private var vpn: VPNController
    @EnvironmentObject private var router: AppRouter
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    @SceneStorage("cuven.security.section") private var storedSection = SecuritySection.initial.rawValue
    @State private var contentWidth: CGFloat = 0
    @State private var diagnostics = DiagnosticsModel()

    private var section: SecuritySection { SecuritySection.restored(storedSection) }
    private var modules: ModuleUpdater { ModuleUpdater.shared }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: Space.xl) {
                VStack(alignment: .leading, spacing: Space.m) {
                    Text("连接的实时状态、签名检查、安全组件和模型更新。只在本机读取。")
                        .font(.subheadline)
                        .foregroundStyle(PageColor.textSecondary)
                        .fixedSize(horizontal: false, vertical: true)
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
        .background(PageColor.canvas.ignoresSafeArea())
        .cuvenSoftScrollEdges()
        .cuvenPageTitle("诊断与安全")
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

    /// A link from elsewhere (「查看诊断」) chose a section.
    private func takeRequestedSection() {
        guard let requested = router.requestedSecuritySection else { return }
        storedSection = requested.rawValue
        router.requestedSecuritySection = nil
    }
}
