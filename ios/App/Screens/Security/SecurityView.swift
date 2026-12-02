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
                        items: SecuritySection.allCases.map { item in
                            PillSegmentedControl.Item(id: item.rawValue, title: item.title, count: count(for: item))
                        },
                        selection: Binding(get: { storedSection }, set: { select($0) })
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

    private func select(_ raw: String) {
        storedSection = SecuritySection.restored(raw).rawValue
    }

    /// A link from elsewhere (「查看诊断」) chose a section.
    private func takeRequestedSection() {
        guard let requested = router.requestedSecuritySection else { return }
        storedSection = requested.rawValue
        router.requestedSecuritySection = nil
    }
}

/// A capsule segmented control in the style of ref R1: a 36 pt grey track with a 3 pt inset and a
/// white selected pill that slides between items (0.28 s, no overshoot); counts are neutral. At
/// accessibility text sizes, or when the items do not fit, it becomes a menu. VoiceOver reads it as
/// a native picker.
struct PillSegmentedControl: View {
    struct Item: Identifiable, Equatable {
        let id: String
        let title: String
        let count: Int?
    }

    let items: [Item]
    @Binding var selection: String

    @Namespace private var pill
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @Environment(\.dynamicTypeSize) private var dynamicTypeSize
    @Environment(\.colorScheme) private var colorScheme

    var body: some View {
        Group {
            if dynamicTypeSize.isAccessibilitySize {
                menu
            } else {
                ViewThatFits(in: .horizontal) {
                    track
                    menu
                }
            }
        }
        .accessibilityRepresentation {
            Picker("分区", selection: $selection) {
                ForEach(items) { item in
                    Text(item.title).tag(item.id)
                }
            }
        }
    }

    private var track: some View {
        HStack(spacing: 0) {
            ForEach(items) { item in
                segment(item)
            }
        }
        .padding(PageMetrics.segmentedInset)
        .frame(minHeight: PageMetrics.segmentedHeight)
        .background(PageColor.inner, in: Capsule(style: .continuous))
    }

    private func segment(_ item: Item) -> some View {
        let selected = item.id == selection
        return Button {
            withAnimation(reduceMotion ? nil : PageMotion.glide) {
                selection = item.id
            }
        } label: {
            HStack(spacing: Space.xxs) {
                Text(item.title)
                    .font(.subheadline.weight(.medium))
                    .foregroundStyle(selected ? PageColor.text : PageColor.textSecondary)
                if let count = item.count {
                    Text("\(count)")
                        .font(.subheadline.monospacedDigit())
                        .foregroundStyle(PageColor.textSecondary)
                        .contentTransition(.opacity)
                }
            }
            .lineLimit(1)
            .fixedSize()
            .padding(.horizontal, Space.s)
            .frame(maxWidth: .infinity, minHeight: PageMetrics.segmentedHeight - 2 * PageMetrics.segmentedInset)
            .background {
                if selected {
                    Capsule(style: .continuous)
                        .fill(PageColor.segmentPill)
                        .shadow(color: .black.opacity(colorScheme == .light ? 0.08 : 0), radius: 1.5, x: 0, y: 1)
                        .matchedGeometryEffect(id: "pill", in: pill)
                }
            }
            .contentShape(Capsule(style: .continuous))
        }
        .buttonStyle(.plain)
        .animation(PageMotion.tick, value: item.count)
    }

    private var menu: some View {
        Menu {
            Picker("分区", selection: $selection) {
                ForEach(items) { item in
                    Text(item.count.map { "\(item.title) \($0)" } ?? item.title).tag(item.id)
                }
            }
        } label: {
            HStack(spacing: Space.xs) {
                Text(items.first { $0.id == selection }?.title ?? "")
                    .font(.body.weight(.medium))
                    .foregroundStyle(PageColor.text)
                Image(systemName: "chevron.up.chevron.down")
                    .font(.footnote.weight(.semibold))
                    .foregroundStyle(PageColor.textTertiary)
            }
            .padding(.horizontal, Space.m)
            .frame(minHeight: Layout.minTapTarget)
            .background(PageColor.inner, in: Capsule(style: .continuous))
        }
    }
}
