import SwiftUI

// 诊断与安全 › 安全组件 (SPEC11 §3.5): the security components and the replaceable modules,
// grouped as the core groups them (传输加密, 防泄漏, 隐私, 智能模块), each with its version: the
// app build for the fixed components, 内置 v1 or 已启用 vN for the modules. The throttle module
// shows each parameter inside its allowed range, read-only. Editing settings stays in 设置.
//
// This is the plain list. The ref-R4 matrix (rows by component, columns 标准 / 智能模式 / 高安全模式,
// locked and blue checks) is drawn by the panel components of the 设置 redesign once they are in
// the same tree; `ModuleEntry.group` already carries its row groups.

struct ComponentsSection: View {
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @State private var expanded: String?

    private var modules: ModuleUpdater { ModuleUpdater.shared }

    var body: some View {
        let groups = ComponentGroups.make(modules.modules)
        VStack(alignment: .leading, spacing: PageMetrics.sectionGap) {
            HStack(alignment: .firstTextBaseline) {
                Text("各组件的版本和状态")
                    .font(.headline)
                    .foregroundStyle(PageColor.text)
                Spacer(minLength: Space.s)
                Text("在设置中修改")
                    .font(.footnote)
                    .foregroundStyle(PageColor.textTertiary)
            }
            if groups.isEmpty {
                HStack(spacing: Space.s) {
                    ProgressView()
                    Text("正在读取安全组件…")
                        .font(.subheadline)
                        .foregroundStyle(PageColor.textSecondary)
                }
                .pageCard()
            }
            ForEach(groups, id: \.title) { group in
                VStack(alignment: .leading, spacing: PageMetrics.labelToCard) {
                    PageSectionLabel(group.title)
                    VStack(alignment: .leading, spacing: 0) {
                        ForEach(Array(group.entries.enumerated()), id: \.element.id) { index, entry in
                            if index > 0 { PageDivider() }
                            row(entry)
                        }
                    }
                    .padding(.horizontal, PageMetrics.cardPadding)
                    .pageCard(padding: nil)
                }
            }
        }
        .animation(PageMotion.adaptive(PageMotion.expand, reduceMotion), value: expanded)
        .task { await modules.load() }
    }

    private func row(_ entry: ModuleEntry) -> some View {
        let isExpanded = expanded == entry.id
        return VStack(alignment: .leading, spacing: 0) {
            Button {
                expanded = isExpanded ? nil : entry.id
            } label: {
                HStack(alignment: .center, spacing: Space.s) {
                    VStack(alignment: .leading, spacing: Space.hair) {
                        Text(entry.title)
                            .font(.body)
                            .foregroundStyle(PageColor.text)
                            .fixedSize(horizontal: false, vertical: true)
                        Text(versionText(entry))
                            .font(.subheadline)
                            .foregroundStyle(entry.status == .fallback ? PageColor.warningText : PageColor.textSecondary)
                    }
                    .frame(maxWidth: .infinity, alignment: .leading)
                    Image(systemName: "chevron.down")
                        .font(.footnote.weight(.semibold))
                        .foregroundStyle(PageColor.textTertiary)
                        .rotationEffect(.degrees(isExpanded ? 180 : 0))
                        .accessibilityHidden(true)
                }
                .padding(.vertical, PageMetrics.rowPadding)
                .frame(minHeight: PageMetrics.rowMinHeight)
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            .accessibilityHint(isExpanded ? "收起说明" : "展开说明")
            if isExpanded {
                detail(entry)
                    .padding(.bottom, PageMetrics.rowPadding)
                    .transition(reduceMotion ? .opacity : .opacity.combined(with: .move(edge: .top)))
            }
        }
        .clipped()
    }

    private func detail(_ entry: ModuleEntry) -> some View {
        VStack(alignment: .leading, spacing: Space.s) {
            if !entry.notes.isEmpty {
                Text(entry.notes)
                    .font(.subheadline)
                    .foregroundStyle(PageColor.textSecondary)
                    .fixedSize(horizontal: false, vertical: true)
            }
            if !entry.notice.isEmpty {
                PageStrip(text: entry.notice, tone: .warning, systemImage: "exclamationmark.triangle")
            }
            if !entry.params.isEmpty {
                VStack(alignment: .leading, spacing: Space.xs) {
                    ForEach(entry.params) { param in
                        ParamRangeRow(param: param)
                    }
                }
            }
        }
    }

    private func versionText(_ entry: ModuleEntry) -> String {
        switch entry.kind {
        case .fixed:
            return "随应用版本 \(Self.appVersion) · 不可替换"
        default:
            switch entry.status {
            case .fallback: return "已回落到内置 v\(entry.builtinVersion)"
            default: return entry.versionChip
            }
        }
    }

    private static var appVersion: String {
        Bundle.main.infoDictionary?["CFBundleShortVersionString"] as? String ?? "—"
    }
}

/// One throttle parameter (ref R7, read-only): a grey row filled up to the value's place in its
/// allowed range, the name on the left and the value on the right, the range's ends below. Never
/// adjustable here: VoiceOver reads it as static text.
struct ParamRangeRow: View {
    let param: ModuleParam

    var body: some View {
        VStack(alignment: .leading, spacing: Space.xxs) {
            ZStack(alignment: .leading) {
                GeometryReader { proxy in
                    RoundedRectangle(cornerRadius: PageRadius.nestedRow, style: .continuous)
                        .fill(PageColor.hairline)
                        .frame(width: proxy.size.width * param.fraction)
                }
                HStack {
                    Text(param.title)
                        .font(.subheadline)
                        .foregroundStyle(PageColor.text)
                    Spacer(minLength: Space.s)
                    Text(ParamFormat.value(param.value, unit: param.unit))
                        .font(.subheadline.monospacedDigit())
                        .foregroundStyle(PageColor.text)
                }
                .padding(.horizontal, Space.s)
            }
            .frame(minHeight: Layout.minTapTarget)
            .background(PageColor.inner, in: RoundedRectangle(cornerRadius: PageRadius.nestedRow, style: .continuous))
            .clipShape(RoundedRectangle(cornerRadius: PageRadius.nestedRow, style: .continuous))
            HStack {
                Text(ParamFormat.value(param.min, unit: param.unit))
                Spacer()
                Text(ParamFormat.value(param.max, unit: param.unit))
            }
            .font(.caption)
            .foregroundStyle(PageColor.textTertiary)
            .padding(.horizontal, Space.xxs)
        }
        .accessibilityElement(children: .ignore)
        .accessibilityLabel(Text(ParamFormat.spoken(param)))
    }
}
