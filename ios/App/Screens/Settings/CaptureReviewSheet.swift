import SwiftUI

/// 确认例外网络 (DESIGN6-capture §11.5, SPEC11 §2.2): the cleaned capture. Clean suggestions start checked;
/// flagged ones start unchecked and say why; risky ones need a confirmation that explains the risk before they
/// can be checked; names that can never be exempt are listed but cannot be checked. Multi-select chips (R5)
/// narrow the list by section, and R6's footer holds ✕ 放弃 and ✓ 确认添加, which adds the checked rules.
struct CaptureReviewSheet: View {
    let result: CaptureCleanResult

    @EnvironmentObject private var vpn: VPNController
    @ObservedObject private var capture = ExemptionCapture.shared
    @Environment(\.dismiss) private var dismiss
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @SceneRedaction private var redaction

    @State private var selection: Set<String>
    @State private var riskyPending: CaptureCandidate?
    @State private var adding = false
    @State private var sections = Set<String>()

    init(result: CaptureCleanResult) {
        self.result = result
        _selection = State(initialValue: Set(result.candidates.filter(\.checked).map(\.id)))
    }

    private var chosen: [ExemptionRule] {
        result.candidates.filter { selection.contains($0.id) && !$0.blocked }.map(\.rule)
    }

    private var shown: [CaptureCandidate] {
        FilterSelection.apply(result.candidates, selection: sections, key: \.section)
    }

    var body: some View {
        List {
            Section {
                VStack(alignment: .leading, spacing: PanelMetrics.bannerGap) {
                    PanelPageHeader("确认例外网络", description: summary)
                    RedactionNotice(hiding: "域名")
                }
                .listRowInsets(EdgeInsets(top: Space.l, leading: 0, bottom: 0, trailing: 0))
                .listRowBackground(Color.clear)
            }
            Section {
                VStack(alignment: .leading, spacing: Space.xxs) {
                    MultiFilterPills("按类别筛选", items: sectionItems, selection: $sections)
                    FilterSummaryRow(shown: shown.count, total: result.candidates.count, unit: "个",
                                     onClear: sections.isEmpty ? nil : { sections = [] })
                }
                .listRowInsets(EdgeInsets())
                .listRowBackground(Color.clear)
            }
            ForEach(ExemptionCopy.sections, id: \.key) { section in
                let rows = shown.filter { $0.section == section.key }
                if !rows.isEmpty {
                    Section {
                        ForEach(rows) { candidate in
                            CandidateRow(candidate: candidate, selected: selection.contains(candidate.id)) {
                                toggle(candidate)
                            }
                            .listRowBackground(CuvenColor.panelCard)
                        }
                    } header: {
                        Text(section.title)
                            .font(.subheadline)
                            .foregroundStyle(CuvenColor.panelTextSecondary)
                            .textCase(nil)
                    }
                }
            }
        }
        .animation(PanelMotion.adaptive(PanelMotion.quick, reduceMotion), value: sections)
        .listStyle(.insetGrouped)
        .scrollContentBackground(.hidden)
        .background(CuvenColor.panelCanvas.ignoresSafeArea())
        .safeAreaInset(edge: .bottom, spacing: 0) {
            PanelActionFooter(
                meta: "已选 \(chosen.count) 个" + (result.capacity < result.candidates.count ? " · 最多 \(result.capacity) 个" : ""),
                cancelTitle: "放弃",
                confirmTitle: chosen.isEmpty ? "确认添加" : "确认添加（\(chosen.count)）",
                confirmImage: "plus",
                confirmEnabled: !chosen.isEmpty && chosen.count <= result.capacity,
                busy: adding,
                onCancel: { close(adding: []) },
                onConfirm: { close(adding: chosen) }
            )
            .padding(.horizontal, PanelMetrics.floatingBarMargin)
            .padding(.vertical, Space.s)
            .background(CuvenColor.panelCanvas.ignoresSafeArea())
        }
        .alert(
            redaction.hides ? "仍要添加这个域名？" : "仍要添加 \(riskyPending?.domain ?? "")？",
            isPresented: Binding(get: { riskyPending != nil }, set: { if !$0 { riskyPending = nil } })
        ) {
            Button("仍要添加", role: .destructive) {
                if let candidate = riskyPending { selection.insert(candidate.id) }
                riskyPending = nil
            }
            Button("取消", role: .cancel) { riskyPending = nil }
        } message: {
            Text(riskMessage)
        }
        .interactiveDismissDisabled(adding)
    }

    /// One chip per section that has candidates, with its count.
    private var sectionItems: [PanelPillItem<String>] {
        ExemptionCopy.sections.compactMap { section in
            let count = result.candidates.filter { $0.section == section.key }.count
            return count > 0 ? PanelPillItem(section.key, title: section.title, count: count) : nil
        }
    }

    private var summary: String {
        var parts = ["勾选的域名会直接连接，不经过 VPN。"]
        if result.ignored > 0 { parts.append("已忽略 \(result.ignored) 个本地或无效的域名。") }
        if result.alreadyExempt > 0 { parts.append("\(result.alreadyExempt) 个已在例外规则中。") }
        if result.capacity < result.candidates.count { parts.append("最多还能添加 \(result.capacity) 条规则。") }
        return parts.joined()
    }

    private var riskMessage: String {
        guard let candidate = riskyPending else { return "" }
        let reasons = (candidate.risks ?? []).map(ExemptionCopy.risk).joined(separator: "；")
        return "\(reasons)。设为例外后，它会看到你的真实 IP，访问也不再受 VPN 保护。"
    }

    private func toggle(_ candidate: CaptureCandidate) {
        guard !candidate.blocked else { return }
        if selection.contains(candidate.id) {
            selection.remove(candidate.id)
        } else if candidate.risky {
            riskyPending = candidate
        } else {
            selection.insert(candidate.id)
        }
    }

    private func close(adding rules: [ExemptionRule]) {
        adding = true
        Task {
            await capture.finishReview(adding: rules, vpn: vpn)
            dismiss()
        }
    }
}

/// One candidate: an R4 checkbox (a 「不可添加」 glyph when it can never be exempt), the rule and why it
/// is flagged.
private struct CandidateRow: View {
    let candidate: CaptureCandidate
    let selected: Bool
    let toggle: () -> Void

    @SceneRedaction private var redaction

    var body: some View {
        Button(action: toggle) {
            HStack(alignment: .firstTextBaseline, spacing: PanelMetrics.iconGap) {
                Group {
                    if candidate.blocked {
                        Image(systemName: "nosign")
                            .font(.body)
                            .foregroundStyle(CuvenColor.panelTextTertiary)
                    } else {
                        PanelCheckbox(selected ? PanelCheckbox.Mark.on : PanelCheckbox.Mark.off)
                    }
                }
                .frame(width: PanelMetrics.iconColumn)
                .cuvenCenterOnFirstLine(of: .body)
                .accessibilityHidden(true)
                VStack(alignment: .leading, spacing: PanelMetrics.rowTextSpacing) {
                    Text(redaction.domain(candidate.domain))
                        .font(.body)
                        .foregroundStyle(candidate.blocked ? CuvenColor.panelTextTertiary : CuvenColor.panelText)
                        .lineLimit(2)
                        .truncationMode(.middle)
                    Text(detail)
                        .font(.subheadline)
                        .foregroundStyle(CuvenColor.panelTextSecondary)
                        .fixedSize(horizontal: false, vertical: true)
                    ForEach(notes, id: \.self) { note in
                        Label(note.text, systemImage: note.risk ? "exclamationmark.triangle" : "info.circle")
                            .font(.footnote)
                            .foregroundStyle(note.risk ? CuvenColor.panelWarningText : CuvenColor.panelTextSecondary)
                    }
                }
                .frame(maxWidth: .infinity, alignment: .leading)
            }
            .padding(.vertical, 2)
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .disabled(candidate.blocked)
        .accessibilityAddTraits(selected ? [.isSelected] : [])
        .accessibilityValue(candidate.blocked ? "不可添加" : (selected ? "已勾选" : "未勾选"))
    }

    private var detail: String {
        let scope = candidate.exact ? "仅此域名" : "包含所有子域名"
        if redaction.hides { return "\(scope) · \(candidate.members.count) 个名称" }
        let names = candidate.members.prefix(3).map(\.name).joined(separator: "、")
        let more = candidate.members.count > 3 ? " 等 \(candidate.members.count) 个" : ""
        return "\(scope) · \(names)\(more)"
    }

    private struct Note: Hashable {
        let text: String
        let risk: Bool
    }

    private var notes: [Note] {
        var out: [Note] = []
        if let hard = candidate.hard {
            out.append(Note(text: ExemptionCopy.hard(hard), risk: true))
        }
        for flag in candidate.risks ?? [] {
            out.append(Note(text: ExemptionCopy.risk(flag), risk: true))
        }
        for code in candidate.cautions ?? [] {
            if let text = ExemptionCopy.caution(code) { out.append(Note(text: text, risk: false)) }
        }
        if let carved = candidate.carvedOut, carved > 0 {
            out.append(Note(text: "不含 \(carved) 个不能设为例外的子域名", risk: false))
        }
        return out
    }
}

/// The bar every tab shows while a capture runs (DESIGN6-capture §11.4): what is captured and 停止. The same
/// dark floating capsule as the unsaved-changes bar (R4), entering and leaving with `float`.
struct CaptureBar: View {
    @EnvironmentObject private var vpn: VPNController
    @ObservedObject private var capture = ExemptionCapture.shared
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @Environment(\.colorScheme) private var colorScheme
    @Environment(\.colorSchemeContrast) private var contrast

    var body: some View {
        ZStack {
            if capture.capturing {
                bar
                    .transition(.panelFloat(reduceMotion))
            }
        }
        .animation(PanelMotion.adaptive(PanelMotion.float, reduceMotion), value: capture.capturing)
    }

    private var bar: some View {
        HStack(spacing: Space.s) {
            Image(systemName: "dot.radiowaves.left.and.right")
                .font(.body.weight(.semibold))
                .foregroundStyle(Color.white)
                .accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 0) {
                Text(capture.phase == .stopping ? "正在整理…" : "正在采集")
                    .font(.body.weight(.medium))
                    .foregroundStyle(Color.white)
                Text(progress)
                    .font(.subheadline)
                    .monospacedDigit()
                    .foregroundStyle(Color.white.opacity(0.7))
                    .contentTransition(.opacity)
            }
            Spacer(minLength: Space.s)
            Button {
                Task { await capture.stop(vpn) }
            } label: {
                PanelPillLabel("停止", systemImage: "stop.fill")
            }
            .buttonStyle(PanelButtonStyle(kind: .floatPrimary))
            .disabled(capture.phase != .capturing)
        }
        .padding(.leading, Space.l)
        .padding(.trailing, 6)
        .frame(minHeight: PanelMetrics.floatingBarHeight)
        .background {
            Capsule()
                .fill(CuvenColor.panelFloat)
                .shadow(color: .black.opacity(contrast == .increased ? 0 : (colorScheme == .dark ? 0.5 : 0.18)),
                        radius: 16, x: 0, y: 8)
        }
        .frame(maxWidth: Layout.readableWidth)
        .padding(.horizontal, PanelMetrics.floatingBarMargin)
        .padding(.bottom, PanelMetrics.floatingBarBottom)
        .accessibilityElement(children: .combine)
    }

    private var progress: String {
        if capture.missedPolls >= 3 { return "暂时读不到采集状态" }
        let seconds = Int(capture.status?.seconds ?? 0)
        let count = capture.status?.names ?? 0
        return "\(count) 个域名 · \(seconds / 60):\(String(format: "%02d", seconds % 60))"
    }
}

/// Mounts the CaptureBar on a destination.
struct CaptureBarHost: ViewModifier {
    func body(content: Content) -> some View {
        content.cuvenBottomBar(spacing: 0) {
            CaptureBar()
        }
    }
}
