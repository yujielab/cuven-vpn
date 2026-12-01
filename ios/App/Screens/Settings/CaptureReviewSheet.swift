import SwiftUI

/// 确认例外网络 (DESIGN6-capture §11.5): the cleaned capture. Clean suggestions start checked; flagged ones start
/// unchecked and say why; risky ones need a confirmation that explains the risk before they can be checked; names
/// that can never be exempt are listed but cannot be checked. 确认添加 adds the checked rules.
struct CaptureReviewSheet: View {
    let result: CaptureCleanResult

    @EnvironmentObject private var vpn: VPNController
    @ObservedObject private var capture = ExemptionCapture.shared
    @Environment(\.dismiss) private var dismiss

    @State private var selection: Set<String>
    @State private var riskyPending: CaptureCandidate?
    @State private var adding = false

    init(result: CaptureCleanResult) {
        self.result = result
        _selection = State(initialValue: Set(result.candidates.filter(\.checked).map(\.id)))
    }

    private var chosen: [ExemptionRule] {
        result.candidates.filter { selection.contains($0.id) && !$0.blocked }.map(\.rule)
    }

    var body: some View {
        NavigationStack {
            List {
                Section {
                    Text(summary)
                        .cuvenFont(.rowDetail)
                        .fixedSize(horizontal: false, vertical: true)
                }
                ForEach(ExemptionCopy.sections, id: \.key) { section in
                    let rows = result.candidates.filter { $0.section == section.key }
                    if !rows.isEmpty {
                        Section(section.title) {
                            ForEach(rows) { candidate in
                                CandidateRow(candidate: candidate, selected: selection.contains(candidate.id)) {
                                    toggle(candidate)
                                }
                            }
                        }
                    }
                }
            }
            .listStyle(.insetGrouped)
            .scrollContentBackground(.hidden)
            .background(CuvenColor.canvas.ignoresSafeArea())
            .navigationTitle("确认例外网络")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("放弃") { close(adding: []) }
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button(chosen.isEmpty ? "确认添加" : "确认添加（\(chosen.count)）") { close(adding: chosen) }
                        .disabled(chosen.isEmpty || adding || chosen.count > result.capacity)
                }
            }
            .alert(
                "仍要添加 \(riskyPending?.domain ?? "")？",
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
        }
        .interactiveDismissDisabled(adding)
        .cuvenPrivacyCover()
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

/// One candidate: a check mark, the rule and why it is flagged.
private struct CandidateRow: View {
    let candidate: CaptureCandidate
    let selected: Bool
    let toggle: () -> Void

    var body: some View {
        Button(action: toggle) {
            HStack(alignment: .firstTextBaseline, spacing: Space.s) {
                Image(systemName: candidate.blocked ? "nosign" : (selected ? "checkmark.circle.fill" : "circle"))
                    .foregroundStyle(candidate.blocked ? CuvenColor.textTertiary : (selected ? CuvenColor.accent : CuvenColor.textTertiary))
                    .accessibilityHidden(true)
                VStack(alignment: .leading, spacing: Layout.rowTextSpacing) {
                    Text(candidate.domain)
                        .cuvenFont(.rowTitle)
                        .lineLimit(2)
                        .truncationMode(.middle)
                    Text(detail)
                        .cuvenFont(.rowDetail)
                        .fixedSize(horizontal: false, vertical: true)
                    ForEach(notes, id: \.self) { note in
                        Label(note.text, systemImage: note.risk ? "exclamationmark.triangle" : "info.circle")
                            .font(.footnote)
                            .foregroundStyle(note.risk ? StatusTone.warning.text : CuvenColor.textSecondary)
                    }
                }
                .frame(maxWidth: .infinity, alignment: .leading)
            }
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .disabled(candidate.blocked)
        .accessibilityAddTraits(selected ? [.isSelected] : [])
    }

    private var detail: String {
        let scope = candidate.exact ? "仅此域名" : "包含所有子域名"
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

/// The bar every tab shows while a capture runs (DESIGN6-capture §11.4): what is captured and 停止.
struct CaptureBar: View {
    @EnvironmentObject private var vpn: VPNController
    @ObservedObject private var capture = ExemptionCapture.shared
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    var body: some View {
        ZStack {
            if capture.capturing {
                bar
                    .transition(reduceMotion ? AnyTransition.opacity : AnyTransition.move(edge: .bottom).combined(with: .opacity))
            }
        }
        .animation(reduceMotion ? Motion.reduced : Motion.standard, value: capture.capturing)
    }

    private var bar: some View {
        HStack(spacing: Space.s) {
            Image(systemName: "dot.radiowaves.left.and.right")
                .foregroundStyle(CuvenColor.accent)
                .accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 0) {
                Text(capture.phase == .stopping ? "正在整理…" : "正在采集")
                    .cuvenFont(.rowTitle)
                Text(progress)
                    .cuvenFont(.rowDetail)
                    .monospacedDigit()
            }
            Spacer(minLength: Space.s)
            Button("停止") {
                Task { await capture.stop(vpn) }
            }
            .buttonStyle(CuvenGlassButtonStyle(prominent: true, fallbackMinHeight: Layout.minTapTarget))
            .disabled(capture.phase != .capturing)
        }
        .padding(.horizontal, Space.m)
        .padding(.vertical, Space.s)
        .cuvenGlass(in: Capsule())
        .padding(.horizontal, Layout.floatingMargin)
        .padding(.bottom, Space.xs)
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
