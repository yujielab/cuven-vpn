import SwiftUI

// 诊断与安全 › 模型 (SPEC11 §3.5, VISUAL11 §3.2): neural networks and module updates.
//
// - The source card: 模块来源 (host only), 上次检查 and 「检查更新」, the only thing that fetches
//   anything; then a result line that is never blank (已是最新 / 有 N 个更新 / 模块源暂不可用 ·
//   HTTP 404).
// - One card per module: title, version chip (内置 v1 / 已启用 v2), status, notes; 「下载并评测」
//   when a newer version is published; the comparison when a candidate is staged, with 「启用 vN」
//   (dark primary) and 「暂不」; 「恢复内置版本」 when a downloaded version is in use.
// - 更新记录: filter pills 待处理 / 已处理 / 全部 and one card per event, with ↶ 撤销 on the current
//   activation only.
// - After 启用 or 撤销: 「下次连接生效」, and 「立即重新连接」 when the controller can restart the
//   tunnel with traffic blocked.
//
// The comparison here is the compact form; the ref-R1/R2 CompareCard of the 设置 redesign's panel
// components draws `ModuleComparison` in full once both are in one tree.

struct ModelsSection: View {
    @EnvironmentObject private var vpn: VPNController
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @State private var historyFilter: ModuleHistoryFilter = .pending

    private var updater: ModuleUpdater { ModuleUpdater.shared }

    var body: some View {
        VStack(alignment: .leading, spacing: PageMetrics.sectionGap) {
            if let applied = updater.applied {
                appliedStrip(applied)
                    .transition(.opacity)
            }
            sourceCard
            if let problem = updater.setupProblem {
                PageStrip(text: problem, tone: .warning, systemImage: "exclamationmark.triangle")
            }
            VStack(alignment: .leading, spacing: PageMetrics.cardGap) {
                ForEach(updater.replaceable) { module in
                    ModuleCard(module: module)
                }
            }
            historySection
            Text("只下载经过签名的数据（模型权重、名单和参数），从不下载代码。只在你轻点「检查更新」时连接模块来源；已连接 VPN 时经隧道。启用的版本保存在本机，可随时恢复内置版本。")
                .font(.footnote)
                .foregroundStyle(PageColor.textTertiary)
                .fixedSize(horizontal: false, vertical: true)
                .padding(.horizontal, Space.xxs)
        }
        .animation(PageMotion.adaptive(PageMotion.float, reduceMotion), value: updater.applied)
        .task { await updater.load() }
    }

    // MARK: Source

    private var sourceCard: some View {
        VStack(alignment: .leading, spacing: Space.m) {
            VStack(alignment: .leading, spacing: 0) {
                PageValueRow("模块来源", value: updater.source?.host ?? "无效")
                PageDivider()
                PageValueRow("上次检查", value: updater.lastChecked.map(Self.checkedText) ?? "从未检查")
            }
            Button {
                Task { await updater.checkForUpdates() }
            } label: {
                HStack(spacing: Space.xs) {
                    if updater.check.isChecking {
                        ProgressView()
                            .controlSize(.small)
                        Text("正在检查")
                    } else {
                        Text("检查更新")
                    }
                }
            }
            .buttonStyle(PagePillStyle(kind: .secondary, height: PageMetrics.smallPillHeight))
            .disabled(updater.check.isChecking)
            if let line = checkLine {
                Label(line.text, systemImage: line.symbol)
                    .font(.subheadline)
                    .foregroundStyle(line.color)
                    .fixedSize(horizontal: false, vertical: true)
                    .transition(.opacity)
            }
        }
        .pageCard()
        .animation(PageMotion.adaptive(PageMotion.grow, reduceMotion), value: updater.check)
    }

    private var checkLine: (text: String, symbol: String, color: Color)? {
        switch updater.check {
        case .never, .checking:
            return nil
        case .upToDate:
            return ("已是最新", "checkmark.circle.fill", CuvenColor.successText)
        case .updates(let count):
            return ("有 \(count) 个更新", "arrow.down.circle", PageColor.accentText)
        case .unavailable(let message):
            return (message, "exclamationmark.triangle", PageColor.warningText)
        case .rejected(let message):
            return ("更新索引未通过校验：\(message)", "xmark.shield", CuvenColor.criticalText)
        }
    }

    /// 「今天 12:48」 or the date.
    static func checkedText(_ date: Date) -> String {
        let time = date.formatted(date: .omitted, time: .shortened)
        return Calendar.current.isDateInToday(date) ? "今天 \(time)" : date.formatted(date: .abbreviated, time: .shortened)
    }

    // MARK: Applied

    private func appliedStrip(_ applied: ModuleUpdater.Applied) -> some View {
        let reconnect = vpn.moduleReconnect
        return HStack(alignment: .center, spacing: Space.s) {
            VStack(alignment: .leading, spacing: Space.hair) {
                Text(applied.headline)
                    .font(.body.weight(.medium))
                Text(applied.detail)
                    .font(.subheadline)
                    .opacity(0.8)
            }
            .foregroundStyle(PageColor.onFloat)
            .frame(maxWidth: .infinity, alignment: .leading)
            if let reconnect, applied.delivery == .delivered {
                Button("立即重新连接") {
                    updater.dismissApplied()
                    Task { await reconnect() }
                }
                .font(.subheadline.weight(.semibold))
                .foregroundStyle(PageColor.float)
                .padding(.horizontal, Space.s)
                .frame(minHeight: 36)
                .background(PageColor.onFloat, in: Capsule(style: .continuous))
                .buttonStyle(.plain)
            }
            Button {
                updater.dismissApplied()
            } label: {
                Image(systemName: "xmark")
                    .font(.footnote.weight(.semibold))
                    .foregroundStyle(PageColor.onFloat.opacity(0.8))
                    .frame(width: Layout.minTapTarget, height: Layout.minTapTarget)
                    .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            .accessibilityLabel("关闭")
        }
        .padding(.leading, Space.m)
        .padding(.vertical, Space.xs)
        .background(PageColor.float, in: RoundedRectangle(cornerRadius: PageRadius.inner, style: .continuous))
        .accessibilityElement(children: .contain)
        .onAppear {
            SpeedAnnouncer.announcePolitely("\(applied.headline)，\(applied.detail)")
        }
    }

    // MARK: History

    private var historySection: some View {
        let events = historyFilter.apply(updater.history, modules: updater.modules)
        return VStack(alignment: .leading, spacing: PageMetrics.labelToCard) {
            PageSectionLabel("更新记录")
            HStack(spacing: Space.xs) {
                ForEach(ModuleHistoryFilter.allCases, id: \.self) { filter in
                    filterPill(filter)
                }
            }
            .padding(.bottom, Space.xxs)
            if events.isEmpty {
                Text("还没有更新记录")
                    .font(.subheadline)
                    .foregroundStyle(PageColor.textTertiary)
                    .frame(maxWidth: .infinity, minHeight: 88)
                    .pageCard(padding: nil)
            } else {
                VStack(alignment: .leading, spacing: PageMetrics.cardGap) {
                    ForEach(events) { event in
                        ModuleEventCard(event: event,
                                        undoable: ModuleHistoryFilter.undoableActivation(
                                            for: event, in: updater.history, modules: updater.modules))
                    }
                }
            }
        }
    }

    private func filterPill(_ filter: ModuleHistoryFilter) -> some View {
        let selected = historyFilter == filter
        return Button {
            withAnimation(reduceMotion ? nil : PageMotion.quick) { historyFilter = filter }
        } label: {
            Text(filter.title)
                .font(.subheadline.weight(.medium))
                .foregroundStyle(selected ? PageColor.onPrimary : PageColor.text)
                .padding(.horizontal, Space.s)
                .frame(minHeight: 30)
                .background {
                    Capsule(style: .continuous)
                        .fill(selected ? PageColor.primary : Color.clear)
                }
                .overlay {
                    Capsule(style: .continuous)
                        .strokeBorder(selected ? Color.clear : PageColor.hairline, lineWidth: 1)
                }
                .frame(minHeight: Layout.minTapTarget)
                .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .accessibilityAddTraits(selected ? .isSelected : [])
    }
}

/// One replaceable module (VISUAL11 §3.2 模型 › Module card).
private struct ModuleCard: View {
    let module: ModuleEntry

    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @State private var showsAllNotes = false

    private var updater: ModuleUpdater { ModuleUpdater.shared }

    var body: some View {
        let activity = updater.activities[module.id]
        VStack(alignment: .leading, spacing: Space.s) {
            HStack(alignment: .firstTextBaseline, spacing: Space.s) {
                Text(module.title)
                    .font(.headline)
                    .foregroundStyle(PageColor.text)
                    .fixedSize(horizontal: false, vertical: true)
                Spacer(minLength: Space.xs)
                ServerTag(ServerTag.Content(text: module.versionChip, tone: module.isOnDownloadedVersion ? .success : .accent))
            }
            Text(statusText)
                .font(.subheadline)
                .foregroundStyle(PageColor.textSecondary)
            if !module.notes.isEmpty {
                VStack(alignment: .leading, spacing: Space.hair) {
                    Text(module.notes)
                        .font(.subheadline)
                        .foregroundStyle(PageColor.textSecondary)
                        .lineLimit(showsAllNotes ? nil : 2)
                        .fixedSize(horizontal: false, vertical: true)
                    if !showsAllNotes, module.notes.count > 60 {
                        Button("更多") { showsAllNotes = true }
                            .font(.subheadline.weight(.semibold))
                            .foregroundStyle(PageColor.accentText)
                            .buttonStyle(.plain)
                    }
                }
            }
            if module.status == .fallback, !module.notice.isEmpty {
                PageStrip(text: module.notice, tone: .warning, systemImage: "exclamationmark.triangle")
            }
            if let failure = updater.failures[module.id] {
                PageStrip(text: failure, tone: .critical, systemImage: "xmark.octagon")
            }
            if let activity {
                HStack(spacing: Space.xs) {
                    ProgressView()
                        .controlSize(.small)
                    Text(Self.activityText(activity))
                        .font(.subheadline)
                        .foregroundStyle(PageColor.textSecondary)
                }
                .frame(minHeight: PageMetrics.smallPillHeight)
            } else if let comparison = updater.comparison(for: module.id) {
                ModuleComparisonView(comparison: comparison)
            } else if let update = updater.updates[module.id] {
                Button {
                    Task { await updater.downloadAndEvaluate(module.id) }
                } label: {
                    Text(updater.isStaged(module.id, version: update.version)
                         ? "查看 v\(update.version) 的评测" : "下载并评测 v\(update.version)")
                }
                .buttonStyle(PagePillStyle(kind: .secondary, height: PageMetrics.smallPillHeight))
            }
            if module.isOnDownloadedVersion, activity == nil {
                Button {
                    Task { await updater.rollback(module.id) }
                } label: {
                    Label("恢复内置版本", systemImage: "arrow.counterclockwise")
                }
                .buttonStyle(PagePillStyle(kind: .secondary, height: PageMetrics.smallPillHeight, fullWidth: false))
            }
        }
        .pageCard()
        .animation(PageMotion.adaptive(PageMotion.grow, reduceMotion), value: activity)
    }

    private var statusText: String {
        switch module.status {
        case .active: "使用下载的 v\(module.activeVersion)"
        case .fallback: "已启用的版本未通过校验，正在使用内置 v\(module.builtinVersion)"
        default: "使用内置版本"
        }
    }

    static func activityText(_ activity: ModuleUpdater.Activity) -> String {
        switch activity {
        case .downloading: "正在下载"
        case .evaluating: "正在评测"
        case .activating: "正在启用"
        case .rollingBack: "正在恢复"
        }
    }
}

/// The comparison of a staged candidate in compact form: the two scores, the delta, what blocks
/// activation, and the changed cases, then 「暂不」 and 「启用 vN」.
private struct ModuleComparisonView: View {
    let comparison: ModuleComparison

    private var updater: ModuleUpdater { ModuleUpdater.shared }

    var body: some View {
        VStack(alignment: .leading, spacing: Space.s) {
            HStack(alignment: .firstTextBaseline) {
                Text(scopeLine)
                    .font(.subheadline)
                    .foregroundStyle(PageColor.textSecondary)
                Spacer(minLength: Space.xs)
                ServerTag(ServerTag.Content(text: comparison.deltaText,
                                            tone: comparison.deltaPoints > 0 ? .success : (comparison.deltaPoints < 0 ? .warning : .accent)))
            }
            HStack(alignment: .center, spacing: Space.s) {
                scoreCard(comparison.live)
                if let candidate = comparison.candidate {
                    Image(systemName: "arrow.right")
                        .font(.footnote)
                        .foregroundStyle(PageColor.textTertiary)
                        .accessibilityHidden(true)
                    scoreCard(candidate)
                }
            }
            let changed = comparison.cases(.changed)
            if !changed.isEmpty {
                VStack(alignment: .leading, spacing: Space.xxs) {
                    ForEach(Array(changed.enumerated()), id: \.offset) { _, item in
                        HStack(alignment: .firstTextBaseline, spacing: Space.xs) {
                            Text(item.name)
                                .font(.subheadline)
                                .foregroundStyle(PageColor.text)
                            Spacer(minLength: Space.xs)
                            Text(item.change == .fixed ? "v\(comparison.candidate?.version ?? 0) 已修复" : "v\(comparison.candidate?.version ?? 0) 退步")
                                .font(.footnote)
                                .foregroundStyle(item.change == .fixed ? CuvenColor.successText : CuvenColor.criticalText)
                        }
                        .accessibilityElement(children: .combine)
                    }
                }
            }
            if let reason = comparison.blocking.first {
                // Never hidden: why 启用 is disabled.
                Text(reason)
                    .font(.footnote)
                    .foregroundStyle(CuvenColor.criticalText)
                    .fixedSize(horizontal: false, vertical: true)
            }
            HStack(spacing: Space.s) {
                Button("暂不") {
                    updater.dismiss(comparison.id)
                }
                .buttonStyle(PagePillStyle(kind: .secondary))
                Button("启用 v\(comparison.candidate?.version ?? 0)") {
                    Task { await updater.activate(comparison.id) }
                }
                .buttonStyle(PagePillStyle(kind: .primary))
                .disabled(!comparison.canActivate)
            }
        }
    }

    private var scopeLine: String {
        guard let candidate = comparison.candidate else { return "v\(comparison.live.version)" }
        return "v\(comparison.live.version) 与 v\(candidate.version) · 同样 \(comparison.cases.count) 个用例"
    }

    private func scoreCard(_ score: ModuleComparison.Score) -> some View {
        VStack(alignment: .leading, spacing: Space.xxs) {
            Text(score.label)
                .font(.footnote)
                .foregroundStyle(PageColor.textSecondary)
            Text("\(Int((score.passRate * 100).rounded()))%")
                .font(.title2.weight(.medium).monospacedDigit())
                .foregroundStyle(PageColor.text)
            Text("\(score.passed)/\(score.total) 通过 · 平均 \(ParamFormat.trimmed(score.avgScore))")
                .font(.footnote.monospacedDigit())
                .foregroundStyle(PageColor.textSecondary)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .pageInner(padding: Space.s)
        .accessibilityElement(children: .ignore)
        .accessibilityLabel(Text("\(score.label)，\(score.total) 个中通过 \(score.passed) 个，平均 \(ParamFormat.trimmed(score.avgScore))"))
    }
}

/// One history event (ref R3): module, from → to, time, a tag, and ↶ 撤销 on the activation in use.
private struct ModuleEventCard: View {
    let event: ModuleEvent
    let undoable: Bool

    private var updater: ModuleUpdater { ModuleUpdater.shared }

    var body: some View {
        VStack(alignment: .leading, spacing: Space.xs) {
            HStack(alignment: .firstTextBaseline, spacing: Space.s) {
                Text(event.title)
                    .font(.body.weight(.medium))
                    .foregroundStyle(PageColor.text)
                Spacer(minLength: Space.xs)
                if let tag = event.kind.tag {
                    ServerTag(ServerTag.Content(text: tag, tone: tone))
                }
            }
            Text(metaLine)
                .font(.footnote.monospacedDigit())
                .foregroundStyle(PageColor.textSecondary)
            if undoable {
                Button {
                    Task { await updater.rollback(event.moduleID) }
                } label: {
                    Label("撤销", systemImage: "arrow.uturn.backward")
                }
                .buttonStyle(PagePillStyle(kind: .secondary, height: PageMetrics.smallPillHeight, fullWidth: false))
                .disabled(updater.activities[event.moduleID] != nil)
            }
        }
        .pageCard()
        .accessibilityElement(children: .contain)
    }

    private var metaLine: String {
        guard let at = event.at else { return event.versionsText }
        return "\(event.versionsText) · \(ModelsSection.checkedText(at))"
    }

    private var tone: ServerTag.Content.Tone {
        switch event.kind {
        case .activated: .success
        case .refused, .fallback: .warning
        default: .accent
        }
    }
}

extension VPNController {
    /// 「立即重新连接」 after a module change (SPEC11 §3.5), or nil when it cannot be offered.
    ///
    /// It must keep traffic blocked while the tunnel restarts: that is the always-on restart the
    /// controller runs when it saves settings while connected, which is private to
    /// VPNController.swift. Until the controller exposes it (for a running tunnel with 始终开启
    /// saved), the page says 「下次连接生效」 only.
    var moduleReconnect: (() async -> Void)? { nil }
}
