import SwiftUI

// 诊断与安全 › 模型 (SPEC11 §3.5, VISUAL11 §3.2, refs R1–R3, R7, ST6, M8–M10, SD5): neural networks
// and module updates.
//
// - The update card (InspectorCard, R7): the source host and the last check as grey inner rows, then
//   the full-width grey 「检查更新」 pill, the only thing here that fetches anything, then, once a
//   check ran, a result line that is never blank (已是最新 / 有 N 个更新 / 模块源暂不可用 · HTTP 404).
// - Until the registry opens, one 88 pt card 「正在读取模块…」 stands in for the modules and history.
// - One card per module: title, version chip (内置 v1 / 已启用 v2), when a downloaded version was
//   switched to, notes clamped to two lines; 「下载并评测」 in the action slot, which turns into
//   正在下载 / 正在评测 in place; ↻ 恢复内置版本 when a downloaded version is in use. A fallback, or a
//   change the keychain refused to hand to the extension (with 「重试」), is a warning strip. While a
//   candidate waits for a decision the card becomes its CompareCard (R1, R2) with 「暂不」 and
//   「启用 vN」; a blocking reason is never hidden.
// - 更新记录 (R3): single-select pills 待处理 / 已处理 / 全部, one event card per entry, ↶ 撤销
//   only on the activation in use (SD5).
// - After 启用 or 撤销, SecurityView floats a toast (M10): 「… · 下次连接生效」 with 「立即重新连接」
//   when the controller can restart the tunnel with traffic blocked, or a warning toast that stays,
//   with 「重试」, when the extension could not be handed the change.

struct ModelsSection: View {
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @State private var historyFilter: ModuleHistoryFilter = .all
    @State private var choseFilter = false

    private var updater: ModuleUpdater { ModuleUpdater.shared }

    var body: some View {
        VStack(alignment: .leading, spacing: PanelMetrics.sectionGap) {
            if let problem = updater.setupProblem {
                PanelStrip(problem, tone: .warning)
            }
            updateCard
            if !updater.loaded {
                // Until the registry opens, neither the modules nor the history are known: no
                // empty history flashes before the real one.
                PanelStatusCard("正在读取模块…")
            } else {
                if !updater.replaceable.isEmpty {
                    VStack(alignment: .leading, spacing: PanelMetrics.labelToCard) {
                        PanelSectionLabel("模块")
                        VStack(alignment: .leading, spacing: PanelMetrics.cardGap) {
                            ForEach(updater.replaceable) { module in
                                ModuleCard(module: module)
                            }
                        }
                    }
                }
                historyList
            }
            PanelFootnote("只下载经过签名的数据（模型权重、名单和参数），从不下载代码。只在你轻点「检查更新」或「下载并评测」时联网；已连接 VPN 时经隧道。启用的版本保存在本机，可随时恢复内置版本。")
        }
        .task { await loadAndPickFilter() }
    }

    /// Loads the registry; the history opens on 待处理 when something waits for a decision.
    @MainActor
    private func loadAndPickFilter() async {
        await updater.load()
        let modules = updater.modules
        if !choseFilter, updater.history.contains(where: { ModuleHistoryFilter.isPending($0, modules: modules) }) {
            historyFilter = .pending
        }
    }

    // MARK: Update card

    private var updateCard: some View {
        InspectorCard("模块更新") {
            InspectorValueRow("来源", value: updater.source?.host ?? "无效")
            InspectorValueRow("上次检查", value: updater.lastChecked.map { ModuleText.time($0) } ?? "从未检查")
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
            .buttonStyle(PanelButtonStyle(kind: .grey, fullWidth: true))
            .disabled(updater.check.isChecking)
            .padding(.top, Space.xxs)
            // Before the first check 上次检查 already says 从未检查; after it the line is never blank.
            if updater.check != .never {
                resultLine
                    .padding(.horizontal, Space.xxs)
                    .padding(.bottom, Space.xxs)
                    .transition(.opacity)
            }
        }
        .animation(PanelMotion.adaptive(PanelMotion.grow, reduceMotion), value: updater.check)
    }

    /// Never blank once a check ran (VISUAL11 §3.2): what the last check found.
    private var resultLine: some View {
        let line = Self.resultLine(updater.check)
        return Label {
            Text(line.text)
                .fixedSize(horizontal: false, vertical: true)
        } icon: {
            Image(systemName: line.symbol)
        }
        .font(.subheadline)
        .foregroundStyle(line.color)
        .contentTransition(.opacity)
        .accessibilityElement(children: .combine)
    }

    static func resultLine(_ check: ModuleUpdater.CheckState) -> (text: String, symbol: String, color: Color) {
        switch check {
        case .never:
            return ("轻点「检查更新」时才会联网", "network", CuvenColor.panelTextTertiary)
        case .checking:
            return ("正在下载签名的索引", "arrow.down.circle", CuvenColor.panelTextSecondary)
        case .upToDate:
            return ("已是最新", "checkmark.circle.fill", CuvenColor.successText)
        case .updates(let count):
            return ("有 \(count) 个更新", "arrow.down.circle.fill", CuvenColor.panelAccentText)
        case .unavailable(let message):
            return (message, "exclamationmark.triangle.fill", CuvenColor.panelWarningText)
        case .rejected(let message):
            return ("更新索引未通过校验：\(message)", "xmark.shield.fill", CuvenColor.criticalText)
        }
    }

    // MARK: History

    private var historyList: some View {
        let modules = updater.modules
        let history = updater.history
        let events = historyFilter.apply(history, modules: modules)
        let pending = ModuleHistoryFilter.pending.apply(history, modules: modules).count
        return PanelEventList(
            events.map { panelEvent($0, history: history, modules: modules) },
            title: "更新记录",
            subtitle: pending > 0 ? "\(pending) 个待处理 · 只记模块、版本和时间" : "只记模块、版本和时间",
            symbol: "clock.arrow.circlepath",
            filters: ModuleHistoryFilter.allCases.map {
                PanelPillItem($0, title: $0.title, count: $0.apply(history, modules: modules).count)
            },
            filter: Binding(get: { historyFilter }, set: { historyFilter = $0; choseFilter = true }),
            emptyText: historyFilter == .pending ? "没有待处理的版本" : "还没有更新记录"
        )
    }

    private func panelEvent(_ event: ModuleEvent, history: [ModuleEvent], modules: [ModuleEntry]) -> PanelEvent {
        let pending = ModuleHistoryFilter.isPending(event, modules: modules)
        let undoable = ModuleHistoryFilter.undoableActivation(for: event, in: history, modules: modules)
        var card = PanelEvent(id: event.id, title: event.title, meta: ModuleText.meta(event))
        if let text = event.tagText(pending: pending) {
            card.tag = (text, Self.tagStyle(event.kind, pending: pending))
        }
        let busy = updater.activities[event.moduleID] != nil
        if undoable, !busy {
            card.undo = PanelEvent.Action("撤销", systemImage: "arrow.uturn.backward") {
                Task { await updater.rollback(event.moduleID) }
            }
        } else if event.kind == .activated, !undoable {
            // Superseded: a flat chip, never an undo (SD5).
            card.settledNote = "v\(event.to)"
        }
        if pending, updater.comparison(for: event.moduleID) == nil, !busy {
            card.leadingAction = PanelEvent.Action("查看评测", systemImage: "chart.bar.xaxis") {
                Task { await updater.review(event.moduleID, version: event.to) }
            }
        }
        return card
    }

    private static func tagStyle(_ kind: ModuleEvent.Kind, pending: Bool) -> PanelTag.Style {
        switch kind {
        case .activated: .success
        case .rolledBack: .outline
        case .refused: .critical
        case .fallback: .warning
        case .staged: pending ? .warning : .neutral
        case .other: .neutral
        }
    }
}

/// A static inner row of an inspector card (R7): the label on the left, the value on the right,
/// on `panelInner` with the nested radius.
private struct InspectorValueRow: View {
    let title: String
    let value: String

    init(_ title: String, value: String) {
        self.title = title
        self.value = value
    }

    var body: some View {
        ViewThatFits(in: .horizontal) {
            HStack(spacing: Space.s) {
                Text(title)
                    .foregroundStyle(CuvenColor.panelText)
                Spacer(minLength: Space.s)
                Text(value)
                    .foregroundStyle(CuvenColor.panelTextSecondary)
                    .monospacedDigit()
                    .lineLimit(1)
            }
            VStack(alignment: .leading, spacing: Space.xxs) {
                Text(title)
                    .foregroundStyle(CuvenColor.panelText)
                Text(value)
                    .foregroundStyle(CuvenColor.panelTextSecondary)
                    .monospacedDigit()
            }
            .padding(.vertical, Space.xs)
        }
        .font(.body)
        .padding(.horizontal, Space.m)
        .frame(maxWidth: .infinity, minHeight: PanelMetrics.fillRowHeight, alignment: .leading)
        .background(CuvenColor.panelInner, in: PanelRadius.nestedRowShape)
        .accessibilityElement(children: .combine)
    }
}

/// One replaceable module (VISUAL11 §3.2 模型 › module card), or its CompareCard while a staged
/// candidate waits for a decision.
private struct ModuleCard: View {
    let module: ModuleEntry

    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @State private var showsAllNotes = false

    private var updater: ModuleUpdater { ModuleUpdater.shared }

    var body: some View {
        let activity = updater.activities[module.id]
        VStack(alignment: .leading, spacing: PanelMetrics.cardGap) {
            if let failure = updater.failures[module.id] {
                PanelStrip(failure, tone: .critical)
            }
            if let comparison = updater.comparison(for: module.id), let candidate = comparison.candidate,
               activity == nil || activity == .activating {
                CompareCard(
                    CompareCardModel(comparison),
                    symbol: ModuleText.symbol(module.kind),
                    activateTitle: "启用 v\(candidate.version)",
                    activating: activity == .activating,
                    onActivate: { Task { await updater.activate(module.id) } },
                    onDecline: { updater.dismiss(module.id) }
                )
                .transition(.opacity)
            } else {
                card(activity)
                    .transition(.opacity)
            }
        }
        .animation(PanelMotion.adaptive(PanelMotion.grow, reduceMotion), value: activity)
        .animation(PanelMotion.adaptive(PanelMotion.grow, reduceMotion), value: updater.comparison(for: module.id))
    }

    private func card(_ activity: ModuleUpdater.Activity?) -> some View {
        VStack(alignment: .leading, spacing: Space.s) {
            HStack(alignment: .firstTextBaseline, spacing: Space.s) {
                Text(module.title)
                    .font(.headline)
                    .foregroundStyle(CuvenColor.panelText)
                    .fixedSize(horizontal: false, vertical: true)
                    .accessibilityAddTraits(.isHeader)
                Spacer(minLength: Space.xs)
                PanelTag(module.versionChip, style: chipStyle)
            }
            // The chip says which version is in use; a line only adds where a version came from.
            if let statusText {
                Text(statusText)
                    .font(.subheadline)
                    .foregroundStyle(CuvenColor.panelTextSecondary)
                    .fixedSize(horizontal: false, vertical: true)
            }
            if !module.notes.isEmpty {
                notes
            }
            if module.status == .fallback {
                PanelStrip(module.notice.isEmpty ? "启用的版本未通过校验，正在使用内置版本" : module.notice, tone: .warning)
            }
            if undelivered {
                PanelStrip("还没有交给隧道扩展，下次连接仍用之前的版本", tone: .warning, actionTitle: "重试") {
                    Task { await updater.syncExtension() }
                }
            }
            actions(activity)
        }
        .padding(PanelMetrics.cardPadding)
        .frame(maxWidth: .infinity, alignment: .leading)
        .panelSurface(PanelRadius.cardShape)
    }

    private var notes: some View {
        VStack(alignment: .leading, spacing: Space.hair) {
            Text(module.notes)
                .font(.subheadline)
                .foregroundStyle(CuvenColor.panelTextSecondary)
                .lineLimit(showsAllNotes ? nil : 2)
                .fixedSize(horizontal: false, vertical: true)
            if !showsAllNotes, module.notes.count > 48 {
                Button("更多") {
                    withAnimation(PanelMotion.adaptive(PanelMotion.expand, reduceMotion)) { showsAllNotes = true }
                }
                .font(.subheadline.weight(.semibold))
                .foregroundStyle(CuvenColor.panelAccentText)
                .buttonStyle(.plain)
                .frame(minHeight: PanelMetrics.minTapTarget)
                .contentShape(Rectangle())
            }
        }
    }

    /// The action slot: progress in place of the pill while something runs (VISUAL11 §3.2).
    @ViewBuilder
    private func actions(_ activity: ModuleUpdater.Activity?) -> some View {
        if let activity {
            HStack(spacing: Space.xs) {
                ProgressView()
                    .controlSize(.small)
                Text(Self.activityText(activity))
                    .font(.subheadline)
                    .foregroundStyle(CuvenColor.panelTextSecondary)
            }
            .frame(minHeight: PanelMetrics.pillHeight)
            .accessibilityElement(children: .combine)
        } else {
            let update = updater.updates[module.id]
            if update != nil || module.isOnDownloadedVersion {
                HStack(spacing: Space.s) {
                    if let update {
                        Button {
                            Task { await updater.downloadAndEvaluate(module.id) }
                        } label: {
                            PanelPillLabel(updater.isStaged(module.id, version: update.version)
                                           ? "查看 v\(update.version) 的评测" : "下载并评测 v\(update.version)",
                                           systemImage: "arrow.down.circle")
                        }
                        .buttonStyle(PanelButtonStyle(kind: .grey))
                    }
                    if module.isOnDownloadedVersion {
                        Button {
                            Task { await updater.rollback(module.id) }
                        } label: {
                            PanelPillLabel("恢复内置版本", systemImage: "arrow.counterclockwise")
                        }
                        .buttonStyle(PanelButtonStyle(kind: .grey))
                    }
                }
                .padding(.top, Space.xxs)
            }
        }
    }

    /// The module's last change has not reached the tunnel extension (the keychain refused it).
    private var undelivered: Bool { updater.undelivered.contains(module.id) }

    /// 已启用 v2 in success only once the extension has it; the built-in chip stays neutral.
    private var chipStyle: PanelTag.Style {
        guard module.isOnDownloadedVersion else { return .neutral }
        return undelivered ? .warning : .success
    }

    /// When the downloaded version in use was switched to (「今天 12:48 启用」), which the chip does
    /// not say. Nothing for the built-in version, whose chip says it all, nor for a fallback, which
    /// is its warning strip.
    private var statusText: String? {
        guard module.status == .active, module.isOnDownloadedVersion, !undelivered,
              let event = updater.history.first(where: {
                  $0.moduleID == module.id && $0.to == module.activeVersion && ($0.kind == .activated || $0.kind == .rolledBack)
              }),
              let at = event.at else { return nil }
        return ModuleText.time(at) + (event.kind == .activated ? " 启用" : " 撤销后恢复")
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

extension VPNController {
    /// 「立即重新连接」 after a module change (SPEC11 §3.5), or nil when it cannot be offered: only the
    /// restart that keeps traffic blocked (a running always-on tunnel) is.
    var moduleReconnect: (() async -> Void)? {
        canRestartToApplyModules ? { await self.restartToApplyModules() } : nil
    }
}
