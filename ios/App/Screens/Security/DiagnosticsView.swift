import SwiftUI

/// 诊断与安全 › 诊断 (RESEARCH7-ipc-verdict §5, SPEC7-diag, VISUAL11 §3.2 SD6–SD9; formerly
/// 设置 › 关于 › 诊断). The primary surface says only what matters:
/// 1. the verdict card: a status glyph, 「全部正常」 or the verdict, when it was checked, ↻ 重新检查;
/// 2. 需要处理: each failing or doubtful check once, as a 26 pt status disc (red ✕ for a failure,
///    blue ! for a suggestion) with its title and one line on what is wrong or what to do;
/// 3. 「运行正常 (n)」, collapsed: the passing checks as bare ✓ lines;
/// 4. 详细信息, one tap deeper: what the app reads about its own signature and its extension's
///    (A), how its messages to the extension ended in this run (B), the tunnel and its
///    configurations (C), the statistics mailbox (D), and 复制诊断信息; then 本机保存的内容 (the
///    storage audit, DESIGN13 H12) and 扩展资源 (the extension's memory, ROADMAP16 §1.7).
///
/// Everything is read on the device when the section opens and kept in memory; `cuven.ping` is
/// sent once, only while connected. Team identifiers are masked on screen and in the copied text,
/// and no host, address, key, profile name or device identifier is read. 「复制诊断信息」 copies the
/// same text to this device's pasteboard only (no Universal Clipboard), where it expires after
/// 10 minutes; there is no share sheet, no file and no network.
struct DiagnosticsSection: View {
    let model: DiagnosticsModel

    @EnvironmentObject private var vpn: VPNController
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    @State private var checkedAt: Date?
    @State private var showsPassing = false

    var body: some View {
        VStack(alignment: .leading, spacing: PanelMetrics.sectionGap) {
            VStack(alignment: .leading, spacing: PanelMetrics.labelToCard) {
                verdictCard
                PanelFootnote("只在本机读取，不保存")
            }
            if let document = model.document {
                let issues = DiagnosticsChecks.issues(document)
                if !issues.isEmpty {
                    PanelSection("需要处理") {
                        issuesCard(issues)
                    }
                    .transition(.opacity)
                }
                let passing = DiagnosticsChecks.passing(document)
                if !passing.isEmpty {
                    passingCard(passing)
                }
            }
            PanelCard {
                if model.document != nil {
                    PanelLinkRow("详细信息", description: "签名、消息、隧道和统计中转的原始结果",
                                 route: SecurityRoute.diagnosticsDetails)
                }
                PanelLinkRow("本机保存的内容", description: "核对本机实际保存的数据是否与声明一致",
                             route: SecurityRoute.storedData)
                PanelLinkRow("扩展资源", description: "隧道扩展的内存占用、峰值和 Go 堆",
                             route: SecurityRoute.extensionResources)
            }
        }
        .animation(PanelMotion.adaptive(PanelMotion.grow, reduceMotion), value: model.document)
        .task {
            await model.refresh(vpn)
            checkedAt = Date()
        }
    }

    /// The rows with a ✗ or ⚠, failures first, across every block (VISUAL11 SD6: problems first);
    /// the 诊断 count of the segmented control.
    static func problems(_ document: DiagnosticsDocument) -> [DiagnosticsDocument.Row] {
        DiagnosticsChecks.issues(document).map(\.row)
    }

    // MARK: Verdict

    /// The verdict card (VISUAL11 SD9): a status glyph, the verdict, when it was checked, then
    /// ↻ 重新检查, disabled while a check runs (SD8). Before the first result the same card holds a
    /// spinner and 「正在检查」, so nothing moves when the result arrives.
    private var verdictCard: some View {
        let document = model.document
        let running = document == nil || model.refreshing
        return PanelCard(.content) {
            VStack(alignment: .leading, spacing: Space.m) {
                HStack(alignment: .firstTextBaseline, spacing: Space.s) {
                    ZStack {
                        if running {
                            ProgressView()
                                .controlSize(.small)
                        } else if let document {
                            Image(systemName: Self.symbol(document.verdict.level))
                                .font(.title3)
                                .foregroundStyle(Self.tint(document.verdict.level))
                        }
                    }
                    .frame(width: 24)
                    .accessibilityHidden(true)
                    VStack(alignment: .leading, spacing: Space.xxs) {
                        Text(document.map(DiagnosticsChecks.headline) ?? "正在检查")
                            .font(.headline)
                            .foregroundStyle(CuvenColor.panelText)
                            .fixedSize(horizontal: false, vertical: true)
                        Text(checkedLine(running: running))
                            .font(.footnote)
                            .foregroundStyle(CuvenColor.panelTextTertiary)
                    }
                }
                .accessibilityElement(children: .combine)
                Button {
                    Task {
                        await model.refresh(vpn)
                        checkedAt = Date()
                    }
                } label: {
                    PanelPillLabel("重新检查", systemImage: "arrow.clockwise")
                }
                .buttonStyle(PanelButtonStyle(kind: .grey))
                .disabled(running)
            }
        }
    }

    private func checkedLine(running: Bool) -> String {
        if running, model.document == nil { return "读取签名和配置" }
        guard let checkedAt else { return "正在检查" }
        return "上次检查 · " + checkedAt.formatted(date: .omitted, time: .shortened)
    }

    // MARK: Problems

    private func issuesCard(_ issues: [DiagnosticsChecks.Check]) -> some View {
        PanelCard {
            ForEach(issues) { issue in
                HStack(alignment: .top, spacing: Space.s) {
                    DiagnosticsDisc(mark: issue.row.mark ?? .warn)
                    VStack(alignment: .leading, spacing: PanelMetrics.rowTextSpacing) {
                        Text(issue.title)
                            .font(.body)
                            .foregroundStyle(CuvenColor.panelText)
                            .fixedSize(horizontal: false, vertical: true)
                        Text(issue.hint)
                            .font(.subheadline)
                            .foregroundStyle(CuvenColor.panelTextSecondary)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                    .frame(maxWidth: .infinity, alignment: .leading)
                }
                .padding(.vertical, PanelMetrics.rowPaddingDouble)
                .frame(maxWidth: .infinity, minHeight: PanelMetrics.rowMinHeight, alignment: .leading)
                .panelRow()
                .accessibilityElement(children: .ignore)
                .accessibilityLabel(issue.row.spokenText)
            }
        }
    }

    // MARK: Passing

    /// 「运行正常 (n)」, collapsed by default (SD6): bare ✓ lines at a 44 pt pitch.
    private func passingCard(_ passing: [DiagnosticsChecks.Check]) -> some View {
        PanelCard {
            Button {
                withAnimation(PanelMotion.adaptive(PanelMotion.expand, reduceMotion)) { showsPassing.toggle() }
            } label: {
                HStack(spacing: Space.s) {
                    Text("运行正常 (\(passing.count))")
                        .font(.body)
                        .foregroundStyle(CuvenColor.panelText)
                        .monospacedDigit()
                        .frame(maxWidth: .infinity, alignment: .leading)
                    Image(systemName: "chevron.down")
                        .font(.footnote.weight(.semibold))
                        .foregroundStyle(CuvenColor.panelTextTertiary)
                        .rotationEffect(.degrees(showsPassing ? 180 : 0))
                        .accessibilityHidden(true)
                }
                .frame(maxWidth: .infinity, minHeight: PanelMetrics.rowMinHeight, alignment: .leading)
            }
            .buttonStyle(PanelRowButtonStyle())
            .accessibilityValue(showsPassing ? "已展开" : "已收起")
            .panelRow()
            if showsPassing {
                VStack(alignment: .leading, spacing: 0) {
                    ForEach(passing) { check in
                        HStack(spacing: Space.s) {
                            Image(systemName: "checkmark")
                                .font(.body.weight(.semibold))
                                .foregroundStyle(CuvenColor.successText)
                                .frame(width: 26)
                                .accessibilityHidden(true)
                            Text(check.title)
                                .font(.body)
                                .foregroundStyle(CuvenColor.panelText)
                                .fixedSize(horizontal: false, vertical: true)
                                .frame(maxWidth: .infinity, alignment: .leading)
                        }
                        .frame(minHeight: PanelMetrics.minTapTarget)
                        .accessibilityElement(children: .ignore)
                        .accessibilityLabel(check.row.spokenText)
                    }
                }
                .padding(.bottom, Space.xs)
                .transition(reduceMotion ? .opacity : .opacity.combined(with: .move(edge: .top)))
            }
        }
    }

    static func symbol(_ level: DiagnosticsVerdict.Level) -> String {
        switch level {
        case .ok: "checkmark.circle.fill"
        case .info: "info.circle.fill"
        case .warning, .critical: "exclamationmark.circle.fill"
        }
    }

    static func tint(_ level: DiagnosticsVerdict.Level) -> Color {
        switch level {
        case .ok: CuvenColor.success
        case .info: CuvenColor.panelAccent
        case .warning: CuvenColor.panelWarningText
        case .critical: CuvenColor.critical
        }
    }
}

/// A 26 pt filled status disc with a white glyph (SD7): red ✕ for a failure, the blue accent with
/// ! for a suggestion (SD2: no red for suggestions).
private struct DiagnosticsDisc: View {
    let mark: DiagnosticsDocument.Row.Mark

    @ScaledMetric(relativeTo: .body) private var size: CGFloat = 26

    var body: some View {
        Circle()
            .fill(mark == .fail ? CuvenColor.critical : CuvenColor.panelAccent)
            .frame(width: min(size, 34), height: min(size, 34))
            .overlay {
                Image(systemName: mark == .fail ? "xmark" : "exclamationmark")
                    .font(.footnote.weight(.bold))
                    .foregroundStyle(Color.white)
            }
            .accessibilityHidden(true)
    }
}

// MARK: - Details

/// 诊断 › 详细信息: the raw blocks A–D in footnote-sized key/value rows, the verdict with its rule,
/// and 「复制诊断信息」, one tap deeper than the problems (VISUAL11 §3.2).
struct DiagnosticsDetailView: View {
    let model: DiagnosticsModel

    @State private var copied = false

    var body: some View {
        PanelPage("详细信息", description: "只在本机读取，不保存") {
            if let document = model.document {
                PanelCard(.content) {
                    VStack(alignment: .leading, spacing: Space.m) {
                        VStack(alignment: .leading, spacing: Space.xxs) {
                            Text(document.verdictLine)
                                .font(.headline)
                                .foregroundStyle(CuvenColor.panelText)
                                .fixedSize(horizontal: false, vertical: true)
                            if let rule = document.verdict.rule {
                                Text("判定规则 \(rule)")
                                    .font(.footnote)
                                    .foregroundStyle(CuvenColor.panelTextTertiary)
                            }
                        }
                        .accessibilityElement(children: .combine)
                        Button {
                            // Not handed to Universal Clipboard, and gone from the pasteboard after
                            // 10 minutes (DESIGN13 H4).
                            LocalPasteboard.copy(document.text)
                            copied = true
                        } label: {
                            PanelPillLabel(copied ? "已复制" : "复制诊断信息", systemImage: copied ? "checkmark" : "doc.on.doc")
                        }
                        .buttonStyle(PanelButtonStyle(kind: .grey))
                        .accessibilityHint("复制的文字与本页相同，团队 ID 只显示首尾两位；只留在本机剪贴板，10 分钟后清除")
                    }
                }
                ForEach(document.sections, id: \.title) { section in
                    rowsCard(section)
                }
            } else {
                PanelStatusCard("正在读取签名和配置…")
            }
        }
        .task(id: copied) {
            guard copied else { return }
            try? await Task.sleep(for: .seconds(2))
            copied = false
        }
    }

    private func rowsCard(_ section: DiagnosticsDocument.Section) -> some View {
        PanelSection(section.title) {
            VStack(alignment: .leading, spacing: 0) {
                ForEach(Array(section.rows.enumerated()), id: \.offset) { index, row in
                    if index > 0 { PanelDivider() }
                    // The ✓ ✗ ⚠ marks are seen and copied; VoiceOver reads them as words.
                    PageValueRow(row.key, value: row.shownValue, footnote: row.footnote)
                        .accessibilityLabel(row.spokenText)
                }
            }
            .padding(.horizontal, PanelMetrics.cardPadding)
            .panelSurface(PanelRadius.cardShape)
        }
    }
}
