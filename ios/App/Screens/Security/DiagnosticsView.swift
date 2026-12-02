import SwiftUI
import UIKit
import UniformTypeIdentifiers

/// 诊断与安全 › 诊断 (RESEARCH7-ipc-verdict §5, SPEC7-diag; formerly 设置 › 关于 › 诊断): the verdict
/// first, then the problems, then what the app reads locally about its own signature and its
/// extension's (A), how its messages to the tunnel extension ended in this run (B), the tunnel and
/// its configurations (C), and the statistics mailbox, which stands in for the extension heartbeat
/// (D). One screenshot should name why messages fail.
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

    @State private var copied = false
    @State private var checkedAt: Date?

    /// How long the copied text stays on the pasteboard.
    private static let pasteboardLifetime: TimeInterval = 600

    var body: some View {
        VStack(alignment: .leading, spacing: PageMetrics.sectionGap) {
            Text("检查签名是否允许应用与隧道扩展通信，以及本次运行中消息的结果。只在本机读取，不保存，也不离开设备；复制的文字只留在本机剪贴板，10 分钟后清除。团队 ID 只显示首尾两位。")
                .font(.footnote)
                .foregroundStyle(PageColor.textSecondary)
                .fixedSize(horizontal: false, vertical: true)
            if let document = model.document {
                verdict(document)
                let problems = Self.problems(document)
                if !problems.isEmpty {
                    rowsCard("需要处理", rows: problems)
                }
                ForEach(document.sections, id: \.title) { section in
                    rowsCard(section.title, rows: section.rows)
                }
            } else {
                HStack(spacing: Space.s) {
                    ProgressView()
                    Text("正在读取签名和配置…")
                        .font(.subheadline)
                        .foregroundStyle(PageColor.textSecondary)
                }
                .pageCard()
            }
        }
        .animation(PageMotion.adaptive(PageMotion.grow, reduceMotion), value: model.document == nil)
        .task {
            await model.refresh(vpn)
            checkedAt = Date()
        }
        .task(id: copied) {
            guard copied else { return }
            try? await Task.sleep(for: .seconds(2))
            copied = false
        }
    }

    /// The rows with a ✗ or ⚠, failures first, across every block (VISUAL11 SD6: problems first).
    static func problems(_ document: DiagnosticsDocument) -> [DiagnosticsDocument.Row] {
        let rows = document.sections.flatMap(\.rows)
        return rows.filter { $0.mark == .fail } + rows.filter { $0.mark == .warn }
    }

    // MARK: Verdict

    /// The verdict line (VISUAL11 SD9): a status glyph, the verdict, when it was checked, then 重新检查
    /// and 复制诊断信息.
    private func verdict(_ document: DiagnosticsDocument) -> some View {
        let level = document.verdict.level
        return VStack(alignment: .leading, spacing: Space.m) {
            HStack(alignment: .firstTextBaseline, spacing: Space.s) {
                Image(systemName: Self.symbol(level))
                    .font(.title3)
                    .foregroundStyle(Self.tint(level))
                    .accessibilityHidden(true)
                VStack(alignment: .leading, spacing: Space.xxs) {
                    Text(document.verdictLine)
                        .font(.headline)
                        .foregroundStyle(PageColor.text)
                        .fixedSize(horizontal: false, vertical: true)
                    Text(checkedLine(rule: document.verdict.rule))
                        .font(.footnote)
                        .foregroundStyle(PageColor.textTertiary)
                }
            }
            .accessibilityElement(children: .combine)
            HStack(spacing: Space.s) {
                Button {
                    Task {
                        await model.refresh(vpn)
                        checkedAt = Date()
                    }
                } label: {
                    Label("重新检查", systemImage: "arrow.clockwise")
                }
                .buttonStyle(PagePillStyle(kind: .secondary, height: PageMetrics.smallPillHeight, fullWidth: false))
                .disabled(model.refreshing)
                Button {
                    // Not handed to Universal Clipboard, and gone from the pasteboard after a while.
                    UIPasteboard.general.setItems(
                        [[UTType.utf8PlainText.identifier: document.text]],
                        options: [.localOnly: true, .expirationDate: Date().addingTimeInterval(Self.pasteboardLifetime)]
                    )
                    copied = true
                } label: {
                    Label(copied ? "已复制" : "复制诊断信息", systemImage: copied ? "checkmark" : "doc.on.doc")
                }
                .buttonStyle(PagePillStyle(kind: .secondary, height: PageMetrics.smallPillHeight, fullWidth: false))
                .accessibilityHint("复制的文字与本页相同，团队 ID 已部分隐藏；只留在本机剪贴板，10 分钟后清除")
            }
        }
        .pageCard()
    }

    private func checkedLine(rule: Int?) -> String {
        var parts: [String] = []
        if let checkedAt {
            parts.append("上次检查 · " + checkedAt.formatted(date: .omitted, time: .shortened))
        }
        if let rule { parts.append("判定规则 \(rule)") }
        return parts.isEmpty ? "正在检查" : parts.joined(separator: " · ")
    }

    // MARK: Rows

    private func rowsCard(_ title: String, rows: [DiagnosticsDocument.Row]) -> some View {
        VStack(alignment: .leading, spacing: PageMetrics.labelToCard) {
            PageSectionLabel(title)
            VStack(alignment: .leading, spacing: 0) {
                ForEach(Array(rows.enumerated()), id: \.offset) { index, row in
                    if index > 0 { PageDivider() }
                    // The ✓ ✗ ⚠ marks are seen and copied; VoiceOver reads them as words.
                    PageValueRow(row.key, value: row.shownValue, footnote: row.footnote)
                        .accessibilityLabel(row.spokenText)
                }
            }
            .padding(.horizontal, PageMetrics.cardPadding)
            .pageCard(padding: nil)
        }
    }

    private static func symbol(_ level: DiagnosticsVerdict.Level) -> String {
        switch level {
        case .ok: "checkmark.circle.fill"
        case .info: "info.circle.fill"
        case .warning, .critical: "exclamationmark.circle.fill"
        }
    }

    private static func tint(_ level: DiagnosticsVerdict.Level) -> Color {
        switch level {
        case .ok: CuvenColor.success
        case .info: PageColor.accent
        case .warning: PageColor.warningText
        case .critical: CuvenColor.critical
        }
    }
}

/// 诊断 as a page of its own, for a push of `SettingsRoute.diagnostics` from a screen that still
/// links there; the app's own links open 诊断与安全 › 诊断 instead (`AppRouter.show`).
struct DiagnosticsView: View {
    @State private var model = DiagnosticsModel()

    var body: some View {
        ScrollView {
            DiagnosticsSection(model: model)
                .padding(.top, Space.xs)
                .padding(.bottom, Layout.pageBottom)
                .frame(maxWidth: Layout.readableWidth, alignment: .leading)
                .frame(maxWidth: .infinity)
        }
        .cuvenScreenMargins()
        .background(PageColor.canvas.ignoresSafeArea())
        .cuvenSoftScrollEdges()
        .cuvenPageTitle("诊断")
    }
}
