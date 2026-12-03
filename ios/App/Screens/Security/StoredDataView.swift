import SwiftUI

/// 诊断与安全 › 诊断 › 本机保存的内容 (DESIGN13 H12): what the app really stores, checked against what
/// it declares (`StorageManifest`) each time the page opens.
///
/// Layout (VISUAL11 §3.2 诊断, SD6–SD9): the verdict card first (「与声明一致」 or 「n 项与声明不符」,
/// when it was checked, ↻ 重新核对), the differences next, then one section per place — 钥匙串,
/// 偏好设置, 文件, 系统 VPN 配置 — with a row per declared entry that exists and the count, and a
/// footnote that says how that place is protected. Names the manifest does not declare are never
/// shown, and no value is ever read. The tunnel extension's own preferences close the page as a
/// note: the app cannot read them.
struct StoredDataView: View {
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    @State private var report: StorageAuditReport?
    @State private var running = false
    @State private var checkedAt: Date?

    var body: some View {
        PanelPage("本机保存的内容", description: "核对本机实际保存的数据是否与声明一致") {
            VStack(alignment: .leading, spacing: PanelMetrics.labelToCard) {
                verdictCard
                PanelFootnote("只读取名称和保护属性，不读取内容，核对结果也不保存")
            }
            if let report {
                if !report.findings.isEmpty {
                    PanelSection("与声明不符") {
                        findingsCard(report.findings)
                    }
                    .transition(.opacity)
                }
                ForEach(StorageAuditReport.Area.allCases, id: \.self) { area in
                    section(area, report: report)
                }
                PanelFootnote(Self.tunnelNote)
            }
        }
        .animation(PanelMotion.adaptive(PanelMotion.grow, reduceMotion), value: report)
        .task { await audit() }
    }

    private func audit() async {
        guard !running else { return }
        running = true
        let inventory = await StorageInventoryReader.read()
        report = StorageAudit.report(inventory, bundleIdentifier: Bundle.main.bundleIdentifier ?? "dev.cuven.vpn")
        checkedAt = Date()
        running = false
    }

    // MARK: Verdict

    /// The 诊断 verdict card's shape (SD9): a glyph, the verdict, when it was checked, then
    /// ↻ 重新核对, disabled while a check runs (SD8). Before the first result the same card holds a
    /// spinner, so nothing moves when the result arrives.
    private var verdictCard: some View {
        PanelCard(.content) {
            VStack(alignment: .leading, spacing: Space.m) {
                HStack(alignment: .firstTextBaseline, spacing: Space.s) {
                    ZStack {
                        if running || report == nil {
                            ProgressView()
                                .controlSize(.small)
                        } else if let report {
                            Image(systemName: report.consistent ? "checkmark.circle.fill" : "exclamationmark.circle.fill")
                                .font(.title3)
                                .foregroundStyle(tint(report))
                        }
                    }
                    .frame(width: 24)
                    .accessibilityHidden(true)
                    VStack(alignment: .leading, spacing: Space.xxs) {
                        Text(report?.headline ?? "正在核对")
                            .font(.headline)
                            .foregroundStyle(CuvenColor.panelText)
                            .fixedSize(horizontal: false, vertical: true)
                        Text(checkedLine)
                            .font(.footnote)
                            .foregroundStyle(CuvenColor.panelTextTertiary)
                    }
                }
                .accessibilityElement(children: .combine)
                Button {
                    Task { await audit() }
                } label: {
                    PanelPillLabel("重新核对", systemImage: "arrow.clockwise")
                }
                .buttonStyle(PanelButtonStyle(kind: .grey))
                .disabled(running)
            }
        }
    }

    private var checkedLine: String {
        guard let checkedAt, !running else { return "读取钥匙串、文件和 VPN 配置" }
        return "上次核对 · " + checkedAt.formatted(date: .omitted, time: .shortened)
    }

    private func tint(_ report: StorageAuditReport) -> Color {
        if report.findings.contains(where: \.isFailure) { return CuvenColor.critical }
        return report.consistent ? CuvenColor.success : CuvenColor.panelWarningText
    }

    // MARK: Differences

    /// Failures first (SD6), each with a 26 pt disc, its title and where (SD7): red ✕ for a secret
    /// that synchronizes or is wrongly protected, the blue ! otherwise (SD2).
    private func findingsCard(_ findings: [StorageAuditReport.Finding]) -> some View {
        PanelCard {
            ForEach(findings.filter(\.isFailure) + findings.filter { !$0.isFailure }) { finding in
                HStack(alignment: .top, spacing: Space.s) {
                    StoredDataDisc(failure: finding.isFailure)
                    VStack(alignment: .leading, spacing: PanelMetrics.rowTextSpacing) {
                        Text(finding.title)
                            .font(.body)
                            .foregroundStyle(CuvenColor.panelText)
                            .monospacedDigit()
                            .fixedSize(horizontal: false, vertical: true)
                        Text(finding.hint)
                            .font(.subheadline)
                            .foregroundStyle(CuvenColor.panelTextSecondary)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                    .frame(maxWidth: .infinity, alignment: .leading)
                }
                .padding(.vertical, PanelMetrics.rowPaddingDouble)
                .frame(maxWidth: .infinity, minHeight: PanelMetrics.rowMinHeight, alignment: .leading)
                .panelRow()
                .accessibilityElement(children: .combine)
            }
        }
    }

    // MARK: Places

    @ViewBuilder
    private func section(_ area: StorageAuditReport.Area, report: StorageAuditReport) -> some View {
        let entries = report.entries(in: area)
        PanelSection(area.title, footnote: footnote(area, report: report)) {
            PanelCard {
                if report.unreadable.contains(area) && entries.isEmpty {
                    PanelRow(PanelRowText(title: Self.unreadableTitle(area)))
                } else if entries.isEmpty {
                    PanelRow(PanelRowText(title: Self.emptyTitle(area)))
                } else {
                    ForEach(entries) { entry in
                        PanelRow(PanelRowText(title: entry.title, description: entry.detail)) {
                            PanelValueText(entry.value)
                        }
                        .accessibilityElement(children: .combine)
                    }
                }
            }
        }
    }

    private func footnote(_ area: StorageAuditReport.Area, report: StorageAuditReport) -> String {
        var parts: [String] = []
        if report.unreadable.contains(area), !report.entries(in: area).isEmpty {
            parts.append(Self.unreadableTitle(area) + "。")
        }
        switch area {
        case .keychain:
            parts.append("都只保存在本机、不同步，首次解锁后可读（对比测试的密钥仅在解锁时可读）。卸载应用不会删除它们，请先用「删除配置和密钥」。")
        case .defaults:
            parts.append("偏好设置文件会进入设备备份。")
            if report.systemDefaults > 0 { parts.append("另有 \(report.systemDefaults) 项是 iOS 写入的。") }
        case .files:
            parts.append("模块文件和对比测试的统计完全保护，锁屏后不可读，也不进入设备备份。")
            if report.systemFiles > 0 {
                parts.append("iOS 另保存了 \(report.systemFiles) 个文件：启动画面和应用切换器的快照、界面状态、缓存和临时文件。")
            }
        case .configuration:
            parts.append("保存在 iOS 的 VPN 设置里，删除配置时一并移除。")
            if report.configurations > 1 { parts.append("共有 \(report.configurations) 份 VPN 配置。") }
        }
        return parts.joined()
    }

    private static func emptyTitle(_ area: StorageAuditReport.Area) -> String {
        switch area {
        case .keychain: "钥匙串中没有本应用的内容"
        case .defaults: "没有保存偏好设置"
        case .files: "没有保存文件"
        case .configuration: "还没有 VPN 配置"
        }
    }

    private static func unreadableTitle(_ area: StorageAuditReport.Area) -> String {
        switch area {
        case .keychain: "钥匙串暂时无法读取，解锁设备后重新核对"
        case .defaults: "偏好设置无法读取"
        case .files: "文件太多，只核对了前 \(StorageInventoryReader.fileLimit) 个"
        case .configuration: "无法读取系统 VPN 配置"
        }
    }

    /// The tunnel extension's own preferences, from the manifest: declared, not checked.
    static var tunnelNote: String {
        let titles = StorageManifest.defaults.filter { $0.site != .app }.map(\.title)
        let list = titles.count > 1
            ? titles.dropLast().joined(separator: "、") + "和" + (titles.last ?? "")
            : titles.joined()
        return "隧道扩展在它自己的偏好设置里保存\(list)。应用读不到那里，所以这些不在核对范围内。"
    }
}

/// A 26 pt filled status disc with a white glyph (SD7): red ✕ for a failure, the blue accent with
/// ! otherwise (SD2: no red for suggestions).
private struct StoredDataDisc: View {
    let failure: Bool

    @ScaledMetric(relativeTo: .body) private var size: CGFloat = 26

    var body: some View {
        Circle()
            .fill(failure ? CuvenColor.critical : CuvenColor.panelAccent)
            .frame(width: min(size, 34), height: min(size, 34))
            .overlay {
                Image(systemName: failure ? "xmark" : "exclamationmark")
                    .font(.footnote.weight(.bold))
                    .foregroundStyle(Color.white)
            }
            .accessibilityHidden(true)
    }
}
