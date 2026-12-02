import SwiftUI
import UIKit
import UniformTypeIdentifiers

/// 设置 › 关于 › 诊断 (RESEARCH7-ipc-verdict §5, SPEC7-diag): the verdict first, then what the app
/// reads locally about its own signature and its extension's (A), how its messages to the tunnel
/// extension ended in this run (B), the tunnel and its configurations (C), and the statistics
/// mailbox, which stands in for the extension heartbeat (D). One screenshot should name why
/// messages fail.
///
/// Everything is read on the device when the page opens and kept in memory; `cuven.ping` is sent
/// once, only while connected. Team identifiers are masked on screen and in the copied text, and
/// no host, address, key, profile name or device identifier is read. 「复制诊断信息」 copies the
/// same text to this device's pasteboard only (no Universal Clipboard), where it expires after
/// 10 minutes; there is no share sheet, no file and no network.
struct DiagnosticsView: View {
    @EnvironmentObject private var vpn: VPNController
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    @State private var model = DiagnosticsModel()
    @State private var copied = false

    /// How long the copied text stays on the pasteboard.
    private static let pasteboardLifetime: TimeInterval = 600

    var body: some View {
        SettingsPage("诊断") {
            PageLead("检查签名是否允许应用与隧道扩展通信，以及本次运行中消息的结果。只在本机读取，不保存，也不离开设备；复制的文字只留在本机剪贴板，10 分钟后清除。团队 ID 只显示首尾两位。")
            if let document = model.document {
                verdict(document)
                ForEach(document.sections, id: \.title) { section in
                    CardSection(section.title) {
                        CuvenCard {
                            ForEach(Array(section.rows.enumerated()), id: \.offset) { _, row in
                                // The ✓ ✗ ⚠ marks are seen and copied; VoiceOver reads them as words.
                                KeyValueRow(row.key, value: row.shownValue, footnote: row.footnote)
                                    .accessibilityLabel(row.spokenText)
                            }
                        }
                    }
                }
            } else {
                Callout("正在读取签名和配置…", tone: .neutral, systemImage: "hourglass")
            }
        }
        .animation(Motion.adaptive(Motion.standard, reduceMotion: reduceMotion), value: model.document == nil)
        .task { await model.refresh(vpn) }
        .task(id: copied) {
            guard copied else { return }
            try? await Task.sleep(for: .seconds(2))
            copied = false
        }
    }

    /// The verdict callout and the copy button under it.
    private func verdict(_ document: DiagnosticsDocument) -> some View {
        VStack(alignment: .leading, spacing: Space.s) {
            Callout(document.verdictLine, tone: Self.tone(document.verdict.level),
                    detail: document.verdict.rule.map { "判定规则 \($0)" })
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
            .buttonStyle(CuvenOutlineButtonStyle(iconLeading: true))
            .accessibilityHint("复制的文字与本页相同，团队 ID 已部分隐藏；只留在本机剪贴板，10 分钟后清除")
        }
    }

    private static func tone(_ level: DiagnosticsVerdict.Level) -> StatusTone {
        switch level {
        case .ok: .success
        case .info: .neutral
        case .warning: .warning
        case .critical: .critical
        }
    }
}
