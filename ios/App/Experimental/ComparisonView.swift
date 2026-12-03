import SwiftUI
import UIKit
import UniformTypeIdentifiers

/// 实验性功能 › 对比测试 (ROADMAP16 §4, field A/B protocol). Before a run: the features that can
/// take part. During a run: which arm the next connection uses, what is still needed, the per-arm
/// table, 拷贝 and 结束对比. The table holds counts and durations only (ComparisonRecorder).
extension ComparisonRecorder {
    /// The app's one recorder, following the app's speed test, kept in Application Support.
    /// A run that counts on one carrier reads it from one `cuven.stats.v1` request.
    static let shared: ComparisonRecorder = {
        let recorder = ComparisonRecorder(speedTest: .shared, store: ComparisonFileStore(),
                                          dayKeys: ComparisonDayKeychain(), catalogue: ExperimentalCatalog.current)
        recorder.statsRequest = {
            let outcome = await VPNController.shared.providerRequest(TunnelStatsSnapshot.messageData,
                                                                     timeout: .seconds(2))
            guard case .snapshot(let snapshot) = StatsReply.classify(outcome) else { return nil }
            return snapshot
        }
        return recorder
    }()
}

struct ComparisonView: View {
    @EnvironmentObject private var vpn: VPNController
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    private var features: [ExperimentalFeature] { ExperimentalCatalog.current }
    @State private var copied = false
    @State private var confirmsEnd = false

    private var recorder: ComparisonRecorder { ComparisonRecorder.shared }

    /// 拷贝 leaves the text on this device's pasteboard only, for 10 minutes.
    private static let pasteboardLifetime: TimeInterval = 600

    var body: some View {
        PanelPage("对比测试",
                  description: "从应用连接时轮流使用 A（现状）和 B（开启所选功能），两次切换至少间隔 10 分钟。") {
            EmptyView()
        } content: {
            if let run = recorder.run {
                runningSection(run)
                tableSection(run)
                actionsSection(run)
            } else {
                choiceSection
            }
        }
        .animation(PanelMotion.adaptive(PanelMotion.grow, reduceMotion), value: recorder.run == nil)
        .confirmationDialog("结束对比？", isPresented: $confirmsEnd, titleVisibility: .visible) {
            Button("结束并清除结果", role: .destructive) {
                recorder.clear()
                copied = false
            }
            Button("取消", role: .cancel) {}
        } message: {
            Text("表格会从本机删除。需要结果请先拷贝。")
        }
    }

    // MARK: Before a run

    private var saved: ExperimentalCatalog.Configuration? {
        vpn.configuredProfile.map {
            ExperimentalCatalog.Configuration(profile: $0, fallback: vpn.configuredAutomaticFallback)
        }
    }

    private var choiceSection: some View {
        let candidates = ExperimentalCatalog.comparable(
            features, saved: saved, savedOn: Set(vpn.configuredProfile?.experiments ?? [])
        )
        let dropped = recorder.droppedRun ? "上次的对比测试所测的功能现在不能对比（例如选择后暂时按 NewReno 运行），它的结果已删除。" : ""
        return PanelSection("选择功能",
                            footnote: dropped + "只列出已保存的配置能使用、且尚未在设置中开启的功能；会阻断流量的功能、以及选择后暂时与现状相同的选项不参与对比。") {
            PanelCard {
                if candidates.isEmpty {
                    PanelRow(PanelRowText(title: "暂无可对比的功能",
                                          description: "可对比的实验性功能加入后会出现在这里。"))
                } else {
                    ForEach(candidates) { feature in
                        PanelButtonRow(feature.title, description: feature.detail) {
                            if let saved = vpn.configuredProfile { recorder.begin(feature, saved: saved) }
                        }
                    }
                }
            }
        }
    }

    // MARK: During a run

    private func runningSection(_ run: ComparisonRun) -> some View {
        PanelSection("进行中") {
            PanelCard {
                PanelRow(PanelRowText(title: run.featureTitle, description: statusLine(run),
                                      descriptionTone: recorder.paused ? .warning : nil)) {
                    PanelStatusPill(pillText(run), tone: run.isComplete ? .success : .neutral,
                                    systemImage: run.isComplete ? "checkmark" : nil)
                }
                if let note = run.armNote {
                    PanelRow(PanelRowText(title: "说明", description: note))
                }
                if !recorder.paused {
                    PanelRow(PanelRowText(title: "下一次连接",
                                          description: "只统计从应用发起的连接；在主屏幕测速会记录到中继的速度。")) {
                        PanelValueText(nextArmText(run))
                    }
                }
            }
        }
    }

    private func statusLine(_ run: ComparisonRun) -> String {
        if recorder.paused { return "设置在对比开始后有改动，已停止统计。拷贝结果后结束对比，再重新开始。" }
        return run.remainingText ?? "已达到要求，可以拷贝结果。"
    }

    private func pillText(_ run: ComparisonRun) -> String {
        if run.isComplete { return "已完成" }
        return recorder.paused ? "已暂停" : "当前 \(run.arm.rawValue.uppercased())"
    }

    /// The arm the next app-started connection gets, and when it changes: 「A · 14:32 起换为 B」.
    /// A clock time, so the text never goes stale while the page stays open.
    private func nextArmText(_ run: ComparisonRun) -> String {
        let now = Date()
        let next = run.nextArm(at: now)
        guard let change = run.armChange(after: now) else { return next.title }
        return "\(next.rawValue.uppercased()) · \(change.formatted(date: .omitted, time: .shortened)) 起换为 \(next.other.rawValue.uppercased())"
    }

    private func tableSection(_ run: ComparisonRun) -> some View {
        let rows = run.rows
        return PanelSection("结果", footnote: "TCP 切换只在「监控」页打开时读取。") {
            PanelCard(.content) {
                Grid(alignment: .leading, horizontalSpacing: Space.m, verticalSpacing: Space.s) {
                    GridRow {
                        Text("")
                        Text(ComparisonArm.a.title)
                        Text(ComparisonArm.b.title)
                    }
                    .font(.footnote.weight(.semibold))
                    .foregroundStyle(CuvenColor.panelTextSecondary)
                    ForEach(rows, id: \.title) { row in
                        GridRow {
                            Text(row.title)
                                .foregroundStyle(CuvenColor.panelTextSecondary)
                            Text(row.a)
                            Text(row.b)
                        }
                        .font(.subheadline)
                        .monospacedDigit()
                        .accessibilityElement(children: .ignore)
                        .accessibilityLabel("\(row.title)，A \(row.a)，B \(row.b)")
                    }
                }
                .foregroundStyle(CuvenColor.panelText)
                .frame(maxWidth: .infinity, alignment: .leading)
            }
        }
    }

    private func actionsSection(_ run: ComparisonRun) -> some View {
        HStack(spacing: Space.s) {
            Button {
                // Not handed to Universal Clipboard, and gone from the pasteboard after a while.
                UIPasteboard.general.setItems(
                    [[UTType.utf8PlainText.identifier: run.report(appVersion: Self.versionText)]],
                    options: [.localOnly: true,
                              .expirationDate: Date().addingTimeInterval(Self.pasteboardLifetime)]
                )
                copied = true
            } label: {
                PanelPillLabel(copied ? "已拷贝" : "拷贝结果", systemImage: copied ? "checkmark" : "doc.on.doc")
            }
            .buttonStyle(PanelButtonStyle(kind: .grey))
            .accessibilityHint("只有计数和时长，没有地址或域名；只留在本机剪贴板，10 分钟后清除")
            Button {
                confirmsEnd = true
            } label: {
                PanelPillLabel("结束对比", systemImage: "xmark")
            }
            .buttonStyle(PanelButtonStyle(kind: .secondary))
        }
        .frame(maxWidth: .infinity, alignment: .leading)
    }

    private static var versionText: String {
        let info = Bundle.main.infoDictionary
        let version = info?["CFBundleShortVersionString"] as? String ?? "—"
        let build = info?["CFBundleVersion"] as? String ?? ""
        return build.isEmpty ? version : "\(version) (\(build))"
    }
}
