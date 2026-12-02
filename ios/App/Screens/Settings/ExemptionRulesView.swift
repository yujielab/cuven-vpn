import SwiftUI

/// 例外网络 › 例外规则 (DESIGN6-capture §11.6): every rule, with swipe to delete, tap to edit, multi-select
/// delete in edit mode and 添加. A system `List`, so swipe actions, edit mode and VoiceOver actions behave
/// as everywhere in iOS. Changes reach the running tunnel at once; when they cannot (the signature refuses
/// messages), a removed or changed rule restarts an always-on tunnel, and otherwise the page says the
/// tunnel keeps the old rules until the next connection.
struct ExemptionRulesView: View {
    @EnvironmentObject private var vpn: VPNController
    @Environment(\.editMode) private var editMode
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    @State private var selection = Set<String>()
    @State private var editor: RuleEditorSheet.Mode?
    @State private var confirmsBulkDelete = false

    private var rules: [ExemptionRule] { vpn.exemptions.rules }
    private var editing: Bool { editMode?.wrappedValue.isEditing == true }
    /// A change is still being delivered, or the tunnel restarts with it: the next one waits.
    private var applying: Bool { vpn.exemptionsUpdating || vpn.applyingSettings }

    var body: some View {
        let messagesFailing = ProviderMessageLog.shared.allFailed
        List(selection: $selection) {
            if vpn.exemptionsDeliveryDeferred {
                Section {
                    ExemptionsDeferredCallout()
                        .listRowInsets(EdgeInsets())
                        .listRowBackground(Color.clear)
                        .selectionDisabled()
                }
            }
            if rules.isEmpty {
                Section {
                    VStack(alignment: .leading, spacing: Space.s) {
                        Text("还没有例外规则")
                            .cuvenFont(.rowTitle)
                        Text("点右上角「添加」输入域名，例如 bank.example.com。规则默认包含所有子域名。")
                            .cuvenFont(.rowDetail)
                    }
                    .padding(.vertical, Space.s)
                }
            } else {
                Section {
                    ForEach(rules) { rule in
                        Button {
                            editor = .edit(rule)
                        } label: {
                            RuleRow(rule: rule)
                        }
                        .disabled(editing || applying)
                        .swipeActions(edge: .trailing, allowsFullSwipe: true) {
                            Button(role: .destructive) {
                                Task { await vpn.removeExemptionRules([rule.id]) }
                            } label: {
                                Label("删除", systemImage: "trash")
                            }
                            .disabled(applying)
                        }
                        .tag(rule.id)
                    }
                } footer: {
                    Text(footer)
                }
            }
        }
        .animation(Motion.adaptive(Motion.standard, reduceMotion: reduceMotion), value: vpn.exemptionsDeliveryDeferred)
        .task(id: messagesFailing) {
            // The signature is read once per process, and only once messages keep failing.
            if messagesFailing { await SigningState.shared.load() }
        }
        .listStyle(.insetGrouped)
        .scrollContentBackground(.hidden)
        .background(CuvenColor.canvas.ignoresSafeArea())
        .navigationTitle("例外规则")
        .navigationBarTitleDisplayMode(.inline)
        .toolbar {
            ToolbarItem(placement: .topBarTrailing) {
                if !rules.isEmpty { EditButton() }
            }
            ToolbarItem(placement: .topBarTrailing) {
                Button {
                    editor = .add
                } label: {
                    Label("添加", systemImage: "plus")
                }
                .disabled(editing || applying || rules.count >= ExemptionSettings.maxRules)
            }
            ToolbarItem(placement: .bottomBar) {
                if editing {
                    Button("删除所选（\(selection.count)）", role: .destructive) {
                        confirmsBulkDelete = true
                    }
                    .disabled(selection.isEmpty || applying)
                }
            }
        }
        .sheet(item: $editor) { mode in
            RuleEditorSheet(mode: mode)
                .environmentObject(vpn)
        }
        .confirmationDialog(
            "删除 \(selection.count) 条规则？",
            isPresented: $confirmsBulkDelete,
            titleVisibility: .visible
        ) {
            Button("删除", role: .destructive) {
                let ids = selection
                selection = []
                editMode?.wrappedValue = .inactive
                Task { await vpn.removeExemptionRules(ids) }
            }
        } message: {
            Text("这些域名会改为经过 VPN。")
        }
        .onChange(of: rules) { _, current in
            selection.formIntersection(current.map(\.id))
        }
    }

    /// Promises that direct connections end at once only while changes reach the extension live.
    private var footer: String {
        let limit = "最多 \(ExemptionSettings.maxRules) 条。"
        switch ExemptionDelivery.footer(
            liveUnavailable: vpn.exemptionsLiveDeliveryUnavailable,
            tunnelRunning: vpn.tunnelRunning,
            rulesInEffect: vpn.exemptionsAllowed && vpn.exemptions.enabled,
            alwaysOn: vpn.savedAlwaysOn
        ) {
        case .live:
            return limit + "删除或修改后，已有的直接连接会立即断开，之后改走 VPN。"
        case .restartOnNarrowing:
            return limit + "现在不能即时送达隧道扩展：删除规则或缩小范围后，VPN 会重新连接一次使其生效；其他修改下次连接时生效。"
        case .nextConnection:
            return limit + "现在不能即时送达隧道扩展：删除或修改的规则在断开 VPN 之前仍直接连接，下次连接时生效。"
        }
    }
}

/// One rule: the domain and its scope.
private struct RuleRow: View {
    let rule: ExemptionRule

    var body: some View {
        VStack(alignment: .leading, spacing: Layout.rowTextSpacing) {
            Text(rule.domain)
                .cuvenFont(.rowTitle)
                .lineLimit(2)
                .truncationMode(.middle)
            Text(ExemptionCopy.scope(rule))
                .cuvenFont(.rowDetail)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .contentShape(Rectangle())
        .accessibilityElement(children: .combine)
        .accessibilityHint("编辑规则")
    }
}
