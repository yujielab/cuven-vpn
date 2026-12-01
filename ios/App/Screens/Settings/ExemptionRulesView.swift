import SwiftUI

/// 例外网络 › 例外规则 (DESIGN6-capture §11.6): every rule, with swipe to delete, tap to edit, multi-select
/// delete in edit mode and 添加. A system `List`, so swipe actions, edit mode and VoiceOver actions behave
/// as everywhere in iOS. Changes reach the running tunnel at once.
struct ExemptionRulesView: View {
    @EnvironmentObject private var vpn: VPNController
    @Environment(\.editMode) private var editMode

    @State private var selection = Set<String>()
    @State private var editor: RuleEditorSheet.Mode?
    @State private var confirmsBulkDelete = false

    private var rules: [ExemptionRule] { vpn.exemptions.rules }
    private var editing: Bool { editMode?.wrappedValue.isEditing == true }

    var body: some View {
        List(selection: $selection) {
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
                        .disabled(editing)
                        .swipeActions(edge: .trailing, allowsFullSwipe: true) {
                            Button(role: .destructive) {
                                Task { await vpn.removeExemptionRules([rule.id]) }
                            } label: {
                                Label("删除", systemImage: "trash")
                            }
                        }
                        .tag(rule.id)
                    }
                } footer: {
                    Text("最多 \(ExemptionSettings.maxRules) 条。删除或修改后，已有的直接连接会立即断开，之后改走 VPN。")
                }
            }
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
                .disabled(editing || rules.count >= ExemptionSettings.maxRules)
            }
            ToolbarItem(placement: .bottomBar) {
                if editing {
                    Button("删除所选（\(selection.count)）", role: .destructive) {
                        confirmsBulkDelete = true
                    }
                    .disabled(selection.isEmpty)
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
