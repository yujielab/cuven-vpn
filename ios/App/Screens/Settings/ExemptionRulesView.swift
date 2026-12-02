import SwiftUI

/// 例外网络 › 例外规则 (DESIGN6-capture §11.6, SPEC11 §2.2): every rule as an R5 letter-tile row, with
/// multi-select filter chips by scope and a 「n / m 条 · 清除」 summary; swipe to delete, tap to
/// edit, multi-select delete in edit mode and 添加. A system `List`, so swipe actions, edit mode and
/// VoiceOver actions behave as everywhere in iOS; it wears the panel canvas and card colours.
/// Changes reach the running tunnel at once; when they cannot (the signature refuses messages), a
/// removed or changed rule restarts an always-on tunnel, and otherwise the page says the tunnel
/// keeps the old rules until the next connection. Tiles are letters: favicons are never fetched.
struct ExemptionRulesView: View {
    @EnvironmentObject private var vpn: VPNController
    @Environment(\.editMode) private var editMode
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    @State private var selection = Set<String>()
    @State private var editor: RuleEditorSheet.Mode?
    @State private var confirmsBulkDelete = false
    @State private var scopes = Set<RuleScope>()
    @State private var titleUnderBar = false
    @State private var barBottom: CGFloat = 0
    /// The core's advisory flags per saved rule, computed when the rules change.
    @State private var risks: [String: ExemptionRisk] = [:]

    /// The filter chips: what a rule covers.
    enum RuleScope: Hashable, CaseIterable {
        case subdomains, exact

        var title: String {
            switch self {
            case .subdomains: "含子域名"
            case .exact: "仅此域名"
            }
        }

        init(_ rule: ExemptionRule) {
            self = rule.exact ? .exact : .subdomains
        }
    }

    private var rules: [ExemptionRule] { vpn.exemptions.rules }
    private var shownRules: [ExemptionRule] { FilterSelection.apply(rules, selection: scopes, key: RuleScope.init) }
    private var editing: Bool { editMode?.wrappedValue.isEditing == true }
    /// A change is still being delivered, or the tunnel restarts with it: the next one waits.
    private var applying: Bool { vpn.exemptionsUpdating || vpn.applyingSettings }

    var body: some View {
        let messagesFailing = ProviderMessageLog.shared.allFailed
        List(selection: $selection) {
            Section {
                PanelPageHeader("例外规则", description: "规则里的域名不经过 VPN，直接连接。")
                    .panelTracksHeader(barBottom: barBottom, $titleUnderBar)
                    .listRowInsets(EdgeInsets(top: Space.xs, leading: 0, bottom: 0, trailing: 0))
                    .listRowBackground(Color.clear)
                    .selectionDisabled()
            }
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
                    VStack(alignment: .leading, spacing: Space.xxs) {
                        Text("还没有例外规则")
                            .font(.body)
                            .foregroundStyle(CuvenColor.panelText)
                        Text("点右上角「添加」输入域名，例如 bank.example.com。规则默认包含所有子域名。")
                            .font(.subheadline)
                            .foregroundStyle(CuvenColor.panelTextSecondary)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                    .padding(.vertical, Space.s)
                    .listRowBackground(CuvenColor.panelCard)
                }
            } else {
                Section {
                    ForEach(shownRules) { rule in
                        Button {
                            editor = .edit(rule)
                        } label: {
                            RuleRow(rule: rule, risk: risks[rule.id] ?? .none)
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
                        .listRowBackground(CuvenColor.panelCard)
                        .tag(rule.id)
                    }
                } header: {
                    filters
                } footer: {
                    Text(footer)
                        .font(.footnote)
                        .foregroundStyle(CuvenColor.panelTextSecondary)
                }
            }
        }
        .animation(PanelMotion.adaptive(PanelMotion.grow, reduceMotion), value: vpn.exemptionsDeliveryDeferred)
        .animation(PanelMotion.adaptive(PanelMotion.quick, reduceMotion), value: scopes)
        .task(id: messagesFailing) {
            // The signature is read once per process, and only once messages keep failing.
            if messagesFailing { await SigningState.shared.load() }
        }
        .listStyle(.insetGrouped)
        .scrollContentBackground(.hidden)
        .panelReportsBarBottom($barBottom)
        .background(CuvenColor.panelCanvas.ignoresSafeArea())
        .modifier(PanelInlineTitle(title: "例外规则", shown: titleUnderBar))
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
        .task(id: rules) {
            // Off the main thread: up to 200 model evaluations.
            let current = rules
            let next = await Task.detached {
                var next: [String: ExemptionRisk] = [:]
                for rule in current { next[rule.id] = ExemptionValidator.risk(rule.domain, exact: rule.exact) }
                return next
            }.value
            if !Task.isCancelled { risks = next }
        }
        .onChange(of: scopes) { _, _ in
            // Never delete a rule the filter hides.
            selection.formIntersection(shownRules.map(\.id))
        }
    }

    /// R5's chips and summary, above the rules.
    private var filters: some View {
        VStack(alignment: .leading, spacing: Space.xxs) {
            MultiFilterPills(
                "按范围筛选",
                items: RuleScope.allCases.map { scope in
                    PanelPillItem(scope, title: scope.title, count: rules.filter { RuleScope($0) == scope }.count)
                },
                selection: $scopes
            )
            FilterSummaryRow(
                shown: shownRules.count, total: rules.count, unit: "条",
                onClear: scopes.isEmpty ? nil : { scopes = [] }
            )
        }
        .textCase(nil)
        .padding(.bottom, Space.xxs)
    }

    /// Promises that direct connections end at once only while changes reach the extension live.
    private var footer: String {
        let checkUnavailable = risks.values.contains { $0.modelUnavailable } ? ExemptionRisk.unavailableText + "。" : ""
        return checkUnavailable + deliveryFooter
    }

    private var deliveryFooter: String {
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

/// One rule: its letter tile, the domain and its scope.
private struct RuleRow: View {
    let rule: ExemptionRule
    let risk: ExemptionRisk

    var body: some View {
        HStack(alignment: .center, spacing: PanelMetrics.iconGap) {
            Text(verbatim: LetterTile.letter(for: rule.domain))
                .font(.subheadline.weight(.semibold))
                .foregroundStyle(CuvenColor.panelTextSecondary)
                .frame(width: PanelMetrics.letterTile, height: PanelMetrics.letterTile)
                .background(CuvenColor.panelCard,
                            in: RoundedRectangle(cornerRadius: PanelRadius.letterTile, style: .continuous))
                .cuvenHairlineRing(RoundedRectangle(cornerRadius: PanelRadius.letterTile, style: .continuous),
                                   color: CuvenColor.panelHairline)
                .accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 2) {
                Text(rule.domain)
                    .font(.body)
                    .foregroundStyle(CuvenColor.panelText)
                    .lineLimit(2)
                    .truncationMode(.middle)
                Text(ExemptionCopy.scope(rule))
                    .font(.subheadline)
                    .foregroundStyle(CuvenColor.panelTextSecondary)
                if let warning = risk.headline {
                    Label(warning, systemImage: "exclamationmark.triangle")
                        .font(.subheadline)
                        .foregroundStyle(CuvenColor.panelWarningText)
                        .lineLimit(2)
                }
            }
            .frame(maxWidth: .infinity, alignment: .leading)
        }
        .padding(.vertical, 2)
        .contentShape(Rectangle())
        .accessibilityElement(children: .combine)
        .accessibilityHint("编辑规则")
    }
}
