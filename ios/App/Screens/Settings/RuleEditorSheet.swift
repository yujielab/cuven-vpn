import SwiftUI

/// 添加规则 / 编辑规则 (DESIGN6-capture §11.7). The only text field in the app: connection details and keys
/// still come only from QR codes, but a domain the user wants to exempt is typed or pasted here. Input is
/// checked live by the core's validator (the same one the tunnel applies), and a rule that can never be
/// added says why.
struct RuleEditorSheet: View {
    enum Mode: Identifiable, Hashable {
        case add
        case edit(ExemptionRule)

        var id: String {
            switch self {
            case .add: "add"
            case .edit(let rule): "edit " + rule.id
            }
        }
    }

    let mode: Mode

    @EnvironmentObject private var vpn: VPNController
    @Environment(\.dismiss) private var dismiss
    @FocusState private var focused: Bool

    @State private var input = ""
    @State private var includeSubdomains = true
    @State private var saving = false

    init(mode: Mode) {
        self.mode = mode
        if case .edit(let rule) = mode {
            _input = State(initialValue: rule.domain)
            _includeSubdomains = State(initialValue: !rule.exact)
        }
    }

    private var check: ExemptionCheck? {
        let trimmed = input.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }
        return ExemptionValidator.check(trimmed, exact: !includeSubdomains, serverHosts: vpn.exemptionServerHosts)
    }

    /// Where the edited rule would already be covered by another rule.
    private var coveredBy: ExemptionRule? {
        guard let rule = check?.rule else { return nil }
        let others = vpn.exemptions.rules.filter { candidate in
            if case .edit(let original) = mode { return candidate != original }
            return true
        }
        return others.first { other in
            !other.exact && other.domain != rule.domain && rule.domain.hasSuffix("." + other.domain)
        } ?? others.first { $0 == rule }
    }

    var body: some View {
        NavigationStack {
            Form {
                Section {
                    TextField("例如 bank.example.com", text: $input)
                        .keyboardType(.URL)
                        .textContentType(.URL)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                        .submitLabel(.done)
                        .focused($focused)
                        .onSubmit(save)
                    Toggle("包含所有子域名", isOn: $includeSubdomains)
                        .tint(CuvenColor.accent)
                } footer: {
                    footer
                }
            }
            .scrollContentBackground(.hidden)
            .background(CuvenColor.canvas.ignoresSafeArea())
            .navigationTitle(isEditing ? "编辑规则" : "添加规则")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("取消") { dismiss() }
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button("保存", action: save)
                        .disabled(check?.allowed != true || saving || vpn.exemptionsUpdating || vpn.applyingSettings)
                }
            }
            .onAppear { focused = true }
        }
        .cuvenPrivacyCover()
    }

    private var isEditing: Bool {
        if case .edit = mode { return true }
        return false
    }

    @ViewBuilder
    private var footer: some View {
        if let check, let reason = check.reason {
            Label(reason, systemImage: "xmark.octagon")
                .foregroundStyle(StatusTone.critical.text)
        } else if let check, check.allowed {
            VStack(alignment: .leading, spacing: Space.xxs) {
                Text(check.exact ? "只有 \(check.domain) 直接连接。" : "\(check.domain) 及其所有子域名直接连接。")
                if let other = coveredBy {
                    Text(other == check.rule ? "这条规则已经存在。" : "已被规则 \(other.domain) 覆盖，保存后会合并。")
                        .foregroundStyle(StatusTone.warning.text)
                }
                if let deferred = deferredNote {
                    Text(deferred)
                        .foregroundStyle(StatusTone.warning.text)
                }
            }
        } else {
            Text("可以粘贴网址，会自动取出域名。以 *. 开头表示包含所有子域名。")
        }
    }

    /// How a saved rule takes effect while changes cannot reach the running extension live: an edit
    /// that drops names the old rule covered restarts an always-on tunnel (`ExemptionDelivery`);
    /// anything else waits for the next connection.
    private var deferredNote: String? {
        guard vpn.tunnelRunning, vpn.exemptionsInEffect, vpn.exemptionsLiveDeliveryUnavailable,
              let rule = check?.rule else { return nil }
        if case .edit(let original) = mode, !rule.includes(original) {
            return vpn.savedAlwaysOn
                ? "现在不能即时送达隧道扩展：保存后 VPN 会重新连接一次使修改生效。"
                : "现在不能即时送达隧道扩展：保存后，原来的规则在断开 VPN 之前仍直接连接，下次连接时生效。"
        }
        return "现在不能即时送达隧道扩展：保存后下次连接时生效。"
    }

    private func save() {
        guard let rule = check?.rule, !saving, !vpn.exemptionsUpdating, !vpn.applyingSettings else { return }
        saving = true
        Task {
            switch mode {
            case .add:
                await vpn.addExemptionRules([rule])
            case .edit(let original):
                await vpn.replaceExemptionRule(original, with: rule)
            }
            saving = false
            dismiss()
        }
    }
}
