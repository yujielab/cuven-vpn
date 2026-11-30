import NetworkExtension
import SwiftUI
import UIKit

@main
struct CuvenApp: App {
    var body: some Scene {
        WindowGroup {
            ConnectionView()
        }
    }
}

private struct ConnectionView: View {
    @StateObject private var vpn = VPNController()
    @State private var showsImport = false
    @State private var confirmsDeletion = false
    @Environment(\.scenePhase) private var scenePhase

    private let accent = Color(red: 0.05, green: 0.48, blue: 0.41)

    var body: some View {
        NavigationStack {
            Form {
                Section {
                    VStack(spacing: 12) {
                        Image(systemName: statusIcon)
                            .font(.system(size: 39, weight: .semibold))
                            .foregroundStyle(accent)
                            .frame(width: 84, height: 84)
                            .background(accent.opacity(0.12), in: Circle())
                            .accessibilityHidden(true)
                        Text(statusTitle)
                            .font(.title2.bold())
                        Text((vpn.activeTransport ?? vpn.transport).title)
                            .font(.subheadline.weight(.semibold))
                            .foregroundStyle(.secondary)
                        if !vpn.displayedHost.isEmpty {
                            Text(vpn.displayedHost)
                                .font(.subheadline.monospaced())
                                .foregroundStyle(.secondary)
                                .multilineTextAlignment(.center)
                                .textSelection(.enabled)
                        }
                        if vpn.busy {
                            ProgressView().accessibilityLabel("正在更新 VPN 配置")
                        }
                        mainButton
                            .buttonStyle(.borderedProminent)
                            .controlSize(.large)
                    }
                    .frame(maxWidth: .infinity)
                    .padding(.vertical, 20)
                    .accessibilityElement(children: .contain)
                }

                if let notice = vpn.notice {
                    Section {
                        Label(notice, systemImage: "info.circle")
                            .font(.subheadline)
                        Button("知道了") { vpn.dismissNotice() }
                    }
                }

                if let error = vpn.error {
                    Section {
                        Label(error, systemImage: "exclamationmark.circle")
                            .foregroundStyle(.red)
                            .font(.subheadline)
                            .accessibilityAddTraits(.updatesFrequently)
                    }
                }

                Section("服务器") {
                    Picker("协议", selection: Binding(get: { vpn.transport }, set: { vpn.selectTransport($0) })) {
                        ForEach(VPNTransport.allCases) { transport in
                            Text(transport.title).tag(transport)
                        }
                    }

                    TextField("服务器地址", text: $vpn.host)
                        .textContentType(.URL)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                        .keyboardType(.URL)
                        .accessibilityLabel("服务器地址")

                    TextField("端口", text: $vpn.port)
                        .keyboardType(.numberPad)
                        .accessibilityLabel("端口")

                    if vpn.transport == .hy2 {
                        SecureField(credentialPlaceholder, text: $vpn.credential)
                            .cuvenSecureInput()
                            .accessibilityLabel("HY2 连接凭据")
                        if vpn.credentialReentryRequired {
                            Text("服务器地址、端口或 TLS 服务器名称已更改。请重新输入连接凭据，已保存的凭据不会发往新的服务器。")
                                .font(.footnote)
                                .foregroundStyle(.orange)
                        }

                        Button {
                            showsImport = true
                        } label: {
                            Label("导入 HY2 链接", systemImage: "link")
                        }
                    } else {
                        TextField("隧道地址，例如 10.66.0.2/32", text: $vpn.tunnelAddresses)
                            .cuvenPlainInput()
                            .accessibilityLabel("Cuven WG 隧道地址")
                        TextField("服务端 WireGuard 公钥", text: $vpn.peerPublicKey)
                            .cuvenPlainInput()
                            .accessibilityLabel("服务端 WireGuard 公钥")
                        SecureField(vpn.hasCredential ? "客户端私钥已保存" : "客户端 WireGuard 私钥", text: $vpn.privateKey)
                            .cuvenSecureInput()
                            .accessibilityLabel("客户端 WireGuard 私钥")
                        SecureField(vpn.hasCredential ? "封装密钥已保存" : "Cuven 封装密钥", text: $vpn.relayKey)
                            .cuvenSecureInput()
                            .accessibilityLabel("Cuven 封装密钥")
                        SecureField("WireGuard 预共享密钥（可选）", text: $vpn.presharedKey)
                            .cuvenSecureInput()
                            .accessibilityLabel("可选的 WireGuard 预共享密钥")
                        Text("Cuven WG 连接配套中继。替换密钥时，请重新填写私钥和封装密钥。")
                            .font(.footnote)
                            .foregroundStyle(.secondary)
                    }
                }
                .disabled(!vpn.canEdit)

                Section {
                    NavigationLink {
                        NetworkSettingsView(vpn: vpn)
                    } label: {
                        Label("连接设置", systemImage: "slider.horizontal.3")
                    }
                    if vpn.canSave {
                        Button(vpn.autoConnectPaused && vpn.autoConnect != .off ? "保存并恢复自动连接" : "保存设置") {
                            Task { await vpn.save(connect: false) }
                        }
                    }
                }

                if vpn.hasSavedConfiguration {
                    Section {
                        Button("删除配置和密钥", role: .destructive) {
                            confirmsDeletion = true
                        }
                        .disabled(!vpn.canEdit)
                    } footer: {
                        Text("从 iOS 移除 Cuven 的 VPN 配置，并删除钥匙串中两种协议的凭据和密钥。需要先断开连接。")
                    }
                }
            }
            .navigationTitle("Cuven")
            .scrollDismissesKeyboard(.interactively)
            .tint(accent)
            .confirmationDialog("删除配置和密钥？", isPresented: $confirmsDeletion, titleVisibility: .visible) {
                Button("删除", role: .destructive) {
                    Task { await vpn.deleteConfiguration() }
                }
                Button("取消", role: .cancel) {}
            } message: {
                Text("将移除系统 VPN 配置，并删除已保存的 HY2 凭据、WireGuard 私钥、预共享密钥和封装密钥。此操作无法撤销。")
            }
            .sheet(isPresented: $showsImport) {
                ImportView { vpn.importURI($0) }
            }
            .task { await vpn.load() }
            .onChange(of: scenePhase) { _, phase in
                if phase == .active { vpn.refreshStatus() }
            }
            .onReceive(NotificationCenter.default.publisher(for: .NEVPNStatusDidChange)) { _ in
                vpn.refreshStatus()
            }
        }
        .cuvenPrivacyCover()
    }

    private var credentialPlaceholder: String {
        if vpn.credentialReentryRequired { return "服务器已更改，请重新输入凭据" }
        return vpn.hasCredential ? "凭据已保存，输入以替换" : "连接凭据"
    }

    @ViewBuilder
    private var mainButton: some View {
        if !vpn.loaded && !vpn.busy {
            Button("重新读取配置") { Task { await vpn.load() } }
        } else if vpn.canStop {
            Button("断开连接", role: .destructive) { Task { await vpn.disconnect() } }
        } else {
            Button("连接 VPN") { Task { await vpn.save(connect: true) } }
                .disabled(!vpn.canStart)
        }
    }

    private var statusTitle: String {
        if !vpn.loaded { return "读取 VPN 配置" }
        switch vpn.status {
        case .invalid, .disconnected: return "未连接"
        case .connecting: return "正在连接"
        case .connected: return "已连接"
        case .reasserting: return "正在重新连接"
        case .disconnecting: return "正在断开"
        @unknown default: return "连接状态未知"
        }
    }

    private var statusIcon: String {
        switch vpn.status {
        case .connected: "lock.shield.fill"
        case .connecting, .reasserting, .disconnecting: "arrow.clockwise"
        default: "shield"
        }
    }
}

private struct NetworkSettingsView: View {
    @ObservedObject var vpn: VPNController

    private static let failClosedNote = "隧道建立后若连接中断，Cuven 保留路由并持续重连，期间流量被丢弃，直到恢复或你断开连接。"
    private static let pinNote = "证书 SHA-256 指纹可选：填写服务器叶证书 DER 的 SHA-256（64 位十六进制，可用冒号分隔）后，证书除需受 iOS 信任外，还必须与指纹一致。服务器更换证书后需同步更新。"

    var body: some View {
        Form {
            Section {
                Toggle("智能模式", isOn: $vpn.smartMode)
            } footer: {
                Text(smartModeFooter)
            }
            .disabled(!vpn.canEdit)

            Section {
                Picker("自动连接", selection: $vpn.autoConnect) {
                    ForEach(AutoConnect.allCases) { mode in Text(mode.title).tag(mode) }
                }
            } footer: {
                if vpn.autoConnectPaused && vpn.autoConnect != .off {
                    Text("手动断开已暂停自动连接。保存设置或重新连接即可恢复。")
                } else {
                    Text("在所选网络类型上，由 iOS 按需连接当前配置的服务器。")
                }
            }
            .disabled(!vpn.canEdit)

            Section {
                Toggle("自动回退协议", isOn: $vpn.automaticFallback)
                    .disabled(!vpn.hasAlternateTransport)
            } footer: {
                Text("两种协议都保存为普通模式，或都保存为智能模式时可启用。普通模式在首选服务器启动失败时尝试另一种协议。智能模式根据本机以往的连接结果选择协议，连续三次重连失败后保留路由并切换协议。所在网络可以通过阻断一种协议促使切换。高安全模式和严格后量子模式保持使用当前协议。")
            }
            .disabled(!vpn.canEdit)

            if vpn.transport == .hy2 {
                Section {
                    TextField("TLS 服务器名称（可选）", text: $vpn.serverName)
                        .cuvenPlainInput()
                        .keyboardType(.URL)
                    certificatePinField
                    if !vpn.smartMode {
                        Toggle("要求后量子密钥交换", isOn: $vpn.requirePostQuantum)
                    }
                } footer: {
                    Text("启用后量子要求时，HY2 只接受 TLS 1.3 的 X25519MLKEM768 混合密钥交换，服务器需要支持该算法。智能模式始终启用此要求。" + Self.pinNote)
                }
                .disabled(!vpn.canEdit)
            }

            if !vpn.smartMode {
                Section {
                    Toggle("高安全模式", isOn: $vpn.highSecurity)
                    if !vpn.highSecurity {
                        Toggle("阻止局域网访问", isOn: $vpn.blockLAN)
                        Toggle("防止应用绕过 VPN", isOn: $vpn.preventBypass)
                    }
                } footer: {
                    if vpn.highSecurity {
                        Text("强制路由、阻止局域网和隧道内 HTTPS DNS。WebRTC 随 VPN 出口通行。服务器需填写 IP。" + Self.failClosedNote)
                    } else {
                        Text("局域网开关控制隧道期间的本地网络访问。防绕过由 iOS 强制路由，部分系统流量仍由 iOS 处理。" + Self.failClosedNote)
                    }
                }
                .disabled(!vpn.canEdit)
            }

            if vpn.transport == .cuvenWG && vpn.strict {
                Section {
                    if !vpn.smartMode {
                        Toggle("HTTPS/3 载体", isOn: $vpn.https3Camouflage)
                    }
                    if vpn.smartMode || vpn.https3Camouflage {
                        TextField("HTTPS 证书域名", text: $vpn.serverName)
                            .cuvenPlainInput()
                            .keyboardType(.URL)
                        certificatePinField
                    }
                } footer: {
                    Text("使用支持 HTTP/3 的 Cuven 中继。服务器端口需与中继一致，证书需受 iOS 信任。智能模式始终使用此载体。" + Self.pinNote)
                }
                .disabled(!vpn.canEdit)
            }

            if vpn.transport == .cuvenWG && vpn.smartMode {
                Section {
                    Toggle("报文大小整形（实验性）", isOn: $vpn.experimentalShaping)
                } footer: {
                    Text("实验性功能，默认关闭。开启后由一个小型神经网络为每个报文选择填充后的大小，使大小分布接近随应用附带的合成示例模型，代价是更多流量。它不参与加密，不能隐藏连接目标、时序或总流量，也未针对真实的流量识别系统验证。模型无法加载时连接失败，不会改用其他填充方式。")
                }
                .disabled(!vpn.canEdit)
            }

            Section {
                if vpn.strict {
                    Toggle("自定义加密 DNS", isOn: $vpn.useEncryptedDNS)
                    if vpn.useEncryptedDNS {
                        TextField("HTTPS DNS URL", text: $vpn.encryptedDNSURL)
                            .cuvenPlainInput()
                            .keyboardType(.URL)
                        TextField("解析器公网 IP，逗号分隔", text: $vpn.encryptedDNSBootstrap)
                            .cuvenPlainInput()
                    } else {
                        LabeledContent("DNS", value: "Cloudflare HTTPS")
                    }
                } else {
                    Toggle("自定义 DNS", isOn: $vpn.useCustomDNS)
                }
                if !vpn.strict && vpn.useCustomDNS {
                    TextField("DNS 地址，逗号分隔", text: $vpn.dns)
                        .cuvenPlainInput()
                        .accessibilityLabel("自定义 DNS 服务器地址")
                }
            } footer: {
                if vpn.strict {
                    Text("HTTPS DNS 经过 VPN 隧道，默认使用 Cloudflare（cloudflare-dns.com）。自定义解析器使用指定 IP 建立连接，并校验 URL 对应的证书。")
                } else {
                    Text("支持 IPv4 和 IPv6 DNS。关闭时使用 Cloudflare 公共 DNS（1.1.1.1），查询经隧道以未加密的 DNS 发往 Cloudflare。启用局域网阻止时请使用公网 DNS。")
                }
            }
            .disabled(!vpn.canEdit)

            if let error = vpn.error {
                Section {
                    Label(error, systemImage: "exclamationmark.circle")
                        .foregroundStyle(.red)
                        .accessibilityAddTraits(.updatesFrequently)
                }
            }

            if vpn.canSave {
                Button(vpn.autoConnectPaused && vpn.autoConnect != .off ? "保存并恢复自动连接" : "保存设置") {
                    Task { await vpn.save(connect: false) }
                }
            }
        }
        .navigationTitle("连接设置")
        .navigationBarTitleDisplayMode(.inline)
        .scrollDismissesKeyboard(.interactively)
    }

    private var smartModeFooter: String {
        let base = "智能模式启用 Cuven 最严格的设置：所有流量经隧道并阻止局域网，DNS 使用隧道内 HTTPS，服务器需填写 IP。HY2 要求后量子密钥交换，Cuven WG 使用 HTTPS/3 载体。加密仍由标准 TLS 1.3 和 WireGuard 完成。网络仍能看到连接目标、流量时序和总量。"
        return base + Self.failClosedNote
    }

    private var certificatePinField: some View {
        TextField("证书 SHA-256 指纹（可选）", text: $vpn.certificatePin)
            .cuvenPlainInput()
            .font(.footnote.monospaced())
            .accessibilityLabel("证书 SHA-256 指纹")
    }
}

private extension View {
    func cuvenPlainInput() -> some View {
        textInputAutocapitalization(.never).autocorrectionDisabled()
    }

    func cuvenSecureInput() -> some View {
        cuvenPlainInput().textContentType(.password).privacySensitive()
    }

    /// Covers the window while the scene is inactive or in the background, so the app switcher
    /// snapshot and screen captures taken then show no settings or links.
    func cuvenPrivacyCover() -> some View {
        modifier(PrivacyCover())
    }
}

private struct PrivacyCover: ViewModifier {
    @Environment(\.scenePhase) private var scenePhase

    func body(content: Content) -> some View {
        content.overlay {
            if scenePhase != .active {
                ZStack {
                    Rectangle().fill(.background)
                    Image(systemName: "lock.shield.fill")
                        .font(.system(size: 44, weight: .semibold))
                        .foregroundStyle(.secondary)
                }
                .ignoresSafeArea()
                .accessibilityHidden(true)
            }
        }
    }
}

private struct ImportView: View {
    @Environment(\.dismiss) private var dismiss
    @State private var uri = ""
    let onImport: (String) -> Bool

    var body: some View {
        NavigationStack {
            Form {
                Section {
                    PasteButton(payloadType: String.self) { strings in
                        guard let text = strings.first else { return }
                        Task { @MainActor in
                            finish(text, pasted: true)
                        }
                    }
                } footer: {
                    Text("从剪贴板直接导入，链接不会显示在屏幕上。粘贴的是 HY2 链接时，Cuven 随后清空剪贴板。")
                }

                Section {
                    SecureField("hysteria2://…", text: $uri)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                        .keyboardType(.URL)
                        .privacySensitive()
                        .accessibilityLabel("HY2 链接")
                } footer: {
                    Text("也可以手动输入。链接包含连接凭据，输入内容不会显示。")
                }
            }
            .navigationTitle("导入 HY2 链接")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("取消") {
                        uri = ""
                        dismiss()
                    }
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button("导入") {
                        finish(uri, pasted: false)
                    }
                    .disabled(uri.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                }
            }
        }
        .cuvenPrivacyCover()
    }

    private func finish(_ text: String, pasted: Bool) {
        _ = onImport(text)
        if pasted { Self.clearPasteboard(after: text) }
        uri = ""
        dismiss()
    }

    /// The link carries the HY2 credential, so it is not left on the clipboard (or Universal
    /// Clipboard). Other pasted text is left alone.
    private static func clearPasteboard(after text: String) {
        let link = text.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard link.hasPrefix("hysteria2://") || link.hasPrefix("hy2://") else { return }
        UIPasteboard.general.items = []
    }
}
