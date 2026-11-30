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
    @State private var scanRole: ScanRole?
    @State private var confirmsDeletion = false
    @State private var confirmsDisconnect = false
    @Environment(\.scenePhase) private var scenePhase
    @Environment(\.horizontalSizeClass) private var horizontalSizeClass
    @ScaledMetric(relativeTo: .largeTitle) private var statusIconSize: CGFloat = 84

    private let accent = Color(red: 0.05, green: 0.48, blue: 0.41)
    /// Each column stops growing at a comfortable reading width on wide displays.
    private static let readableColumnWidth: CGFloat = 560

    var body: some View {
        NavigationStack {
            content
                .navigationTitle("Cuven")
                .toolbar {
                    ToolbarItem(placement: .primaryAction) {
                        Button {
                            scanRole = .primary
                        } label: {
                            Label("扫描二维码", systemImage: "qrcode.viewfinder")
                        }
                        .disabled(!vpn.canEdit)
                        .accessibilityIdentifier("scan")
                    }
                }
                .confirmationDialog("删除配置和密钥？", isPresented: $confirmsDeletion, titleVisibility: .visible) {
                    Button("删除", role: .destructive) {
                        Task { await vpn.deleteConfiguration() }
                    }
                    Button("取消", role: .cancel) {}
                } message: {
                    Text("将移除系统 VPN 配置，并删除已保存的 HY2 凭据、WireGuard 私钥、预共享密钥和封装密钥。此操作无法撤销。")
                }
                .alert("断开并关闭始终开启？", isPresented: $confirmsDisconnect) {
                    Button("断开", role: .destructive) {
                        Task { await vpn.disconnect() }
                    }
                    Button("取消", role: .cancel) {}
                } message: {
                    Text("断开连接会关闭「始终开启」。之后流量不经 VPN 直接发出，网站和所在网络会看到你的真实 IP 地址。需要时可重新开启。")
                }
                .sheet(item: $scanRole) { role in
                    QRScannerView(role: role) { code in
                        await vpn.importCode(code, role: role)
                    }
                }
                .task { await vpn.load() }
                .onChange(of: scenePhase) { _, phase in
                    guard phase == .active else { return }
                    vpn.refreshStatus()
                    // iOS may have turned on-demand off meanwhile, for example from Settings.
                    Task { await vpn.reloadConfiguration() }
                }
                .onReceive(NotificationCenter.default.publisher(for: .NEVPNStatusDidChange)) { _ in
                    vpn.refreshStatus()
                    if vpn.status == .disconnected {
                        Task { await vpn.reloadConfiguration() }
                    }
                }
        }
        .tint(accent)
        .cuvenPrivacyCover()
    }

    /// One column when the width is compact (the outer display, Split View, most phones), two
    /// columns when it is regular (the unfolded inner display, iPad, large phones in landscape).
    @ViewBuilder
    private var content: some View {
        if horizontalSizeClass == .regular {
            HStack(alignment: .top, spacing: 0) {
                Form {
                    overview(includesSettingsLink: false)
                }
                .frame(maxWidth: Self.readableColumnWidth)
                Form {
                    SettingsSections(vpn: vpn)
                }
                .frame(maxWidth: Self.readableColumnWidth)
            }
            .frame(maxWidth: .infinity)
            // Fills the margins beside the columns; a shape style ignores the safe area.
            .background(Color(uiColor: .systemGroupedBackground))
        } else {
            Form {
                overview(includesSettingsLink: true)
            }
        }
    }

    @ViewBuilder
    private func overview(includesSettingsLink: Bool) -> some View {
        Section {
            statusPanel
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

        if vpn.alwaysOnPaused {
            Section {
                Label(
                    "始终开启已暂停：iOS 关闭了按需连接，例如在“设置”中断开了 VPN。恢复前 Cuven 不会自动连接，断开时流量不经 VPN 直接发出。",
                    systemImage: "exclamationmark.triangle"
                )
                .font(.subheadline)
                Button("恢复") {
                    Task { await vpn.resumeOnDemand() }
                }
                .disabled(!vpn.canResume)
            }
        }

        if let server = vpn.server {
            Section {
                ServerRows(server: server)
            } header: {
                Text("服务器")
            } footer: {
                Text("服务器信息只能来自二维码。换服务器或更新密钥时，重新扫描即可。")
            }
        }

        if vpn.hasSavedConfiguration {
            Section {
                if let alternate = vpn.alternateServer {
                    ServerRows(server: alternate)
                }
                Button {
                    scanRole = .alternate
                } label: {
                    Label("扫描备用服务器", systemImage: "qrcode.viewfinder")
                }
                .disabled(!vpn.canScanAlternate)
            } header: {
                Text("备用服务器")
            } footer: {
                Text("备用服务器需使用另一种协议，沿用主服务器的开关。先保存主服务器再扫描，开启“自动回退协议”后生效。")
            }
        }

        if includesSettingsLink || vpn.canSave {
            Section {
                if includesSettingsLink {
                    NavigationLink {
                        NetworkSettingsView(vpn: vpn)
                    } label: {
                        Label("连接设置", systemImage: "slider.horizontal.3")
                    }
                }
                if vpn.canSave {
                    Button(vpn.saveTitle) {
                        Task { await vpn.save(connect: false) }
                    }
                }
            }
        }

        if vpn.hasSavedConfiguration {
            Section {
                Button("删除配置和密钥", role: .destructive) {
                    confirmsDeletion = true
                }
                .disabled(!vpn.canDelete)
            } footer: {
                Text("从 iOS 移除 Cuven 的 VPN 配置，并删除钥匙串中两种协议的凭据和密钥。需要先断开连接。")
            }
        }
    }

    private var statusPanel: some View {
        VStack(spacing: 12) {
            Image(systemName: statusIcon)
                .font(.system(size: statusIconSize * 0.46, weight: .semibold))
                .foregroundStyle(accent)
                .frame(width: statusIconSize, height: statusIconSize)
                .background(accent.opacity(0.12), in: Circle())
                .accessibilityHidden(true)
            Text(statusTitle)
                .font(.title2.bold())
            if let server = vpn.displayedServer {
                Text((vpn.activeTransport ?? server.transport).title)
                    .font(.subheadline.weight(.semibold))
                    .foregroundStyle(.secondary)
                Text(server.title)
                    .font(.subheadline.monospaced())
                    .foregroundStyle(.secondary)
                    .multilineTextAlignment(.center)
                    .textSelection(.enabled)
            } else if vpn.loaded {
                Text("扫描服务器提供的二维码，或从照片识别二维码。")
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
                    .multilineTextAlignment(.center)
            }
            if vpn.applyingSettings {
                Text("正在应用设置…")
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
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

    @ViewBuilder
    private var mainButton: some View {
        if !vpn.loaded && !vpn.busy {
            Button("重新读取配置") { Task { await vpn.load() } }
        } else if vpn.tunnelRunning {
            // Stays in place, disabled, while settings are saved or re-read.
            Button("断开连接", role: .destructive) {
                // Disconnecting turns 始终开启 off, which exposes the real IP, so it is confirmed.
                if vpn.savedAlwaysOn {
                    confirmsDisconnect = true
                } else {
                    Task { await vpn.disconnect() }
                }
            }
            .disabled(!vpn.canStop)
        } else if vpn.server == nil {
            Button {
                scanRole = .primary
            } label: {
                Label("扫描二维码", systemImage: "qrcode.viewfinder")
            }
            .disabled(!vpn.canEdit)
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

/// Read-only details of a scanned server. Nothing secret is shown.
private struct ServerRows: View {
    let server: ServerDetails

    var body: some View {
        if let name = server.name {
            LabeledContent("名称", value: name)
        }
        LabeledContent("协议", value: server.protocolTitle)
        LabeledContent("地址") {
            Text(server.endpoint)
                .font(.subheadline.monospaced())
                .textSelection(.enabled)
        }
        LabeledContent("证书", value: certificate)
    }

    private var certificate: String {
        if server.certificatePin != nil { return "按 SHA-256 指纹校验" }
        return server.serverName ?? server.host
    }
}

/// The settings page on compact widths.
private struct NetworkSettingsView: View {
    @ObservedObject var vpn: VPNController

    var body: some View {
        Form {
            SettingsSections(vpn: vpn)

            if vpn.applyingSettings {
                Section {
                    Text("正在应用设置…")
                        .foregroundStyle(.secondary)
                }
            }

            if let error = vpn.error {
                Section {
                    Label(error, systemImage: "exclamationmark.circle")
                        .foregroundStyle(.red)
                        .accessibilityAddTraits(.updatesFrequently)
                }
            }

            if vpn.canSave {
                Button(vpn.saveTitle) {
                    Task { await vpn.save(connect: false) }
                }
            }
        }
        .navigationTitle("连接设置")
        .navigationBarTitleDisplayMode(.inline)
    }
}

/// The switches. They can make a profile stricter than its code requires, never looser: the
/// server, its certificate check and the HTTPS/3 carrier of a Cuven WG code are not switches.
private struct SettingsSections: View {
    @ObservedObject var vpn: VPNController

    private static let failClosedNote = "隧道建立后若连接中断，Cuven 保留路由并持续重连，期间流量被丢弃，直到恢复或你断开连接。"

    var body: some View {
        Section {
            Toggle("智能模式", isOn: $vpn.smartMode)
        } footer: {
            Text(smartModeFooter)
        }
        .disabled(!vpn.canEdit)

        Section {
            // While the tunnel runs it can only be switched on, because only an always-on
            // configuration can be saved then; 断开连接 turns it off after a confirmation.
            Toggle("始终开启", isOn: $vpn.alwaysOn)
                .disabled(vpn.tunnelRunning && vpn.alwaysOn)
            if !vpn.alwaysOn {
                Picker("自动连接", selection: $vpn.autoConnect) {
                    ForEach(AutoConnect.allCases) { mode in Text(mode.title).tag(mode) }
                }
            }
        } footer: {
            Text(onDemandFooter)
        }
        .disabled(!vpn.canEdit)

        Section {
            Toggle("自动回退协议", isOn: $vpn.automaticFallback)
                .disabled(!vpn.hasAlternateTransport)
        } footer: {
            Text("需要另一种协议的备用服务器。两份配置都是普通模式，或都是智能模式时可启用。普通模式在首选服务器启动失败时尝试另一种协议。智能模式根据本机以往的连接结果选择协议，连续三次重连失败后保留路由并切换协议。所在网络可以通过阻断一种协议促使切换。高安全模式和严格后量子模式保持使用当前协议。")
        }
        .disabled(!vpn.canEdit)

        if vpn.transport == .hy2 && !vpn.smartMode {
            Section {
                Toggle("要求后量子密钥交换", isOn: $vpn.requirePostQuantum)
            } footer: {
                Text("启用后，HY2 只接受 TLS 1.3 的 X25519MLKEM768 混合密钥交换，服务器需要支持该算法。智能模式始终启用此要求。")
            }
            .disabled(!vpn.canEdit)
        }

        if !vpn.smartMode {
            Section {
                Toggle("高安全模式", isOn: $vpn.highSecurity)
                if !vpn.highSecurity {
                    Toggle("阻止局域网访问", isOn: $vpn.blockLAN)
                    if vpn.alwaysOn {
                        // 始终开启 forces it on.
                        Toggle("防止应用绕过 VPN", isOn: .constant(true))
                            .disabled(true)
                    } else {
                        Toggle("防止应用绕过 VPN", isOn: $vpn.preventBypass)
                    }
                }
            } footer: {
                if vpn.highSecurity {
                    Text("强制路由、阻止局域网和隧道内 HTTPS DNS。WebRTC 随 VPN 出口通行。服务器地址需为 IP。" + Self.failClosedNote)
                } else {
                    Text("局域网开关控制隧道期间的本地网络访问。防绕过由 iOS 强制路由，部分系统流量仍由 iOS 处理。" + (vpn.alwaysOn ? "始终开启时防绕过保持开启。" : "") + Self.failClosedNote)
                }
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
            Picker("DNS", selection: $vpn.dnsPreset) {
                ForEach(DNSPreset.allCases) { preset in
                    Text(preset.title).tag(Optional(preset))
                }
                if vpn.hasSavedCustomDNS {
                    Text("已保存的自定义 DNS").tag(DNSPreset?.none)
                }
            }
        } footer: {
            if vpn.strict {
                Text("DNS 经隧道以 HTTPS 发往所选服务商。")
            } else {
                Text("DNS 经隧道以未加密的 DNS 发往所选服务商。智能模式和高安全模式改用 HTTPS DNS。")
            }
        }
        .disabled(!vpn.canEdit)
    }

    private var onDemandFooter: String {
        if vpn.alwaysOn {
            let base = "iOS 在所有网络上自动连接，设备重启并解锁后或其他操作后也会自动重连，并强制开启防绕过。重连期间流量被阻断，不会绕过 VPN 直接发出。连接期间也可修改设置和扫描二维码，保存后隧道重新启动。点「断开连接」会关闭始终开启。"
            return vpn.alwaysOnPaused ? "iOS 已暂停按需连接，点「恢复」或保存设置即可恢复。" + base : base
        }
        if vpn.autoConnectPaused && vpn.autoConnect != .off {
            return "手动断开已暂停自动连接。保存设置或重新连接即可恢复。"
        }
        return "在所选网络类型上，由 iOS 按需连接当前配置的服务器。"
    }

    private var smartModeFooter: String {
        let base = "智能模式启用 Cuven 最严格的设置：所有流量经隧道并阻止局域网，DNS 使用隧道内 HTTPS，服务器地址需为 IP。HY2 要求后量子密钥交换，Cuven WG 使用 HTTPS/3 载体。加密仍由标准 TLS 1.3 和 WireGuard 完成。网络仍能看到连接目标、流量时序和总量。"
        return base + Self.failClosedNote
    }
}

private extension VPNController {
    var saveTitle: String {
        // Saving restarts a running always-on tunnel with the new settings.
        if tunnelRunning { return "保存并重新连接" }
        guard autoConnectPaused else { return "保存设置" }
        if alwaysOn { return "保存并恢复始终开启" }
        return autoConnect != .off ? "保存并恢复自动连接" : "保存设置"
    }
}

extension View {
    /// Covers the whole scene while it is inactive or in the background, so the app switcher
    /// snapshot and screen captures taken then show no settings. The cover ignores the safe
    /// area and is applied at the root of each window and sheet, so it fills either display of
    /// a foldable iPhone.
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
