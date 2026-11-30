import Foundation
import NetworkExtension
import SwiftUI

/// Which profile a scanned code becomes.
enum ScanRole: String, Identifiable {
    /// The server Cuven connects to.
    case primary
    /// The other protocol's server, for automatic fallback.
    case alternate

    var id: Self { self }
}

@MainActor
final class VPNController: ObservableObject {
    /// The primary server: from the saved configuration, or from a code scanned since.
    @Published private(set) var server: ServerDetails?
    @Published private(set) var activeTransport: VPNTransport?
    /// nil keeps DNS settings saved by an earlier version that match no preset.
    @Published var dnsPreset: DNSPreset? = .cloudflare
    @Published var automaticFallback = false
    /// 始终开启 in the draft. New profiles from a scan start with it on.
    @Published var alwaysOn = true
    @Published var autoConnect = AutoConnect.off
    @Published var requirePostQuantum = false
    @Published var blockLAN = false
    @Published var preventBypass = true
    @Published var highSecurity = false
    @Published var smartMode = false
    @Published var experimentalShaping = false
    /// The saved profile connects on demand, but on-demand is off: a manual disconnect paused it,
    /// or iOS turned it off, for example when the VPN was disconnected in Settings.
    @Published private(set) var autoConnectPaused = false
    @Published private(set) var hasCredential = false
    @Published private(set) var status = NEVPNStatus.invalid
    @Published private(set) var busy = false
    /// Saved settings are being applied to the running tunnel by restarting it.
    @Published private(set) var applyingSettings = false
    /// The system configuration is being read again. Like `busy`, but without a progress view.
    @Published private(set) var reloading = false
    @Published private(set) var loaded = false
    @Published private(set) var error: String?
    @Published private(set) var notice: String?
    /// The secret of a scanned primary code until it is saved in the keychain. It is never shown.
    @Published private var scannedCredential: String?

    private static let removedSettingsNoticeKey = "RemovedSettingsNoticeShown"
    private static let connectionLostMessage = "VPN 连接已中断。请检查服务器是否在线，或重新扫描二维码。"

    private var manager: NETunnelProviderManager?
    private struct Enrollment {
        let profile: VPNProfile
        let reference: Data
    }

    private var savedProfile: VPNProfile?
    private var savedAutomaticFallback = false
    private var enrollments: [VPNTransport: Enrollment] = [:]
    private var connectionRequested = false
    /// DNS settings of a saved profile that match no preset.
    private var savedCustomDNS: DNSValues?

    var transport: VPNTransport { server?.transport ?? .cuvenWG }

    /// The server the tunnel uses now, or else the primary server.
    var displayedServer: ServerDetails? {
        guard let activeTransport, let enrollment = enrollments[activeTransport] else { return server }
        return ServerDetails(profile: enrollment.profile)
    }

    /// The saved server of the other protocol, which automatic fallback can use.
    var alternateServer: ServerDetails? {
        let other = enrollments.values.first(where: { $0.profile.transport != transport })
        return other.map { ServerDetails(profile: $0.profile) }
    }

    var hasSavedCustomDNS: Bool { savedCustomDNS != nil }

    /// The tunnel is up or coming up.
    var tunnelRunning: Bool {
        status == .connecting || status == .connected || status == .reasserting
    }

    /// The saved configuration has 始终开启 on.
    var savedAlwaysOn: Bool { savedProfile?.alwaysOn == true }

    /// 始终开启 is saved, but on-demand is off because iOS turned it off.
    var alwaysOnPaused: Bool { savedAlwaysOn && autoConnectPaused }

    private var idle: Bool { loaded && !busy && !reloading }

    /// Settings and codes can change while the tunnel is down. With 始终开启 saved they can also
    /// change while it runs: saving restarts the tunnel, and the saved configuration keeps
    /// all-network routing and on-demand on meanwhile.
    var canEdit: Bool {
        guard idle else { return false }
        switch status {
        case .invalid, .disconnected:
            return true
        case .connecting, .connected, .reasserting:
            return savedAlwaysOn
        case .disconnecting:
            return false
        @unknown default:
            return false
        }
    }

    /// Removing the configuration needs a disconnected tunnel.
    var canDelete: Bool {
        idle && (status == .invalid || status == .disconnected)
    }

    var canResume: Bool {
        canEdit && autoConnectPaused && savedProfile != nil
    }

    var canStart: Bool {
        canEdit && server != nil && (hasCredential || hasNewCredential)
    }

    /// An alternate is saved next to a saved primary, so a newly scanned primary is saved first.
    var canScanAlternate: Bool {
        canEdit && savedProfile != nil && scannedCredential == nil
    }

    /// High-security or smart mode is selected in the draft.
    var strict: Bool { highSecurity || smartMode }

    var hasSavedConfiguration: Bool { savedProfile != nil || !enrollments.isEmpty }

    var hasAlternateTransport: Bool {
        guard let draft = try? draftProfile(), let alternate = alternateEnrollment(for: draft) else { return false }
        return draft.allowsFallback(to: alternate.profile)
    }

    private var wantsFallback: Bool {
        automaticFallback && hasAlternateTransport
    }

    var canSave: Bool {
        guard canStart else { return false }
        return hasNewCredential || (try? draftProfile()) != savedProfile ||
            wantsFallback != savedAutomaticFallback || autoConnectPaused
    }

    private var hasNewCredential: Bool { scannedCredential != nil }

    var canStop: Bool {
        !busy && !reloading && tunnelRunning
    }

    func load() async {
        guard !loaded, !busy else { return }
        busy = true
        defer { busy = false }
        do {
            let managers = try await NETunnelProviderManager.loadAllFromPreferences()
            let existing = managers.first(where: Self.isCuven)
            manager = existing ?? NETunnelProviderManager()
            if existing == nil {
                // No Cuven configuration exists (never saved, or removed in Settings), so any
                // credential items are orphans.
                try? KeychainCredential.removeAll()
            }
            if let configuration = existing?.protocolConfiguration as? NETunnelProviderProtocol,
               let values = configuration.providerConfiguration,
               let data = values[TunnelConfiguration.profileKey] as? Data,
               let profile = try? VPNProfile.decode(data) {
                if let reference = Self.credentialReference(in: configuration) {
                    enrollments[profile.transport] = Enrollment(profile: profile, reference: reference)
                }
                let alternateData = values[TunnelConfiguration.alternateProfileKey] as? Data
                if let alternateData,
                   let reference = values[TunnelConfiguration.alternateCredentialKey] as? Data,
                   let alternateProfile = try? VPNProfile.decode(alternateData),
                   alternateProfile.transport != profile.transport {
                    enrollments[alternateProfile.transport] = Enrollment(profile: alternateProfile, reference: reference)
                }
                if VPNProfile.containsRemovedSettings(data) ||
                    alternateData.map(VPNProfile.containsRemovedSettings) == true,
                   !UserDefaults.standard.bool(forKey: Self.removedSettingsNoticeKey) {
                    notice = "早期版本的「阻止应用 UDP」设置已移除。应用 UDP（包括 WebRTC）现在经 VPN 隧道传输，目标站点看到的是 VPN 出口地址。"
                }
                savedProfile = profile
                savedAutomaticFallback = values[TunnelConfiguration.automaticFallbackKey] as? Bool ?? false
                automaticFallback = savedAutomaticFallback
                apply(profile)
                refreshCredential()
                autoConnectPaused = profile.connectsOnDemand && existing?.isOnDemandEnabled == false
            }
            loaded = true
            refreshStatus()
        } catch {
            self.error = "无法读取系统 VPN 配置。\(error.localizedDescription)"
        }
    }

    /// Reads the system configuration again. iOS changes it behind the app's back, for example it
    /// turns on-demand off when the VPN is disconnected in Settings. This shows that state, and
    /// keeps the next save from failing on a stale configuration.
    func reloadConfiguration() async {
        guard loaded, !busy, !reloading, let manager, let profile = savedProfile else { return }
        reloading = true
        defer { reloading = false }
        do {
            try await manager.loadFromPreferences()
        } catch {
            return
        }
        autoConnectPaused = profile.connectsOnDemand && !manager.isOnDemandEnabled
        refreshStatus()
    }

    func dismissNotice() {
        notice = nil
        UserDefaults.standard.set(true, forKey: Self.removedSettingsNoticeKey)
    }

    func refreshStatus() {
        let previous = status
        let next = manager?.connection.status ?? .invalid
        status = next
        if next != .connected { activeTransport = nil }
        switch next {
        case .connected:
            connectionRequested = true
            error = nil
            queryActiveTransport()
        case .disconnected, .invalid:
            // A restart that applies settings stops the tunnel on purpose.
            if connectionRequested && previous != next && !applyingSettings {
                connectionRequested = false
                error = Self.connectionLostMessage
                showLastDisconnectError()
            }
        default:
            break
        }
    }

    /// Replaces the generic message with the reason the tunnel or the system reported, for
    /// example that the extension cannot read the credential.
    private func showLastDisconnectError() {
        guard let connection = manager?.connection else { return }
        connection.fetchLastDisconnectError { [weak self] lastError in
            guard let lastError else { return }
            Task { @MainActor in
                guard let self, self.error == Self.connectionLostMessage,
                      self.status == .disconnected || self.status == .invalid else { return }
                let reported = lastError as NSError
                if reported.domain == TunnelConfiguration.tunnelErrorDomain {
                    self.error = reported.localizedDescription
                } else {
                    self.error = "VPN 连接已中断：\(reported.localizedDescription)"
                }
            }
        }
    }

    private func queryActiveTransport() {
        guard let session = manager?.connection as? NETunnelProviderSession else { return }
        try? session.sendProviderMessage(Data("cuven.active-transport".utf8)) { [weak self] response in
            guard let response, let selected = VPNTransport(rawValue: String(decoding: response, as: UTF8.self)) else {
                return
            }
            Task { @MainActor in
                guard let self, self.status == .connected, self.manager?.connection === session else { return }
                self.activeTransport = selected
            }
        }
    }

    /// Imports a scanned code. Returns nil when it was accepted, or a message for the scanner.
    /// Messages never contain the code, which carries secrets.
    func importCode(_ text: String, role: ScanRole) async -> String? {
        guard canEdit else { return "请先断开 VPN 连接，再导入配置。" }
        let scanned: ScannedConfiguration
        do {
            scanned = try ScannedConfiguration.parse(text)
        } catch {
            return error.localizedDescription
        }
        switch role {
        case .primary:
            usePrimary(scanned)
            return nil
        case .alternate:
            return await saveAlternate(scanned)
        }
    }

    /// Makes a scanned code the primary server. It is saved with the next save or connection.
    private func usePrimary(_ scanned: ScannedConfiguration) {
        // A new code for the same protocol keeps the chosen switches. Another protocol takes the
        // switches saved for it, or the defaults (smart mode for a Cuven code).
        let transport = scanned.server.transport
        if transport != server?.transport {
            if let enrollment = enrollments[transport] {
                applySwitches(enrollment.profile)
            } else {
                resetSwitches(for: scanned.server)
            }
        }
        // While the tunnel runs only an always-on configuration can be saved.
        if tunnelRunning { alwaysOn = true }
        server = scanned.server
        scannedCredential = scanned.credential
        refreshCredential()
        // Report a conflict with the switches now, for example strict modes with a server name.
        do {
            _ = try draftProfile()
            error = nil
        } catch {
            self.error = error.localizedDescription
        }
    }

    /// Saves a scanned code as the other protocol's profile next to the saved primary. It takes
    /// the primary's switches where its server allows them.
    private func saveAlternate(_ scanned: ScannedConfiguration) async -> String? {
        guard let manager, let primaryProfile = savedProfile, let primary = enrollments[primaryProfile.transport],
              scannedCredential == nil else {
            return "请先保存主服务器，再扫描备用服务器。"
        }
        guard scanned.server.transport != primaryProfile.transport else {
            return "备用服务器需要使用另一种协议。主服务器使用 \(primaryProfile.transport.title)。"
        }
        busy = true
        // Only an always-on configuration can be changed while the tunnel runs (canEdit).
        let restarts = tunnelRunning && primaryProfile.alwaysOn
        // The restart keeps on-demand on, as a save does, so iOS blocks traffic meanwhile and
        // starts the tunnel again if the app cannot. This also ends a pause iOS made.
        let onDemand = primaryProfile.connectsOnDemand && (restarts || !autoConnectPaused)
        do {
            let profile = try scanned.server.defaultProfile().withSwitches(of: primaryProfile)
            let previousReference = enrollments[profile.transport]?.reference
            let reference = try KeychainCredential.store(scanned.credential)
            let alternate = Enrollment(profile: profile, reference: reference)
            let fallback = savedAutomaticFallback && primaryProfile.allowsFallback(to: profile)
            do {
                try await writeConfiguration(
                    primary: primary, alternate: alternate, fallback: fallback, onDemand: onDemand,
                    manager: manager
                )
            } catch {
                KeychainCredential.remove(reference: reference)
                throw error
            }
            if let previousReference { KeychainCredential.remove(reference: previousReference) }
            enrollments[profile.transport] = alternate
            savedAutomaticFallback = fallback
            if onDemand { autoConnectPaused = false }
            error = nil
            try await manager.loadFromPreferences()
        } catch {
            busy = false
            refreshStatus()
            return error.localizedDescription
        }
        guard restarts else {
            busy = false
            return nil
        }
        // The code is saved, so the scanner closes now. The restart runs on, still busy, while the
        // main screen shows its progress and reports a failure.
        applyingSettings = true
        Task {
            await self.restartTunnel(manager)
            self.busy = false
        }
        return nil
    }

    func save(connect: Bool) async {
        guard canStart, let manager else { return }
        busy = true
        error = nil
        defer { busy = false }
        let wasRunning = tunnelRunning
        do {
            let profile = try draftProfile()
            // Only an always-on configuration keeps traffic blocked while the tunnel restarts.
            guard !wasRunning || profile.alwaysOn else {
                self.error = "连接期间只能保存开启「始终开启」的设置。请打开「始终开启」，或先断开连接。"
                return
            }
            if profile != savedProfile || hasNewCredential || wantsFallback != savedAutomaticFallback ||
                autoConnectPaused || !manager.isEnabled {
                try await persist(profile, manager: manager)
                if wasRunning {
                    await restartTunnel(manager)
                    return
                }
            }
            refreshStatus()
            if connect && (status == .invalid || status == .disconnected) {
                try startTunnel(manager)
            }
        } catch {
            refreshStatus()
            self.error = error.localizedDescription
        }
    }

    /// Turns on-demand on again after iOS turned it off, for example because the VPN was
    /// disconnected in Settings, and connects. The saved settings stay as they are.
    func resumeOnDemand() async {
        guard canResume, let manager, let profile = savedProfile,
              let primary = enrollments[profile.transport] else { return }
        busy = true
        error = nil
        defer { busy = false }
        do {
            // iOS changed the configuration, so the copy in memory may be stale.
            try await manager.loadFromPreferences()
            try await writeConfiguration(
                primary: primary, alternate: alternateEnrollment(for: profile),
                fallback: savedAutomaticFallback, onDemand: profile.connectsOnDemand, manager: manager
            )
            autoConnectPaused = false
            try await manager.loadFromPreferences()
            refreshStatus()
            if status == .invalid || status == .disconnected {
                try startTunnel(manager)
            }
        } catch {
            refreshStatus()
            self.error = error.localizedDescription
        }
    }

    /// Starts the tunnel and shows it as connecting until iOS reports its status.
    private func startTunnel(_ manager: NETunnelProviderManager) throws {
        try manager.connection.startVPNTunnel()
        connectionRequested = true
        let observed = manager.connection.status
        if observed == .invalid || observed == .disconnected {
            status = .connecting
        } else {
            refreshStatus()
        }
    }

    /// Applies the saved configuration to a running always-on tunnel: stops it, waits until it is
    /// down, and starts it again, unless on-demand has already done so. The saved configuration
    /// keeps all-network routing and on-demand on throughout, so iOS blocks traffic instead of
    /// sending it outside the tunnel.
    private func restartTunnel(_ manager: NETunnelProviderManager) async {
        applyingSettings = true
        defer { applyingSettings = false }
        // The app stops the tunnel on purpose; the stop is not a lost connection.
        connectionRequested = false
        let changes = Self.statusChanges(timeout: .seconds(10))
        manager.connection.stopVPNTunnel()
        var stopping = false
        var restarted = false
        // The first element comes at once, so the status is also checked before any change. The
        // sequence ends at the timeout, and the tunnel is started anyway.
        for await _ in changes {
            let current = manager.connection.status
            if current == .disconnected || current == .invalid { break }
            if current == .disconnecting {
                stopping = true
            } else if stopping && (current == .connecting || current == .connected || current == .reasserting) {
                restarted = true
                break
            }
        }
        refreshStatus()
        if restarted {
            connectionRequested = true
            return
        }
        do {
            try startTunnel(manager)
        } catch {
            refreshStatus()
            self.error = "设置已保存，但无法重新连接 VPN。\(error.localizedDescription)"
        }
    }

    /// One element now and one for every VPN status change, until `timeout` has passed.
    private static func statusChanges(timeout: Duration) -> AsyncStream<Void> {
        AsyncStream { continuation in
            let observer = StatusObserver(
                NotificationCenter.default.addObserver(
                    forName: .NEVPNStatusDidChange, object: nil, queue: .main
                ) { _ in
                    continuation.yield()
                }
            )
            let timer = Task {
                try? await Task.sleep(for: timeout)
                continuation.finish()
            }
            continuation.onTermination = { _ in
                NotificationCenter.default.removeObserver(observer.token)
                timer.cancel()
            }
            continuation.yield()
        }
    }

    /// Stops the tunnel. With 始终开启 saved, the view has asked the user to confirm: the switch
    /// and on-demand are saved off first, so traffic then leaves without the VPN.
    func disconnect() async {
        guard canStop, let manager else { return }
        busy = true
        defer { busy = false }
        error = nil
        if let profile = savedProfile, profile.alwaysOn {
            do {
                try await turnOffAlwaysOn(profile, manager: manager)
            } catch {
                self.error = "无法关闭始终开启，VPN 保持连接。\(error.localizedDescription)"
                return
            }
        } else if manager.isOnDemandEnabled {
            manager.isOnDemandEnabled = false
            do {
                try await manager.saveToPreferences()
                autoConnectPaused = true
            } catch {
                manager.isOnDemandEnabled = true
                self.error = "无法暂停自动连接。\(error.localizedDescription)"
                return
            }
        }
        connectionRequested = false
        manager.connection.stopVPNTunnel()
        refreshStatus()
    }

    /// Saves the configuration with 始终开启 and on-demand off. Everything else stays as saved.
    private func turnOffAlwaysOn(_ profile: VPNProfile, manager: NETunnelProviderManager) async throws {
        guard let saved = enrollments[profile.transport] else { throw CredentialError.missing }
        // iOS may have changed the configuration, so the copy in memory may be stale.
        try await manager.loadFromPreferences()
        let updated = try profile.withAlwaysOn(false)
        let primary = Enrollment(profile: updated, reference: saved.reference)
        let alternate = alternateEnrollment(for: updated)
        try await writeConfiguration(
            primary: primary, alternate: alternate, fallback: savedAutomaticFallback, onDemand: false,
            manager: manager
        )
        enrollments[updated.transport] = primary
        if let alternate { enrollments[alternate.profile.transport] = alternate }
        savedProfile = updated
        alwaysOn = false
        autoConnectPaused = updated.connectsOnDemand
        try? await manager.loadFromPreferences()
    }

    /// Removes the system VPN configuration, then every Cuven item in the keychain.
    func deleteConfiguration() async {
        guard canDelete else { return }
        busy = true
        error = nil
        defer { busy = false }
        do {
            let managers = try await NETunnelProviderManager.loadAllFromPreferences()
            for candidate in managers where Self.isCuven(candidate) {
                try await candidate.removeFromPreferences()
            }
        } catch {
            // Keep the keys while the configuration that refers to them still exists.
            self.error = "无法删除系统 VPN 配置，密钥未删除。\(error.localizedDescription)"
            return
        }
        var failure: String?
        do {
            try KeychainCredential.removeAll()
        } catch {
            // Cuven retries on the next launch, because no configuration refers to the items any more.
            failure = "系统 VPN 配置已删除，但钥匙串中的密钥未能删除。\(error.localizedDescription)"
        }
        manager = NETunnelProviderManager()
        enrollments = [:]
        savedProfile = nil
        savedAutomaticFallback = false
        automaticFallback = false
        autoConnectPaused = false
        hasCredential = false
        connectionRequested = false
        activeTransport = nil
        notice = nil
        scannedCredential = nil
        server = nil
        resetSwitches(for: nil)
        refreshStatus()
        error = failure
    }

    private func persist(_ profile: VPNProfile, manager: NETunnelProviderManager) async throws {
        let previousReference = enrollments[profile.transport]?.reference
        let alternate = alternateEnrollment(for: profile)
        let fallback = automaticFallback && alternate.map { profile.allowsFallback(to: $0.profile) } == true
        let reference: Data
        if let scannedCredential {
            reference = try KeychainCredential.store(scannedCredential)
        } else if let previous = enrollments[profile.transport] {
            // A saved credential only goes to the server it was scanned for.
            guard ServerDetails(profile: profile).matches(previous.profile) else {
                throw CredentialError.reentryRequired
            }
            _ = try KeychainCredential.load(reference: previous.reference)
            reference = previous.reference
        } else {
            throw CredentialError.missing
        }
        do {
            try await writeConfiguration(
                primary: Enrollment(profile: profile, reference: reference), alternate: alternate,
                fallback: fallback, onDemand: profile.connectsOnDemand, manager: manager
            )
        } catch {
            if reference != previousReference { KeychainCredential.remove(reference: reference) }
            throw error
        }
        if let previousReference, previousReference != reference {
            KeychainCredential.remove(reference: previousReference)
        }
        hasCredential = true
        scannedCredential = nil
        enrollments[profile.transport] = Enrollment(profile: profile, reference: reference)
        if let alternate { enrollments[alternate.profile.transport] = alternate }
        savedProfile = profile
        savedAutomaticFallback = fallback
        automaticFallback = fallback
        autoConnectPaused = false
        // The saved data no longer carries removed settings.
        notice = nil
        apply(profile)
        try await manager.loadFromPreferences()
    }

    /// Writes the system VPN configuration. On failure the manager is restored; the caller
    /// removes any credential it stored for this save.
    private func writeConfiguration(
        primary: Enrollment, alternate: Enrollment?, fallback: Bool, onDemand: Bool,
        manager: NETunnelProviderManager
    ) async throws {
        let profileData = try JSONEncoder().encode(primary.profile)
        var providerConfiguration: [String: Any] = [
            TunnelConfiguration.profileKey: profileData,
            TunnelConfiguration.automaticFallbackKey: fallback,
            TunnelConfiguration.credentialKey: primary.reference
        ]
        if let alternate {
            providerConfiguration[TunnelConfiguration.alternateProfileKey] = try JSONEncoder().encode(alternate.profile)
            providerConfiguration[TunnelConfiguration.alternateCredentialKey] = alternate.reference
        }

        // With fallback the tunnel may carry traffic over either profile, so it gets the stricter
        // routing of the two.
        var policyProfiles = [primary.profile]
        if fallback, let alternate { policyProfiles.append(alternate.profile) }
        let routing = TunnelRoutingPolicy(profiles: policyProfiles)

        let configuration = NETunnelProviderProtocol()
        configuration.providerBundleIdentifier = TunnelConfiguration.providerBundleIdentifier
        configuration.serverAddress = primary.profile.endpoint
        configuration.passwordReference = primary.reference
        configuration.providerConfiguration = providerConfiguration
        configuration.includeAllNetworks = routing.includeAllNetworks
        configuration.enforceRoutes = routing.enforceRoutes
        configuration.excludeLocalNetworks = routing.excludeLocalNetworks
        if routing.includeSystemServices {
            configuration.excludeAPNs = false
            configuration.excludeCellularServices = false
        }

        let previous = manager.protocolConfiguration
        let wasEnabled = manager.isEnabled
        let previousDescription = manager.localizedDescription
        let previousRules = manager.onDemandRules
        let wasOnDemandEnabled = manager.isOnDemandEnabled
        manager.protocolConfiguration = configuration
        manager.isEnabled = true
        manager.localizedDescription = "Cuven"
        manager.onDemandRules = primary.profile.onDemandRules
        manager.isOnDemandEnabled = onDemand
        do {
            try await manager.saveToPreferences()
        } catch {
            manager.protocolConfiguration = previous
            manager.isEnabled = wasEnabled
            manager.localizedDescription = previousDescription
            manager.onDemandRules = previousRules
            manager.isOnDemandEnabled = wasOnDemandEnabled
            throw error
        }
    }

    /// The saved profile of the other protocol, with `primary`'s switches where its server
    /// allows them; otherwise as it was saved.
    private func alternateEnrollment(for primary: VPNProfile) -> Enrollment? {
        guard let saved = enrollments.values.first(where: { $0.profile.transport != primary.transport }) else {
            return nil
        }
        guard let aligned = try? saved.profile.withSwitches(of: primary) else { return saved }
        return Enrollment(profile: aligned, reference: saved.reference)
    }

    nonisolated private static func isCuven(_ manager: NETunnelProviderManager) -> Bool {
        (manager.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier
            == TunnelConfiguration.providerBundleIdentifier
    }

    private static func credentialReference(in configuration: NETunnelProviderProtocol) -> Data? {
        configuration.passwordReference
            ?? configuration.providerConfiguration?[TunnelConfiguration.credentialKey] as? Data
    }

    private func draftProfile() throws -> VPNProfile {
        guard let server else { throw ProfileError.endpoint }
        let dns = dnsPreset?.values ?? savedCustomDNS ?? DNSPreset.cloudflare.values
        return try VPNProfile(
            host: server.host, transport: server.transport, wireGuard: server.wireGuard, port: server.port,
            serverName: server.serverName, customDNSServers: dns.servers, useCustomDNS: dns.useCustom,
            autoConnect: autoConnect, requirePostQuantum: requirePostQuantum,
            blockLAN: blockLAN, preventBypass: preventBypass, highSecurity: highSecurity,
            https3Camouflage: server.https3, encryptedDNS: dns.encrypted,
            smartMode: smartMode, certificatePin: server.certificatePin,
            experimentalShaping: experimentalShaping, name: server.name, alwaysOn: alwaysOn
        )
    }

    private func refreshCredential() {
        guard let reference = enrollments[transport]?.reference else {
            hasCredential = false
            return
        }
        hasCredential = (try? KeychainCredential.load(reference: reference)) != nil
    }

    /// Defaults for a new configuration. A Cuven WG code comes from a Cuven server, so it starts
    /// in smart mode, the strictest setting.
    private func resetSwitches(for server: ServerDetails?) {
        alwaysOn = true
        autoConnect = .off
        requirePostQuantum = false
        blockLAN = false
        preventBypass = true
        highSecurity = false
        smartMode = server?.transport == .cuvenWG && server?.https3 == true
        experimentalShaping = false
        dnsPreset = .cloudflare
        savedCustomDNS = nil
    }

    private func apply(_ profile: VPNProfile) {
        server = ServerDetails(profile: profile)
        applySwitches(profile)
    }

    private func applySwitches(_ profile: VPNProfile) {
        alwaysOn = profile.alwaysOn
        autoConnect = profile.autoConnect
        requirePostQuantum = profile.requirePostQuantum
        blockLAN = profile.blockLAN
        preventBypass = profile.preventBypass
        highSecurity = profile.highSecurity
        smartMode = profile.smartMode
        experimentalShaping = profile.experimentalShaping
        let preset = DNSPreset(profile: profile)
        dnsPreset = preset
        savedCustomDNS = preset == nil ? DNSValues(profile: profile) : nil
    }
}

/// A notification observer that a stream's termination handler removes. NotificationCenter
/// removes observers safely from any thread.
private final class StatusObserver: @unchecked Sendable {
    let token: any NSObjectProtocol

    init(_ token: any NSObjectProtocol) {
        self.token = token
    }
}

extension VPNProfile {
    /// The on-demand rules saved with this profile. 始终开启 connects on every network. Otherwise
    /// auto-connect connects on the chosen network type and disconnects on the others.
    var onDemandRules: [NEOnDemandRule] {
        let mode = alwaysOn ? AutoConnect.all : autoConnect
        guard mode != .off else { return [] }
        let connect = NEOnDemandRuleConnect()
        switch mode {
        case .off, .all: connect.interfaceTypeMatch = .any
        case .wifi: connect.interfaceTypeMatch = .wiFi
        case .cellular: connect.interfaceTypeMatch = .cellular
        }
        if mode == .all { return [connect] }
        let disconnect = NEOnDemandRuleDisconnect()
        disconnect.interfaceTypeMatch = .any
        return [connect, disconnect]
    }
}
