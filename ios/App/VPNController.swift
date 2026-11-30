import Foundation
import NetworkExtension
import SwiftUI

@MainActor
final class VPNController: ObservableObject {
    @Published private(set) var transport = VPNTransport.hy2
    @Published private(set) var activeTransport: VPNTransport?
    @Published var host = ""
    @Published var port = "443"
    @Published var serverName = ""
    @Published var dns = VPNProfile.defaultDNSServers.joined(separator: ", ")
    @Published var credential = ""
    @Published var tunnelAddresses = ""
    @Published var peerPublicKey = ""
    @Published var privateKey = ""
    @Published var relayKey = ""
    @Published var presharedKey = ""
    @Published var useCustomDNS = false
    @Published var automaticFallback = false
    @Published var autoConnect = AutoConnect.off
    @Published var requirePostQuantum = false
    @Published var blockLAN = false
    @Published var preventBypass = true
    @Published var highSecurity = false
    @Published var smartMode = false
    @Published var https3Camouflage = false
    @Published var certificatePin = ""
    @Published var experimentalShaping = false
    @Published var useEncryptedDNS = false
    @Published var encryptedDNSURL = ""
    @Published var encryptedDNSBootstrap = ""
    @Published private(set) var autoConnectPaused = false
    @Published private(set) var hasCredential = false
    @Published private(set) var status = NEVPNStatus.invalid
    @Published private(set) var busy = false
    @Published private(set) var loaded = false
    @Published private(set) var error: String?
    @Published private(set) var notice: String?

    private static let removedSettingsNoticeKey = "RemovedSettingsNoticeShown"

    private var manager: NETunnelProviderManager?
    private struct Enrollment {
        let profile: VPNProfile
        let reference: Data
    }

    private var savedProfile: VPNProfile?
    private var savedAutomaticFallback = false
    private var enrollments: [VPNTransport: Enrollment] = [:]
    private var connectionRequested = false

    var displayedHost: String {
        guard let activeTransport, let enrollment = enrollments[activeTransport] else { return host }
        return enrollment.profile.host
    }

    var canEdit: Bool {
        loaded && !busy && (status == .invalid || status == .disconnected)
    }

    var canStart: Bool {
        canEdit && !host.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty &&
            (hasCredential || hasNewCredential)
    }

    /// High-security or smart mode is selected in the draft.
    var strict: Bool { highSecurity || smartMode }

    var hasSavedConfiguration: Bool { savedProfile != nil || !enrollments.isEmpty }

    var hasAlternateTransport: Bool {
        enrollments.values.contains { enrollment in
            VPNProfile.allowsFallback(
                transport: transport, smartMode: smartMode, highSecurity: highSecurity,
                requirePostQuantum: transport == .hy2 && (requirePostQuantum || smartMode),
                to: enrollment.profile
            )
        }
    }

    /// The saved HY2 credential belongs to the server it was entered for. After the address, port or
    /// TLS name changes it must be entered again, so it is never sent to a different server.
    var credentialReentryRequired: Bool {
        guard transport == .hy2, credential.isEmpty, let saved = enrollments[.hy2]?.profile else { return false }
        let draftHost = VPNProfile.unbracket(host.trimmingCharacters(in: .whitespacesAndNewlines))
        let draftPort = Int(port.trimmingCharacters(in: .whitespaces))
        let name = serverName.trimmingCharacters(in: .whitespacesAndNewlines)
        let draftName: String? = name.isEmpty ? nil : name
        return draftHost != saved.host || draftPort != saved.port || draftName != saved.serverName
    }

    private var wantsFallback: Bool {
        automaticFallback && hasAlternateTransport
    }

    var canSave: Bool {
        guard canStart else { return false }
        return hasNewCredential || (try? draftProfile()) != savedProfile ||
            wantsFallback != savedAutomaticFallback || autoConnectPaused
    }

    private var hasNewCredential: Bool {
        switch transport {
        case .hy2: !credential.isEmpty
        case .cuvenWG: !privateKey.isEmpty || !relayKey.isEmpty || !presharedKey.isEmpty
        }
    }

    var canStop: Bool {
        !busy && (status == .connected || status == .connecting || status == .reasserting)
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
                autoConnectPaused = profile.autoConnect != .off && existing?.isOnDemandEnabled == false
            }
            loaded = true
            refreshStatus()
        } catch {
            self.error = "无法读取系统 VPN 配置。\(error.localizedDescription)"
        }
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
            if connectionRequested && previous != next {
                connectionRequested = false
                error = "VPN 连接已中断。请检查服务器、凭据和 TLS 设置。"
            }
        default:
            break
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

    func selectTransport(_ selected: VPNTransport) {
        guard canEdit, selected != transport else { return }
        transport = selected
        clearCredentials()
        if let enrollment = enrollments[selected] {
            apply(enrollment.profile)
        } else {
            resetDraft(for: selected)
        }
        refreshCredential()
        error = nil
    }

    @discardableResult
    func importURI(_ uri: String) -> Bool {
        guard canEdit else { return false }
        do {
            let result = try VPNProfile.importURI(uri)
            selectTransport(.hy2)
            host = result.profile.host
            port = String(result.profile.port)
            serverName = result.profile.serverName ?? ""
            certificatePin = result.profile.certificatePin ?? ""
            credential = result.credential
            error = nil
            return true
        } catch {
            self.error = error.localizedDescription
            return false
        }
    }

    func save(connect: Bool) async {
        guard canStart, let manager else { return }
        busy = true
        error = nil
        defer { busy = false }
        do {
            let profile = try draftProfile()
            if profile != savedProfile || hasNewCredential || wantsFallback != savedAutomaticFallback ||
                autoConnectPaused || !manager.isEnabled {
                try await persist(profile, manager: manager)
            }
            refreshStatus()
            if connect && (status == .invalid || status == .disconnected) {
                try manager.connection.startVPNTunnel()
                connectionRequested = true
                let observed = manager.connection.status
                if observed == .invalid || observed == .disconnected {
                    status = .connecting
                } else {
                    refreshStatus()
                }
            }
        } catch {
            refreshStatus()
            self.error = error.localizedDescription
        }
    }

    func disconnect() async {
        guard canStop, let manager else { return }
        busy = true
        defer { busy = false }
        error = nil
        if manager.isOnDemandEnabled {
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

    /// Removes the system VPN configuration, then every Cuven item in the keychain.
    func deleteConfiguration() async {
        guard canEdit else { return }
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
        clearCredentials()
        resetDraft(for: transport)
        refreshStatus()
        error = failure
    }

    private func persist(_ profile: VPNProfile, manager: NETunnelProviderManager) async throws {
        let profileData = try JSONEncoder().encode(profile)
        let previous = manager.protocolConfiguration as? NETunnelProviderProtocol
        let previousReference = enrollments[profile.transport]?.reference
        let fallback = wantsFallback
        var providerConfiguration: [String: Any] = [
            TunnelConfiguration.profileKey: profileData,
            TunnelConfiguration.automaticFallbackKey: fallback
        ]
        let alternate = enrollments.values.first(where: { $0.profile.transport != profile.transport })
        if let alternate {
            providerConfiguration[TunnelConfiguration.alternateProfileKey] = try JSONEncoder().encode(alternate.profile)
            providerConfiguration[TunnelConfiguration.alternateCredentialKey] = alternate.reference
        }
        let reference: Data
        if hasNewCredential {
            reference = try KeychainCredential.store(newCredential())
        } else if let previousReference {
            guard !credentialReentryRequired else { throw CredentialError.reentryRequired }
            _ = try KeychainCredential.load(reference: previousReference)
            reference = previousReference
        } else {
            throw CredentialError.missing
        }

        // With fallback the tunnel may carry traffic over either profile, so it gets the stricter
        // routing of the two.
        var policyProfiles = [profile]
        if fallback, let alternate { policyProfiles.append(alternate.profile) }
        let routing = TunnelRoutingPolicy(profiles: policyProfiles)

        let configuration = NETunnelProviderProtocol()
        configuration.providerBundleIdentifier = TunnelConfiguration.providerBundleIdentifier
        configuration.serverAddress = profile.endpoint
        configuration.passwordReference = reference
        providerConfiguration[TunnelConfiguration.credentialKey] = reference
        configuration.providerConfiguration = providerConfiguration
        configuration.includeAllNetworks = routing.includeAllNetworks
        configuration.enforceRoutes = routing.enforceRoutes
        configuration.excludeLocalNetworks = routing.excludeLocalNetworks
        if routing.includeSystemServices {
            configuration.excludeAPNs = false
            configuration.excludeCellularServices = false
        }

        let wasEnabled = manager.isEnabled
        let previousDescription = manager.localizedDescription
        let previousRules = manager.onDemandRules
        let wasOnDemandEnabled = manager.isOnDemandEnabled
        manager.protocolConfiguration = configuration
        manager.isEnabled = true
        manager.localizedDescription = "Cuven"
        manager.onDemandRules = Self.onDemandRules(profile.autoConnect)
        manager.isOnDemandEnabled = profile.autoConnect != .off
        do {
            try await manager.saveToPreferences()
        } catch {
            manager.protocolConfiguration = previous
            manager.isEnabled = wasEnabled
            manager.localizedDescription = previousDescription
            manager.onDemandRules = previousRules
            manager.isOnDemandEnabled = wasOnDemandEnabled
            if reference != previousReference { KeychainCredential.remove(reference: reference) }
            throw error
        }
        if let previousReference, previousReference != reference {
            KeychainCredential.remove(reference: previousReference)
        }
        hasCredential = true
        clearCredentials()
        enrollments[profile.transport] = Enrollment(profile: profile, reference: reference)
        savedProfile = profile
        savedAutomaticFallback = fallback
        automaticFallback = fallback
        autoConnectPaused = false
        // The saved data no longer carries removed settings.
        notice = nil
        apply(profile)
        try await manager.loadFromPreferences()
    }

    private static func onDemandRules(_ mode: AutoConnect) -> [NEOnDemandRule] {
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

    nonisolated private static func isCuven(_ manager: NETunnelProviderManager) -> Bool {
        (manager.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier
            == TunnelConfiguration.providerBundleIdentifier
    }

    private static func credentialReference(in configuration: NETunnelProviderProtocol) -> Data? {
        configuration.passwordReference
            ?? configuration.providerConfiguration?[TunnelConfiguration.credentialKey] as? Data
    }

    private func draftProfile() throws -> VPNProfile {
        let wireGuard: WireGuardProfile?
        if transport == .cuvenWG {
            wireGuard = try WireGuardProfile(
                tunnelAddresses: Self.splitList(tunnelAddresses),
                peerPublicKey: peerPublicKey.trimmingCharacters(in: .whitespacesAndNewlines)
            ).validated()
        } else {
            wireGuard = nil
        }
        let encryptedDNS: EncryptedDNSProfile?
        if strict && useEncryptedDNS {
            let text = encryptedDNSURL.trimmingCharacters(in: .whitespacesAndNewlines)
            guard let url = URL(string: text) else { throw ProfileError.encryptedDNS }
            encryptedDNS = EncryptedDNSProfile(
                url: url, bootstrapServers: Self.splitList(encryptedDNSBootstrap)
            )
        } else {
            encryptedDNS = nil
        }
        // The pin field is shown for HY2 and for the Cuven WG HTTPS/3 carrier only.
        let pinApplies = transport == .hy2 || smartMode || (highSecurity && https3Camouflage)
        let pin = certificatePin.trimmingCharacters(in: .whitespacesAndNewlines)
        return try VPNProfile(
            host: host, transport: transport, wireGuard: wireGuard, port: Int(port.trimmingCharacters(in: .whitespaces)) ?? 0,
            serverName: serverName, customDNSServers: Self.splitList(dns), useCustomDNS: useCustomDNS,
            autoConnect: autoConnect, requirePostQuantum: requirePostQuantum,
            blockLAN: blockLAN, preventBypass: preventBypass, highSecurity: highSecurity,
            https3Camouflage: https3Camouflage, encryptedDNS: encryptedDNS,
            smartMode: smartMode, certificatePin: (pinApplies && !pin.isEmpty) ? pin : nil,
            experimentalShaping: experimentalShaping
        )
    }

    private func newCredential() throws -> String {
        switch transport {
        case .hy2:
            return credential
        case .cuvenWG:
            let preshared = presharedKey.trimmingCharacters(in: .whitespacesAndNewlines)
            return try WireGuardCredential(
                privateKey: privateKey.trimmingCharacters(in: .whitespacesAndNewlines),
                relayKey: relayKey.trimmingCharacters(in: .whitespacesAndNewlines),
                presharedKey: preshared.isEmpty ? nil : preshared
            ).encoded()
        }
    }

    private func clearCredentials() {
        credential = ""
        privateKey = ""
        relayKey = ""
        presharedKey = ""
    }

    private func refreshCredential() {
        guard let reference = enrollments[transport]?.reference else {
            hasCredential = false
            return
        }
        hasCredential = (try? KeychainCredential.load(reference: reference)) != nil
    }

    private static func splitList(_ text: String) -> [String] {
        text.split(whereSeparator: { $0 == "," || $0.isWhitespace }).map(String.init)
    }

    /// Defaults for a protocol without a saved profile.
    private func resetDraft(for selected: VPNTransport) {
        host = ""
        port = String(selected.defaultPort)
        serverName = ""
        dns = VPNProfile.defaultDNSServers.joined(separator: ", ")
        tunnelAddresses = ""
        peerPublicKey = ""
        useCustomDNS = false
        autoConnect = .off
        requirePostQuantum = false
        blockLAN = false
        preventBypass = true
        highSecurity = false
        smartMode = false
        https3Camouflage = false
        certificatePin = ""
        experimentalShaping = false
        useEncryptedDNS = false
        encryptedDNSURL = ""
        encryptedDNSBootstrap = ""
    }

    private func apply(_ profile: VPNProfile) {
        transport = profile.transport
        tunnelAddresses = profile.wireGuard?.tunnelAddresses.joined(separator: ", ") ?? ""
        peerPublicKey = profile.wireGuard?.peerPublicKey ?? ""
        host = profile.host
        port = String(profile.port)
        serverName = profile.serverName ?? ""
        dns = profile.customDNSServers.joined(separator: ", ")
        useCustomDNS = profile.useCustomDNS
        autoConnect = profile.autoConnect
        requirePostQuantum = profile.requirePostQuantum
        blockLAN = profile.blockLAN
        preventBypass = profile.preventBypass
        highSecurity = profile.highSecurity
        smartMode = profile.smartMode
        https3Camouflage = profile.https3Camouflage
        certificatePin = profile.certificatePin ?? ""
        experimentalShaping = profile.experimentalShaping
        useEncryptedDNS = profile.encryptedDNS != nil
        encryptedDNSURL = profile.encryptedDNS?.url.absoluteString ?? ""
        encryptedDNSBootstrap = profile.encryptedDNS?.bootstrapServers.joined(separator: ", ") ?? ""
    }
}
