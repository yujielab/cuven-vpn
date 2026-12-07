import Foundation
import Network
import NetworkExtension
import SwiftUI
import UserNotifications

/// Which profile a scanned code becomes.
enum ScanRole: String, Identifiable {
    /// The server Cuven Solomon connects to.
    case primary
    /// The other protocol's server, for automatic fallback.
    case alternate

    var id: Self { self }
}

@MainActor
final class VPNController: ObservableObject {
    /// The one controller of the app. Every screen reads it from the environment; nothing else
    /// creates a VPNController.
    static let shared = VPNController()

    /// The primary server: from the saved configuration, or from a code scanned since.
    @Published private(set) var server: ServerDetails?
    @Published private(set) var activeTransport: VPNTransport?
    /// Connected with automatic fallback saved, and the extension did not say which protocol it
    /// runs: screens show 「未知」 instead of assuming the primary (RESEARCH7-ipc-code §6.3).
    @Published private(set) var activeTransportUnknown = false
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
    /// 实验性功能 without a field of their own (VPNProfile.experiments).
    @Published var experiments: Set<String> = []
    /// 流量混淆 in the draft. Saving follows the other switches: edited while disconnected, or
    /// saved and applied by restarting an always-on tunnel.
    @Published var obfuscationLevel = ObfuscationLevel.balanced
    /// 传输方式 in the draft; saved and applied like 流量混淆. Only Cuven Solomon over HTTPS/3 uses it.
    @Published var transportPreference = TransportPreference.auto
    /// The saved profile connects on demand, but on-demand is off: a manual disconnect paused it,
    /// or iOS turned it off, for example when the VPN was disconnected in Settings.
    @Published private(set) var autoConnectPaused = false
    @Published private(set) var hasCredential = false
    @Published private(set) var status = NEVPNStatus.invalid {
        didSet {
            if status != oldValue { statusChangedAt = Date() }
        }
    }
    /// When `status` last changed, as this process saw it. The hero uses it to tell a short
    /// reconnect from a lasting block, and it survives screen and shell changes.
    @Published private(set) var statusChangedAt = Date()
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
    /// The status notification preferences (通用 › 通知). They are not part of the VPN draft:
    /// changing them never needs a save and never restarts the tunnel.
    @Published private(set) var notificationPreferences = NotificationPreferencesStore().load() ?? NotificationPreferences()
    /// What iOS allows for Cuven Solomon's notifications, refreshed on demand.
    @Published private(set) var notificationSystemStatus = NotificationSystemStatus.unknown
    /// The notification preferences are being written into the saved configuration.
    @Published private(set) var syncingNotifications = false
    /// A multi-device code being registered, or the outcome the scanner shows. nil otherwise.
    @Published private(set) var deviceRegistration: DeviceRegistrationPhase?
    /// 例外网络 (设置 › 隐私与流量 › 例外网络). Not part of the VPN draft or of any QR code: rule edits
    /// reach the running tunnel without a restart; only the switch restarts it (new DNS settings).
    @Published private(set) var exemptions = ExemptionSettingsStore().load() ?? ExemptionSettings()
    /// A note for the 例外网络 page, for example after leaving high security mode turned it off.
    @Published private(set) var exemptionsNotice: String?
    /// The running extension did not get the current exemption settings (the live message failed)
    /// and the app could not restart the tunnel with them: it keeps the old rules until the next
    /// connection. 例外网络 and 例外规则 say so (`exemptionsDeferredNotice`).
    @Published private(set) var exemptionsDeliveryDeferred = false
    /// An exemption change is being delivered to the extension.
    @Published private(set) var exemptionsUpdating = false
    /// The exemption settings are being written into the saved configuration.
    @Published private(set) var syncingExemptions = false
    /// 追踪器拦截's remembered 放行 (`TrackerSettings`): sent live to the running shield, kept here,
    /// and written into the saved configuration while the tunnel is down (TrackerShieldDelivery.swift).
    @Published var trackerSettings = TrackerSettingsStore().load() ?? TrackerSettings()
    /// The revision of the 放行 list in the saved provider configuration.
    var providerTrackersRevision: Int64 = 0
    @Published var syncingTrackers = false
    /// 追踪器拦截 as the user set it in the draft; nil follows D-11's default for the draft
    /// (on where 防止应用绕过 VPN is in force).
    @Published var trackerBlockingChoice: Bool?
    /// The mailbox key K is being written into a saved configuration that has none (SPEC8-mailbox).
    @Published private(set) var syncingMailboxKey = false
    /// A re-signed install: iOS returned this app's configuration without its providerConfiguration,
    /// and `load` read it from the keychain mirror it verified (`ConfigurationMirror.bound`). Then
    /// the per-key syncs cannot patch the configuration, provider messages are refused, and changes
    /// reach the extension only with the next connection (重新连接).
    @Published private(set) var configurationFromMirror = false
    /// That mirror (version 2: with K and 例外网络; version 1: without), until the next `load`.
    private(set) var adoptedMirror: ConfigurationMirror?
    /// TunnelCrack LocalNet: the current Wi-Fi or wired network's `LocalNetworkGuard` verdict, which
    /// the saved routing follows (`applyLocalNetworkGuardIfNeeded`).
    @Published private(set) var localNetworkVerdict: LocalNetworkGuard.Verdict = .unknown
    private var localNetworkMonitor: NWPathMonitor?

    private static let removedSettingsNoticeKey = "RemovedSettingsNoticeShown"
    /// Set when 删除配置 removed the configurations but not every key; the next launch without a
    /// configuration finishes the job.
    private static let pendingCredentialWipeKey = "PendingCredentialWipe"
    private static let connectionLostMessage = "VPN 连接已中断。请检查服务器是否在线，或重新扫描二维码。"

    private var manager: NETunnelProviderManager?
    /// Other Cuven configurations `load` found next to `manager`. The next successful save removes
    /// them, as 删除配置 would, with the keychain items only they referred to.
    private var duplicateConfigurations: [NETunnelProviderManager] = []
    private struct Enrollment {
        let profile: VPNProfile
        let reference: Data
    }

    private var savedProfile: VPNProfile? {
        // 对比测试 belongs to one saved configuration.
        didSet {
            ComparisonRecorder.shared.configurationSaved(savedProfile)
            // The app process dials too (enrollment, the relay speed test).
            ExperimentalCore.apply(savedProfile)
        }
    }
    private var savedAutomaticFallback = false
    private var enrollments: [VPNTransport: Enrollment] = [:]
    private var connectionRequested = false
    /// DNS settings of a saved profile that match no preset.
    private var savedCustomDNS: DNSValues?

    /// The name iOS shows in 设置 › VPN.
    private static let configurationName = "Cuven Solomon"
    /// The start option value for tunnels the app starts itself.
    private static let appStartOrigin = "app"
    /// The revision of the notification preferences in the saved provider configuration.
    private var providerNotificationsRevision: UInt64 = 0
    /// The revision the running extension last reported applied (`"ok <rev>"`). 0 while the
    /// tunnel is down: the next process reads the saved configuration and its own cache.
    private var extensionPreferencesRevision: UInt64 = 0
    /// Live `cuven.notify.prefs` messages waiting for their reply.
    private var preferenceSendsInFlight = 0
    /// The revision of the exemption settings in the saved provider configuration.
    private var providerExemptionsRevision: UInt64 = 0
    /// The exemption revision the running extension last reported stored; 0 while the tunnel is down.
    private var extensionExemptionsRevision: UInt64 = 0
    /// Live `cuven.exempt.settings` messages waiting for their reply.
    private var exemptionSendsInFlight = 0
    /// When the app last stopped the tunnel itself.
    private var appStopRequestedAt: Date?
    /// How long after the app's own stop a disconnect still counts as that stop.
    private static let appStopWindow: TimeInterval = 20
    /// When the app last told the extension that a stop is intended.
    private var stopIntentSentAt: Date?
    /// The running registration, for `cancelRegistration`.
    private var registrar: DeviceRegistrar?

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

    private var idle: Bool {
        loaded && !busy && !reloading && !syncingNotifications && !syncingExemptions && !syncingMailboxKey
            && !syncingTrackers
            && deviceRegistration?.isRunning != true
    }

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

    /// The draft's next connection would install the 例外网络 layer's plain resolver instead of DNS
    /// over HTTPS (D13-TRUTH), as the extension decides it.
    var draftInstallsExemptionResolver: Bool {
        guard let draft = try? draftProfile() else { return false }
        return ExemptionGate.installsResolver(enabled: exemptions.enabled, profile: draft)
    }

    private var wantsFallback: Bool {
        automaticFallback && hasAlternateTransport
    }

    var canSave: Bool {
        guard canStart else { return false }
        return hasNewCredential || (try? draftProfile()) != savedProfile ||
            wantsFallback != savedAutomaticFallback || autoConnectPaused
    }

    /// A scanned primary code waits to be saved.
    var hasNewCredential: Bool { scannedCredential != nil }

    /// The draft differs from what is saved: a scanned code, changed switches or a changed
    /// fallback choice. A paused auto-connect alone is not an unsaved change.
    var hasUnsavedChanges: Bool {
        if hasNewCredential { return true }
        guard server != nil else { return false }
        return (try? draftProfile()) != savedProfile || wantsFallback != savedAutomaticFallback
    }

    /// The saved servers, primary first.
    var savedServers: [ServerDetails] {
        guard let savedProfile else {
            return enrollments.values.map { ServerDetails(profile: $0.profile) }
        }
        let primary = ServerDetails(profile: enrollments[savedProfile.transport]?.profile ?? savedProfile)
        let others = enrollments.values
            .filter { $0.profile.transport != savedProfile.transport }
            .map { ServerDetails(profile: $0.profile) }
        return [primary] + others
    }

    /// The saved primary profile, read-only, for the protection rows shown while disconnected.
    var configuredProfile: VPNProfile? { savedProfile }
    /// Automatic fallback as saved (a second profile is configured).
    var configuredAutomaticFallback: Bool { savedAutomaticFallback }

    /// 追踪器拦截 in the draft: the user's choice, or D-11's default (on where 防止应用绕过 VPN is
    /// in force, as `VPNProfile` decides it).
    var trackerBlocking: Bool {
        get { trackerBlockingChoice ?? (preventBypass || highSecurity || smartMode || alwaysOn) }
        set { trackerBlockingChoice = newValue }
    }

    /// When the current tunnel session connected, as iOS reports it.
    var connectedDate: Date? { manager?.connection.connectedDate }

    var canStop: Bool {
        !busy && !reloading && tunnelRunning
    }

    func load() async {
        guard !loaded, !busy else { return }
        busy = true
        defer { busy = false }
        do {
            let managers = try await NETunnelProviderManager.loadAllFromPreferences()
            var cuven = managers.filter(Self.isCuven)
            // A re-signed install: iOS hands this app's configuration back without its provider and
            // profile (a plain NEVPNProtocol). The one whose credential reference is the keychain
            // mirror's is adopted, with the mirror's values, so exactly one configuration is kept.
            var mirrorValues: [String: Any]?
            adoptedMirror = nil
            if cuven.isEmpty {
                let mirrors = ConfigurationMirrorKeychain.readAll()
                for candidate in managers {
                    let configured = candidate.protocolConfiguration
                    guard configured?.passwordReference != nil, let mirror = mirrors.lazy.compactMap({
                        $0.bound(serverAddress: configured?.serverAddress, passwordReference: configured?.passwordReference,
                                 username: configured?.username)
                    }).first else { continue }
                    cuven = [candidate]
                    mirrorValues = mirror.values
                    adoptedMirror = mirror
                    break
                }
            }
            configurationFromMirror = mirrorValues != nil
            let chosen = ConfigurationChoice.preferred(cuven.map(Self.choiceCandidate))
            let existing = chosen.map { cuven[$0] }
            manager = existing ?? NETunnelProviderManager()
            // loadAllFromPreferences returns only this app's configurations. One that is not
            // recognisable as Cuven Solomon's (no provider identifier and no saved profile, as
            // under a re-signing whose profile iOS does not keep) is still this app's: it goes with
            // the next save like a duplicate, so configurations never pile up.
            duplicateConfigurations = managers.filter { $0 !== existing }
            if managers.isEmpty {
                // No configuration of this app exists (never saved, or removed in Settings), so
                // nothing of this app refers to the items it stored. Another copy of Cuven Solomon
                // under another bundle identifier may share the access group, and its
                // configurations are not listed here, so only items with this app's tag go
                // (RESEARCH7-ipc-code §6.2, RESEARCH7-ipc-verdict §6 item 3).
                let count = managers.count
                let ownTag = KeychainCredential.ownerTag
                let pendingWipe = UserDefaults.standard.bool(forKey: Self.pendingCredentialWipeKey)
                // No tunnel of this app can be running, so no mailbox item is in use (SPEC8-mailbox).
                KeychainMailboxStore.removeAll()
                SessionTicketKeychain.removeAll()
                LastStopKeychain.removeAll()
                ConfigurationMirrorKeychain.removeAll()
                do {
                    try KeychainCredential.removeItems { tag in
                        CredentialCleanup.removesAtLaunch(
                            configurationCount: count, itemTag: tag, ownTag: ownTag, pendingWipe: pendingWipe
                        )
                    }
                    if pendingWipe { UserDefaults.standard.removeObject(forKey: Self.pendingCredentialWipeKey) }
                } catch {
                    // Tried again at the next launch.
                }
            }
            if let existing,
               let values = (existing.protocolConfiguration as? NETunnelProviderProtocol)?.providerConfiguration
                    .flatMap({ $0[TunnelConfiguration.profileKey] != nil ? $0 : nil }) ?? mirrorValues,
               let data = values[TunnelConfiguration.profileKey] as? Data,
               let loaded = try? VPNProfile.decode(data) {
                // TunnelCrack LocalNet: a profile saved under the old default that allowed the local
                // network moves to the new one; the configuration is saved again after load
                // (`applyLocalNetworkGuardIfNeeded`), and the user is told once.
                let migrated = try? loaded.migratingLocalNetworkDefault()
                if migrated != nil { notice = Self.localNetworkDefaultNotice }
                let profile = migrated ?? loaded
                if let reference = (existing.protocolConfiguration as? NETunnelProviderProtocol)
                    .flatMap(Self.credentialReference(in:)) ?? values[TunnelConfiguration.credentialKey] as? Data {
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
                // A restored 对比测试 run may adopt only the configuration read here.
                ComparisonRecorder.shared.adoptLoaded(profile)
                savedProfile = profile
                savedAutomaticFallback = values[TunnelConfiguration.automaticFallbackKey] as? Bool ?? false
                automaticFallback = savedAutomaticFallback
                apply(profile)
                refreshCredential()
                autoConnectPaused = profile.connectsOnDemand && existing.isOnDemandEnabled == false
                providerNotificationsRevision = (values[TunnelConfiguration.notificationsKey] as? Data)
                    .flatMap(NotificationPreferences.decode)?.revision ?? 0
                providerExemptionsRevision = (values[TunnelConfiguration.exemptionsKey] as? Data)
                    .flatMap(ExemptionSettings.decode)?.revision ?? 0
                providerTrackersRevision = (values[TunnelConfiguration.trackersKey] as? Data)
                    .flatMap(TrackerSettings.decode)?.revision ?? 0
            }
            // No configuration of this app was read (none exists, or it is unreadable): a restored
            // 对比测试 run belongs to none and ends.
            if savedProfile == nil { ComparisonRecorder.shared.adoptLoaded(nil) }
            loaded = true
            refreshStatus()
            // Runs once load has returned and `busy` is false again.
            Task {
                await self.refreshNotificationSettings()
                await self.syncNotificationPreferencesIfNeeded()
                await self.syncExemptionsIfNeeded()
                await self.syncTrackersIfNeeded()
                await self.syncMailboxKeyIfNeeded()
                self.startLocalNetworkMonitor()
                await self.applyLocalNetworkGuardIfNeeded()
            }
        } catch {
            self.error = "无法读取系统 VPN 配置。\(error.localizedDescription)"
        }
    }

    /// Reads the system configuration again. iOS changes it behind the app's back, for example it
    /// turns on-demand off when the VPN is disconnected in Settings. This shows that state, and
    /// keeps the next save from failing on a stale configuration.
    func reloadConfiguration() async {
        if loaded {
            // The user may have changed notification permission in iOS Settings meanwhile.
            Task { await self.refreshNotificationSettings() }
            // A live preference send may have failed while the app was away.
            Task { await self.resendNotificationPreferencesIfNeeded() }
            // The network may have changed while the app was away (TunnelCrack LocalNet).
            Task { await self.applyLocalNetworkGuardIfNeeded() }
            Task { await self.resendExemptionsIfNeeded() }
        }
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
        // Scene activation and every disconnect come through here.
        Task {
            await self.syncNotificationPreferencesIfNeeded()
            await self.syncExemptionsIfNeeded()
            await self.syncTrackersIfNeeded()
            await self.syncMailboxKeyIfNeeded()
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
        if next != .connected {
            activeTransport = nil
            activeTransportUnknown = false
        }
        switch next {
        case .connected:
            ComparisonRecorder.shared.connected(since: connectedDate)
            connectionRequested = true
            error = nil
            queryActiveTransport()
            Task { await self.resendNotificationPreferencesIfNeeded() }
            Task { await self.resendExemptionsIfNeeded() }
            // The remembered 放行 the app holds reach the new shield even if the saved
            // configuration is older (written only while the tunnel is down).
            if PrivacyShieldModel.refreshes(becameConnected: previous != next,
                                            trackerBlocking: savedProfile?.trackerBlocking == true) {
                Task { await PrivacyShieldModel.shared.refresh(vpn: self) }
            }
        case .disconnected, .invalid:
            if previous != next {
                ExperimentalCore.apply(savedProfile)
                let appStopped = appStopRequestedAt.map { Date().timeIntervalSince($0) <= Self.appStopWindow } ?? false
                ComparisonRecorder.shared.ended(requestedByApp: appStopped || applyingSettings)
                // This connection's 放行 and control revisions end with its shield.
                PrivacyShieldModel.shared.reset()
            }
            // No running extension holds what the app sent any more.
            extensionPreferencesRevision = 0
            extensionExemptionsRevision = 0
            // No tunnel runs with old exemption rules, and the next one starts from the saved
            // configuration once it holds the current ones (`syncExemptionsIfNeeded`).
            if providerExemptionsRevision >= exemptions.revision { exemptionsDeliveryDeferred = false }
            // A restart that applies settings stops the tunnel on purpose.
            if connectionRequested && previous != next && !applyingSettings {
                connectionRequested = false
                error = Self.connectionLostMessage
                showLastDisconnectError()
            }
            if let requested = appStopRequestedAt, !applyingSettings {
                // The app stopped the tunnel itself. If the stop intent did not reach the
                // extension, a stale 始终开启已暂停 notice would remain; the user did this. A
                // disconnect long after that stop is someone else's, and its notice stays.
                appStopRequestedAt = nil
                if Date().timeIntervalSince(requested) <= Self.appStopWindow {
                    Self.removeStatusNotification()
                }
            }
            if previous != next {
                Task { await self.syncNotificationPreferencesIfNeeded() }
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
            Task { @MainActor in
                // Only while the generic message still stands (a connection clears it). Not tied to
                // the status: 始终开启 and on-demand start again at once, so when the fetch returns
                // the status is often 连接中 already and the reason must still show.
                guard let self, self.error == Self.connectionLostMessage else { return }
                guard let lastError else {
                    // iOS reported nothing: the extension's own 「上次结束」 record, if it is recent.
                    if let record = self.credentialAccessGroup().flatMap({ LastStopKeychain(accessGroup: $0).read() }),
                       let text = record.cardText(now: Date()) {
                        self.error = "VPN 连接已中断：\(text)"
                    }
                    return
                }
                let reported = lastError as NSError
                if reported.domain == TunnelConfiguration.tunnelErrorDomain {
                    self.error = reported.localizedDescription
                } else {
                    self.error = "VPN 连接已中断：\(reported.localizedDescription)"
                }
            }
        }
    }

    /// Asks the running extension which protocol it uses. The outcome goes to 诊断 like every
    /// provider message; without an answer, and with automatic fallback saved, the protocol is
    /// unknown rather than assumed to be the primary's.
    ///
    /// The extension also answers nil on purpose while its session is not ready, which with
    /// 例外网络 rules can last through a reconnect that iOS still reports as connected. So the
    /// question is asked again a few times before the protocol counts as unknown, and a 监控
    /// snapshot that names it settles it too (`noteActiveTransport`).
    private func queryActiveTransport() {
        guard let session = manager?.connection as? NETunnelProviderSession else { return }
        let message = Data(AppMessageRoute.activeTransportName.utf8)
        Task { [weak self] in
            guard let self else { return }
            for attempt in 0..<Self.activeTransportAttempts {
                if attempt > 0 {
                    try? await Task.sleep(for: Self.activeTransportRetryDelay)
                }
                guard status == .connected, manager?.connection === session, activeTransport == nil else { return }
                let outcome = await providerRequest(message, timeout: .seconds(2)) { [weak self] late in
                    Task { @MainActor in self?.applyActiveTransport(late, session: session) }
                }
                if applyActiveTransport(outcome.data, session: session) { return }
            }
            if status == .connected, manager?.connection === session, activeTransport == nil {
                // 监控's mailbox may have named it meanwhile (SPEC8-mailbox).
                if let transport = MailboxLog.shared.tally.transport(connectedSince: connectedDate, now: Date()) {
                    noteActiveTransport(transport)
                    return
                }
                activeTransportUnknown = savedAutomaticFallback && enrollments.count > 1
            }
        }
    }

    private static let activeTransportAttempts = 3
    private static let activeTransportRetryDelay: Duration = .seconds(3)

    /// A 监控 snapshot of the connected session names the protocol in use.
    func noteActiveTransport(_ transport: VPNTransport) {
        guard status == .connected else { return }
        activeTransport = transport
        activeTransportUnknown = false
    }

    /// Shows the transport `reply` names, if it still belongs to the connected session.
    @discardableResult
    private func applyActiveTransport(_ reply: Data?, session: NETunnelProviderSession) -> Bool {
        guard let reply, let selected = VPNTransport(rawValue: String(decoding: reply, as: UTF8.self)),
              status == .connected, manager?.connection === session else { return false }
        activeTransport = selected
        activeTransportUnknown = false
        return true
    }

    /// Imports a scanned code. Returns nil when it was accepted, or a message for the scanner.
    /// Messages never contain the code, which carries secrets.
    func importCode(_ text: String, role: ScanRole) async -> String? {
        // A new import replaces the outcome of an earlier registration.
        dismissRegistration()
        guard canEdit else { return "请先断开 VPN 连接，再导入配置。" }
        let scanned: ScannedConfiguration
        do {
            switch try ScannedCode.parse(text) {
            case .configuration(let configuration):
                scanned = configuration
            case .multiDevice(let code):
                return await registerDevice(code, role: role)
            }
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

    /// Cancels a running registration. The server may still complete it; scanning the same code
    /// again reuses the device slot.
    func cancelRegistration() {
        registrar?.cancel()
    }

    /// Clears a finished registration phase: the scanner returns to the camera or closes.
    func dismissRegistration() {
        guard deviceRegistration?.isRunning != true else { return }
        deviceRegistration = nil
    }

    /// Registers this device with a multi-device code, then uses the result as a scanned `wg`
    /// code is used. Returns nil when it was accepted, "" when the registration was cancelled
    /// (no message: the scanner stays open), or a message. `deviceRegistration` shows the phase.
    private func registerDevice(_ code: MultiDeviceCode, role: ScanRole) async -> String? {
        // Before any network call: registering takes a device slot, so it never runs for a code
        // that could not be saved.
        if role == .alternate {
            guard manager != nil, let primaryProfile = savedProfile, enrollments[primaryProfile.transport] != nil,
                  scannedCredential == nil else {
                return "请先保存主服务器，再扫描备用服务器。"
            }
            guard primaryProfile.transport != .cuvenWG else {
                return "备用服务器需要使用另一种协议。主服务器使用 \(primaryProfile.transport.title)。"
            }
        }
        let registrar = DeviceRegistrar()
        self.registrar = registrar
        deviceRegistration = .registering(codeName: code.name)
        defer { if self.registrar === registrar { self.registrar = nil } }
        let result: (configuration: ScannedConfiguration, isNew: Bool)
        do {
            result = try await registrar.register(code, model: DeviceRegistrar.deviceModel())
        } catch let error as DeviceRegistrationError where error == .cancelled {
            deviceRegistration = .cancelled
            return ""
        } catch {
            let message = error.localizedDescription
            deviceRegistration = .failed(message: message)
            return message
        }
        let device = result.configuration.server.displayName
        // A rescan that changes nothing leaves the draft alone: no save and no restart.
        if role == .primary, isSavedPrimary(result.configuration) {
            deviceRegistration = .registered(device: device, unchanged: true)
            return nil
        }
        deviceRegistration = .registered(device: device, unchanged: false)
        switch role {
        case .primary:
            usePrimary(result.configuration)
            return nil
        case .alternate:
            guard let message = await saveAlternate(result.configuration) else { return nil }
            deviceRegistration = .failed(message: message)
            return message
        }
    }

    /// The saved Cuven Solomon primary, shown in the draft without a pending scan, is this
    /// registration already: the same server and name, and the same keys in the keychain. A
    /// keychain read error counts as a change.
    private func isSavedPrimary(_ registration: ScannedConfiguration) -> Bool {
        guard scannedCredential == nil, savedProfile?.transport == .cuvenWG,
              let enrollment = enrollments[.cuvenWG], server == ServerDetails(profile: enrollment.profile),
              registration.server.matches(enrollment.profile), registration.server.name == enrollment.profile.name,
              let saved = try? WireGuardCredential.decode(KeychainCredential.load(reference: enrollment.reference)),
              let registered = try? WireGuardCredential.decode(registration.credential)
        else { return false }
        return saved.privateKey == registered.privateKey && saved.relayKey == registered.relayKey &&
            saved.presharedKey == registered.presharedKey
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
        // A save itself might make iOS stop the running tunnel.
        if restarts { await announceStop() }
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
            // Leaving high security mode never activates rules that were inactive there (CRITIQUE6 F22).
            if exemptions.enabled, !exemptions.rules.isEmpty,
               ExemptionGate.leavesHighSecurity(old: savedProfile, new: profile) {
                await updateExemptions { $0.enabled = false }
                exemptionsNotice = "已离开高安全模式。例外网络保持关闭，需要时请在「例外网络」中重新开启。"
            }
            // A configuration that names another extension (saved by a copy signed with other
            // identifiers) is saved again with this app's, so the tunnel can start; a save also
            // removes duplicate configurations (诊断 rule 9 tells the user to connect for this).
            // A configuration from before the mailbox gets its key K when 连接 starts it (SPEC8-mailbox),
            // and a strict one from before F7 its device communication flag (iOS 17.4 or later).
            if profile != savedProfile || hasNewCredential || wantsFallback != savedAutomaticFallback ||
                autoConnectPaused || !manager.isEnabled || !Self.namesRuntimeExtension(manager) ||
                !duplicateConfigurations.isEmpty || (!wasRunning && Self.mailboxKey(in: manager) == nil) ||
                (!wasRunning && Self.needsDeviceCommunicationSave(manager)) {
                // A save itself might make iOS stop the running tunnel.
                if wasRunning { await announceStop() }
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

    /// A saved strict configuration that still lets device communication bypass (saved before F7).
    static func needsDeviceCommunicationSave(_ manager: NETunnelProviderManager) -> Bool {
        guard let configuration = manager.protocolConfiguration as? NETunnelProviderProtocol else { return false }
        return TunnelRoutingPolicy.needsDeviceCommunicationSave(
            includesSystemServices: !configuration.excludeAPNs && !configuration.excludeCellularServices,
            excludesDeviceCommunication: DeviceCommunication.included(in: configuration).map { !$0 })
    }

    /// The relay segment of 测速 (SPEC11 §5) for the tunnel running now, or nil when there is none:
    /// only a connected Cuven Solomon tunnel on its HTTPS relay has one (the primary or the
    /// automatic-fallback server, whichever runs). The relay key stays in the keychain until the
    /// segment starts; it is read then, passed to the core once and never logged.
    func relaySpeedRequest() -> RelaySegmentRequest? {
        // A running protocol the controller does not know is never assumed to be the primary.
        guard !activeTransportUnknown, (activeTransport ?? savedProfile?.transport) == .cuvenWG,
              let enrollment = enrollments[.cuvenWG],
              let target = RelaySpeedTarget.make(profile: enrollment.profile, connected: status == .connected,
                                                 activeTransport: activeTransport,
                                                 transportUnknown: activeTransportUnknown),
              let client = LiveRelaySpeedClient() else { return nil }
        let reference = enrollment.reference
        return RelaySegmentRequest(client: client) { limited in
            guard let credential = try? WireGuardCredential.decode(KeychainCredential.load(reference: reference)) else {
                return nil
            }
            return target.params(relayKey: credential.relayKey, limited: limited).json()
        }
    }

    /// 「立即重新连接」 after a module change (SPEC11 §3.5) can run: the tunnel is up and only a
    /// restart that keeps traffic blocked is offered, the same one a save while connected runs (始终开启
    /// saved and not paused, on-demand on, so iOS blocks traffic until the tunnel is back).
    var canRestartToApplyModules: Bool {
        guard canEdit, status == .connected || status == .reasserting, savedAlwaysOn, !autoConnectPaused,
              let manager else { return false }
        return manager.isOnDemandEnabled
    }

    /// Restarts the running always-on tunnel so the extension imports the modules the app just
    /// handed it. Nothing else changes; without 始终开启 the modules apply at the next connection.
    func restartToApplyModules() async {
        guard canRestartToApplyModules, let manager else { return }
        busy = true
        error = nil
        defer { busy = false }
        await restartTunnel(manager)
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
            // 始终开启已暂停 no longer holds.
            Self.removeStatusNotification()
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
        // Starts the app makes itself report their failures in the app, not as notifications.
        var options: [String: NSObject] = [TunnelConfiguration.startOriginKey: Self.appStartOrigin as NSString]
        // 对比测试: arm B turns its feature on for this connection only.
        if let experiments = ComparisonRecorder.shared.experimentsForAppStart(saved: savedProfile) {
            options[TunnelConfiguration.experimentsKey] = experiments as NSString
            // The relay speed test of this connection runs with the arm's switches too.
            ExperimentalCore.apply(savedProfile, arm: experiments)
        }
        do {
            try manager.connection.startVPNTunnel(options: options)
        } catch {
            ComparisonRecorder.shared.cancelAppStart()
            // The arm's switches of the app process go back to the saved ones.
            ExperimentalCore.apply(savedProfile)
            throw error
        }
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
        // Tells the extension the stop is intended, so it posts no notice for it.
        await announceStop()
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
        // The tunnel starts again from the saved configuration; if that holds the current exemption
        // settings, no rule change is waiting any more.
        if providerExemptionsRevision >= exemptions.revision { exemptionsDeliveryDeferred = false }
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
        // Before anything changes, so the extension posts no 始终开启已暂停 for this stop.
        await announceStop()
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
                // A saved manager is read back before its connection is used (RESEARCH7-ipc-code §6.4).
                try? await manager.loadFromPreferences()
            } catch {
                manager.isOnDemandEnabled = true
                self.error = "无法暂停自动连接。\(error.localizedDescription)"
                return
            }
        }
        connectionRequested = false
        appStopRequestedAt = Date()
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
        var references: [Data] = []
        do {
            let managers = try await NETunnelProviderManager.loadAllFromPreferences()
            // Every configuration of this app, including ones iOS returns without their provider
            // identifier or profile (诊断 shows them as 「其他」).
            for candidate in managers {
                references += Self.credentialReferences(of: candidate)
                try await candidate.removeFromPreferences()
            }
        } catch {
            // Keep the keys while the configuration that refers to them still exists.
            self.error = "无法删除系统 VPN 配置，密钥未删除。\(error.localizedDescription)"
            return
        }
        var failure: String?
        // The items these configurations referred to, then every other item of this app or
        // without an owner. Items another copy of Cuven Solomon tagged stay: its configuration,
        // which this app cannot see, still refers to them.
        for reference in references { KeychainCredential.remove(reference: reference) }
        KeychainMailboxStore.removeAll()
        SessionTicketKeychain.removeAll()
        LastStopKeychain.removeAll()
        ConfigurationMirrorKeychain.removeAll()
        // The extension's copy of the active modules (signed public data only; SPEC11 §3.5). The app
        // writes it again when a server is saved.
        ModuleKeychainItem.removeAll()
        // 对比测试's record (counts only), with the configuration it belonged to.
        ComparisonRecorder.shared.clear()
        let ownTag = KeychainCredential.ownerTag
        do {
            try KeychainCredential.removeItems { CredentialCleanup.removesOnDelete(itemTag: $0, ownTag: ownTag) }
            UserDefaults.standard.removeObject(forKey: Self.pendingCredentialWipeKey)
        } catch {
            // No configuration refers to the items any more; the next launch tries again.
            UserDefaults.standard.set(true, forKey: Self.pendingCredentialWipeKey)
            failure = "系统 VPN 配置已删除，但钥匙串中的密钥未能删除，下次打开应用时会再试。\(error.localizedDescription)"
        }
        do {
            // The keys this device made for multi-device codes. A later scan takes a new slot.
            try DeviceIdentityStore.removeAll()
        } catch {
            failure = failure ?? "系统 VPN 配置已删除，但钥匙串中的设备密钥未能删除。\(error.localizedDescription)"
        }
        manager = NETunnelProviderManager()
        duplicateConfigurations = []
        enrollments = [:]
        // Exemption rules name sites the user visits: they go with the configuration. A newer
        // revision keeps the extension's cached copy from coming back.
        let cleared = ExemptionSettings(revision: ExemptionSettings.nextRevision(after: exemptions.revision))
        exemptions = cleared
        ExemptionSettingsStore().save(cleared)
        providerExemptionsRevision = 0
        exemptionsDeliveryDeferred = false
        // The remembered 放行 go with the configuration too.
        trackerSettings = TrackerSettings()
        TrackerSettingsStore().remove()
        providerTrackersRevision = 0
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
        providerNotificationsRevision = 0
        Self.removeStatusNotification()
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
        // Notification preferences, 例外网络 settings and the remembered 放行 travel next to the
        // profile (ConfigurationCarry).
        let carried = ConfigurationCarry.values(notifications: notificationPreferences, exemptions: exemptions,
                                                trackers: trackerSettings)
        providerConfiguration.merge(carried) { _, new in new }
        let notifications: NotificationPreferences? = carried[TunnelConfiguration.notificationsKey] != nil
            ? notificationPreferences : nil
        let writtenExemptions: ExemptionSettings? = carried[TunnelConfiguration.exemptionsKey] != nil ? exemptions : nil
        let writtenTrackers: TrackerSettings? = carried[TunnelConfiguration.trackersKey] != nil ? trackerSettings : nil
        // The mailbox key K (SPEC8-mailbox) is kept across saves, with the time it was made; a
        // configuration without one gets a new one, made now.
        // The configuration's generation (ExtensionErasure): kept across saves; a new configuration
        // (the first, or the first after 「删除配置和密钥」) gets a new one, and its first start clears the
        // extension's copies of the deleted one.
        providerConfiguration[TunnelConfiguration.generationKey] =
            ((manager.protocolConfiguration as? NETunnelProviderProtocol)?
                .providerConfiguration?[TunnelConfiguration.generationKey] as? String)
            ?? ExtensionErasure.makeGeneration()
        // On a re-signed install iOS strips the configuration's K, so the bound mirror's stands in: K
        // stays the same across saves, and a running tunnel's mailbox keeps working.
        let keptMailboxKey = Self.mailboxKey(in: manager) ?? adoptedMirror?.mailboxKey
        let mailboxKey = keptMailboxKey ?? Mailbox.makeKey()
        providerConfiguration[TunnelConfiguration.mailboxKey] = mailboxKey
        let mailboxKeyCreated = keptMailboxKey == nil ? Date()
            : Self.mailboxKeyCreated(in: manager) ?? adoptedMirror?.mailboxKeyCreated
        if let mailboxKeyCreated {
            providerConfiguration[TunnelConfiguration.mailboxKeyCreatedKey] = mailboxKeyCreated
        }

        // With fallback the tunnel may carry traffic over either profile, so it gets the stricter
        // routing of the two.
        var policyProfiles = [primary.profile]
        if fallback, let alternate { policyProfiles.append(alternate.profile) }
        let routing = TunnelRoutingPolicy(profiles: policyProfiles, localNetwork: localNetworkVerdict)

        let configuration = NETunnelProviderProtocol()
        configuration.providerBundleIdentifier = TunnelConfiguration.providerBundleIdentifier
        configuration.serverAddress = primary.profile.endpoint
        configuration.passwordReference = primary.reference
        // The keychain mirror a re-signed install's extension falls back to (ConfigurationMirror),
        // version 2: every field the extension reads, K and 例外网络 included. The username ties it
        // to this configuration by a digest of all of them (ConfigurationMirror.bound).
        let mirror = ConfigurationMirror(
            profile: profileData, credential: primary.reference,
            alternateProfile: providerConfiguration[TunnelConfiguration.alternateProfileKey] as? Data,
            alternateCredential: alternate?.reference, automaticFallback: fallback,
            notifications: providerConfiguration[TunnelConfiguration.notificationsKey] as? Data,
            trackers: providerConfiguration[TunnelConfiguration.trackersKey] as? Data,
            mailboxKey: mailboxKey, mailboxKeyCreated: mailboxKeyCreated,
            exemptions: providerConfiguration[TunnelConfiguration.exemptionsKey] as? Data)
        configuration.username = mirror.username
        configuration.providerConfiguration = providerConfiguration
        configuration.includeAllNetworks = routing.includeAllNetworks
        configuration.enforceRoutes = routing.enforceRoutes
        configuration.excludeLocalNetworks = routing.excludeLocalNetworks
        if routing.includeSystemServices {
            configuration.excludeAPNs = false
            configuration.excludeCellularServices = false
        }
        // AirPlay, CarPlay and Xcode device traffic: through the tunnel with the system services
        // (iOS 17.4 or later).
        if #available(iOS 17.4, *) {
            configuration.excludeDeviceCommunication = !routing.includeDeviceCommunication
        }

        let previous = manager.protocolConfiguration
        let wasEnabled = manager.isEnabled
        let previousDescription = manager.localizedDescription
        let previousRules = manager.onDemandRules
        let wasOnDemandEnabled = manager.isOnDemandEnabled
        manager.protocolConfiguration = configuration
        manager.isEnabled = true
        manager.localizedDescription = Self.configurationName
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
        if let notifications { providerNotificationsRevision = notifications.revision }
        if let writtenExemptions { providerExemptionsRevision = writtenExemptions.revision }
        if let writtenTrackers { providerTrackersRevision = writtenTrackers.revision }
        // The mirror, in the credential's access group. Best effort: a failure leaves the
        // configuration's own values, and a re-signed install's extension then finds no mirror that
        // matches the new username and fails closed.
        if let group = KeychainCredential.accessGroup(reference: primary.reference),
           ConfigurationMirrorKeychain.write(mirror, accessGroup: group), configurationFromMirror {
            adoptedMirror = mirror
        }
        // The saved configuration refers to these, and the enrollments still in memory may too.
        let inUse = Set([primary.reference] + (alternate.map { [$0.reference] } ?? []) + enrollments.values.map(\.reference))
        await removeDuplicateConfigurations(keeping: inUse)
    }

    /// After a save that wrote the runtime extension identifier: the other Cuven configurations
    /// `load` found go, as 删除配置 removes them (RESEARCH7-ipc-code §6.2), and with them the
    /// keychain items only they referred to. One that cannot be removed keeps its items and is
    /// tried again next time.
    private func removeDuplicateConfigurations(keeping inUse: Set<Data>) async {
        guard !duplicateConfigurations.isEmpty else { return }
        var remaining: [NETunnelProviderManager] = []
        var removed: [[Data]] = []
        for duplicate in duplicateConfigurations {
            // Read before the removal, which may clear the object's configuration.
            let references = Self.credentialReferences(of: duplicate)
            do {
                try await duplicate.removeFromPreferences()
                removed.append(references)
            } catch {
                remaining.append(duplicate)
            }
        }
        duplicateConfigurations = remaining
        let kept = inUse.union(remaining.flatMap(Self.credentialReferences(of:)))
        for reference in CredentialCleanup.orphanedReferences(removed: removed, kept: kept) {
            KeychainCredential.remove(reference: reference)
        }
    }

    /// Every credential reference a configuration holds: the primary's (persistent reference and
    /// providerConfiguration copy) and the alternate's.
    nonisolated private static func credentialReferences(of manager: NETunnelProviderManager) -> [Data] {
        guard let configuration = manager.protocolConfiguration as? NETunnelProviderProtocol else { return [] }
        let values = configuration.providerConfiguration
        return [
            configuration.passwordReference,
            values?[TunnelConfiguration.credentialKey] as? Data,
            values?[TunnelConfiguration.alternateCredentialKey] as? Data,
        ].compactMap { $0 }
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

    /// A configuration of Cuven Solomon: it names this app's extension, or it holds a saved profile.
    /// `loadAllFromPreferences` returns only this app's configurations, so one saved by a copy
    /// whose extension identifier was different is recognised too (RESEARCH7-ipc-code §6.2).
    nonisolated private static func isCuven(_ manager: NETunnelProviderManager) -> Bool {
        guard let configuration = manager.protocolConfiguration as? NETunnelProviderProtocol else { return false }
        return namesRuntimeExtension(manager)
            || configuration.providerConfiguration?[TunnelConfiguration.profileKey] != nil
    }

    /// The configuration's `providerBundleIdentifier` is the extension in this app's PlugIns.
    nonisolated private static func namesRuntimeExtension(_ manager: NETunnelProviderManager) -> Bool {
        (manager.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier
            == TunnelConfiguration.providerBundleIdentifier
    }

    nonisolated private static func choiceCandidate(_ manager: NETunnelProviderManager) -> ConfigurationChoice.Candidate {
        let status = manager.connection.status
        return ConfigurationChoice.Candidate(
            running: status == .connecting || status == .connected || status == .reasserting,
            enabled: manager.isEnabled, namesExtension: namesRuntimeExtension(manager)
        )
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
            experimentalShaping: experimentalShaping, name: server.name, alwaysOn: alwaysOn,
            obfuscationLevel: obfuscationLevel, transportPreference: transportPreference,
            experiments: Array(experiments), trackerBlocking: trackerBlockingChoice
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
        blockLAN = true
        preventBypass = true
        highSecurity = false
        smartMode = server?.transport == .cuvenWG && server?.https3 == true
        experimentalShaping = false
        experiments = []
        // D-11: follows the draft's 防止应用绕过 VPN until the user sets the row.
        trackerBlockingChoice = nil
        obfuscationLevel = .balanced
        transportPreference = .auto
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
        experiments = Set(profile.experiments)
        trackerBlockingChoice = profile.trackerBlocking
        obfuscationLevel = profile.obfuscationLevel
        transportPreference = profile.transportPreference
        let preset = DNSPreset(profile: profile)
        dnsPreset = preset
        savedCustomDNS = preset == nil ? DNSValues(profile: profile) : nil
    }

    // MARK: Draft editing (DESIGN-UI §5.6)

    /// Makes the saved server of `transport` the draft primary, with the switches saved for it,
    /// as a newly scanned code of another protocol would. No credential changes: on save, its
    /// keychain item is kept and the former primary becomes the alternate.
    func selectPrimary(_ transport: VPNTransport) {
        guard canEdit, !hasNewCredential, transport != server?.transport,
              let enrollment = enrollments[transport] else { return }
        applySwitches(enrollment.profile)
        // While the tunnel runs only an always-on configuration can be saved.
        if tunnelRunning { alwaysOn = true }
        server = ServerDetails(profile: enrollment.profile)
        refreshCredential()
        do {
            _ = try draftProfile()
            error = nil
        } catch {
            self.error = error.localizedDescription
        }
    }

    /// Drops unsaved edits: the saved profile and fallback choice again, or an empty draft when
    /// nothing is saved. A scanned code that was not saved is forgotten.
    func discardDraft() {
        // Re-checked here: the discard confirmation can be answered after a save, reload or
        // notification sync has started.
        guard idle, !applyingSettings else { return }
        scannedCredential = nil
        error = nil
        if let savedProfile {
            apply(savedProfile)
            automaticFallback = savedAutomaticFallback
        } else {
            server = nil
            automaticFallback = false
            resetSwitches(for: nil)
        }
        refreshCredential()
    }

    /// Removes the saved alternate: saves the configuration without it (fallback off), deletes its
    /// keychain item, and restarts a running always-on tunnel, as saving an alternate does.
    /// Returns nil, or a message.
    func removeAlternate() async -> String? {
        guard canEdit, !hasNewCredential, let manager, let primaryProfile = savedProfile,
              let primary = enrollments[primaryProfile.transport],
              let alternate = enrollments.values.first(where: { $0.profile.transport != primaryProfile.transport })
        else {
            return "现在不能移除备用服务器。"
        }
        guard server?.transport == primaryProfile.transport else {
            return "先保存或放弃未保存的更改。"
        }
        busy = true
        // Only an always-on configuration can be changed while the tunnel runs (canEdit).
        let restarts = tunnelRunning && primaryProfile.alwaysOn
        let onDemand = primaryProfile.connectsOnDemand && (restarts || !autoConnectPaused)
        if restarts { await announceStop() }
        do {
            // iOS may have changed the configuration, so the copy in memory may be stale.
            try await manager.loadFromPreferences()
            try await writeConfiguration(
                primary: primary, alternate: nil, fallback: false, onDemand: onDemand, manager: manager
            )
        } catch {
            busy = false
            refreshStatus()
            return "无法移除备用服务器。\(error.localizedDescription)"
        }
        // The configuration no longer refers to the item, so it can go.
        KeychainCredential.remove(reference: alternate.reference)
        enrollments[alternate.profile.transport] = nil
        savedAutomaticFallback = false
        automaticFallback = false
        if onDemand { autoConnectPaused = false }
        error = nil
        try? await manager.loadFromPreferences()
        if restarts {
            await restartTunnel(manager)
        } else {
            refreshStatus()
        }
        busy = false
        return nil
    }

    // MARK: Provider messages

    /// Sends a provider message to the running tunnel and says how it ended. Resumes exactly once:
    /// with the reply (nil and empty data kept apart), a send error's domain and code, no session,
    /// or the timeout, whichever comes first. A reply that arrives after the timeout goes to
    /// `late`, if given.
    ///
    /// Every outcome is counted for 诊断 (`ProviderMessageLog`), under `kind` or the kind the
    /// message's name gives; nothing of the message or the reply is kept.
    func providerRequest(
        _ message: Data, timeout: Duration, kind: ProviderMessageKind? = nil,
        late: (@Sendable (Data) -> Void)? = nil
    ) async -> ProviderMessageOutcome {
        let kind = kind ?? ProviderMessageKind(message: message)
        let log = ProviderMessageLog.shared
        // iOS answers nil to a message for a tunnel that is down, which says nothing about the channel.
        let whileUp = status == .connected || status == .reasserting
        log.sent(kind)
        guard let session = manager?.connection as? NETunnelProviderSession else {
            log.record(kind, .noTunnelSession, millis: 0, whileUp: whileUp)
            return .noTunnelSession
        }
        let started = ContinuousClock.now
        let outcome = await ProviderRequest.run(timeout: timeout, late: { data in
            Task { @MainActor in log.recordLate(kind) }
            late?(data)
        }, send: { handler in
            try session.sendProviderMessage(message, responseHandler: handler)
        })
        log.record(kind, outcome, millis: started.duration(to: .now).wholeMilliseconds, whileUp: whileUp)
        return outcome
    }

    /// The reply's bytes, or nil for any other outcome.
    private func sendProviderData(_ message: Data, timeout: Duration) async -> Data? {
        await providerRequest(message, timeout: timeout).data
    }

    // MARK: Status notifications (DESIGN5-notify §5, §6.3)

    /// The 通知 row's value: 开 / 关 / 已在系统设置中关闭.
    var notificationSummary: String {
        guard notificationPreferences.enabled else { return "关" }
        return notificationSystemStatus.authorization == .denied ? "已在系统设置中关闭" : "开"
    }

    /// Reads what iOS currently allows. Call it when 通知 appears and when the scene becomes
    /// active again, for example after returning from iOS Settings.
    func refreshNotificationSettings() async {
        notificationSystemStatus = await withCheckedContinuation {
            (continuation: CheckedContinuation<NotificationSystemStatus, Never>) in
            UNUserNotificationCenter.current().getNotificationSettings { settings in
                continuation.resume(returning: NotificationSystemStatus(settings))
            }
        }
    }

    /// Asks iOS for permission when it has not been asked yet; never at launch, never by itself.
    /// The 通知 screen explains why before it calls this. Returns whether notices can be shown.
    @discardableResult
    func requestNotificationAuthorization() async -> Bool {
        await refreshNotificationSettings()
        if notificationSystemStatus.authorization == .notDetermined {
            _ = try? await UNUserNotificationCenter.current().requestAuthorization(
                options: [.alert, .sound, .providesAppNotificationSettings]
            )
            await refreshNotificationSettings()
        }
        return notificationSystemStatus.canPost
    }

    /// The 状态通知 master switch. Turning it on asks iOS for permission when it has not been
    /// asked yet; the choice is saved either way, because it records what the user chose in
    /// Cuven Solomon. Turning it off also clears a delivered status notice.
    func setNotificationsEnabled(_ enabled: Bool) async {
        if enabled { await requestNotificationAuthorization() }
        await updateNotificationPreferences { $0.enabled = enabled }
        if !enabled { Self.removeStatusNotification() }
    }

    /// One notice kind on or off. A delivered notice of a kind turned off is removed.
    func setNotification(_ kind: StatusNoticeKind, enabled: Bool) async {
        await updateNotificationPreferences { preferences in
            if enabled {
                preferences.disabled.remove(kind)
            } else {
                preferences.disabled.insert(kind)
            }
        }
        if !enabled { Self.removeStatusNotification(kind: kind) }
    }

    private func updateNotificationPreferences(_ change: (inout NotificationPreferences) -> Void) async {
        var next = notificationPreferences
        change(&next)
        next.revision = max(
            notificationPreferences.revision + 1, UInt64(Date().timeIntervalSince1970 * 1000)
        )
        notificationPreferences = next
        NotificationPreferencesStore().save(next)
        await deliverNotificationPreferences(next)
    }

    /// Gets `preferences` to the extension: live while the tunnel runs (no restart), otherwise
    /// into the saved configuration.
    func deliverNotificationPreferences(_ preferences: NotificationPreferences) async {
        if tunnelRunning, let applied = await sendNotificationPreferences(preferences),
           applied >= preferences.revision {
            // The saved copy is stale now; it is written when the tunnel is down again.
            return
        }
        // Written now only while the tunnel is down; otherwise
        // `resendNotificationPreferencesIfNeeded` tries again when it is connected.
        await syncNotificationPreferencesIfNeeded()
    }

    /// Sends the preferences again while the tunnel is connected and the extension has not
    /// acknowledged the current revision, at most one send at a time. Under 始终开启 the tunnel
    /// is rarely down, so a failed live send would otherwise go unnoticed for days. Called when
    /// the status becomes connected and when the scene becomes active.
    func resendNotificationPreferencesIfNeeded() async {
        let current = notificationPreferences
        guard preferenceSendsInFlight == 0,
              NotificationDelivery.needsResend(
                  current: current.revision, applied: extensionPreferencesRevision,
                  connected: status == .connected
              ) else { return }
        await sendNotificationPreferences(current)
    }

    /// Sends `preferences` to the running extension (2 s) and records the revision its reply
    /// reports applied. nil without a reply.
    @discardableResult
    private func sendNotificationPreferences(_ preferences: NotificationPreferences) async -> UInt64? {
        preferenceSendsInFlight += 1
        defer { preferenceSendsInFlight -= 1 }
        guard let reply = await sendProviderData(NotificationMessage.preferences(preferences).encoded(), timeout: .seconds(2)),
              let applied = Self.appliedRevision(reply) else { return nil }
        // A reply that arrives once the tunnel is down came from a process that has ended.
        if status != .disconnected && status != .invalid {
            extensionPreferencesRevision = applied
        }
        return applied
    }

    /// Writes the current notification preferences into the saved configuration while the
    /// tunnel is down and nothing else is saving. Only that key changes, so nothing restarts.
    func syncNotificationPreferencesIfNeeded() async {
        let current = notificationPreferences
        guard idle, savedProfile != nil, let manager, status == .disconnected || status == .invalid,
              current.revision > providerNotificationsRevision else { return }
        syncingNotifications = true
        defer { syncingNotifications = false }
        do {
            try await manager.loadFromPreferences()
        } catch {
            return
        }
        guard let configuration = manager.protocolConfiguration as? NETunnelProviderProtocol,
              let previous = configuration.providerConfiguration,
              previous[TunnelConfiguration.profileKey] != nil else {
            await rewriteMirroredConfiguration()
            return
        }
        var values = previous
        values[TunnelConfiguration.notificationsKey] = current.encoded()
        configuration.providerConfiguration = values
        manager.protocolConfiguration = configuration
        do {
            try await manager.saveToPreferences()
            providerNotificationsRevision = current.revision
        } catch {
            configuration.providerConfiguration = previous
            manager.protocolConfiguration = configuration
            return
        }
        // Read back before the status and any send (RESEARCH7-ipc-code §6.4).
        try? await manager.loadFromPreferences()
        refreshStatus()
        // On-demand may have started the tunnel meanwhile.
        if tunnelRunning {
            await sendNotificationPreferences(current)
        }
    }

    /// Tells the extension that the coming stop is the app's own, so it posts no notice for it.
    /// Waits for the reply at most 1 s; repeated calls within a few seconds send nothing more.
    func announceStop() async {
        guard tunnelRunning else { return }
        if let sent = stopIntentSentAt, Date().timeIntervalSince(sent) < 5 { return }
        stopIntentSentAt = Date()
        _ = await sendProviderData(NotificationMessage.stopIntent.encoded(), timeout: .seconds(1))
    }

    /// Shows the reason iOS recorded for the last disconnect, for example after the user opened a
    /// 连接失败 or 意外断开 notice.
    func showRecordedDisconnectReason() {
        guard let connection = manager?.connection, !tunnelRunning else { return }
        connection.fetchLastDisconnectError { [weak self] lastError in
            guard let lastError else { return }
            let reported = lastError as NSError
            let message = reported.domain == TunnelConfiguration.tunnelErrorDomain
                ? reported.localizedDescription
                : "VPN 连接已中断：\(reported.localizedDescription)"
            Task { @MainActor in
                guard let self, !self.tunnelRunning, self.status != .disconnecting else { return }
                self.error = message
            }
        }
    }

    /// "ok <revision>" from the extension.
    private static func appliedRevision(_ reply: Data) -> UInt64? {
        let text = String(decoding: reply, as: UTF8.self)
        guard text.hasPrefix("ok ") else { return nil }
        return UInt64(text.dropFirst(3))
    }

    /// Removes the delivered status notice, or only one of `kind`.
    private static func removeStatusNotification(kind: StatusNoticeKind? = nil) {
        let identifier = StatusNotificationIDs.identifier
        guard let kind else {
            let center = UNUserNotificationCenter.current()
            center.removeDeliveredNotifications(withIdentifiers: [identifier])
            center.removePendingNotificationRequests(withIdentifiers: [identifier])
            return
        }
        let kindName = kind.rawValue
        UNUserNotificationCenter.current().getDeliveredNotifications { notifications in
            let shown = notifications.contains { notification in
                notification.request.identifier == identifier &&
                    notification.request.content.userInfo["kind"] as? String == kindName
            }
            if shown {
                UNUserNotificationCenter.current().removeDeliveredNotifications(withIdentifiers: [identifier])
            }
        }
    }
}

/// What iOS allows for Cuven Solomon's notifications, as plain values.
struct NotificationSystemStatus: Equatable {
    var authorization: UNAuthorizationStatus
    /// 显示预览: always, when unlocked, never.
    var showPreviews: UNShowPreviewsSetting
    /// `.notSupported` without the time-sensitive entitlement.
    var timeSensitive: UNNotificationSetting
    /// Lock Screen, Notification Center and banners are all off for Cuven Solomon.
    var allLocationsOff: Bool

    static let unknown = NotificationSystemStatus(
        authorization: .notDetermined, showPreviews: .always, timeSensitive: .notSupported,
        allLocationsOff: false
    )

    init(authorization: UNAuthorizationStatus, showPreviews: UNShowPreviewsSetting,
         timeSensitive: UNNotificationSetting, allLocationsOff: Bool) {
        self.authorization = authorization
        self.showPreviews = showPreviews
        self.timeSensitive = timeSensitive
        self.allLocationsOff = allLocationsOff
    }

    init(_ settings: UNNotificationSettings) {
        self.init(
            authorization: settings.authorizationStatus,
            showPreviews: settings.showPreviewsSetting,
            timeSensitive: settings.timeSensitiveSetting,
            allLocationsOff: settings.lockScreenSetting != .enabled &&
                settings.notificationCenterSetting != .enabled && settings.alertSetting != .enabled
        )
    }

    /// Notices the extension posts can appear.
    var canPost: Bool {
        switch authorization {
        case .authorized, .provisional, .ephemeral: true
        default: false
        }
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

// MARK: - 例外网络

extension VPNController {
    /// The VPN servers' host names; no rule may cover them.
    var exemptionServerHosts: [String] {
        var hosts: [String] = []
        for host in [savedProfile?.host, server?.host] + enrollments.values.map(\.profile.host) {
            if let host, !hosts.contains(host) { hosts.append(host) }
        }
        return hosts
    }

    /// Exemptions can apply to the saved configuration (BRIEF6: never in high security mode). Without a
    /// saved configuration the draft's mode decides.
    var exemptionsAllowed: Bool {
        guard let savedProfile else { return smartMode || !highSecurity }
        return ExemptionGate.allows(primary: savedProfile, alternate: alternateEnrollment(for: savedProfile)?.profile)
    }

    /// Rules carry traffic now: the switch is on, there are rules, and the configuration allows them.
    var exemptionsInEffect: Bool { exemptions.active && exemptionsAllowed && savedProfile != nil }

    /// Why the 例外网络 switch cannot change now; nil when it can.
    var exemptionsSwitchBlockReason: String? {
        if !exemptionsAllowed && !exemptions.enabled { return "高安全模式下不可用：所有流量都必须经过 VPN。" }
        if busy || applyingSettings { return "正在应用设置…" }
        if tunnelRunning && savedProfile?.alwaysOn != true {
            return "连接期间无法切换。请先断开连接，或打开「始终开启」。"
        }
        return nil
    }

    /// Turns 例外网络 on or off. The tunnel's DNS changes with it, so a running (always-on) tunnel
    /// restarts once, from a saved configuration that already holds the change; traffic stays
    /// blocked meanwhile.
    func setExemptionsEnabled(_ enabled: Bool) async {
        guard enabled != exemptions.enabled, exemptionsSwitchBlockReason == nil || !enabled else { return }
        if enabled && !exemptionsAllowed { return }
        let running = tunnelRunning
        if running && savedProfile?.alwaysOn != true {
            error = "连接期间无法切换例外网络。请先断开连接，或打开「始终开启」。"
            return
        }
        exemptionsNotice = nil
        await updateExemptions(restartsTunnel: running) { $0.enabled = enabled }
    }

    /// Adds checked rules and keeps the list canonical. Returns how many rules the list gained.
    @discardableResult
    func addExemptionRules(_ rules: [ExemptionRule]) async -> Int {
        let before = exemptions.rules.count
        let hosts = exemptionServerHosts
        await updateExemptions { settings in
            settings.rules = ExemptionValidator.canonical(settings.rules + rules, serverHosts: hosts)
        }
        return max(0, exemptions.rules.count - before)
    }

    /// Replaces `old` with `new` (an edit) and keeps the list canonical.
    func replaceExemptionRule(_ old: ExemptionRule, with new: ExemptionRule) async {
        let hosts = exemptionServerHosts
        await updateExemptions { settings in
            let rules = settings.rules.filter { $0 != old } + [new]
            settings.rules = ExemptionValidator.canonical(rules, serverHosts: hosts)
        }
    }

    /// Removes the rules with these ids. Direct flows of removed rules are reset at once, or, when
    /// the extension cannot be told, by restarting an always-on tunnel (`deliverExemptions`).
    func removeExemptionRules(_ ids: Set<String>) async {
        await updateExemptions { settings in
            settings.rules.removeAll { ids.contains($0.id) }
        }
    }

    func dismissExemptionsNotice() {
        exemptionsNotice = nil
    }

    /// 「知道了」 on the deferred-delivery notice. The tunnel keeps the old rules all the same.
    func dismissExemptionsDeferral() {
        exemptionsDeliveryDeferred = false
    }

    /// Live changes cannot reach the extension now: 诊断's verdict is that the signature refuses
    /// messages, or the last change did not get through. 例外规则 then does not promise that a
    /// removed rule's direct connections end at once.
    var exemptionsLiveDeliveryUnavailable: Bool {
        exemptionsDeliveryDeferred || SigningState.shared.blocksMessages
    }

    private func updateExemptions(restartsTunnel: Bool = false, _ change: (inout ExemptionSettings) -> Void) async {
        let previous = exemptions
        var next = previous
        change(&next)
        guard next.enabled != previous.enabled || next.rules != previous.rules else { return }
        next.revision = ExemptionSettings.nextRevision(after: previous.revision)
        exemptions = next
        ExemptionSettingsStore().save(next)
        // Rules do nothing where exemptions are not allowed (high security mode), so nothing narrows there.
        let narrows = exemptionsAllowed && ExemptionDelivery.narrows(from: previous, to: next)
        let affects = ExemptionDelivery.affectsTunnel(from: previous, to: next, allowed: exemptionsAllowed)
        await deliverExemptions(next, narrows: narrows, affects: affects, restartsTunnel: restartsTunnel)
    }

    /// Gets `settings` to the extension: live while the tunnel runs, otherwise into the saved
    /// configuration (which is only written while the tunnel is down). When the live message fails,
    /// a change that lets less traffic leave directly is applied by writing the configuration and
    /// restarting an always-on tunnel; otherwise the pages say it applies at the next connection.
    /// `restartsTunnel` (the 例外网络 switch): the tunnel restarts in any case. `affects`: the
    /// change can alter what the running tunnel does (`ExemptionDelivery.affectsTunnel`); only then
    /// is a failed delivery worth a notice.
    private func deliverExemptions(_ settings: ExemptionSettings, narrows: Bool, affects: Bool, restartsTunnel: Bool) async {
        exemptionsUpdating = true
        defer { exemptionsUpdating = false }
        guard tunnelRunning, let manager else {
            await syncExemptionsIfNeeded()
            return
        }
        if restartsTunnel {
            await applyExemptionsByRestart(settings, manager: manager, affects: affects)
            return
        }
        let connectedAtSend = status == .connected
        if let applied = await sendExemptions(settings), applied >= settings.revision {
            return
        }
        guard tunnelRunning else {
            // It went down meanwhile, so the saved configuration can be written now.
            await syncExemptionsIfNeeded()
            return
        }
        // The status after the send decides: if it became connected meanwhile, the resend that
        // `.connected` triggers returned at once because this send was still in flight.
        switch ExemptionDelivery.fallback(narrows: narrows, alwaysOn: savedAlwaysOn, connected: status == .connected) {
        case .restart where !busy && !applyingSettings:
            await applyExemptionsByRestart(settings, manager: manager, affects: affects)
        case .notice where !connectedAtSend:
            // Sets the notice itself if this attempt fails too. A change the running tunnel
            // cannot notice waits quietly for the next connection.
            if affects { await resendExemptionsIfNeeded() }
        case .restart, .notice:
            // With .restart here another save or restart is under way, and the configuration it
            // writes may predate this change; `restartTunnel` clears the notice if it does not.
            if affects { exemptionsDeliveryDeferred = true }
        case .retryWhenConnected:
            // `resendExemptionsIfNeeded` runs when the status becomes connected.
            break
        }
    }

    /// Writes `settings` into the saved configuration while the (always-on) tunnel runs, then
    /// restarts the tunnel, which reads them when it starts. If neither the configuration nor the
    /// extension's own cache could take them, nothing restarts and the pages say so.
    /// The restart keeps traffic blocked only because 始终开启 keeps on-demand on; if iOS paused it
    /// (始终开启已暂停), the same save turns it back on first, as every other restart does.
    /// `busy` holds for the whole restart, so no other save, stop or start interleaves with it.
    private func applyExemptionsByRestart(_ settings: ExemptionSettings, manager: NETunnelProviderManager, affects: Bool) async {
        guard !busy else {
            // Another save is under way; its configuration may predate this change.
            if affects { exemptionsDeliveryDeferred = true }
            return
        }
        busy = true
        defer { busy = false }
        // A save itself might make iOS stop the running tunnel; that stop is not a lost connection.
        applyingSettings = true
        await announceStop()
        let onDemand = savedProfile?.connectsOnDemand == true
        var stored = await writeExemptions(settings, manager: manager, enablesOnDemand: onDemand)
        if !stored, let applied = await sendExemptions(settings), applied >= settings.revision {
            // The extension keeps what it receives in its cache, which it also reads when it starts.
            stored = true
        }
        guard stored, onDemand, manager.isOnDemandEnabled else {
            // Without on-demand on, a restart would let traffic out while the tunnel is down.
            applyingSettings = false
            if affects { exemptionsDeliveryDeferred = true }
            return
        }
        await restartTunnel(manager)
    }

    /// A live rule change did not reach the extension, for example because the signature does
    /// not allow messages (诊断), and the tunnel was not restarted with it.
    static let exemptionsDeferredNotice = "规则已保存，但没能即时送达隧道扩展：断开 VPN 之前，隧道仍按原来的规则直接连接；下次连接时生效。"

    /// Sends the settings again while the tunnel is connected and the extension has not stored the
    /// current revision. Called when the status becomes connected and when the scene becomes active.
    /// When that fails too and the saved configuration the tunnel started from is older, the pages
    /// say that the change waits for the next connection.
    func resendExemptionsIfNeeded() async {
        let current = exemptions
        guard exemptionSendsInFlight == 0, current.revision > 0, status == .connected,
              current.revision > extensionExemptionsRevision else { return }
        if await sendExemptions(current) == nil, status == .connected, exemptionsAllowed,
           current.revision > providerExemptionsRevision, exemptions.revision == current.revision {
            exemptionsDeliveryDeferred = true
        }
    }

    @discardableResult
    private func sendExemptions(_ settings: ExemptionSettings) async -> UInt64? {
        exemptionSendsInFlight += 1
        defer { exemptionSendsInFlight -= 1 }
        guard let reply = await sendProviderData(ExemptionMessage.encode(settings), timeout: .seconds(2)),
              let applied = ExemptionMessage.appliedRevision(reply) else { return nil }
        if status != .disconnected && status != .invalid {
            extensionExemptionsRevision = applied
            // The running extension has the current settings.
            if applied >= exemptions.revision { exemptionsDeliveryDeferred = false }
        }
        return applied
    }

    /// Writes the current exemption settings into the saved configuration while the tunnel is down
    /// and nothing else is saving. Only that key changes, so nothing restarts.
    func syncExemptionsIfNeeded() async {
        let current = exemptions
        guard idle, savedProfile != nil, let manager, status == .disconnected || status == .invalid,
              current.revision > providerExemptionsRevision else { return }
        syncingExemptions = true
        defer { syncingExemptions = false }
        guard await writeExemptions(current, manager: manager) else { return }
        refreshStatus()
        guard tunnelRunning else {
            // The next connection starts from them.
            if exemptions.revision == current.revision { exemptionsDeliveryDeferred = false }
            return
        }
        // On-demand started the tunnel while the save was in flight, possibly from the older
        // configuration. Only the extension's acknowledgement shows it has the current rules.
        if let applied = await sendExemptions(current), applied >= current.revision { return }
        if exemptionsAllowed, exemptions.revision == current.revision {
            exemptionsDeliveryDeferred = true
        }
    }

    /// Writes `current` into the saved configuration; only that key changes, and on-demand when
    /// `enablesOnDemand` (ending a pause iOS made). Returns whether it was saved. The caller decides
    /// whether the tunnel may run meanwhile.
    private func writeExemptions(
        _ current: ExemptionSettings, manager: NETunnelProviderManager, enablesOnDemand: Bool = false
    ) async -> Bool {
        do {
            try await manager.loadFromPreferences()
        } catch {
            return false
        }
        guard let configuration = manager.protocolConfiguration as? NETunnelProviderProtocol,
              let previous = configuration.providerConfiguration,
              previous[TunnelConfiguration.profileKey] != nil else {
            return await rewriteMirroredConfiguration(enablesOnDemand: enablesOnDemand)
        }
        var values = previous
        values[TunnelConfiguration.exemptionsKey] = current.encoded()
        configuration.providerConfiguration = values
        manager.protocolConfiguration = configuration
        let onDemandBefore = manager.isOnDemandEnabled
        if enablesOnDemand { manager.isOnDemandEnabled = true }
        do {
            try await manager.saveToPreferences()
            providerExemptionsRevision = current.revision
            if enablesOnDemand { autoConnectPaused = false }
        } catch {
            configuration.providerConfiguration = previous
            manager.protocolConfiguration = configuration
            manager.isOnDemandEnabled = onDemandBefore
            return false
        }
        // Read back before the status and any send (RESEARCH7-ipc-code §6.4).
        try? await manager.loadFromPreferences()
        return true
    }
}

// MARK: - Statistics mailbox (SPEC8-mailbox)

extension VPNController {
    /// The mailbox key K in the saved configuration, or on a re-signed install in the verified
    /// version 2 mirror; nil without one.
    var mailboxKey: Data? { manager.flatMap(Self.mailboxKey(in:)) ?? adoptedMirror?.mailboxKey }

    /// K was saved after the running tunnel connected, so its extension started without it. The
    /// time is read from the saved configuration, so this holds across app launches.
    var mailboxKeyAwaitsReconnect: Bool {
        Mailbox.keyAwaitsReconnect(
            keyCreated: manager.flatMap(Self.mailboxKeyCreated(in:)) ?? adoptedMirror?.mailboxKeyCreated,
            connectedDate: connectedDate,
            tunnelRunning: tunnelRunning
        )
    }

    nonisolated static func mailboxKey(in manager: NETunnelProviderManager) -> Data? {
        Mailbox.key(in: (manager.protocolConfiguration as? NETunnelProviderProtocol)?.providerConfiguration)
    }

    /// When K was made, as saved beside it; nil for a configuration saved before that was recorded.
    nonisolated static func mailboxKeyCreated(in manager: NETunnelProviderManager) -> Date? {
        Mailbox.keyCreated(in: (manager.protocolConfiguration as? NETunnelProviderProtocol)?.providerConfiguration)
    }

    /// Writes K into a saved configuration from before the mailbox, while the tunnel is down and
    /// nothing else is saving. Only that key changes, so nothing restarts; the next connection
    /// starts with it. Called where the notification and exemption syncs are.
    func syncMailboxKeyIfNeeded() async {
        guard idle, savedProfile != nil, let manager, status == .disconnected || status == .invalid,
              mailboxKey == nil else { return }
        syncingMailboxKey = true
        defer { syncingMailboxKey = false }
        // A re-signed install (a version 1 mirror, or none bound): the whole configuration and a
        // version 2 mirror with a new K.
        if configurationFromMirror {
            await rewriteMirroredConfiguration()
            return
        }
        do {
            try await manager.loadFromPreferences()
        } catch {
            return
        }
        guard let configuration = manager.protocolConfiguration as? NETunnelProviderProtocol,
              let previous = configuration.providerConfiguration,
              previous[TunnelConfiguration.profileKey] != nil, Mailbox.key(in: previous) == nil else { return }
        var values = previous
        values[TunnelConfiguration.mailboxKey] = Mailbox.makeKey()
        values[TunnelConfiguration.mailboxKeyCreatedKey] = Date()
        configuration.providerConfiguration = values
        manager.protocolConfiguration = configuration
        do {
            try await manager.saveToPreferences()
        } catch {
            configuration.providerConfiguration = previous
            manager.protocolConfiguration = configuration
            return
        }
        // Read back before the status (RESEARCH7-ipc-code §6.4).
        try? await manager.loadFromPreferences()
        refreshStatus()
    }
}

// MARK: - TunnelCrack LocalNet (LocalNetworkGuard)

extension VPNController {
    /// Follows the device's networks while the app runs, so a Wi-Fi with a routable "LAN" gets local
    /// traffic through the tunnel (and an ordinary one gets local network access back).
    func startLocalNetworkMonitor() {
        guard localNetworkMonitor == nil else { return }
        let monitor = NWPathMonitor()
        monitor.pathUpdateHandler = { [weak self] _ in
            Task { @MainActor in await self?.applyLocalNetworkGuardIfNeeded() }
        }
        monitor.start(queue: .main)
        localNetworkMonitor = monitor
    }

    /// Saves the configuration again when its excludeLocalNetworks no longer matches the current
    /// network's verdict (TunnelCrack LocalNet, §6.1.2), and restarts a running tunnel once so the new
    /// flag takes effect. Nothing changes on cellular (no verdict) or without includeAllNetworks,
    /// where the flag has no effect. Runs only when nothing else is saving.
    func applyLocalNetworkGuardIfNeeded() async {
        let verdict = LocalNetworkGuard.currentVerdict()
        if verdict != .unknown { localNetworkVerdict = verdict }
        guard idle, !applyingSettings, let manager, let profile = savedProfile,
              let saved = enrollments[profile.transport],
              let configured = manager.protocolConfiguration else { return }
        // `load` moved the saved profile to the new 阻止局域网访问 default: saved with it now.
        let migrating = saved.profile != profile
        let primary = Enrollment(profile: profile, reference: saved.reference)
        let alternate = alternateEnrollment(for: profile)
        var profiles = [profile]
        if savedAutomaticFallback, let alternate { profiles.append(alternate.profile) }
        let wanted = TunnelRoutingPolicy(profiles: profiles, localNetwork: localNetworkVerdict).excludeLocalNetworks
        guard migrating || (configured.includeAllNetworks && configured.excludeLocalNetworks != wanted) else { return }
        let running = tunnelRunning
        busy = true
        defer { busy = false }
        if running {
            applyingSettings = true
            await announceStop()
        }
        do {
            try await manager.loadFromPreferences()
            try await writeConfiguration(primary: primary, alternate: alternate, fallback: savedAutomaticFallback,
                                         onDemand: manager.isOnDemandEnabled, manager: manager)
        } catch {
            applyingSettings = false
            return
        }
        enrollments[profile.transport] = primary
        try? await manager.loadFromPreferences()
        if running { await restartTunnel(manager) }
    }

    static let localNetworkDefaultNotice = "为防止在不可信的 Wi-Fi 上有流量绕过 VPN，现已默认阻止局域网访问。需要使用打印机、AirPlay 等设备时，可在设置中关闭「阻止局域网访问」。"
}

// MARK: - Re-signed installs (ConfigurationMirror)

extension VPNController {
    /// iOS strips providerConfiguration on a re-signed install, so a change to one key cannot be
    /// patched in: the whole configuration is written again from what the app holds (the saved
    /// profile and credential, the current notification, 例外网络 and 放行 settings, K kept from the
    /// mirror), with a new version 2 mirror and username. The extension reads the mirror only at
    /// start, so the running tunnel keeps what it started with until it reconnects. Returns whether
    /// it was saved; does nothing outside mirror mode.
    @discardableResult
    func rewriteMirroredConfiguration(enablesOnDemand: Bool = false) async -> Bool {
        guard configurationFromMirror, let manager, let profile = savedProfile,
              let primary = enrollments[profile.transport] else { return false }
        let onDemand = manager.isOnDemandEnabled || enablesOnDemand
        do {
            try await writeConfiguration(
                primary: primary, alternate: alternateEnrollment(for: profile), fallback: savedAutomaticFallback,
                onDemand: onDemand, manager: manager
            )
        } catch {
            return false
        }
        if enablesOnDemand { autoConnectPaused = false }
        try? await manager.loadFromPreferences()
        return true
    }

    /// 「重新连接后生效」: on a re-signed install a change saved while the tunnel runs (例外规则, 通知,
    /// 追踪器放行) is not in the mirror the running extension started from, and provider messages are
    /// refused, so it applies only after reconnecting.
    /// Also while the mirror the app read has no K yet (written by an earlier version): under 始终开启
    /// the tunnel is rarely down long enough for the disconnected-only syncs to add it.
    var mirroredChangesAwaitReconnect: Bool {
        configurationFromMirror && tunnelRunning && (
            adoptedMirror?.mailboxKey == nil ||
            notificationPreferences.revision > providerNotificationsRevision ||
                (exemptionsAllowed && exemptions.revision > providerExemptionsRevision) ||
                trackerSettings.revision > providerTrackersRevision
        )
    }

    static let mirroredChangesNotice = "重签名模式下，改动在重新连接后生效"

    /// The settings revisions the running session reported through the mailbox, taken as its
    /// acknowledgements (they only ever grow within a session). Revisions only.
    func noteRunningRevisions(_ running: TunnelStatsSnapshot.Running?) {
        guard let running, status != .disconnected, status != .invalid else { return }
        if let notifications = running.notifications, notifications > extensionPreferencesRevision {
            extensionPreferencesRevision = notifications
        }
        if let applied = running.exemptions, applied > extensionExemptionsRevision {
            extensionExemptionsRevision = applied
            if applied >= exemptions.revision { exemptionsDeliveryDeferred = false }
        }
    }

    /// 重新连接: writes the configuration and its mirror with the current settings, then restarts the
    /// tunnel, which reads them at start. `busy` holds throughout, as for every restart.
    func reconnectToApplyMirroredChanges() async {
        guard configurationFromMirror, !busy, let manager else { return }
        busy = true
        defer { busy = false }
        applyingSettings = true
        await announceStop()
        guard await rewriteMirroredConfiguration() else {
            applyingSettings = false
            error = "无法保存设置，请稍后重试。"
            return
        }
        await restartTunnel(manager)
    }
}

// MARK: - 诊断 (诊断与安全 › 诊断)

extension VPNController {
    /// Block B5: the revisions the running extension acknowledged, against the current ones.
    var acknowledgedRevisions: DiagnosticsFacts.Revisions {
        DiagnosticsFacts.Revisions(
            notifyAcknowledged: extensionPreferencesRevision, notifyCurrent: notificationPreferences.revision,
            exemptionsAcknowledged: extensionExemptionsRevision, exemptionsCurrent: exemptions.revision,
            tunnelConnected: status == .connected,
            notifySaved: providerNotificationsRevision, exemptionsSaved: providerExemptionsRevision
        )
    }

    /// Block A7: the keychain access group the primary's credential item is in; nil when unknown.
    /// Reads the item's attributes, never its data.
    func credentialAccessGroup() -> String? {
        let reference = savedProfile.flatMap { enrollments[$0.transport]?.reference } ?? enrollments.values.first?.reference
        return reference.flatMap(KeychainCredential.accessGroup(reference:))
    }

    /// Block C: the configuration in use with its connection, and every configuration of this app
    /// (nil when they cannot be read). No server address and no name is read.
    func diagnosticsConnection() async -> (DiagnosticsFacts.Connection, [DiagnosticsFacts.Configuration]?) {
        let configuration = manager?.protocolConfiguration as? NETunnelProviderProtocol
        let up = status == .connected || status == .reasserting
        let connection = DiagnosticsFacts.Connection(
            status: Self.statusTitle(status),
            connectedSeconds: up ? connectedDate.map { Int(max(0, Date().timeIntervalSince($0))) } : nil,
            lastDisconnect: await lastDisconnectError(),
            providerBundleIdentifier: configuration?.providerBundleIdentifier,
            includeAllNetworks: configuration?.includeAllNetworks,
            enforceRoutes: configuration?.enforceRoutes,
            onDemand: configuration == nil ? nil : manager?.isOnDemandEnabled,
            deviceCommunication: DeviceCommunication.included(in: configuration)
        )
        guard let managers = try? await NETunnelProviderManager.loadAllFromPreferences() else {
            return (connection, nil)
        }
        // Fresh objects: the one in use is the one with the same credential reference.
        let reference = configuration?.passwordReference
        let configurations = managers.map { candidate in
            DiagnosticsFacts.Configuration(
                isCuven: Self.isCuven(candidate), isEnabled: candidate.isEnabled,
                isOnDemandEnabled: candidate.isOnDemandEnabled,
                status: Self.statusTitle(candidate.connection.status),
                inUse: reference != nil
                    && (candidate.protocolConfiguration as? NETunnelProviderProtocol)?.passwordReference == reference
            )
        }
        return (connection, configurations)
    }

    /// `fetchLastDisconnectError`, domain and code only.
    private func lastDisconnectError() async -> ErrorCode? {
        guard let connection = manager?.connection else { return nil }
        return await withCheckedContinuation { (continuation: CheckedContinuation<ErrorCode?, Never>) in
            connection.fetchLastDisconnectError { error in
                let code = error.map { error -> ErrorCode in
                    let reported = error as NSError
                    return ErrorCode(domain: reported.domain, code: reported.code)
                }
                continuation.resume(returning: code)
            }
        }
    }

    static func statusTitle(_ status: NEVPNStatus) -> String {
        switch status {
        case .invalid: "无配置"
        case .disconnected: "未连接"
        case .connecting: "正在连接"
        case .connected: "已连接"
        case .reasserting: "正在重新连接"
        case .disconnecting: "正在断开"
        @unknown default: "未知"
        }
    }
}

// MARK: - 追踪器拦截 (handoff/shield.md §1, §3; PrivacyShieldModel in State/TrackerShieldDelivery.swift)

extension VPNController: PrivacyShieldHost {
    /// Sends `control` to the running extension; its reply, or nil when there is no tunnel, no
    /// shield or no answer within 2 s.
    func sendPrivacyControl(_ control: PrivacyControl) async -> PrivacyReply? {
        guard tunnelRunning, let message = control.message else { return nil }
        let outcome = await providerRequest(message, timeout: .seconds(2))
        guard case .reply(let data) = outcome else { return nil }
        return PrivacyReply.decode(data)
    }

    /// Writes the remembered 放行 into the saved configuration when they are newer there, only
    /// while the tunnel is down (the running extension has them live).
    func syncTrackersIfNeeded() async {
        let current = trackerSettings
        guard idle, savedProfile != nil, let manager,
              status == .disconnected || status == .invalid, current.revision > providerTrackersRevision,
              let encoded = current.encoded else { return }
        syncingTrackers = true
        defer { syncingTrackers = false }
        do {
            try await manager.loadFromPreferences()
        } catch {
            return
        }
        guard let configuration = manager.protocolConfiguration as? NETunnelProviderProtocol,
              let previous = configuration.providerConfiguration,
              previous[TunnelConfiguration.profileKey] != nil else {
            await rewriteMirroredConfiguration()
            return
        }
        var values = previous
        values[TunnelConfiguration.trackersKey] = encoded
        configuration.providerConfiguration = values
        manager.protocolConfiguration = configuration
        do {
            try await manager.saveToPreferences()
            providerTrackersRevision = current.revision
        } catch {
            configuration.providerConfiguration = previous
            manager.protocolConfiguration = configuration
            return
        }
        try? await manager.loadFromPreferences()
    }
}
