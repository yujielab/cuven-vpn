import Foundation
import Network
import NetworkExtension
import Security
import CuvenCore

final class PacketTunnelProvider: NEPacketTunnelProvider {
    private enum FailureReason {
        /// Starting the engine failed or timed out.
        case attempt
        /// An established connection stopped working.
        case dropped
        /// The system rejected new network settings for a switched transport.
        case settings
        /// The physical network changed; not a transport failure.
        case pathChanged
        /// The connection looked dead on wake. Sleep is the likely cause, not the transport, so
        /// like a path change it does not count towards switching transport.
        case wake
    }

    /// The first connection waits at most this long for the monitor's first path update.
    private static let firstPathWait: DispatchTimeInterval = .milliseconds(500)

    private let state = DispatchQueue(label: "dev.cuven.vpn.state", qos: .userInitiated)
    private let worker = DispatchQueue(label: "dev.cuven.vpn.core", qos: .userInitiated, attributes: .concurrent)
    /// Answers `cuven.stats.v1` and `cuven.active-transport` from `StatsBoard`, so the app's
    /// requests never wait behind packet work or a reconnect on the state queue.
    private let replies = DispatchQueue(label: "dev.cuven.vpn.replies", qos: .userInitiated)
    /// The running session. Used on the state queue only; `StatsBoard` mirrors it for replies.
    private var session: Session? {
        didSet {
            guard oldValue !== session else { return }
            if let oldValue { StatsBoard.shared.end(session: oldValue.id) }
            if let session { StatsBoard.shared.begin(session.statsSource) }
        }
    }
    private var packetReadPending = false
    /// 诊断's 「上次结束」 record of the current start; used on the state queue only.
    private var lastStop: LastStopKeychain?
    /// The configuration values and credential reference this start read (`StartConfiguration`),
    /// and how a mirror was bound ("v2", "v1"; nil without one); state queue only.
    private var startValues: [String: Any]?
    private var startCredential: Data?
    private var mirrorBinding: String?
    /// Status notifications; used on the state queue only.
    private lazy var notices = StatusNotifier(queue: state)
    /// The newest 例外网络 settings the app delivered, for the next start (the app's copy in the saved
    /// configuration is only written while the tunnel is down).
    private let exemptionCache = ExemptionSettingsStore()

    override func startTunnel(
        options: [String: NSObject]?,
        completionHandler: @escaping (Error?) -> Void
    ) {
        let origin: StartOrigin =
            (options?[TunnelConfiguration.startOriginKey] as? String) == TunnelConfiguration.appStartOrigin
            ? .app : .system
        state.async {
            // A new configuration (after 「删除配置和密钥」): clear this container's copies first, before
            // the notifier or the start reads them (ExtensionErasure).
            ExtensionErasure.apply(generation: (self.protocolConfiguration as? NETunnelProviderProtocol)?
                .providerConfiguration?[TunnelConfiguration.generationKey] as? String)
            self.notices.loadPreferences(from: self.protocolConfiguration)
            // Smart mode's protocol counts of earlier versions (Hysteria 2 pairing) are not used.
            LegacyTransportOutcomes.remove()
            do {
                try self.begin(origin: origin, completionHandler: completionHandler)
                self.startMailbox()
            } catch {
                self.lastStop?.write(LastStopRecord(event: .startFailed, code: (error as NSError).code, at: Date()))
                self.notices.startFailed(startFailureCategory(error), origin: origin) {
                    completionHandler(error)
                }
            }
        }
    }

    override func stopTunnel(with reason: NEProviderStopReason, completionHandler: @escaping () -> Void) {
        state.async {
            // Finish once the engine has stopped and the stop's notice, if any, reached the
            // system (at most 2 s).
            let finished = DispatchGroup()
            finished.enter()
            self.notices.send(.stopped(StopCause(reason))) { finished.leave() }
            finished.enter()
            self.mailbox.stop { finished.leave() }
            guard let session = self.session else {
                finished.notify(queue: self.state) { completionHandler() }
                return
            }
            self.session = nil
            self.reasserting = false
            session.cancelMonitoring()
            session.finishStart(TunnelFailure.cancelled)
            self.lastStop?.write(LastStopRecord(event: .stopped, code: reason.rawValue, at: Date()))
            let keepTickets = session.ticketKeeper
            let engine = session.takeEngine()
            let bypass = session.takeBypass()
            let shield = session.takeShield()
            ExemptionBoard.shared.end(session: session.id)
            finished.enter()
            self.worker.async {
                if let engine { keepTickets?(engine, false) }
                engine?.setShield(nil)
                bypass?.setShield(nil)
                engine?.stop()
                bypass?.close()
                // Wipes its counters and session sets; its reader ends.
                shield?.close()
                finished.leave()
            }
            finished.notify(queue: self.state) { completionHandler() }
        }
    }

    /// The engine counts as idle while the device sleeps (DESIGN19 COST-5a): its local timers rest
    /// until `wake` or the next inner packet. Nothing changes on the wire.
    override func sleep(completionHandler: @escaping () -> Void) {
        state.async {
            // Engine.Sleep only stores two atomics: called here, so the system's sleep never waits
            // behind a blocking start or connect on the worker queue.
            _ = self.session?.engine?.sleep()
            self.mailbox.setAsleep(true)
            completionHandler()
            self.keepTickets(self.session, carrierUp: false)
        }
    }

    /// The device may have changed networks, or the server may have dropped the connection,
    /// while it slept. The engine is told first (it ends its idle sleep and, with 唤醒后立即重连 on,
    /// replaces a carrier the relay has likely dropped: the core owns that redial, DESIGN19 REL-B);
    /// otherwise today's check runs.
    override func wake() {
        mailbox.setAsleep(false)
        state.async {
            guard let session = self.session else { return }
            // A path change during sleep may not have reached the monitor's handler yet. One it
            // already handled leaves the path unchanged here.
            if session.routesInstalled, let path = session.monitor?.currentPath {
                self.pathChanged(path, session: session)
            }
            guard session.routesInstalled, session.ready, let engine = session.engine else {
                // Not connected yet (waiting for settings, a fail-closed start): still end the
                // engine's idle sleep, or it would stay asleep until its next inner packet.
                if let engine = session.engine { self.worker.async { _ = engine.wake() } }
                return
            }
            let solomon = session.current.profile.transport == .cuvenWG
            let pathAvailable = session.path?.available != false
            self.worker.async {
                // First, so the core ends its idle sleep and (唤醒后立即重连) replaces a carrier older than
                // a sleep that outlasted its idle timeout. Engine.Wake reports whether the core asked for
                // that redial (agile): then it covers the wake (a redial, a carrier found fresh on its
                // re-check, or a redial waiting for a usable network) and no probe is sent, so the
                // probe cannot pre-empt it and 对比测试's WakeRedials stays exact. When it did not ask
                // (switch off, a short sleep, a fresh carrier, Hysteria 2), today's check runs.
                let redialAsked = engine.wake()
                // Cuven Solomon sends a probe and recovers in the core if it goes unanswered; only an
                // engine that cannot verify itself (Hysteria 2) is judged by its idle time.
                let verifies = redialAsked ? true : engine.checkConnection()
                let idle = engine.idleSeconds()
                let carrier = engine.stats()?.carrier
                self.state.async {
                    guard self.session === session, session.engine === engine, session.ready else { return }
                    // 对比测试 compares only the wakes the switch may act on, in both arms; the
                    // redials are the core's to count.
                    if solomon && pathAvailable { session.statistics.solomonWakes += 1 }
                    if WakeCheck.redials(idle: idle, verifies: verifies) {
                        self.connectionFailed(session, reason: .wake)
                        return
                    }
                    self.sendCarrier(carrier, session: session)
                }
            }
        }
    }

    /// Hands the modules the app activated to the core before anything uses them (SPEC11 §3.5): the
    /// app's export from the module keychain item in the credential's access group. The core
    /// re-verifies every signature, hash, bound and required case in memory; a module that fails, or
    /// that the blob does not carry, uses its built-in version, and no item means built-ins
    /// everywhere. The extension keeps one number, the floor in `ModuleSeqFloor`, and refuses a blob
    /// whose signed index is older than one it already used. That is all the floor gives: a replayed
    /// or tampered item can still bring back any owner-signed version that some signed index at or
    /// above the floor lists, including one a newer index withdrew or one whose index has expired,
    /// or make it fall back to built-ins; with floor 0 (nothing imported yet) a blob without a head
    /// is admitted as before. It never admits an index below the floor or unsigned data, and a
    /// neural shaping profile still never runs unshaped.
    private static func importModules(credential: Data) {
        let blob = KeychainCredential.accessGroup(reference: credential)
            .flatMap { ModuleKeychainItem(accessGroup: $0).read() }
        var error: NSError?
        // The error lists refusals only; the modules that passed are in use either way. The floor
        // refuses an index older than one this extension already used (N8a); the core returns
        // the floor to keep, never lower, whether or not it refused something.
        let floor = ModuleSeqFloor()
        var kept: Int64 = 0
        _ = MobileModulesImportWithFloor(blob ?? Data(), floor.value, &kept, &error)
        floor.store(kept)
    }

    /// `CFBundleVersion` of this extension, for `cuven.ping` and the mailbox.
    private static let build = Bundle.main.object(forInfoDictionaryKey: "CFBundleVersion") as? String ?? ""
    /// A random token for this extension process, for `cuven.ping`; never stored.
    private static let processToken = ExtensionPing.makeProcessToken()
    /// 监控's statistics through the keychain when iOS refuses the app's messages (SPEC8-mailbox).
    private let mailbox = TunnelMailbox(build: PacketTunnelProvider.build)

    /// Starts the mailbox with K from the configuration values this start read (no KVO; on a
    /// re-signed install the keychain mirror's, bound by its version 2 username), in the access group
    /// of the primary credential. An older configuration without K has no mailbox until the app
    /// saves it again and the tunnel restarts. The mirror is never read again during the session.
    private func startMailbox() {
        mailbox.start(key: Mailbox.key(in: startValues), credential: startCredential)
    }

    override func handleAppMessage(_ messageData: Data, completionHandler: ((Data?) -> Void)?) {
        switch AppMessageRoute.route(messageData) {
        case .ping:
            // On the calling queue, without a hop: an answer here and none to the other messages
            // points at a queue, no answer at all at delivery.
            completionHandler?(ExtensionPing(
                build: Self.build, process: Self.processToken, board: StatsBoard.shared.board
            ).encoded)
        case .capture(let request):
            replies.async {
                completionHandler?(ExemptionBoard.shared.capture(request))
            }
        case .exemptionSettings(let settings):
            state.async {
                completionHandler?(self.applyExemptions(settings))
            }
        case .notification(let message):
            state.async {
                completionHandler?(self.notices.reply(to: message))
            }
        case .stats:
            replyStats(completionHandler)
        case .privacy(let control):
            state.async {
                completionHandler?(self.applyPrivacyControl(control))
            }
        case .switchProtocol(let transport):
            state.async {
                self.switchProtocol(to: transport, reply: completionHandler)
            }
        case .activeTransport:
            replies.async {
                guard let source = StatsBoard.shared.current, source.ready else {
                    completionHandler?(nil)
                    return
                }
                completionHandler?(Data(source.transport.rawValue.utf8))
            }
        case .unknown:
            completionHandler?(nil)
        }
    }

    /// `cuven.protocol.switch`: moves the running engine of a 2-in-1 server to `transport`, make-before-
    /// break (`ProtocolSwitch`). The reply is the engine's state with `ok`; a failed switch stays on the
    /// old protocol. On success later reconnects start the new protocol; the installed settings stay.
    /// The configuration is not re-read (re-sign mode reads the mirror only at start).
    private func switchProtocol(to transport: VPNTransport, reply: ((Data?) -> Void)?) {
        guard let session, session.ready, let engine = session.engine, let name = ProtocolSwitch.coreName(transport),
              session.current.switchable, session.otherProtocolReady,
              let next = session.current.switched(to: transport) ?? (
                  session.current.profile.transport == transport ? session.current : nil) else {
            reply?(ProtocolSwitch.State(active: "", draining: "", lastError: "unavailable", ok: false,
                                        otherReady: false).encoded)
            return
        }
        worker.async {
            let failure: String?
            do {
                try engine.switchProtocol(name)
                // The engine keeps one 混淆强度 and one 传输方式: the new protocol's own settings.
                try? engine.setObfuscationLevel(next.profile.obfuscationLevel.coreValue)
                try? engine.setTransportPreference(next.profile.transportPreference.coreValue)
                failure = nil
            } catch {
                failure = (error as NSError).localizedDescription
            }
            var result = ProtocolSwitch.State.decode(engine.protocolState())
                ?? ProtocolSwitch.State(active: "", draining: "", lastError: "", ok: nil)
            result.ok = failure == nil
            if let failure, result.lastError.isEmpty { result.lastError = String(failure.prefix(200)) }
            let answer = result.encoded
            self.state.async {
                if failure == nil, self.session === session, session.engine === engine {
                    session.current = next
                }
                reply?(answer)
            }
        }
    }

    /// `cuven.stats.v1`: the session's counters as JSON, or `TunnelStatsUnavailable` without a
    /// session; never nil. It reads the session's copy on `StatsBoard` and the engine's counters
    /// (Go calls that never block) on the replies queue, so the answer does not wait for the
    /// state queue. Nothing is kept or logged.
    private func replyStats(_ completionHandler: ((Data?) -> Void)?) {
        replies.async {
            guard let source = StatsBoard.shared.current else {
                completionHandler?(TunnelStatsUnavailable(TunnelStatsUnavailable.noSession).encoded)
                return
            }
            let read = source.read()
            completionHandler?(read.reply)
            guard source.ready, let carrier = read.carrier else { return }
            self.state.async {
                guard let session = self.session, session.id == source.session, session.ready else { return }
                self.sendCarrier(carrier, session: session)
            }
        }
    }

    private func begin(origin: StartOrigin,
                       completionHandler: @escaping (Error?) -> Void) throws {
        // A re-signed install can start the extension with a configuration iOS returns without its
        // providerConfiguration, or as a plain NEVPNProtocol: the app's keychain mirror stands in
        // (ConfigurationMirror). The routing flags are on NEVPNProtocol either way.
        let configuration = protocolConfiguration
        guard session == nil,
              let start = StartConfiguration.resolve(
                  provider: (configuration as? NETunnelProviderProtocol)?.providerConfiguration,
                  passwordReference: configuration.passwordReference,
                  serverAddress: configuration.serverAddress, username: configuration.username,
                  mirrors: ConfigurationMirrorKeychain.readAll),
              let profileData = start.values[TunnelConfiguration.profileKey] as? Data else {
            throw TunnelFailure.configuration
        }
        let values = start.values
        let credential = start.credential
        startValues = values
        startCredential = credential
        mirrorBinding = start.fromMirror ? (start.mirrorVersion >= 2 ? "v2" : "v1") : nil
        // On a re-signed install iOS strips the notification preferences with the rest: the mirror's.
        if start.fromMirror { notices.loadPreferences(values: values) }
        // 诊断's 「上次结束」: 「启动中」 until the start ends, so a start iOS ends silently stays so.
        lastStop = KeychainCredential.accessGroup(reference: credential).map { LastStopKeychain(accessGroup: $0) }
        lastStop?.fromMirror = start.fromMirror
        lastStop?.write(LastStopRecord(event: .starting, at: Date()))
        let profile = try VPNProfile.decode(profileData)
        // Before the exemption guard and the engine read any module (SPEC11 §3.5).
        Self.importModules(credential: credential)
        // Nothing is switched on by hand: no saved ids and no arm, so only the core's own defaults for
        // this configuration apply.
        // Cuven Solomon's own 模式 (标准, 智能 or 高安全) for the core, before the start; the strictest of it and
        // the conditions below wins. A core that refuses it keeps its old behaviour, which only the
        // conditions describe.
        // A top-level gomobile function: its error comes back through the pointer. Not a reason to fail the start.
        var modeError: NSError?
        _ = MobileSetSolomonMode(ModeChoice(profile.solomonSettings).rawValue, &modeError)
        let experimentsOn = MobileExperimentalSet("", "", ExperimentalStart.conditions(profile).joined(separator: ","))
        notices.send(.started(origin: origin, alwaysOn: profile.alwaysOn))
        let routing = TunnelRoutingPolicy(
            includeAllNetworks: configuration.includeAllNetworks,
            enforceRoutes: configuration.enforceRoutes,
            excludeLocalNetworks: configuration.excludeLocalNetworks,
            includeSystemServices: !configuration.excludeAPNs && !configuration.excludeCellularServices,
            includeDeviceCommunication: DeviceCommunication.included(in: configuration) ?? false
        )
        guard routing.satisfies(profile) else { throw TunnelFailure.strictRouting }
        // One profile: Hysteria 2, and with it automatic fallback between protocols, is no longer
        // supported. An alternate an earlier version saved is ignored.
        let primary = try ConnectionProfile(profile: profile, reference: credential)
        let session = Session(primary: primary, alwaysOn: profile.alwaysOn, routing: routing,
                              completion: completionHandler)
        // 隧道拥塞控制: the choice the core accepted for this session's connections.
        session.tunnelCC = ExperimentalStart.tunnelCCMode(on: experimentsOn)
        // TLS session tickets kept across restarts (DECISIONS.md #7), in the credential's access group.
        // Cuven Rome's resumption state is a separate item of the same kind (ROME-CLIENT §4).
        // Each protocol's item: the engine may switch between them during the session.
        let ticketGroup = KeychainCredential.accessGroup(reference: credential)
        session.tickets = ticketGroup.map { SessionTicketKeychain(accessGroup: $0) }
        session.romeTickets = ticketGroup.map { SessionTicketKeychain.rome(accessGroup: $0) }
        session.hints = ticketGroup.map { SessionTicketKeychain.hints(accessGroup: $0) }
        session.alternates = ticketGroup.map { SessionTicketKeychain.alternates(accessGroup: $0) }
        session.lastStop = lastStop
        // 提前安装隧道设置 (REL-5): install the settings while the first carrier dials.
        session.earlySettingsEnabled = ExperimentalStart.isOn(ExperimentalStart.earlySettings, in: experimentsOn)
        session.wakeRedialEnabled = ExperimentalStart.isOn(ExperimentalStart.wakeRedial, in: experimentsOn)
        let saved = (values[TunnelConfiguration.exemptionsKey] as? Data).flatMap(ExemptionSettings.decode)
        let cached = exemptionCache.load()
        let exemptions = ExemptionSettings.newest(saved, cached)
        if exemptions.revision > 0, exemptions != cached {
            exemptionCache.save(exemptions)
        }
        session.attachBypass(Self.makeBypass(for: session, settings: exemptions))
        // What 监控 and 诊断 compare with the app's revisions (revisions only).
        session.running = TunnelStatsSnapshot.Running(
            notifications: (values[TunnelConfiguration.notificationsKey] as? Data)
                .flatMap(NotificationPreferences.decode)?.revision,
            exemptions: exemptions.revision,
            trackers: (values[TunnelConfiguration.trackersKey] as? Data).flatMap(TrackerSettings.decode)?.revision,
            mirror: mirrorBinding
        )
        // 追踪器拦截: one shield for the session, attached to every engine and to the 例外网络 layer.
        session.shieldWanted = profile.trackerBlocking
        if profile.trackerBlocking {
            session.shield = Self.makeShield(for: session, profile: profile,
                                             trackers: values[TunnelConfiguration.trackersKey] as? Data)
        }
        session.exemptions?.bypass.setShield(session.shield)
        ExemptionBoard.shared.begin(session: session.id, bypass: session.exemptions?.bypass)
        self.session = session
        // The first connection waits for the physical path, so its first sockets bind to it and
        // the core files its carrier verdicts under this network from the start.
        startPathMonitor(session)
        state.asyncAfter(deadline: .now() + Self.firstPathWait) { [weak self, weak session] in
            guard let self, let session, self.session === session else { return }
            self.connectFirst(session)
        }
    }

    /// Starts the session's first connection: on the first path update, or after `firstPathWait`
    /// without one.
    private func connectFirst(_ session: Session) {
        guard session.awaitingPath else { return }
        session.awaitingPath = false
        resolve(session)
    }

    /// The session's 例外网络 layer, when the switch is on and both profiles allow exemptions (never
    /// in high security mode). It needs an IPv4 tunnel and an IPv4 DNS server to forward the
    /// system's other queries through the tunnel; without them the session runs as before.
    private static func makeBypass(for session: Session, settings: ExemptionSettings) -> Session.Exemptions? {
        guard settings.enabled,
              ExemptionGate.allows(primary: session.current.profile, alternate: nil) else {
            return nil
        }
        guard session.current.plan.ipv4 != nil else { return nil }
        let upstream = session.current.plan.dnsServers
        guard upstream.contains(where: { !$0.contains(":") }) else { return nil }
        var generator = SystemRandomNumberGenerator()
        let resolver = ExemptionGate.randomResolverAddress(using: &generator)
        // The server's names, which no rule may cover: Solomon's host (and TLS name) and Rome's SNI.
        // Rome's entrances are IPs, which rules cannot name; the placeholder host is not a name.
        let profile = session.current.profile
        let hosts = Array(Set([profile.host, profile.serverName, profile.rome?.sni].compactMap { $0 })
            .subtracting([VPNProfile.romeHost])).sorted()
        let config: [String: Any] = [
            "session": session.id.uuidString,
            "resolver": resolver,
            "upstream": upstream,
            "serverHosts": hosts,
            "ipv4": true,
            "ipv6": true,
            "mtu": TunnelConfiguration.mtu,
            // 连接前先确认目标 was removed from the core: never on.
            "dialFirst": false,
        ]
        guard let json = try? JSONSerialization.data(withJSONObject: config) else { return nil }
        var error: NSError?
        guard let bypass = MobileNewBypass(String(decoding: json, as: UTF8.self), &error), error == nil else {
            return nil
        }
        try? bypass.setRules(settings.encodedString)
        return Session.Exemptions(bypass: bypass, resolver: resolver)
    }

    /// Stores and applies settings the app sent while the tunnel runs; replies with the revision in
    /// effect. Turning the switch on or off needs new DNS settings, so the app restarts the tunnel
    /// for that; here only the rules change.
    private func applyExemptions(_ settings: ExemptionSettings) -> Data {
        let stored = exemptionCache.load()
        let newest = ExemptionSettings.newest(stored, settings)
        guard newest == settings else { return ExemptionMessage.reply(revision: newest.revision) }
        // Cached even when the layer refuses the rules, so the next start retries them.
        if newest != stored { exemptionCache.save(settings) }
        guard let session, let bypass = session.exemptions?.bypass else {
            return ExemptionMessage.reply(revision: newest.revision)
        }
        // Applied when new, and again on a resend while the layer is behind (a refused earlier try
        // already cached them).
        if newest != stored || UInt64(max(0, bypass.revision())) < settings.revision {
            _ = try? bypass.setRules(settings.encodedString)
            if session.routesInstalled && !session.ready {
                markBlocking(session)
            }
        }
        // The revision actually in effect, so the app resends while it is behind.
        return ExemptionMessage.reply(revision: UInt64(max(0, bypass.revision())))
    }

    /// While the tunnel blocks traffic (reconnecting, fail-closed), exempt names keep working only if
    /// iOS keeps handing the provider packets. Whether it does while `reasserting` is set with
    /// includeAllNetworks is unverified on devices, so a session with rules stays asserted and blocks
    /// the other traffic in the core instead (DESIGN6-B §6). Cuven's own status and notices follow the
    /// session state, not this flag.
    private func markBlocking(_ session: Session) {
        reasserting = !(session.exemptions?.bypass.hasRules() ?? false)
    }

    private func resolve(_ session: Session) {
        let profile = session.current.profile
        session.lookup &+= 1
        // Cuven Rome's entrances are in the link, which only the core reads; it tries them itself.
        if profile.strict || profile.transport == .rome {
            session.endpoints = [profile.endpoint]
            connect(session)
            return
        }
        let lookup = session.lookup
        let endpointLimit = session.endpointLimit
        worker.async {
            let resolved = TunnelEndpoint.resolve(host: profile.host, port: profile.port)
            self.state.async {
                // A later lookup, or a path change that forgot the addresses, replaced this one.
                guard self.session === session, session.lookup == lookup else { return }
                guard !resolved.isEmpty else {
                    self.resolutionFailed(session)
                    return
                }
                session.endpoints = Array(resolved.prefix(endpointLimit))
                self.connect(session)
            }
        }
    }

    private func resolutionFailed(_ session: Session) {
        guard session.routesInstalled else {
            failStart(session, failure: .resolution)
            return
        }
        notices.send(.connectionLost)
        markBlocking(session)
        session.failedReconnects += 1
        scheduleReconnect(session)
    }

    private func connect(_ session: Session) {
        guard !session.endpoints.isEmpty else {
            resolve(session)
            return
        }
        if let previous = session.takeEngine() {
            worker.async { previous.stop() }
        }
        let endpoint = session.endpoints[session.nextEndpoint % session.endpoints.count]
        session.nextEndpoint += 1
        let instance: MobileEngine? = MobileNewEngine()
        guard let engine = instance else {
            connectionFailed(session, reason: .attempt)
            return
        }
        session.engine = engine
        session.otherProtocolReady = false
        if StartPipeline.preinstalls(enabled: session.earlySettingsEnabled, routesInstalled: session.routesInstalled,
                                     hasAlternate: false, state: session.earlySettings) {
            preinstallSettings(session)
        }
        if let limit = StartPipeline.attemptLimit(routesInstalled: session.routesInstalled,
                                                  hasStartupFallback: false,
                                                  endpointsLeft: session.nextEndpoint < session.endpoints.count) {
            let deadline = DispatchWorkItem { [weak self, weak session, weak engine] in
                guard let self, let session, let engine, self.session === session, session.engine === engine else {
                    return
                }
                self.connectionFailed(session, reason: .attempt)
            }
            session.attemptDeadline = deadline
            state.asyncAfter(deadline: .now() + .seconds(limit), execute: deadline)
        }
        let connection = session.current
        let blockLAN = session.blockLAN
        let tunnelCC = session.tunnelCC
        let wakeRedial = session.wakeRedialEnabled
        let tickets = session.tickets
        let romeTickets = session.romeTickets
        let hints = session.hints
        let alternates = session.alternates
        let shield = session.shield
        let path = session.path
        // What this engine's first sockets bind to, for the first path update after the routes
        // are installed (startPathMonitor).
        session.enginePath = path
        worker.async {
            let connected: Bool
            // Whether the other protocol of a 2-in-1 server was registered.
            var otherReady = false
            do {
                try engine.setObfuscationLevel(connection.profile.obfuscationLevel.coreValue)
                // The engine holds one value of each, for the protocol in use; a live switch sets the new
                // protocol's own (switchProtocol).
                // 传输方式: the carrier order (Solomon over HTTPS/3; Rome: Q only / T first).
                try engine.setTransportPreference(connection.profile.transportPreference.coreValue)
                // 隧道拥塞控制: only a choice the core turned on (none today: mode 0). With none the engine keeps its
                // own default, 自动. The engine applies it only over Solomon's HTTPS/3. Not a reason to fail the
                // connection.
                if tunnelCC != 0 { try? engine.setTunnelCC(tunnelCC) }
                // 唤醒后立即重连 (实验性, DESIGN19 REL-B): the core owns the wake redial.
                engine.setWakeRedial(wakeRedial)
                // Each protocol's resumption state, bound by the core to its own server and key, and
                // ignored in 高安全模式.
                engine.setSessionTickets(tickets?.read())
                engine.setRomeTickets(romeTickets?.read())
                // The speculative first flight (cold connect): the app turns the core's switch on; the core still
                // speculates only in 标准 with TCP 加速 over HTTP/3, with a certificate pin, and only to a server that
                // granted it at the last connect (never 高安全 or 智能: wg.earlyReady). The grant is kept per server.
                MobileSetSpeculativeFirstFlight(true)
                MobileSetRelayGrantedSpeculative(
                    ServerHints.decode(hints?.read()).granted(by: connection.solomon?.peerPublicKey))
                // The shield outlives engines: attach it to each one before it starts.
                engine.setShield(shield)
                // The relay's alternate addresses, as the server sent them inside the tunnel at the last connect
                // (codes no longer carry them). Empty: the core's single-endpoint behaviour. Not a reason to
                // fail the connection.
                let stored = alternates?.read().flatMap { String(data: $0, encoding: .utf8) } ?? ""
                try? engine.setAlternateEndpoints(stored)
                // Records the physical path the first sockets bind to; an idle engine returns false.
                if let path { _ = self.report(path, to: engine) }
                let profile = connection.profile
                switch profile.transport {
                case .rome:
                    guard let link = connection.romeLink else { throw TunnelFailure.configuration }
                    // The other protocol is registered before the start, so the engine tracks every flow
                    // from the first one and a switch can leave them on this protocol.
                    if let solomon = connection.solomon {
                        otherReady = (try? engine.setSolomonParams(
                            profile.endpoint, privateKey: solomon.keys.privateKey, peerPublicKey: solomon.peerPublicKey,
                            presharedKey: solomon.keys.presharedKey ?? "", transportKey: solomon.keys.relayKey,
                            mtu: Int64(TunnelConfiguration.mtu), blockLAN: blockLAN,
                            highSecurity: profile.solomonSettings.strict, https3: profile.https3Camouflage, serverName: profile.serverName ?? profile.host,
                            certificatePin: profile.certificatePin ?? "", shaping: 0
                        )) != nil
                    }
                    try engine.startRome(link, mtu: Int64(TunnelConfiguration.mtu), blockLAN: blockLAN,
                                         highSecurity: profile.romeSettings.strict)
                default:
                    guard let solomon = connection.solomon else { throw TunnelFailure.configuration }
                    // Rome registered before the start (flow tracking from the first flow), with its own
                    // page's mode.
                    if let link = connection.romeLink {
                        otherReady = (try? engine.setRomeLink(link, highSecurity: profile.romeSettings.strict)) != nil
                    }
                    try engine.startWireGuard(
                        endpoint,
                        privateKey: solomon.keys.privateKey,
                        peerPublicKey: solomon.peerPublicKey,
                        presharedKey: solomon.keys.presharedKey ?? "",
                        transportKey: solomon.keys.relayKey,
                        mtu: Int64(TunnelConfiguration.mtu),
                        blockLAN: blockLAN,
                        highSecurity: profile.solomonSettings.strict,
                        https3: profile.https3Camouflage,
                        serverName: profile.serverName ?? profile.host,
                        certificatePin: profile.certificatePin ?? "",
                        shaping: 0
                    )
                }
                connected = true
            } catch {
                connected = false
            }
            let registered = otherReady
            self.state.async {
                guard self.session === session, session.engine === engine else { return }
                session.clearAttemptDeadline()
                guard connected else {
                    self.connectionFailed(session, reason: .attempt)
                    return
                }
                session.otherProtocolReady = connection.switchable && registered
                // Reuse the address that worked, and alternate addresses if reconnect fails.
                session.nextEndpoint -= 1
                session.endpointsConnected = true
                switch StartPipeline.next(early: session.earlySettings,
                                          settingsCurrent: session.appliedSettings.isCurrent(for: connection.profile.transport),
                                          routesInstalled: session.routesInstalled) {
                case .wait:
                    // The settings installed while it dialed finish it (preinstallSettings); if they
                    // do not answer in time, it installs its own as today. The early
                    // setTunnelNetworkSettings may still answer after that: its answer is ignored
                    // (earlySettings is no longer .pending) and the system applies the same settings
                    // again. "No second install beside a pending early one" holds only within the wait.
                    session.awaitingSettings = engine
                    self.state.asyncAfter(deadline: .now() + StartPipeline.settingsWait) { [weak self, weak session, weak engine] in
                        guard let self, let session, let engine, self.session === session, session.engine === engine,
                              session.awaitingSettings === engine else { return }
                        session.awaitingSettings = nil
                        session.earlySettings = .failed
                        self.applyNetworkSettings(session, engine: engine)
                    }
                case .activate:
                    self.settingsReady(session, engine: engine)
                case .install:
                    self.applyNetworkSettings(session, engine: engine)
                }
            }
        }
    }

    /// Installs the routes on the first connection, and replaces the addresses and DNS in place when
    /// smart mode switches transport. Settings are never cleared while the tunnel runs.
    private func applyNetworkSettings(_ session: Session, engine: MobileEngine) {
        let transport = session.current.profile.transport
        let dns = session.dnsChoice
        let settings = Self.networkSettings(for: session.current.plan, dns: dns)
        // The system may install these settings even when the completion below is discarded, for
        // example after a path change stopped the engine. Until it is confirmed the installed
        // addresses and DNS are unknown, so the next connection applies its own settings again.
        let apply = session.appliedSettings.begin()
        setTunnelNetworkSettings(settings) { error in
            self.state.async {
                guard self.session === session, session.engine === engine else { return }
                guard error == nil else {
                    if session.routesInstalled {
                        // The previous settings stay in place and keep traffic in the tunnel.
                        self.connectionFailed(session, reason: .settings)
                    } else {
                        self.failStart(session, failure: .settings)
                    }
                    return
                }
                session.appliedSettings.succeeded(apply, transport: transport)
                session.installedDNS = dns.path
                self.settingsReady(session, engine: engine)
            }
        }
    }

    /// The settings for `engine`'s connection are installed: the routes count from now on (so a
    /// later failure keeps them and retries), then the connection is finished.
    private func settingsReady(_ session: Session, engine: MobileEngine) {
        if !session.routesInstalled {
            session.routesInstalled = true
            startPathMonitor(session)
            startBypassReader(session)
        }
        activate(session, engine: engine)
    }

    /// 提前安装隧道设置 (REL-5): hands the first connection's settings to the system while the
    /// carrier dials. From the install on, the device's traffic is routed into the tunnel and waits
    /// there (nothing reads it until the connection is up), so nothing leaves outside it. The routes
    /// do not count as installed until a connection comes up: a first attempt that fails ends the
    /// start exactly as today, and iOS removes the settings with it.
    private func preinstallSettings(_ session: Session) {
        session.earlySettings = .pending
        let transport = session.current.profile.transport
        let dns = session.dnsChoice
        let settings = Self.networkSettings(for: session.current.plan, dns: dns)
        let apply = session.appliedSettings.begin()
        setTunnelNetworkSettings(settings) { error in
            self.state.async {
                guard self.session === session, session.earlySettings == .pending else { return }
                let waiting = session.awaitingSettings
                session.awaitingSettings = nil
                if session.failClosedAwaitingSettings {
                    // 始终开启's fail-closed start waited for this answer instead of installing beside it.
                    session.failClosedAwaitingSettings = false
                    session.earlySettings = error == nil ? .done : .failed
                    guard error == nil else {
                        self.failStart(session, failure: .settings)
                        return
                    }
                    session.appliedSettings.succeeded(apply, transport: transport)
                    session.installedDNS = dns.path
                    self.finishFailClosed(session)
                    return
                }
                guard error == nil else {
                    session.earlySettings = .failed
                    // The connection that came up meanwhile installs its own, as today.
                    if let engine = waiting, session.engine === engine {
                        self.applyNetworkSettings(session, engine: engine)
                    }
                    return
                }
                session.appliedSettings.succeeded(apply, transport: transport)
                session.installedDNS = dns.path
                session.earlySettings = .done
                if let engine = waiting, session.engine === engine {
                    self.settingsReady(session, engine: engine)
                }
            }
        }
    }

    /// `dns` is the session's `dnsChoice`. With the 例外网络 layer's synthetic resolver the system sends
    /// every query to the core, which answers exempt names and forwards the rest through the tunnel.
    /// The caller records `dns.path` once the system confirmed the settings, so 监控 reports the DNS
    /// that is installed.
    private static func networkSettings(for plan: TunnelNetworkPlan, dns choice: TunnelDNSChoice)
        -> NEPacketTunnelNetworkSettings {
        let settings = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: "127.0.0.1")
        // Route both families so unsupported traffic cannot escape a single-stack tunnel.
        let v4 = plan.interfaceIPv4
        let v6 = plan.interfaceIPv6
        let ipv4 = NEIPv4Settings(addresses: [v4.host], subnetMasks: [v4.ipv4Mask])
        ipv4.includedRoutes = [.default()]
        settings.ipv4Settings = ipv4
        let ipv6 = NEIPv6Settings(addresses: [v6.host], networkPrefixLengths: [NSNumber(value: v6.prefix)])
        ipv6.includedRoutes = [.default()]
        settings.ipv6Settings = ipv6
        let dns: NEDNSSettings
        switch choice {
        case .exemptionResolver(let resolver):
            dns = NEDNSSettings(servers: [resolver])
        case .https(let url, let servers):
            let encrypted = NEDNSOverHTTPSSettings(servers: servers)
            encrypted.serverURL = url
            dns = encrypted
        case .plain(let servers):
            dns = NEDNSSettings(servers: servers)
        }
        if #available(iOS 26.0, *) {
            // Never fall back to the physical network's resolver: queries the tunnel cannot answer
            // (fail-closed) must fail, not leave outside it.
            dns.allowFailover = false
        }
        dns.matchDomains = [""]
        dns.matchDomainsNoSearch = true
        settings.dnsSettings = dns
        settings.mtu = NSNumber(value: TunnelConfiguration.mtu)
        return settings
    }

    /// Keeps the running Cuven Solomon engine's TLS session tickets for the next process (DECISIONS.md
    /// #7), off the state queue. In 高安全模式 the core exports nothing and the item is removed.
    /// `carrierUp`: the session is connected (the keeper also checks the engine has a carrier at the read).
    private func keepTickets(_ session: Session?, carrierUp: Bool) {
        guard let session, let keep = session.ticketKeeper, let engine = session.engine else { return }
        worker.async { keep(engine, carrierUp) }
    }

    private func activate(_ session: Session, engine: MobileEngine) {
        session.ready = true
        session.exemptions?.bypass.attach(engine)
        session.statistics.connected()
        notices.send(.connected)
        reportCarrier(session, engine: engine)
        session.connectedAt = .now()
        reasserting = false
        schedulePacketRead()
        readFromCore(session, engine: engine)
        session.finishStart(nil)
        // The relay's tickets follow the handshake: kept a few seconds after it, then at sleep and stop.
        state.asyncAfter(deadline: .now() + .seconds(5)) { [weak self] in
            guard let self, self.session === session, session.engine === engine else { return }
            self.keepTickets(session, carrierUp: session.ready)
        }
    }

    private func schedulePacketRead() {
        guard !packetReadPending, let session, session.routesInstalled else { return }
        packetReadPending = true
        let sessionID = session.id
        packetFlow.readPackets { [weak self] packets, _ in
            guard let self else { return }
            self.state.async {
                self.packetReadPending = false
                if let session = self.session, session.id == sessionID {
                    if let bypass = session.exemptions?.bypass {
                        self.writeToBypass(packets, session: session, bypass: bypass)
                    } else if session.ready, let engine = session.engine {
                        self.writeToCore(packets, session: session, engine: engine)
                    }
                }
                self.schedulePacketRead()
            }
        }
    }

    private func writeToCore(_ packets: [Data], session: Session, engine: MobileEngine) {
        for start in stride(from: 0, to: packets.count, by: PacketBatch.maxPackets) {
            let end = min(start + PacketBatch.maxPackets, packets.count)
            let batch = PacketBatch.encode(
                packets[start..<end],
                mtu: TunnelConfiguration.mtu,
                allowIPv4: session.current.plan.ipv4 != nil,
                allowIPv6: session.current.plan.ipv6 != nil
            )
            guard !batch.isEmpty else { continue }
            do {
                try engine.writeBatch(batch)
            } catch {
                connectionFailed(session, reason: .dropped)
                return
            }
        }
    }

    /// With a 例外网络 layer every packet goes to it, also while no engine is attached: it answers and
    /// relays exempt names and blocks the rest until an engine is attached again.
    private func writeToBypass(_ packets: [Data], session: Session, bypass: MobileBypass) {
        for start in stride(from: 0, to: packets.count, by: PacketBatch.maxPackets) {
            let end = min(start + PacketBatch.maxPackets, packets.count)
            let batch = PacketBatch.encode(
                packets[start..<end],
                mtu: TunnelConfiguration.mtu,
                allowIPv4: session.current.plan.ipv4 != nil,
                allowIPv6: session.current.plan.ipv6 != nil
            )
            guard !batch.isEmpty else { continue }
            do {
                try bypass.writeBatch(batch)
            } catch {
                // Only the attached engine fails a write; the layer itself keeps running.
                if session.ready, session.engine != nil {
                    connectionFailed(session, reason: .dropped)
                }
                return
            }
        }
    }

    /// Delivers the 例外网络 layer's packets (DNS answers, direct flows) for the life of the session,
    /// and the shield's (resets, refused queries).
    private func startBypassReader(_ session: Session) {
        startShieldReader(session)
        guard let bypass = session.exemptions?.bypass, !session.bypassReading else { return }
        session.bypassReading = true
        readFromBypass(session, bypass: bypass)
    }

    /// Hands the 例外网络 layer's DNS answers and direct flows to the device. Like the shield's reader,
    /// it stops only when the layer is closed or the session changed; a batch with a packet that does
    /// not decode loses only that packet (ShieldReading).
    private func readFromBypass(_ session: Session, bypass: MobileBypass) {
        worker.async {
            let read = Result<Data, any Error> { try bypass.readBatch() }
            self.state.async {
                let current = self.session === session && session.exemptions?.bypass === bypass
                switch ShieldReading.step(read, current: current, mtu: TunnelConfiguration.mtu,
                                          maxPackets: PacketBatch.maxPackets) {
                case .stop:
                    return
                case .skip:
                    break
                case .deliver(let packets, let protocols):
                    _ = self.packetFlow.writePackets(packets, withProtocols: protocols)
                }
                self.readFromBypass(session, bypass: bypass)
            }
        }
    }

    private func startShieldReader(_ session: Session) {
        guard let shield = session.shield, !session.shieldReading else { return }
        session.shieldReading = true
        readFromShield(session, shield: shield)
    }

    private func readFromShield(_ session: Session, shield: MobileShield) {
        worker.async {
            let read = Result<Data, any Error> { try shield.readBatch() }
            self.state.async {
                let current = self.session === session && session.shield === shield
                switch ShieldReading.step(read, current: current, mtu: TunnelConfiguration.mtu) {
                case .stop:
                    return
                case .skip:
                    break
                case .deliver(let packets, let protocols):
                    _ = self.packetFlow.writePackets(packets, withProtocols: protocols)
                }
                self.readFromShield(session, shield: shield)
            }
        }
    }

    /// The session's shield (追踪器拦截, handoff/shield.md §1), with the remembered 放行 of the saved
    /// configuration applied. nil when it cannot start: the tunnel then runs without blocking, and
    /// the app's report shows no shield.
    private static func makeShield(for session: Session, profile: VPNProfile, trackers: Data?) -> MobileShield? {
        var hosts: [String?] = [session.current.profile.host, session.current.profile.serverName]
        hosts.append(session.current.plan.dnsOverHTTPSURL?.host)
        hosts.append(URL(string: MobileModulesSourceDefault())?.host)
        hosts.append(ShieldStart.speedTestHost)
        let config = ShieldStart.configJSON(highSecurity: profile.highSecurity, smartMode: profile.smartMode,
                                            sessionHosts: ShieldStart.sessionHosts(hosts))
        var error: NSError?
        guard let shield = MobileNewShield(config, &error), error == nil else { return nil }
        if let settings = trackers.flatMap(TrackerSettings.decode), let control = PrivacyControl(settings: settings).json {
            var applied = ObjCBool(false)
            try? shield.control(control, ret0_: &applied)
        }
        return shield
    }

    /// `cuven.privacy.v1`: applies the app's control to the session's shield; nil without one.
    private func applyPrivacyControl(_ control: String) -> Data? {
        guard let shield = session?.shield else { return nil }
        var applied = ObjCBool(false)
        let accepted = (try? shield.control(control, ret0_: &applied)) != nil
        return PrivacyReply.compose(applied: accepted && applied.boolValue, recentJSON: shield.recentJSON(),
                                    servicesJSON: shield.servicesJSON(), statsJSON: shield.statsJSON())
    }

    private func readFromCore(_ session: Session, engine: MobileEngine) {
        worker.async {
            let batch: Data? = try? engine.readBatch()
            self.state.async {
                guard self.session === session, session.engine === engine else { return }
                guard let batch else {
                    self.connectionFailed(session, reason: .dropped)
                    return
                }
                guard let decoded = PacketBatch.decode(batch, mtu: TunnelConfiguration.mtu) else {
                    // A malformed batch restarts the engine; the routes stay installed.
                    self.connectionFailed(session, reason: .dropped)
                    return
                }
                _ = self.packetFlow.writePackets(decoded.packets, withProtocols: decoded.protocols)
                if session.carrierReportDue {
                    self.reportCarrier(session, engine: engine)
                }
                self.readFromCore(session, engine: engine)
            }
        }
    }

    private func connectionFailed(_ session: Session, reason: FailureReason) {
        let wasReady = session.ready
        let engine = session.takeEngine()
        worker.async { engine?.stop() }
        guard session.routesInstalled else {
            if session.nextEndpoint < session.endpoints.count {
                connect(session)
            } else {
                failStart(session, failure: .connection)
            }
            return
        }
        session.statistics.connectionLost(wasReady: wasReady)
        notices.send(.connectionLost)

        // Fail closed in every mode: keep the routes, drop traffic and retry until the user disconnects.
        markBlocking(session)
        if reason == .attempt && !session.endpointsConnected && !session.endpoints.isEmpty &&
            session.nextEndpoint >= session.endpoints.count {
            addressesFailed(session)
        }
        var stable = false
        if let connectedAt = session.connectedAt, DispatchTime.now() >= connectedAt + .seconds(30) {
            stable = true
        }
        if stable {
            session.reconnectAttempts = 0
            session.failedReconnects = 0
        } else if reason != .pathChanged && reason != .wake {
            session.failedReconnects += 1
        }
        session.connectedAt = nil
        scheduleReconnect(session)
    }

    /// Every address of the current profile failed, and none of them has connected. They may be
    /// wrong, for example a captive portal's answer, so the next attempt looks the server up
    /// again.
    private func addressesFailed(_ session: Session) {
        session.forgetEndpoints()
    }

    /// Watches the physical path from the start of the session. Until the routes are installed an
    /// update only records the path and the network identity, which connect() reports before each
    /// start. Installing the routes starts a new monitor. Its first update is compared with the path
    /// the running engine was started with, so a change while that engine connected reaches it;
    /// without one (fail-closed start) it is compared with the latest recorded path, which the next
    /// connect() reports. Later updates are compared with the one before.
    private func startPathMonitor(_ session: Session) {
        session.monitor?.cancel()
        if session.routesInstalled {
            if session.engine != nil {
                // nil when connect() reported no path: the first update is then only the baseline.
                session.path = session.enginePath
            }
            session.awaitingInstalledPath = true
        }
        let monitor = NWPathMonitor()
        monitor.pathUpdateHandler = { [weak self, weak session, weak monitor] path in
            guard let self, let session, self.session === session, session.monitor === monitor else { return }
            self.pathChanged(path, session: session)
        }
        session.monitor = monitor
        monitor.start(queue: state)
    }

    private func pathChanged(_ path: Network.NWPath, session: Session) {
        let available = path.status != .unsatisfied
        // TunnelCrack LocalNet: this configuration lets local traffic bypass and the network's "LAN"
        // is routable. The app re-saves the flag when it runs; until then 诊断 says so.
        let exposed = LocalNetworkGuard.exposes(
            includeAllNetworks: protocolConfiguration.includeAllNetworks,
            excludeLocalNetworks: protocolConfiguration.excludeLocalNetworks,
            verdict: LocalNetworkGuard.currentVerdict()
        )
        if session.localNetworkExposed != exposed {
            session.localNetworkExposed = exposed
            if exposed { notices.localNetworkExposed() }
        }
        // Tells networks on one interface apart for the core's per-network carrier memory. Set before
        // this path reaches the core, which keeps only a salted digest; the address is never logged,
        // stored or shown. A path without a usable network keeps the last identity, so a short outage
        // keeps the network's memory. The identity alone is never reported: it reaches the core with
        // the next path that is, and never makes a carrier reconnect.
        if available {
            MobileSetNetworkIdentity(Session.PhysicalPath.gateway(of: path))
        }
        let chosen = path.availableInterfaces.first { interface in
            switch interface.type {
            case .wifi, .cellular, .wiredEthernet:
                path.usesInterfaceType(interface.type)
            default:
                false
            }
        }
        let interface = chosen?.name
        let previous = session.path
        // Without a chosen interface the previous one's name, index and type stay.
        let newPath = Session.PhysicalPath(
            available: available,
            interface: interface ?? previous?.interface,
            index: chosen?.index ?? previous?.index ?? 0,
            type: chosen.map { Session.PhysicalPath.interfaceType($0.type) } ?? previous?.type ?? 0,
            flags: Session.PhysicalPath.flags(of: path)
        )
        session.path = newPath
        guard session.routesInstalled else {
            // Recorded only; connect() reports it before each start. The first update starts the
            // first connection.
            connectFirst(session)
            return
        }
        notices.send(.network(available: available))
        session.exemptions?.bypass.networkChanged(
            available, interfaceName: newPath.interface ?? "", interfaceIndex: Int64(newPath.index),
            interfaceType: newPath.type, flags: newPath.flags
        )
        let firstInstalled = session.awaitingInstalledPath
        session.awaitingInstalledPath = false
        // Physical interfaces only: a tunnel interface coming or going says nothing about the path.
        let availableNames = Set(path.availableInterfaces.filter { interface in
            switch interface.type {
            case .wifi, .cellular, .wiredEthernet:
                true
            default:
                false
            }
        }.map(\.name))
        let previousNames = session.availableInterfaceNames
        session.availableInterfaceNames = availableNames
        guard let previous else { return }
        let switchedInterface = previous.interface != nil && interface != nil && previous.interface != interface
        let availabilityChanged = previous.available != available
        // DESIGN19 REL-2: the interface in use stays but the path degrades (requires a connection) or the set of
        // interfaces changes (Wi-Fi Assist bringing up cellular, a second interface joining or leaving). The core
        // pre-dials a replacement carrier so a stall or move that follows recovers in about one round trip; it
        // never swaps on this hint alone.
        if session.ready, let engine = session.engine, available, !switchedInterface,
           path.status == .requiresConnection || (previousNames != nil && previousNames != availableNames) {
            _ = engine.pathAtRisk()
        }
        // The first update after the routes are installed reports only a new interface or a change
        // of availability: an engine's first report makes the core move its carrier, which flags
        // that differ from the start's (cost, address families) are not worth.
        let flagsChanged = !firstInstalled && previous.flags != newPath.flags
        guard switchedInterface || availabilityChanged || flagsChanged else { return }

        // A running engine migrates, swaps its socket, reconnects its carrier in the core, pauses
        // while no path is available, or only notes a cost change. It stays in every case.
        if session.ready, let engine = session.engine, report(newPath, to: engine) {
            if (availabilityChanged && available) || switchedInterface {
                session.reconnectAttempts = 0
                session.failedReconnects = 0
            }
            reportCarrier(session, engine: engine)
            return
        }
        guard switchedInterface || availabilityChanged else { return }

        if available {
            guard !previous.available || switchedInterface else { return }
            session.reconnectAttempts = 0
            session.failedReconnects = 0
            session.revalidateEndpoints()
        }

        session.pendingRetry?.cancel()
        session.pendingRetry = nil
        if session.engine != nil {
            connectionFailed(session, reason: .pathChanged)
        } else {
            scheduleReconnect(session)
        }
    }

    /// Tells the engine about the physical path. The Go call never blocks.
    private func report(_ path: Session.PhysicalPath, to engine: MobileEngine) -> Bool {
        engine.networkChanged(path.available, interfaceName: path.interface ?? "",
                              interfaceIndex: Int64(path.index), interfaceType: path.type, flags: path.flags)
    }

    /// Reads the engine's carrier on the worker queue and hands it to the notices (SPEC5 N8). It
    /// runs only from points that already happen: a connection, a path change the engine handled,
    /// wake, and the packet loop at most every 30 s (every 2 s while a TCP fallback awaits the
    /// notice's confirmation). There is no carrier timer.
    private func reportCarrier(_ session: Session, engine: MobileEngine) {
        session.carrierReportedAt = .now()
        worker.async {
            let carrier = engine.stats()?.carrier
            self.state.async {
                guard self.session === session, session.engine === engine, session.ready else { return }
                self.sendCarrier(carrier, session: session)
            }
        }
    }

    /// `.carrier(.tcp)` when TCP replaced the carrier the user expects, and `.carrier(.quic)` for any
    /// other, including TCP under 优先 TCP. "" (no carrier while the core reconnects it, or unknown)
    /// sends nothing. Every carrier notice goes through here.
    private func sendCarrier(_ carrier: String?, session: Session) {
        session.carrierReportedAt = .now()
        guard let event = TunnelCarrier(reported: carrier, preferTCP: session.current.profile.prefersTCPCarrier) else {
            return
        }
        if event == .tcp {
            if session.fallbackSince == nil { session.fallbackSince = .now() }
        } else {
            session.fallbackSince = nil
        }
        notices.send(.carrier(event))
    }

    private func scheduleReconnect(_ session: Session) {
        guard session.path?.available != false, session.pendingRetry == nil else { return }
        let delay = WakeCheck.retryDelay(attempts: session.reconnectAttempts)
        let retry = DispatchWorkItem { [weak self, weak session] in
            guard let self, let session, self.session === session else { return }
            session.pendingRetry = nil
            session.reconnectAttempts = min(session.reconnectAttempts + 1, 5)
            self.connect(session)
        }
        session.pendingRetry = retry
        state.asyncAfter(deadline: .now() + .seconds(delay), execute: retry)
    }

    /// Reports a failed start. Once routes are installed the tunnel is never torn down from here.
    private func failStart(_ session: Session, failure: TunnelFailure) {
        guard !session.routesInstalled else {
            notices.send(.connectionLost)
            markBlocking(session)
            scheduleReconnect(session)
            return
        }
        if session.alwaysOn && failure.retryable {
            startFailClosed(session)
            return
        }
        self.session = nil
        reasserting = false
        session.cancelMonitoring()
        let engine = session.takeEngine()
        let bypass = session.takeBypass()
        let shield = session.takeShield()
        ExemptionBoard.shared.end(session: session.id)
        worker.async {
            engine?.setShield(nil)
            bypass?.setShield(nil)
            engine?.stop()
            bypass?.close()
            shield?.close()
        }
        notices.send(.startFailed(startFailureCategory(failure))) {
            session.finishStart(failure)
        }
    }

    /// 始终开启: the first connection failed for a network or server reason. Failing the start
    /// would make iOS back off before it starts the tunnel on demand again. Instead install the
    /// routes, addresses and DNS the profile uses, finish the start, and keep retrying with the
    /// reconnect backoff and the path monitor. Packets are dropped until a connection succeeds,
    /// which then keeps these settings, or replaces them for another transport.
    private func startFailClosed(_ session: Session) {
        let engine = session.takeEngine()
        worker.async { engine?.stop() }
        // The addresses that failed may be wrong, for example a captive portal's answer.
        session.forgetEndpoints()
        let transport = session.current.profile.transport
        // 提前安装隧道设置: never a second install beside a pending early one (REL-5).
        session.awaitingSettings = nil
        switch StartPipeline.failClosed(early: session.earlySettings,
                                        settingsCurrent: session.appliedSettings.isCurrent(for: transport)) {
        case .useEarly:
            finishFailClosed(session)
            return
        case .awaitEarly:
            session.failClosedAwaitingSettings = true
            // An answer that never comes must not stall the start: install as today after the wait.
            // The early setTunnelNetworkSettings may still answer after that: its answer is ignored
            // (earlySettings is no longer .pending) and the system applies the same settings again.
            state.asyncAfter(deadline: .now() + StartPipeline.settingsWait) { [weak self, weak session] in
                guard let self, let session, self.session === session, session.failClosedAwaitingSettings else { return }
                session.failClosedAwaitingSettings = false
                session.earlySettings = .failed
                self.startFailClosed(session)
            }
            return
        case .install:
            break
        }
        let dns = session.dnsChoice
        let settings = Self.networkSettings(for: session.current.plan, dns: dns)
        let apply = session.appliedSettings.begin()
        setTunnelNetworkSettings(settings) { error in
            self.state.async {
                guard self.session === session else { return }
                guard error == nil else {
                    // Not retryable, so this ends the start.
                    self.failStart(session, failure: .settings)
                    return
                }
                session.appliedSettings.succeeded(apply, transport: transport)
                session.installedDNS = dns.path
                self.finishFailClosed(session)
            }
        }
    }

    /// The fail-closed start's settings are installed: routes count, the start finishes, traffic
    /// stays blocked and the connection is retried.
    private func finishFailClosed(_ session: Session) {
        session.routesInstalled = true
        session.statistics.connectionLost(wasReady: false)
        startPathMonitor(session)
        session.finishStart(nil)
        notices.send(.failClosedStart)
        markBlocking(session)
        schedulePacketRead()
        startBypassReader(session)
        scheduleReconnect(session)
    }
}

private struct ConnectionProfile {
    let profile: VPNProfile
    /// Cuven Solomon's keys and the server's public key, when the server has Solomon.
    let solomon: (keys: WireGuardCredential, peerPublicKey: String)?
    /// The whole `ROME1:` link (seed and addresses), held in memory for the core only, when the
    /// server has Cuven Rome.
    let romeLink: String?
    let plan: TunnelNetworkPlan

    /// Both protocols are available, so the engine can switch between them (`SwitchProtocol`).
    var switchable: Bool { solomon != nil && romeLink != nil }

    /// The same server with `transport` in use after a protocol switch; the installed plan stays.
    func switched(to transport: VPNTransport) -> ConnectionProfile? {
        guard transport != profile.transport, let profile = try? profile.withTransport(transport) else { return nil }
        return ConnectionProfile(profile: profile, solomon: solomon, romeLink: romeLink, plan: plan)
    }

    private init(profile: VPNProfile, solomon: (keys: WireGuardCredential, peerPublicKey: String)?,
                 romeLink: String?, plan: TunnelNetworkPlan) {
        self.profile = profile
        self.solomon = solomon
        self.romeLink = romeLink
        self.plan = plan
    }

    init(profile: VPNProfile, reference: Data) throws {
        let secret: String
        do {
            secret = try KeychainCredential.load(reference: reference)
        } catch CredentialError.keychain(let status)
            where status == errSecItemNotFound || status == errSecMissingEntitlement {
            // The app saved the item, so the likely cause is a signature whose access group
            // differs from the app's, not a missing credential.
            throw TunnelFailure.keychainAccess
        }
        self.profile = profile
        // The credential is a bare ROME1: link (a Rome-only server) or Solomon's keys, which carry the
        // Rome link of a 2-in-1 code. The core decodes the link again at start and refuses a bad one.
        if secret.utf8.starts(with: "ROME1:".utf8) {
            solomon = nil
            romeLink = secret
        } else if let wireGuard = profile.wireGuard, let keys = try? WireGuardCredential.decode(secret) {
            solomon = (keys, wireGuard.peerPublicKey)
            romeLink = profile.rome == nil ? nil : keys.romeLink
        } else {
            solomon = nil
            romeLink = nil
        }
        switch profile.transport {
        case .cuvenWG:
            guard solomon != nil else { throw TunnelFailure.configuration }
        case .rome:
            guard profile.rome != nil, romeLink != nil else { throw TunnelFailure.configuration }
        case .hy2:
            // Hysteria 2 is no longer supported: such a profile never starts (the app removes it).
            throw TunnelFailure.configuration
        }
        // Built once per tunnel start, so placeholder addresses are new for every start.
        plan = try TunnelNetworkPlan(profile: profile)
    }
}

private final class Session {
    struct PhysicalPath {
        let available: Bool
        /// The interface new carrier sockets bind to; nil when none was ever chosen.
        let interface: String?
        /// The interface's index; 0 when unknown.
        let index: Int
        /// 0 other, 1 Wi-Fi, 2 cellular, 3 wired.
        let type: Int64
        /// 1 expensive, 2 constrained (Low Data Mode), 4 IPv4 supported, 8 IPv6 supported.
        let flags: Int64

        static let constrained: Int64 = 2

        /// The first default gateway's address, IPv4 preferred, or "" when the path has none.
        static func gateway(of path: Network.NWPath) -> String {
            let hosts = path.gateways.compactMap { endpoint -> Network.NWEndpoint.Host? in
                guard case .hostPort(let host, _) = endpoint else { return nil }
                return host
            }
            let ipv4 = hosts.first { host in
                if case .ipv4 = host { return true }
                return false
            }
            return (ipv4 ?? hosts.first)?.debugDescription ?? ""
        }

        static func interfaceType(_ type: NWInterface.InterfaceType) -> Int64 {
            switch type {
            case .wifi: 1
            case .cellular: 2
            case .wiredEthernet: 3
            default: 0
            }
        }

        static func flags(of path: Network.NWPath) -> Int64 {
            var flags: Int64 = 0
            if path.isExpensive { flags |= 1 }
            if path.isConstrained { flags |= constrained }
            if path.supportsIPv4 { flags |= 4 }
            if path.supportsIPv6 { flags |= 8 }
            return flags
        }
    }

    let id = UUID()
    let blockLAN: Bool
    /// Addresses of the server tried per lookup.
    let endpointLimit = 3
    /// The saved profile has 始终开启 on: a start that fails for a network or server reason keeps
    /// the tunnel up with traffic blocked and retries.
    let alwaysOn: Bool
    /// The configuration's routing flags, for the protection facts in `cuven.stats.v1`.
    let routing: TunnelRoutingPolicy
    /// 隧道拥塞控制's engine mode (`ExperimentalStart.tunnelCCMode`): 0 when nothing was chosen (the engine's
    /// default, 自动, is not set from here).
    var tunnelCC: Int64 = 0
    /// Where TLS session tickets are kept (nil without the credential's access group).
    var tickets: SessionTicketKeychain?
    /// Where Cuven Rome's resumption state is kept.
    var romeTickets: SessionTicketKeychain?
    /// Where what the server granted is kept between connections (`ServerHints`).
    var hints: SessionTicketKeychain?
    /// Where the alternate relay addresses the server sent in the tunnel are kept between connections.
    var alternates: SessionTicketKeychain?
    /// 诊断's 「上次结束」 record (nil without the credential's access group).
    var lastStop: LastStopKeychain?

    /// Saves an engine's session tickets (Cuven Solomon) and resumption state (Cuven Rome), each for
    /// the protocols this server has; the core exports nothing in 高安全模式 and the item goes.
    var ticketKeeper: ((MobileEngine, _ carrierUp: Bool) -> Void)? {
        let solomon = current.solomon != nil ? tickets : nil
        let rome = current.romeLink != nil ? romeTickets : nil
        guard solomon != nil || rome != nil else { return nil }
        // The grant is Cuven Solomon's: read it only while a Solomon session is the live one.
        let solomonLive = current.solomon != nil && current.profile.transport != .rome
        let hints = solomonLive ? hints : nil
        let server = current.solomon?.peerPublicKey
        let alternates = solomonLive ? alternates : nil
        return { engine, carrierUp in
            solomon?.save(engine.sessionTickets())
            rome?.save(engine.romeTickets())
            if let alternates {
                // "" means the server has none: clear what was kept. An error (no carrier yet, or the feature
                // off) keeps it.
                // A gomobile method returning a non-optional string: Swift does not import it as throwing, so its
                // error comes back through the pointer.
                var learnedError: NSError?
                let learned = engine.learnedAlternateEndpoints(&learnedError)
                if learnedError == nil, learned.utf8.count <= 512 {
                    alternates.save(learned.isEmpty ? nil : Data(learned.utf8))
                }
            }
            if let hints {
                // Read 5 s after a connect (a speculative start returns before the server's answer), and at sleep
                // and stop. Only the read after a connect, with the carrier up, may clear a grant the server no
                // longer gives.
                let kept = ServerHints.decode(hints.read())
                // No carrier while the core redials: its "false" then says nothing about the server. The carrier is
                // checked on both sides of the read, so a redial between them clears nothing.
                let carrierBefore = carrierUp && !(engine.stats()?.carrier ?? "").isEmpty
                let granted = engine.relayGrantedSpeculative()
                let up = carrierBefore && !granted && !(engine.stats()?.carrier ?? "").isEmpty
                if let next = kept.recording(grantedNow: granted, carrierUp: up, by: server) {
                    hints.save(next.encoded)
                }
            }
        }
    }
    /// 提前安装隧道设置 (实验性, REL-5), as the core accepted it for this session.
    var earlySettingsEnabled = false
    /// 唤醒后立即重连 is on for this connection (ExperimentalSet's result).
    var wakeRedialEnabled = false
    var earlySettings = StartPipeline.EarlySettings.off
    /// A connection that came up while the early install was pending; it finishes on the answer.
    var awaitingSettings: MobileEngine?
    /// 始终开启's fail-closed start waits for the pending early install's answer.
    var failClosedAwaitingSettings = false
    var current: ConnectionProfile {
        didSet { publishStats() }
    }
    private var completion: ((Error?) -> Void)?
    var engine: MobileEngine? {
        didSet { publishStats() }
    }
    /// The current profile's server addresses, tried in turn. Empty means look them up.
    var endpoints: [String] = []
    var nextEndpoint = 0
    /// One of `endpoints` connected. Until then they may be wrong and are looked up again once
    /// each has failed.
    var endpointsConnected = false
    /// Identifies the latest server lookup; the result of an earlier one is ignored.
    var lookup: UInt64 = 0
    var routesInstalled = false {
        didSet { publishStats() }
    }
    /// The transport whose addresses and DNS are in the installed network settings, if known.
    var appliedSettings = AppliedNetworkSettings()
    /// The DNS of the network settings the system last confirmed; nil before the first. A failed
    /// apply leaves the previous settings, and this, in place.
    var installedDNS: TunnelDNSPath? {
        didSet { publishStats() }
    }
    var ready = false {
        didSet { publishStats() }
    }
    var connectedAt: DispatchTime?
    /// When the carrier was last read for the notices; the packet loop reads it again 30 s later.
    var carrierReportedAt: DispatchTime?
    /// Since when the carrier reads show a TCP fallback; nil while they show the expected carrier.
    var fallbackSince: DispatchTime?
    var reconnectAttempts = 0
    /// Failed reconnects since the last connection that stayed up for 30 seconds.
    var failedReconnects = 0
    var monitor: NWPathMonitor?
    /// The interface names of the monitor's latest path (REL-2's path-risk hint); nil before the first update.
    var availableInterfaceNames: Set<String>?
    /// The first connection has not started: it waits for the monitor's first path update.
    var awaitingPath = true
    var path: PhysicalPath? {
        didSet { publishStats() }
    }
    /// The path connect() reported to the engine it started last; nil when it reported none.
    var enginePath: PhysicalPath?
    /// The monitor started when the routes were installed has not delivered its first update.
    var awaitingInstalledPath = false
    var pendingRetry: DispatchWorkItem?
    var attemptDeadline: DispatchWorkItem?
    /// Counters for `cuven.stats.v1`.
    var statistics = SessionStatistics() {
        didSet { publishStats() }
    }
    /// Set while several of the published properties change together, so `StatsBoard` never
    /// holds a half-updated copy (for example retired totals that already include an engine
    /// that is still listed as running).
    private var holdsStats = false

    /// The packet loop may read the carrier again: at most once per 30 s, but every 2 s while a TCP
    /// fallback is younger than the notice's confirmation (plus 5 s), so the end of the core's 15 s
    /// TCP A/B reaches the notices before they confirm the fallback.
    var carrierReportDue: Bool {
        guard let last = carrierReportedAt else { return true }
        let now = DispatchTime.now()
        let confirming = fallbackSince.map {
            now < $0 + StatusNoticeMachine.Timing.standard.carrierConfirm + 5
        } ?? false
        return now >= last + .seconds(confirming ? 2 : 30)
    }

    init(primary: ConnectionProfile, alwaysOn: Bool, routing: TunnelRoutingPolicy,
         completion: @escaping (Error?) -> Void) {
        current = primary
        self.alwaysOn = alwaysOn
        self.routing = routing
        blockLAN = primary.profile.blocksLAN
        self.completion = completion
    }

    /// The next connection looks the current profile's server up again.
    func forgetEndpoints() {
        endpoints = []
        nextEndpoint = 0
        endpointsConnected = false
        lookup &+= 1
    }

    /// The network changed. Addresses that never connected are looked up again at once. An
    /// address that connected is tried first, which keeps a working server when the new network
    /// answers the lookup wrongly, but the addresses are looked up again once each has failed.
    func revalidateEndpoints() {
        guard endpointsConnected, !endpoints.isEmpty else {
            forgetEndpoints()
            return
        }
        let first = nextEndpoint % endpoints.count
        endpoints = Array(endpoints[first...]) + Array(endpoints[..<first])
        nextEndpoint = 0
        endpointsConnected = false
    }

    func finishStart(_ error: Error?) {
        let callback = completion
        completion = nil
        if callback != nil {
            lastStop?.write(error.map { LastStopRecord(event: .startFailed, code: ($0 as NSError).code, at: Date()) }
                ?? LastStopRecord(event: .connected, at: Date()))
        }
        callback?(error)
    }

    func clearAttemptDeadline() {
        attemptDeadline?.cancel()
        attemptDeadline = nil
    }

    /// The DNS settings the current profile's network settings install.
    var dnsChoice: TunnelDNSChoice {
        TunnelDNSChoice(plan: current.plan, resolver: exemptions?.resolver)
    }

    /// The 例外网络 layer and the synthetic resolver address the system uses with it.
    struct Exemptions {
        let bypass: MobileBypass
        let resolver: String
    }

    private(set) var exemptions: Exemptions?
    /// The layer's packet reader runs (started once the routes are installed).
    var bypassReading = false
    /// 追踪器拦截's shield for the whole session; nil while the switch is off or it could not start.
    var shield: MobileShield? {
        didSet { publishStats() }
    }
    /// The shield's packet reader runs.
    var shieldReading = false
    /// 追踪器拦截 is on for this session (the report shows a fault when no shield could start).
    var shieldWanted = false
    /// The settings revisions the session started with (`TunnelStatsSnapshot.running`).
    var running: TunnelStatsSnapshot.Running?
    /// TunnelCrack LocalNet exposure on the current network (`LocalNetworkGuard.exposes`).
    var localNetworkExposed = false {
        didSet { publishStats() }
    }
    /// The running engine has the other protocol of a 2-in-1 server registered, so it can switch.
    var otherProtocolReady = false {
        didSet { publishStats() }
    }

    /// Ends the shield's part of the session; the caller detaches and closes it.
    func takeShield() -> MobileShield? {
        let current = shield
        shield = nil
        return current
    }

    func attachBypass(_ exemptions: Exemptions?) {
        self.exemptions = exemptions
    }

    /// Ends the layer's part of the session; the caller closes it.
    func takeBypass() -> MobileBypass? {
        let bypass = exemptions?.bypass
        exemptions = nil
        return bypass
    }

    func takeEngine() -> MobileEngine? {
        clearAttemptDeadline()
        exemptions?.bypass.detach()
        let current = engine
        holdsStats = true
        statistics.retire(current?.stats())
        engine = nil
        ready = false
        holdsStats = false
        publishStats()
        return current
    }

    func cancelMonitoring() {
        monitor?.cancel()
        pendingRetry?.cancel()
        monitor = nil
        pendingRetry = nil
    }

    /// What `cuven.stats.v1` reads, as of now.
    var statsSource: StatsSource {
        let profile = current.profile
        return StatsSource(
            session: id,
            ready: ready,
            routesInstalled: routesInstalled,
            statistics: statistics,
            engine: engine,
            transport: profile.transport,
            obfuscation: profile.obfuscationLevel,
            requirePostQuantum: profile.requirePostQuantum,
            strict: profile.strict,
            alwaysOn: alwaysOn,
            routing: routing,
            blockLAN: blockLAN,
            // What is installed (D13-TRUTH): 智能模式 with 例外网络 installs the plain resolver, not
            // DNS over HTTPS. Before the first install, what the start installs.
            dnsPath: installedDNS ?? dnsChoice.path,
            ipv4Tunneled: current.plan.ipv4 != nil,
            ipv6Tunneled: current.plan.ipv6 != nil,
            constrainedPath: path.map { $0.flags & PhysicalPath.constrained != 0 } ?? false,
            tunnelCC: tunnelCC,
            shield: shield,
            shieldWanted: shieldWanted,
            running: running,
            localNetworkExposed: localNetworkExposed,
            switchable: current.switchable,
            otherProtocolReady: otherProtocolReady
        )
    }

    /// Hands the current copy to `StatsBoard`, which keeps it only while this is the provider's
    /// session. Runs on the state queue, where every published property changes.
    private func publishStats() {
        guard !holdsStats else { return }
        StatsBoard.shared.update(statsSource)
    }
}

private enum TunnelFailure: Int, LocalizedError, CustomNSError {
    case configuration = 1, resolution, connection, settings, disconnected, packetFormat, cancelled
    case strictRouting
    case keychainAccess

    static let errorDomain = TunnelConfiguration.tunnelErrorDomain
    var errorCode: Int { rawValue }
    var errorUserInfo: [String: Any] { [NSLocalizedDescriptionKey: errorDescription ?? LastStopRecord.plainFailureText(0)] }

    /// A network or server problem, which a later attempt can get past. Configuration, credential
    /// and routing errors stay until the configuration changes.
    var retryable: Bool {
        switch self {
        case .resolution, .connection:
            true
        case .configuration, .settings, .disconnected, .packetFormat, .cancelled, .strictRouting, .keychainAccess:
            false
        }
    }

    /// The reason 主屏幕 shows (VPNController.showLastDisconnectError); the same words as the 「上次结束」 card.
    var errorDescription: String? { LastStopRecord.plainFailureText(rawValue) }
}

/// What a start failure means for the status notice (DESIGN5-notify §1.3); nil when there is
/// nothing to report.
private func startFailureCategory(_ error: Error) -> StartFailureCategory? {
    switch error {
    case let failure as TunnelFailure:
        switch failure {
        case .cancelled:
            // A stop is in progress.
            return nil
        case .keychainAccess:
            return .credential
        case .settings:
            return .systemSettings
        case .resolution, .connection:
            return .unreachable
        case .configuration, .strictRouting, .packetFormat, .disconnected:
            return .configuration
        }
    case CredentialError.keychain(let status) where status == errSecInteractionNotAllowed:
        // The device has not been unlocked since it started; iOS retries after the first unlock.
        return nil
    case is CredentialError:
        return .credential
    default:
        return .configuration
    }
}
