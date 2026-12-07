import Foundation
import NetworkExtension
import Observation

// The app-side state behind 诊断: when the process started, the message outcomes
// `VPNController.providerRequest` records, the statistics mailbox's counts, the signatures read
// once per process, and the page's model. Everything stays in memory; nothing is logged or stored.

/// The app process's age, for block B.
enum AppProcess {
    /// The system uptime when the process started, as near as the app can tell: `ShellAppDelegate`
    /// reads it when launching finishes.
    static let launchUptime = ProcessInfo.processInfo.systemUptime

    /// Seconds since then.
    static var uptime: TimeInterval { max(0, ProcessInfo.processInfo.systemUptime - launchUptime) }
}

/// The outcomes of every provider message of this app process (block B). Only 诊断 and the
/// callouts that depend on its verdict read it, so a 监控 tick redraws nothing else.
@MainActor
@Observable
final class ProviderMessageLog {
    static let shared = ProviderMessageLog()

    private(set) var ledger = MessageLedger()
    /// `ledger.evidence.allFailed`, assigned only when it changes, so a callout that needs only
    /// this is not redrawn by every outcome.
    private(set) var allFailed = false

    init() {}

    func sent(_ kind: ProviderMessageKind) {
        ledger.sent(kind)
    }

    func record(_ kind: ProviderMessageKind, _ outcome: ProviderMessageOutcome, millis: Int, whileUp: Bool) {
        ledger.record(kind, outcome, millis: millis, sinceLaunch: AppProcess.uptime, whileUp: whileUp)
        updateAllFailed()
    }

    func recordLate(_ kind: ProviderMessageKind) {
        ledger.recordLate(kind)
        updateAllFailed()
    }

    private func updateAllFailed() {
        let value = ledger.evidence.allFailed
        if allFailed != value { allFailed = value }
    }
}

/// The statistics mailbox's counts in this app process (block D, SPEC8-mailbox). `TunnelStatsModel`
/// records every exchange; 诊断 reads them when it opens.
@MainActor
final class MailboxLog {
    static let shared = MailboxLog()

    private(set) var tally = MailboxTally()

    init() {}

    func record(_ exchange: StatsMailboxClient.Exchange, at now: Date) {
        tally.record(wroteRequest: exchange.wroteRequest, read: exchange.read, at: now)
    }
}

/// The signatures of the app and of its packet tunnel extension, read once per process off the
/// main actor (block A).
@MainActor
@Observable
final class SigningState {
    static let shared = SigningState()

    private(set) var app: BundleSigning?
    /// nil until read, or when no extension is in PlugIns.
    private(set) var appex: BundleSigning?
    @ObservationIgnored private var loading: Task<Void, Never>?

    init() {}

    func load() async {
        if app != nil { return }
        if let loading {
            await loading.value
            return
        }
        let reading = Task.detached(priority: .utility) { () -> (BundleSigning, BundleSigning?) in
            (BundleSigning.read(.main), TunnelConfiguration.packetTunnelBundle(in: .main).map(BundleSigning.read))
        }
        let loading = Task {
            let (app, appex) = await reading.value
            self.app = app
            self.appex = appex
        }
        self.loading = loading
        await loading.value
    }

    /// The app's signature was read and fails the IPC gate (A4 or A5): iOS refuses its provider
    /// messages, so 监控 moves to the mailbox at the first nil. False until `load`.
    var failsGate: Bool {
        guard let app, app.signature.status == .ok else { return false }
        return !app.passesGate || !app.allowsProviderIPC
    }

    /// Rule 2 of the verdict holds: the app's signature fails the IPC gate and no message was
    /// answered. 监控 and 例外网络 then name the signature and link to 诊断. False until `load`.
    var blocksMessages: Bool {
        guard let app else { return false }
        return DiagnosticsVerdict.signatureBlocksMessages(
            signatureRead: app.signature.status == .ok, passesGate: app.passesGate,
            allowsProviderIPC: app.allowsProviderIPC, allFailed: ProviderMessageLog.shared.allFailed
        )
    }
}

/// The 诊断 page's content. `refresh` reads everything again and sends `cuven.ping` once.
@MainActor
@Observable
final class DiagnosticsModel {
    private(set) var document: DiagnosticsDocument?
    private(set) var refreshing = false

    init() {}

    func refresh(_ vpn: VPNController) async {
        guard !refreshing else { return }
        refreshing = true
        defer { refreshing = false }
        await SigningState.shared.load()
        guard let app = SigningState.shared.app else { return }
        let ping = await sendPing(vpn)
        var snapshot = await readSnapshot(vpn)
        // A re-signed install: iOS refuses the messages, so one snapshot through the mailbox
        // (revisions and the mirror binding; the same reply 监控 reads).
        var mailboxDelivered = false
        if snapshot == nil, vpn.configurationFromMirror, vpn.status == .connected {
            snapshot = await readSnapshotByMailbox(vpn)
            mailboxDelivered = snapshot != nil
        }
        let lastStop = vpn.credentialAccessGroup().flatMap { LastStopKeychain(accessGroup: $0).read() }
        let (connection, configurations) = await vpn.diagnosticsConnection()
        let facts = DiagnosticsFacts(
            app: app, appex: SigningState.shared.appex, credentialGroup: vpn.credentialAccessGroup(),
            ledger: ProviderMessageLog.shared.ledger, uptime: AppProcess.uptime,
            revisions: vpn.acknowledgedRevisions, ping: ping, connection: connection,
            configurations: configurations, runtimeProviderIdentifier: TunnelConfiguration.providerBundleIdentifier,
            providerIdentifierDiscovered: TunnelConfiguration.discoveredProviderBundleIdentifier != nil,
            appVersion: Self.appVersion, now: Date(),
            mailbox: DiagnosticsFacts.MailboxState(
                keyConfigured: vpn.mailboxKey != nil, keyAwaitsReconnect: vpn.mailboxKeyAwaitsReconnect,
                tally: MailboxLog.shared.tally
            ),
            serverName: vpn.configuredProfile.map(DiagnosticsFacts.ServerName.of),
            http3Packets: snapshot?.http3Packets,
            serverIPLikelyBlocked: snapshot?.serverIPLikelyBlocked == true,
            keyExchange: snapshot.map {
                KeyExchangeRows.rows(transport: $0.transport, carrier: $0.carrier, tlsGroup: $0.keyExchange)
            },
            rome: snapshot.map { RomeSessionRows.rows(transport: $0.transport, carrier: $0.carrier, rome: $0.rome) } ?? [],
            dnsPath: snapshot?.protection.dnsPathValue,
            lastStop: lastStop,
            corePanic: snapshot?.corePanic,
            corePanicMinute: snapshot?.corePanicMinute,
            tunnelRunning: vpn.status == .connected || vpn.status == .connecting || vpn.status == .reasserting,
            reSigned: vpn.configurationFromMirror || lastStop?.fromMirror == true,
            mirrorKeyBound: vpn.adoptedMirror?.mailboxKey != nil,
            running: snapshot?.running,
            mailboxDelivered: mailboxDelivered,
            localNetworkExposed: snapshot?.localNetworkExposed == true,
            protocolSwitch: snapshot?.protocolSwitch
        )
        document = DiagnosticsDocument.make(facts)
    }

    /// One `cuven.stats.v1` reply (the HTTPS/3 packet counts and the IP-freeze mark), only while
    /// connected; nil without a reply. Nothing is kept.
    private func readSnapshot(_ vpn: VPNController) async -> TunnelStatsSnapshot? {
        guard vpn.status == .connected,
              let data = await vpn.providerRequest(TunnelStatsSnapshot.messageData, timeout: .seconds(2)).data,
              let snapshot = try? JSONDecoder().decode(TunnelStatsSnapshot.self, from: data) else { return nil }
        return snapshot
    }

    /// One snapshot through the statistics mailbox (K from the bound keychain mirror), for 诊断 on a
    /// re-signed install: a request with the doorbell, then reads for up to about 3 s; both items are
    /// deleted afterwards. nil when none came.
    private func readSnapshotByMailbox(_ vpn: VPNController) async -> TunnelStatsSnapshot? {
        guard let key = vpn.mailboxKey, !vpn.mailboxKeyAwaitsReconnect,
              let client = vpn.credentialAccessGroup().flatMap({ StatsMailboxClient(key: key, accessGroup: $0) })
        else { return nil }
        defer { client.end() }
        for attempt in 0..<7 {
            if attempt > 0 { try? await Task.sleep(for: .milliseconds(500)) }
            let exchange = await client.exchange(now: Date())
            MailboxLog.shared.record(exchange, at: Date())
            if case .accepted(let envelope) = exchange.read,
               case .snapshot(let snapshot) = StatsReply.classify(.reply(envelope.stats)) {
                return snapshot
            }
        }
        return nil
    }

    /// `cuven.ping` once, only while connected: iOS answers nil to a tunnel that is down. Without a
    /// ping reply one `cuven.stats.v1` follows, which every extension since 监控 answers, so an
    /// extension older than ping is not mistaken for a dead channel.
    private func sendPing(_ vpn: VPNController) async -> DiagnosticsFacts.Ping {
        guard vpn.status == .connected else { return .notSent }
        let outcome = await vpn.providerRequest(ExtensionPing.messageData, timeout: .seconds(2))
        if let ping = ExtensionPing.decode(outcome.data) { return .answered(ping) }
        if vpn.status == .connected {
            _ = await vpn.providerRequest(TunnelStatsSnapshot.messageData, timeout: .seconds(2))
        }
        return .unanswered(ProviderOutcomeClass(outcome))
    }

    /// 「{CFBundleShortVersionString} ({CFBundleVersion}) · 提交 {commit}」 (`AppVersionText`); also in
    /// 扩展资源's 拷贝 text.
    static var appVersion: String { AppVersionText.make(Bundle.main.infoDictionary) }
}
