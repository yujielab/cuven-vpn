import Foundation
import NetworkExtension
import Observation

/// The app's view of the tunnel statistics (SPEC-UI §7.5, DESIGN-UI §6.1). It asks the running
/// extension for a `cuven.stats.v1` snapshot and derives rates, the 60-second history and the
/// traffic composition. The figures are computed in memory and nothing is logged. Only when iOS
/// refuses the provider messages (SPEC8-mailbox, `StatsChannelPolicy`) does the same snapshot pass
/// through an encrypted keychain item, while 监控 is open, deleted after every read.
///
/// Cadence: 监控 polls once a second only while it is on screen, the scene is active and the
/// tunnel is connected or reconnecting (`poll` runs in the view's `.task(id:)`, which SwiftUI
/// cancels on disappear). Requests start on the page's one-second grid (`pollLive`), at most one
/// in flight; a tick that finds one still waiting (up to its 2-second timeout) starts none. A
/// reply that comes after its timeout still
/// counts when it is the newest, so a slow extension is never shown as unreadable for good.
///
/// When reads fail, `lastFailure` says why (StatsReadOutcome.swift), for the reason line under
/// 「暂时读不到隧道统计数据」.
///
/// Source: every page session (one run of `pollLive`) starts on the provider message. When it
/// comes back nil and the app's signature fails the IPC gate, or after 3 nils in a row, the session
/// reads the keychain mailbox instead (`channel`, `mailboxLine`), and still tries the message every
/// 30 seconds. The mailbox's items are deleted when the page session ends.
///
/// Observation tracks each property separately, and every property is assigned only when its
/// value changes, so a view that reads `carrier` or `phase` is not invalidated by the 1 s tick
/// (CRITIQUE-UI I9).
@MainActor
@Observable
final class TunnelStatsModel {
    /// The one model of the app, so the history survives switching destinations.
    static let shared = TunnelStatsModel()

    /// Failed polls in a row after which the monitor says it cannot read the statistics.
    static let staleAfterFailures = 3
    /// How long the extension may take to answer.
    static let requestTimeout: Duration = .seconds(2)

    private(set) var snapshot: TunnelStatsSnapshot?
    private(set) var receivedAt: Date?
    private(set) var rates: TrafficRates?
    private(set) var history: [RateSample] = []
    private(set) var composition: TrafficComposition?
    /// The carrier of the latest snapshot ("https3", "tcp", "udp", "hy2"); changes rarely.
    private(set) var carrier: String?
    /// The latest snapshot's phase ("starting", "connected", "reconnecting"); changes rarely.
    private(set) var phase: String?
    /// The carrier's negotiated key exchange, for example "X25519MLKEM768"; changes rarely.
    private(set) var keyExchange: String?
    /// When the current reconnect began (`receivedAt − phaseSeconds`) while the phase is
    /// reconnecting; it moves only when the estimate shifts by more than 2 s.
    private(set) var reconnectingSince: Date?
    private(set) var consecutiveFailures = 0
    /// `consecutiveFailures` reached `staleAfterFailures`. Stored, so it changes only on the
    /// transitions and the header pill is not redrawn by every failed tick.
    private(set) var stale = false
    /// Why the latest request gave no snapshot; nil once one arrives.
    private(set) var lastFailure: StatsReadFailure?
    /// Where this page session reads the statistics from.
    private(set) var channel = StatsChannel.message
    /// The line under the tiles while `channel` is the mailbox; nil otherwise.
    private(set) var mailboxLine: MailboxLine?

    var isStale: Bool { stale }

    @ObservationIgnored private var accumulator = StatsAccumulator()
    @ObservationIgnored private var requestInFlight = false
    @ObservationIgnored private var probe = StatsProbePolicy()
    /// How the latest old-extension check ended, kept rather than reduced to answered or not
    /// (RESEARCH7-ipc-code §6.3); 诊断 counts it under its own kind as well.
    @ObservationIgnored private(set) var lastProbeOutcome: ProviderMessageOutcome?
    @ObservationIgnored private var channelPolicy = StatsChannelPolicy()
    @ObservationIgnored private var mailbox: StatsMailboxClient?
    /// When this page session moved to the mailbox, and when it last brought a snapshot
    /// (monotonic seconds).
    @ObservationIgnored private var mailboxSince: TimeInterval?
    @ObservationIgnored private var mailboxSnapshotAt: TimeInterval?
    /// Counts page sessions, so a session that ends late does not end the next one.
    @ObservationIgnored private var pageSession = 0

    init() {}

    // MARK: Polling

    /// One request. Returns whether a usable snapshot arrived. Does nothing unless the tunnel is
    /// up or coming up.
    @discardableResult
    func refreshOnce(_ vpn: VPNController) async -> Bool {
        guard vpn.tunnelRunning, !requestInFlight else { return false }
        requestInFlight = true
        defer { requestInFlight = false }
        if channelPolicy.sendsMessage(now: ProcessInfo.processInfo.systemUptime),
           let delivered = await refreshByMessage(vpn) {
            return delivered
        }
        return await refreshByMailbox(vpn)
    }

    /// `cuven.stats.v1` as a provider message. nil when this page session reads the mailbox
    /// (it moved there now, or it is there and the message still fails).
    private func refreshByMessage(_ vpn: VPNController) async -> Bool? {
        let connection = vpn.connectedDate
        let outcome = await vpn.providerRequest(TunnelStatsSnapshot.messageData, timeout: Self.requestTimeout) {
            [weak self] late in
            Task { @MainActor in
                // Only while the same connection is up: a reconnect meanwhile reset the model.
                guard let self, vpn.tunnelRunning, vpn.connectedDate == connection else { return }
                self.acceptLate(late)
            }
        }
        let now = ProcessInfo.processInfo.systemUptime
        let result = StatsReply.classify(outcome)
        switch result {
        case .snapshot(let snapshot):
            channelPolicy.record(result, signatureFailsGate: false, now: now)
            leaveMailbox()
            accept(snapshot, vpn: vpn)
            return true
        case .failure(let failure):
            guard channelPolicy.channel == .message else {
                // The 30-second retry failed: the session stays on the mailbox.
                channelPolicy.record(result, signatureFailsGate: SigningState.shared.failsGate, now: now)
                return nil
            }
            let refined = await refine(failure, vpn: vpn)
            channelPolicy.record(.failure(refined), signatureFailsGate: SigningState.shared.failsGate,
                                 now: ProcessInfo.processInfo.systemUptime)
            if channelPolicy.channel == .mailbox { return nil }
            // A disconnect meanwhile is not a failure; the view resets the model.
            if vpn.tunnelRunning {
                recordFailure(refined)
            }
            return false
        }
    }

    /// The keychain mailbox (SPEC8-mailbox): renews the request when due and reads the snapshot,
    /// which is the same `cuven.stats.v1` reply the message would bring.
    private func refreshByMailbox(_ vpn: VPNController) async -> Bool {
        // A disconnect during the message is not a failure; the view resets the model.
        guard vpn.tunnelRunning else { return false }
        let started = ProcessInfo.processInfo.systemUptime
        assign(\.channel, .mailbox)
        if mailboxSince == nil { mailboxSince = started }
        guard let key = vpn.mailboxKey, !vpn.mailboxKeyAwaitsReconnect else {
            mailbox?.end()
            mailbox = nil
            updateMailboxLine(keyUsable: false, missed: true)
            return false
        }
        if mailbox?.key != key {
            mailbox?.end()
            mailbox = vpn.credentialAccessGroup().flatMap { StatsMailboxClient(key: key, accessGroup: $0) }
        }
        guard let client = mailbox else {
            // Without the credential's access group there is nowhere to meet the extension.
            updateMailboxLine(keyUsable: true, missed: true)
            return false
        }
        let connection = vpn.connectedDate
        let exchange = await client.exchange(now: Date())
        MailboxLog.shared.record(exchange, at: Date())
        // The page session ended, the tunnel went down or reconnected, or messages work again.
        guard mailbox === client, channelPolicy.channel == .mailbox, vpn.tunnelRunning,
              vpn.connectedDate == connection else { return false }
        if case .accepted(let envelope) = exchange.read {
            switch StatsReply.classify(.reply(envelope.stats)) {
            case .snapshot(let snapshot):
                mailboxSnapshotAt = ProcessInfo.processInfo.systemUptime
                updateMailboxLine(keyUsable: true, missed: false)
                accept(snapshot, vpn: vpn)
                // The mailbox is the only way back on a re-signed install: its revisions stand in for
                // the acknowledgements the refused messages would bring.
                vpn.noteRunningRevisions(snapshot.running)
                return true
            case .failure(let failure):
                // The extension answered, without a snapshot (no session yet).
                mailboxSnapshotAt = ProcessInfo.processInfo.systemUptime
                updateMailboxLine(keyUsable: true, missed: false)
                recordFailure(failure)
                return false
            }
        }
        // A tick may fall between two snapshots; only a lasting gap counts as a failed read.
        let gap = mailboxSnapshotAt.map { ProcessInfo.processInfo.systemUptime - $0 }
        updateMailboxLine(keyUsable: true, missed: gap.map { $0 > Self.mailboxGap } ?? false)
        return false
    }

    /// A snapshot older than this, read through the mailbox, makes the next empty tick a failure.
    private static let mailboxGap: TimeInterval = 2

    /// Sets the mailbox line and, for a tick without a snapshot, counts a failed read when the
    /// line says nothing is coming (or `missed`).
    private func updateMailboxLine(keyUsable: Bool, missed: Bool) {
        let now = ProcessInfo.processInfo.systemUptime
        let line = MailboxLine.make(
            keyUsable: keyUsable, waited: now - (mailboxSince ?? now), sinceSnapshot: mailboxSnapshotAt.map { now - $0 }
        )
        assign(\.mailboxLine, line)
        if missed || line.countsMisses {
            recordFailure(.noReply)
        }
    }

    /// The page session reads messages again: delete the mailbox's items.
    private func leaveMailbox() {
        mailbox?.end()
        mailbox = nil
        mailboxSince = nil
        mailboxSnapshotAt = nil
        assign(\.channel, .message)
        assign(\.mailboxLine, nil)
    }

    /// An empty reply from an extension that answers `cuven.active-transport` means the extension
    /// predates 监控. Checked at most every `StatsProbePolicy.interval`, and only while connected
    /// (the old extension answers that message only then).
    private func refine(_ failure: StatsReadFailure, vpn: VPNController) async -> StatsReadFailure {
        let now = ProcessInfo.processInfo.systemUptime
        if vpn.status == .connected, probe.shouldProbe(after: failure, now: now) {
            let answer = await vpn.providerRequest(
                Data(AppMessageRoute.activeTransportName.utf8), timeout: Self.requestTimeout, kind: .probe
            )
            lastProbeOutcome = answer
            probe.record(answered: answer.data?.isEmpty == false, now: ProcessInfo.processInfo.systemUptime)
        }
        return probe.refine(failure)
    }

    private func acceptLate(_ data: Data) {
        guard case .snapshot(let snapshot) = StatsReply.classify(.reply(data)) else { return }
        accept(snapshot)
    }

    /// `accept`, and a ready session names the protocol it uses, which settles an unanswered
    /// active-transport question (VPNController.queryActiveTransport).
    private func accept(_ s: TunnelStatsSnapshot, vpn: VPNController) {
        accept(s)
        // A 2-in-1 server: which protocol carries new flows, which one's flows are finishing.
        vpn.noteProtocolState(s.protocolSwitch)
        if s.phase == TunnelStatsSnapshot.Phase.connected.rawValue, let transport = s.transportValue {
            vpn.noteActiveTransport(transport)
        }
    }

    /// Applies a snapshot unless a newer one of the same session is already shown; either way the
    /// extension answered, so the failures are over.
    private func accept(_ s: TunnelStatsSnapshot) {
        if StatsReply.supersedes(s, snapshot) {
            apply(s, at: Date())
        } else {
            clearFailures()
        }
    }

    private func recordFailure(_ failure: StatsReadFailure) {
        assign(\.consecutiveFailures, consecutiveFailures + 1)
        assign(\.lastFailure, failure)
        assign(\.stale, consecutiveFailures >= Self.staleAfterFailures)
    }

    private func clearFailures() {
        assign(\.consecutiveFailures, 0)
        assign(\.lastFailure, nil)
        assign(\.stale, false)
    }

    /// `refreshOnce`, then a pause of `interval`, until the calling task is cancelled.
    func poll(_ vpn: VPNController, every interval: Duration) async {
        while !Task.isCancelled {
            await refreshOnce(vpn)
            do {
                try await Task.sleep(for: interval)
            } catch {
                return
            }
        }
    }

    /// What 监控 runs while it is on screen: `resume`, then the page tick. This is one page
    /// session: it starts on the provider message and, when it ends, deletes the mailbox's items.
    ///
    /// The tick is a fixed grid a second apart (`MonitorTick`), not the replies: on every tick
    /// `onTick` runs first (the page publishes its frame from the newest snapshot), then a
    /// request starts unless the previous one is still in flight. A slow reply never shifts the
    /// grid; it only means that tick shows the figures it already had.
    func pollLive(_ vpn: VPNController, every interval: Duration, onTick: @MainActor () -> Void = {}) async {
        pageSession &+= 1
        let session = pageSession
        endPageSession()
        // The gate check decides how soon a nil moves the session to the mailbox; read once per process.
        Task { await SigningState.shared.load() }
        resume(connectedSince: vpn.connectedDate)
        let start = ContinuousClock.now
        var offset = Duration.zero
        var request: Task<Void, Never>?
        while !Task.isCancelled {
            onTick()
            if !requestInFlight {
                request = Task { _ = await self.refreshOnce(vpn) }
            }
            offset = MonitorTick.nextOffset(after: offset, elapsed: ContinuousClock.now - start, interval: interval)
            do {
                try await Task.sleep(until: start + offset, clock: .continuous)
            } catch {
                break
            }
        }
        request?.cancel()
        // A newer page session may have started meanwhile; it owns the state now.
        if pageSession == session { endPageSession() }
    }

    /// Back to the provider message, with the mailbox's items deleted.
    private func endPageSession() {
        leaveMailbox()
        channelPolicy = StatsChannelPolicy()
    }

    /// Call before polling starts again. Drops everything when the tunnel connected again since
    /// the last snapshot (so no figure of an earlier session shows), and the rates and history
    /// when the last snapshot is too old to continue them.
    func resume(connectedSince: Date?, now: Date = Date()) {
        guard let receivedAt else { return }
        if let connectedSince, connectedSince > receivedAt {
            reset()
            return
        }
        if now.timeIntervalSince(receivedAt) * 1000 > Double(StatsAccumulator.maxGapMillis) {
            accumulator.clearHistory()
            assign(\.rates, nil)
            assign(\.history, [])
        }
    }

    /// Clears everything (on disconnect).
    func reset() {
        accumulator.reset()
        assign(\.snapshot, nil)
        assign(\.receivedAt, nil)
        assign(\.rates, nil)
        assign(\.history, [])
        assign(\.composition, nil)
        assign(\.carrier, nil)
        assign(\.phase, nil)
        assign(\.keyExchange, nil)
        assign(\.reconnectingSince, nil)
        clearFailures()
        probe = StatsProbePolicy()
        lastProbeOutcome = nil
        endPageSession()
    }

    // MARK: Ingest

    private func apply(_ s: TunnelStatsSnapshot, at now: Date) {
        accumulator.ingest(s)
        clearFailures()
        assign(\.snapshot, s)
        ComparisonRecorder.shared.observe(s)
        receivedAt = now
        assign(\.rates, accumulator.rates)
        assign(\.history, accumulator.history)
        assign(\.composition, TrafficComposition.make(s))
        assign(\.carrier, s.carrier)
        assign(\.phase, s.phase)
        assign(\.keyExchange, s.keyExchange)

        guard s.phase == "reconnecting" else {
            assign(\.reconnectingSince, nil)
            return
        }
        let since = now.addingTimeInterval(-Double(max(0, s.phaseSeconds)))
        if let current = reconnectingSince, abs(current.timeIntervalSince(since)) <= 2 {
            return
        }
        reconnectingSince = since
    }

    /// Assigns only when the value changes: Observation does not compare values, so an equal
    /// assignment would still invalidate every view that reads the property.
    private func assign<Value: Equatable>(_ keyPath: ReferenceWritableKeyPath<TunnelStatsModel, Value>, _ value: Value) {
        if self[keyPath: keyPath] != value {
            self[keyPath: keyPath] = value
        }
    }
}
