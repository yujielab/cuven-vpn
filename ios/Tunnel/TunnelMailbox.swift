import Foundation

/// The extension's side of the statistics mailbox (SPEC8-mailbox, Mailbox.swift). While the tunnel
/// runs it watches for the app's request: on the doorbell, and on its own check every 5 seconds
/// (2 s leeway), because the doorbell is not verified in the Network Extension sandbox. While a
/// valid request holds, it writes the `cuven.stats.v1` reply as a sealed snapshot at once and then
/// every second, replacing it in place, until the request expires or the app withdraws it.
///
/// Both items are deleted at start (leftovers of an earlier process), when the request ends, and
/// at stop. Without K in the configuration, or without the credential's access group, it does
/// nothing. Everything runs on its own queue, so neither packets nor provider messages wait for the
/// keychain. Nothing is logged.
final class TunnelMailbox: @unchecked Sendable {
    private let queue = DispatchQueue(label: "dev.cuven.vpn.mailbox", qos: .utility)
    // The rest is used on `queue` only.
    private var responder: MailboxResponder
    private var store: MailboxStore?
    private var cipher: MailboxCipher?
    private var doorbell: MailboxDoorbellObserver?
    private var pollTimer: DispatchSourceTimer?
    private var publishTimer: DispatchSourceTimer?

    init(build: String) {
        responder = MailboxResponder(build: build)
    }

    /// Starts watching with K from the configuration this start read, in the access group of the
    /// credential `credential` refers to.
    func start(key: Data?, credential: Data?) {
        queue.async {
            self.shutDown()
            guard let key, let cipher = ChaChaPolyMailboxCipher(key: key), let credential,
                  let group = KeychainCredential.accessGroup(reference: credential) else { return }
            let store = KeychainMailboxStore(accessGroup: group)
            self.store = store
            self.cipher = cipher
            self.responder.clear(store)
            self.doorbell = MailboxDoorbellObserver(name: Mailbox.doorbellName(using: cipher)) { [weak self] in
                guard let self else { return }
                self.queue.async { self.check(.doorbell) }
            }
            if !(Self.pausesWhileAsleep && self.asleep) { self.startPolling() }
        }
    }

    /// 本地空闲休眠 (DESIGN19 COST-5a), on by default: while the device sleeps, the 5 s poll rests
    /// (the app is not reading statistics then) and the doorbell alone stays; `wake` checks once at
    /// once and resumes the poll. Local only: nothing is sent.
    nonisolated(unsafe) static var pausesWhileAsleep = true
    private var asleep = false

    /// NEPacketTunnelProvider.sleep (true) and wake (false).
    func setAsleep(_ value: Bool) {
        queue.async {
            self.asleep = value
            guard Self.pausesWhileAsleep, self.store != nil else { return }
            if value {
                self.pollTimer?.cancel()
                self.pollTimer = nil
            } else if self.pollTimer == nil {
                self.check(.poll)
                self.startPolling()
            }
        }
    }

    private func startPolling() {
        pollTimer?.cancel()
        let timer = DispatchSource.makeTimerSource(queue: queue)
        timer.schedule(deadline: .now() + .seconds(Mailbox.pollInterval), repeating: .seconds(Mailbox.pollInterval),
                       leeway: .seconds(Mailbox.pollLeeway))
        timer.setEventHandler { [weak self] in self?.check(.poll) }
        timer.resume()
        pollTimer = timer
    }

    /// Stops watching and deletes both items, then calls `completion`.
    func stop(completion: @escaping () -> Void) {
        queue.async {
            self.shutDown()
            completion()
        }
    }

    private func shutDown() {
        pollTimer?.cancel()
        pollTimer = nil
        stopPublishing()
        doorbell?.cancel()
        doorbell = nil
        if let store { responder.clear(store) }
        store = nil
        cipher = nil
    }

    /// The doorbell or the poll: starts answering a new request, and answers a renewed one at once.
    private func check(_ trigger: MailboxTrigger) {
        guard let store, let cipher else { return }
        switch responder.check(store, cipher: cipher, trigger: trigger, now: Date()) {
        case .started:
            publish()
            startPublishing()
        case .renewed:
            publish()
        case .ended:
            stopPublishing()
        case .idle, .continuing, .unavailable:
            break
        }
    }

    /// Every second while a request holds: checks it again and replaces the snapshot.
    private func tick() {
        guard let store, let cipher else { return }
        switch responder.check(store, cipher: cipher, trigger: responder.trigger ?? .poll, now: Date()) {
        case .started, .renewed, .continuing:
            publish()
        case .unavailable:
            // The keychain could not be read this second: try again on the next tick.
            break
        case .ended, .idle:
            stopPublishing()
        }
    }

    private func startPublishing() {
        guard publishTimer == nil else { return }
        let timer = DispatchSource.makeTimerSource(queue: queue)
        timer.schedule(deadline: .now() + .seconds(Mailbox.publishInterval), repeating: .seconds(Mailbox.publishInterval),
                       leeway: .milliseconds(100))
        timer.setEventHandler { [weak self] in self?.tick() }
        timer.resume()
        publishTimer = timer
    }

    private func stopPublishing() {
        publishTimer?.cancel()
        publishTimer = nil
    }

    private func publish() {
        guard let store, let cipher else { return }
        responder.publish(Self.payload(), to: store, cipher: cipher, now: Date())
    }

    /// What `cuven.stats.v1` and `cuven.active-transport` would answer now, from `StatsBoard`.
    private static func payload() -> MailboxResponder.Payload {
        guard let source = StatsBoard.shared.current else {
            return MailboxResponder.Payload(
                stats: TunnelStatsUnavailable(TunnelStatsUnavailable.noSession).encoded, carrier: "", transport: ""
            )
        }
        let read = source.read()
        return MailboxResponder.Payload(
            stats: read.reply, carrier: read.carrier ?? "", transport: source.ready ? source.transport.rawValue : ""
        )
    }
}
