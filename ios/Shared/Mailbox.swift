import Foundation

// The statistics mailbox (SPEC8-mailbox). When iOS refuses the app's provider messages (a
// signature whose App ID does not begin with the app's identifier, 诊断 rule 2), 监控 reads the
// extension's `cuven.stats.v1` reply through two generic-password items in the keychain access
// group the credential already uses. A working tunnel proves that app and extension share it.
//
// - `request`, written by the app while 监控 is open: {v, nonce, expires, seq}.
// - `snapshot`, written by the extension and replaced in place: {v, requestNonce, seq, at, build,
//   trigger, stats, carrier, transport}. `stats` is the exact reply to `cuven.stats.v1`, which
//   carries counters, durations, round-trip times, the phase, protocol names, the protection state
//   (with how DNS leaves the device), the extension's memory figures and a random session ID
//   (TunnelStats.swift): never a host, an address or a key. README and PrivacyView list the same.
//
// Each item is sealed with ChaChaPoly under a key K that only this app's VPN configuration holds
// (`TunnelConfiguration.mailboxKey`), with the item's account in the associated data. Another app
// signed into the same access group (a literal `团队ID.*`) can see that the items exist, but can
// neither read nor forge them. Nothing else is stored, and both sides delete the items as soon as
// they are no longer needed.
//
// This file holds the formats and both sides' state machines as plain values behind
// `MailboxStore` and `MailboxCipher`, so they are tested without a keychain. Foundation only.

extension TunnelConfiguration {
    /// Keychain service of the mailbox items; never the credential's service.
    static let mailboxService = "dev.cuven.vpn.mailbox"
    /// `providerConfiguration` key of the mailbox key K: 32 random bytes, kept across saves.
    static let mailboxKey = "MailboxKey"
    /// `providerConfiguration` key of when K was made (a `Date`), saved and kept with K, so the app
    /// can tell, also after a relaunch, that a running tunnel started before K was written into
    /// its configuration. Configurations saved before it have none.
    static let mailboxKeyCreatedKey = "MailboxKeyCreated"
}

/// The two keychain items, by account.
enum MailboxAccount: String, CaseIterable, Sendable {
    /// Written by the app.
    case request
    /// Written by the extension.
    case snapshot
}

/// How the extension learned of the request it answers.
enum MailboxTrigger: String, Codable, Sendable {
    /// The app's Darwin notification.
    case doorbell
    /// The extension's own check every 5 seconds.
    case poll
}

/// ChaChaPoly and HMAC-SHA256 under K (`ChaChaPolyMailboxCipher`); a protocol so the state
/// machines are tested with any implementation.
protocol MailboxCipher: Sendable {
    /// Nonce, ciphertext and tag in one value.
    func seal(_ plaintext: Data, authenticating associatedData: Data) throws -> Data
    func open(_ sealed: Data, authenticating associatedData: Data) throws -> Data
    /// HMAC-SHA256(K, message).
    func authenticationCode(for message: Data) -> Data
}

/// Where the two items live: the keychain (`KeychainMailboxStore`), or memory in tests.
protocol MailboxStore: AnyObject {
    /// The item, or nil when there is none. Throws when the store could not be read, which is not
    /// the same as an absent item.
    func read(_ account: MailboxAccount) throws -> Data?
    /// Replaces the item in place, or adds it. Returns whether it was written.
    @discardableResult func write(_ data: Data, to account: MailboxAccount) -> Bool
    func delete(_ account: MailboxAccount)
}

enum Mailbox {
    static let version = 1
    static let keyLength = 32
    static let nonceLength = 16
    /// Largest item opened; a snapshot is about 2 KB.
    static let maxItemBytes = 64 * 1024
    /// A request is answered for this long after it was written.
    static let requestLifetime: TimeInterval = 30
    /// A request that claims to run longer than this was not written by this app.
    static let maxRequestLifetime: TimeInterval = requestLifetime + 5
    /// The app accepts a snapshot written at most this long before or after now.
    static let snapshotFreshness: TimeInterval = 10
    /// The app writes a new request this often while 监控 is visible.
    static let renewInterval: TimeInterval = 10
    /// The extension checks the request item this often while the tunnel runs (the doorbell is
    /// not verified in the Network Extension sandbox).
    static let pollInterval = 5
    static let pollLeeway = 2
    /// The extension replaces the snapshot this often while a request holds.
    static let publishInterval = 1
    /// 监控 says 「统计中转没有回应」 after this long without a snapshot.
    static let silentAfter: TimeInterval = 15

    static let doorbellLabel = "cuven.mailbox.doorbell"

    /// The associated data that binds a sealed item to its account.
    static func associatedData(for account: MailboxAccount) -> Data {
        Data(("cuven.mailbox.v1|" + account.rawValue).utf8)
    }

    /// The Darwin notification name: the first 32 hex digits of HMAC-SHA256(K,
    /// "cuven.mailbox.doorbell"). It depends on K, so there is no fixed name another app could
    /// watch or ring.
    static func doorbellName(using cipher: MailboxCipher) -> String {
        String(hex(cipher.authenticationCode(for: Data(doorbellLabel.utf8))).prefix(32))
    }

    /// K from a configuration's `providerConfiguration`; nil without one of the right length.
    static func key(in providerConfiguration: [String: Any]?) -> Data? {
        guard let key = providerConfiguration?[TunnelConfiguration.mailboxKey] as? Data, key.count == keyLength else {
            return nil
        }
        return key
    }

    /// A new K.
    static func makeKey() -> Data { randomBytes(keyLength) }

    /// When K was made, from a configuration's `providerConfiguration`; nil when not recorded.
    static func keyCreated(in providerConfiguration: [String: Any]?) -> Date? {
        providerConfiguration?[TunnelConfiguration.mailboxKeyCreatedKey] as? Date
    }

    /// Whether the running tunnel started without K: K was made after the tunnel connected. Two
    /// paths write K into the configuration of a tunnel that keeps running (an on-demand resume
    /// while connected, and a K-only save that races an on-demand start), and the extension reads
    /// K only when it starts. Without a recorded time, or without a connection, it is false.
    static func keyAwaitsReconnect(keyCreated: Date?, connectedDate: Date?, tunnelRunning: Bool) -> Bool {
        guard tunnelRunning, let keyCreated, let connectedDate else { return false }
        return keyCreated > connectedDate
    }

    static func randomBytes(_ count: Int) -> Data {
        var generator = SystemRandomNumberGenerator()
        return Data((0..<count).map { _ in UInt8.random(in: .min ... .max, using: &generator) })
    }

    /// Unix milliseconds, clamped.
    static func millis(_ date: Date) -> Int64 {
        let value = (date.timeIntervalSince1970 * 1000).rounded(.down)
        guard value.isFinite else { return 0 }
        return Int64(min(max(value, -9e15), 9e15))
    }

    /// Unix seconds, clamped.
    static func seconds(_ date: Date) -> Int64 { millis(date) / 1000 }

    static func hex(_ data: Data) -> String {
        let digits = Array("0123456789abcdef")
        var text = ""
        text.reserveCapacity(data.count * 2)
        for byte in data {
            text.append(digits[Int(byte >> 4)])
            text.append(digits[Int(byte & 0x0f)])
        }
        return text
    }

    static func seal<Value: Encodable>(_ value: Value, as account: MailboxAccount, using cipher: MailboxCipher) throws -> Data {
        try cipher.seal(JSONEncoder().encode(value), authenticating: associatedData(for: account))
    }

    /// nil for an item that is too large, does not open under K for this account, or does not
    /// decode.
    static func open<Value: Decodable>(_ data: Data, as account: MailboxAccount, using cipher: MailboxCipher) -> Value? {
        guard !data.isEmpty, data.count <= maxItemBytes,
              let plaintext = try? cipher.open(data, authenticating: associatedData(for: account)) else { return nil }
        return try? JSONDecoder().decode(Value.self, from: plaintext)
    }
}

/// The app's request: answer until `expires`, quoting `nonce`.
struct MailboxRequest: Codable, Equatable, Sendable {
    var v: Int
    /// 16 random bytes, new for every request.
    var nonce: Data
    /// Unix seconds.
    var expires: Int64
    /// Grows with every request the app writes, also across app launches.
    var seq: UInt64

    init(nonce: Data, expires: Int64, seq: UInt64) {
        v = Mailbox.version
        self.nonce = nonce
        self.expires = expires
        self.seq = seq
    }

    /// Of this version, with a nonce of the right length, unexpired, and not further ahead than
    /// the app ever writes.
    func isValid(at now: Date) -> Bool {
        let remaining = TimeInterval(expires) - now.timeIntervalSince1970
        return v == Mailbox.version && nonce.count == Mailbox.nonceLength
            && remaining > 0 && remaining <= Mailbox.maxRequestLifetime
    }
}

/// The extension's answer to one request.
struct MailboxSnapshot: Codable, Equatable, Sendable {
    var v: Int
    /// The nonce of the request it answers.
    var requestNonce: Data
    /// Grows with every snapshot, also across extension launches.
    var seq: UInt64
    /// Unix milliseconds when it was written.
    var at: Int64
    /// The extension's `CFBundleVersion`.
    var build: String
    /// How the extension learned of the request.
    var trigger: MailboxTrigger
    /// The exact reply to `cuven.stats.v1`.
    var stats: Data
    /// The live carrier ("https3", "tcp", "udp", "hy2"); "" while none runs.
    var carrier: String
    /// What `cuven.active-transport` answers: the `VPNTransport` raw value while the session is
    /// connected, else "".
    var transport: String
}

// MARK: - Extension side

/// The extension's state: the request it answers, if any. Every method takes the store and the
/// cipher, so the machine holds no keychain and no key itself.
struct MailboxResponder: Sendable {
    enum Check: Equatable, Sendable {
        /// No request holds.
        case idle
        /// A valid request arrived: write a snapshot now and every second.
        case started
        /// The app renewed the request (a new nonce): answer the new one.
        case renewed
        /// The request in effect is unchanged.
        case continuing
        /// The request was withdrawn, expired, or replaced by one that is not valid: both items
        /// are deleted.
        case ended
        /// The store could not be read while an unexpired request holds: the request stays in
        /// effect and this tick writes nothing.
        case unavailable
    }

    /// What one snapshot carries besides the request's nonce.
    struct Payload: Equatable, Sendable {
        var stats: Data
        var carrier: String
        var transport: String
    }

    let build: String
    private(set) var request: MailboxRequest?
    /// How the request in effect was first noticed.
    private(set) var trigger: MailboxTrigger?
    private var lastRequestSeq: UInt64 = 0
    private var lastSnapshotSeq: UInt64 = 0

    init(build: String) {
        self.build = String(build.prefix(ExtensionPing.maxBuildLength))
    }

    var isPublishing: Bool { request != nil }

    /// At start (leftovers of an earlier process), at stop, and when a request ends: deletes both
    /// items and forgets the request.
    mutating func clear(_ store: MailboxStore) {
        store.delete(.snapshot)
        store.delete(.request)
        request = nil
        trigger = nil
    }

    /// Reads the request item: on the doorbell, on the 5-second poll, and before every snapshot.
    /// A tampered, expired or replayed request is deleted together with the snapshot.
    mutating func check(_ store: MailboxStore, cipher: MailboxCipher, trigger: MailboxTrigger, now: Date) -> Check {
        let wasPublishing = isPublishing
        let read: Data?
        do {
            read = try store.read(.request)
        } catch {
            // A keychain error is not a withdrawal: keep the request until it expires.
            if let request, request.isValid(at: now) { return .unavailable }
            guard wasPublishing else { return .idle }
            clear(store)
            return .ended
        }
        guard let data = read else {
            guard wasPublishing else { return .idle }
            // The app withdrew it: 监控 closed.
            clear(store)
            return .ended
        }
        guard let candidate: MailboxRequest = Mailbox.open(data, as: .request, using: cipher),
              candidate.isValid(at: now) else {
            clear(store)
            return wasPublishing ? .ended : .idle
        }
        if candidate == request { return .continuing }
        guard candidate.seq > lastRequestSeq else {
            // An older request than one already answered.
            clear(store)
            return wasPublishing ? .ended : .idle
        }
        lastRequestSeq = candidate.seq
        request = candidate
        guard wasPublishing else {
            self.trigger = trigger
            return .started
        }
        return .renewed
    }

    /// Writes the snapshot for the request in effect, replacing the previous one. Returns whether
    /// it was written.
    @discardableResult
    mutating func publish(_ payload: Payload, to store: MailboxStore, cipher: MailboxCipher, now: Date) -> Bool {
        guard let request, let trigger else { return false }
        let at = Mailbox.millis(now)
        lastSnapshotSeq = max(lastSnapshotSeq &+ 1, UInt64(max(0, at)))
        let snapshot = MailboxSnapshot(
            v: Mailbox.version, requestNonce: request.nonce, seq: lastSnapshotSeq, at: at, build: build,
            trigger: trigger, stats: payload.stats, carrier: payload.carrier, transport: payload.transport
        )
        guard let sealed = try? Mailbox.seal(snapshot, as: .snapshot, using: cipher) else { return false }
        return store.write(sealed, to: .snapshot)
    }
}

// MARK: - App side

/// Why the app ignored and deleted a snapshot.
enum MailboxRejection: String, CaseIterable, Sendable {
    /// It does not open under K as a snapshot of this version: tampered, or not Cuven's.
    case unreadable
    /// It answers a request this app did not write.
    case nonce
    /// It was written more than 10 seconds before or after now.
    case stale
    /// It is not newer than the last snapshot accepted.
    case replay
}

/// The app's state for one 监控 page session: the requests it wrote and the last snapshot it
/// accepted.
struct MailboxReader: Sendable {
    enum Read: Equatable, Sendable {
        /// No snapshot.
        case empty
        case accepted(MailboxSnapshot)
        /// It answers the request the latest one replaced; dropped without counting it.
        case superseded
        case rejected(MailboxRejection)
    }

    private(set) var latestNonce: Data?
    private var previousNonce: Data?
    private var requestSeq: UInt64 = 0
    private(set) var lastAcceptedSeq: UInt64 = 0
    /// When a request was last written (or tried).
    private(set) var renewedAt: Date?

    init() {}

    /// No request yet, or the last one is `Mailbox.renewInterval` old (or the clock went back).
    func renewalDue(now: Date) -> Bool {
        guard let renewedAt else { return true }
        let age = now.timeIntervalSince(renewedAt)
        return age >= Mailbox.renewInterval || age < 0
    }

    /// Writes a new request: a new nonce, expiring `Mailbox.requestLifetime` from now. Returns
    /// whether it was written; a failed write is tried again at the next renewal.
    @discardableResult
    mutating func renew(_ store: MailboxStore, cipher: MailboxCipher, now: Date) -> Bool {
        renewedAt = now
        let nonce = Mailbox.randomBytes(Mailbox.nonceLength)
        let seq = max(requestSeq &+ 1, UInt64(max(0, Mailbox.millis(now))))
        let request = MailboxRequest(nonce: nonce, expires: Mailbox.seconds(now) + Int64(Mailbox.requestLifetime), seq: seq)
        guard let sealed = try? Mailbox.seal(request, as: .request, using: cipher),
              store.write(sealed, to: .request) else { return false }
        requestSeq = seq
        previousNonce = latestNonce
        latestNonce = nonce
        return true
    }

    /// Reads the snapshot and deletes it: every snapshot is read once, and one that is ignored is
    /// gone as well.
    mutating func read(_ store: MailboxStore, cipher: MailboxCipher, now: Date) -> Read {
        // A store that cannot be read counts as no snapshot yet.
        guard let data = try? store.read(.snapshot) else { return .empty }
        store.delete(.snapshot)
        guard let snapshot: MailboxSnapshot = Mailbox.open(data, as: .snapshot, using: cipher),
              snapshot.v == Mailbox.version else { return .rejected(.unreadable) }
        guard let latestNonce, snapshot.requestNonce == latestNonce else {
            if let previousNonce, snapshot.requestNonce == previousNonce { return .superseded }
            return .rejected(.nonce)
        }
        let age = now.timeIntervalSince1970 - TimeInterval(snapshot.at) / 1000
        guard abs(age) <= Mailbox.snapshotFreshness else { return .rejected(.stale) }
        guard snapshot.seq > lastAcceptedSeq else { return .rejected(.replay) }
        lastAcceptedSeq = snapshot.seq
        return .accepted(snapshot)
    }

    /// When 监控 closes or the tunnel goes down: deletes both items and starts over.
    mutating func end(_ store: MailboxStore) {
        store.delete(.request)
        store.delete(.snapshot)
        self = MailboxReader()
    }
}
