import Foundation
import XCTest
@testable import Cuven

/// The statistics mailbox (SPEC8-mailbox): sealing under K and the binding to the item's account,
/// the doorbell name, request validation, both sides' state machines over an in-memory store, the
/// rule that moves 监控 to the mailbox and back, the mailbox line, and the counts 诊断 shows.
/// Logic only: no keychain, no Darwin notification, no NetworkExtension.
final class MailboxTests: XCTestCase {
    /// The two items in memory, standing in for the keychain.
    private final class MemoryStore: MailboxStore {
        var items: [MailboxAccount: Data] = [:]
        var refusesWrites = false
        var failsReads = false

        struct ReadFailure: Error {}

        func read(_ account: MailboxAccount) throws -> Data? {
            guard !failsReads else { throw ReadFailure() }
            return items[account]
        }

        func write(_ data: Data, to account: MailboxAccount) -> Bool {
            guard !refusesWrites else { return false }
            items[account] = data
            return true
        }

        func delete(_ account: MailboxAccount) { items[account] = nil }
    }

    private static let key = Data(0..<32)
    private let cipher = ChaChaPolyMailboxCipher(key: MailboxTests.key)!
    private let now = Date(timeIntervalSince1970: 1_800_000_000)
    private let stats = Data(#"{"v":1,"session":"S"}"#.utf8)

    private func payload(_ stats: Data? = nil) -> MailboxResponder.Payload {
        MailboxResponder.Payload(stats: stats ?? self.stats, carrier: "https3", transport: "cuvenWG")
    }

    // MARK: Sealing

    func testSealAndOpen() throws {
        let ad = Mailbox.associatedData(for: .snapshot)
        let sealed = try cipher.seal(stats, authenticating: ad)
        XCTAssertNotEqual(sealed, stats)
        XCTAssertFalse(sealed.range(of: Data("session".utf8)) != nil, "the plaintext must not show through")
        XCTAssertEqual(try cipher.open(sealed, authenticating: ad), stats)
        // Every item gets its own nonce.
        XCTAssertNotEqual(try cipher.seal(stats, authenticating: ad), sealed)
        // Another key, another account, or one changed byte: nothing opens.
        let other = try XCTUnwrap(ChaChaPolyMailboxCipher(key: Data(repeating: 7, count: 32)))
        XCTAssertThrowsError(try other.open(sealed, authenticating: ad))
        XCTAssertThrowsError(try cipher.open(sealed, authenticating: Mailbox.associatedData(for: .request)))
        for index in [0, sealed.count / 2, sealed.count - 1] {
            var tampered = sealed
            tampered[index] ^= 0x01
            XCTAssertThrowsError(try cipher.open(tampered, authenticating: ad))
        }
        XCTAssertNil(ChaChaPolyMailboxCipher(key: Data(repeating: 1, count: 31)))
    }

    func testAssociatedDataBindsTheAccount() throws {
        XCTAssertEqual(Mailbox.associatedData(for: .request), Data("cuven.mailbox.v1|request".utf8))
        XCTAssertEqual(Mailbox.associatedData(for: .snapshot), Data("cuven.mailbox.v1|snapshot".utf8))
        let request = MailboxRequest(nonce: Data(repeating: 1, count: 16), expires: 1_800_000_030, seq: 5)
        let sealed = try Mailbox.seal(request, as: .request, using: cipher)
        let opened: MailboxRequest? = Mailbox.open(sealed, as: .request, using: cipher)
        XCTAssertEqual(opened, request)
        // A request copied into the snapshot item does not open as a snapshot.
        let asSnapshot: MailboxRequest? = Mailbox.open(sealed, as: .snapshot, using: cipher)
        XCTAssertNil(asSnapshot)
        // Oversized and empty items are not opened at all.
        let huge: MailboxRequest? = Mailbox.open(Data(count: Mailbox.maxItemBytes + 1), as: .request, using: cipher)
        XCTAssertNil(huge)
        let empty: MailboxRequest? = Mailbox.open(Data(), as: .request, using: cipher)
        XCTAssertNil(empty)
    }

    func testDoorbellNameDependsOnTheKey() throws {
        // HMAC-SHA256(K, "cuven.mailbox.doorbell"), first 32 hex digits (computed with Python's hmac).
        XCTAssertEqual(Mailbox.doorbellName(using: cipher), "fa01d98a45f265a7b5c4b9e13390735c")
        let other = try XCTUnwrap(ChaChaPolyMailboxCipher(key: Data(repeating: 0xff, count: 32)))
        XCTAssertEqual(Mailbox.doorbellName(using: other), "15cc3ee872e0bec6f98e4a1eb9d784aa")
        // No fixed name: nothing about Cuven in it, and it changes with K.
        let random = try XCTUnwrap(ChaChaPolyMailboxCipher(key: Mailbox.makeKey()))
        let name = Mailbox.doorbellName(using: random)
        XCTAssertEqual(name.count, 32)
        XCTAssertNotEqual(name, Mailbox.doorbellName(using: cipher))
        XCTAssertFalse(name.contains("cuven"))
    }

    func testKeyInTheConfiguration() {
        let key = Mailbox.makeKey()
        XCTAssertEqual(key.count, 32)
        XCTAssertNotEqual(key, Mailbox.makeKey())
        XCTAssertEqual(Mailbox.key(in: [TunnelConfiguration.mailboxKey: key]), key)
        XCTAssertNil(Mailbox.key(in: [TunnelConfiguration.mailboxKey: Data(count: 16)]))
        XCTAssertNil(Mailbox.key(in: [TunnelConfiguration.mailboxKey: "not data"]))
        XCTAssertNil(Mailbox.key(in: [TunnelConfiguration.profileKey: Data()]))
        XCTAssertNil(Mailbox.key(in: nil))
    }

    func testKeyCreatedAfterTheTunnelConnectedAwaitsAReconnect() {
        // The time travels in the configuration, so a relaunched app reads the same answer.
        let created = Date(timeIntervalSince1970: 1_800_000_000)
        let values: [String: Any] = [TunnelConfiguration.mailboxKey: Mailbox.makeKey(),
                                     TunnelConfiguration.mailboxKeyCreatedKey: created]
        XCTAssertEqual(Mailbox.keyCreated(in: values), created)
        XCTAssertNil(Mailbox.keyCreated(in: [TunnelConfiguration.mailboxKey: Mailbox.makeKey()]))
        XCTAssertNil(Mailbox.keyCreated(in: [TunnelConfiguration.mailboxKeyCreatedKey: "not a date"]))
        XCTAssertNil(Mailbox.keyCreated(in: nil))

        let stored = Mailbox.keyCreated(in: values)
        // K written into the configuration of a tunnel that was already connected (an on-demand
        // resume, or a K-only save that raced an on-demand start): reconnect.
        XCTAssertTrue(Mailbox.keyAwaitsReconnect(keyCreated: stored, connectedDate: created - 60, tunnelRunning: true))
        // The tunnel connected after K was saved, so it started with K.
        XCTAssertFalse(Mailbox.keyAwaitsReconnect(keyCreated: stored, connectedDate: created + 60, tunnelRunning: true))
        XCTAssertFalse(Mailbox.keyAwaitsReconnect(keyCreated: stored, connectedDate: created, tunnelRunning: true))
        // Nothing runs, or it has not connected yet.
        XCTAssertFalse(Mailbox.keyAwaitsReconnect(keyCreated: stored, connectedDate: created - 60, tunnelRunning: false))
        XCTAssertFalse(Mailbox.keyAwaitsReconnect(keyCreated: stored, connectedDate: nil, tunnelRunning: true))
        // A configuration saved before the time was recorded.
        XCTAssertFalse(Mailbox.keyAwaitsReconnect(keyCreated: nil, connectedDate: created - 60, tunnelRunning: true))
    }

    // MARK: Requests

    func testRequestValidation() {
        let nonce = Data(repeating: 3, count: 16)
        let issued = Mailbox.seconds(now)
        XCTAssertTrue(MailboxRequest(nonce: nonce, expires: issued + 30, seq: 1).isValid(at: now))
        XCTAssertTrue(MailboxRequest(nonce: nonce, expires: issued + 1, seq: 1).isValid(at: now))
        // Expired, or expiring right now.
        XCTAssertFalse(MailboxRequest(nonce: nonce, expires: issued, seq: 1).isValid(at: now))
        XCTAssertFalse(MailboxRequest(nonce: nonce, expires: issued + 30, seq: 1).isValid(at: now.addingTimeInterval(31)))
        // Further ahead than the app ever writes.
        XCTAssertFalse(MailboxRequest(nonce: nonce, expires: issued + 3600, seq: 1).isValid(at: now))
        // A nonce of the wrong length, or another version.
        XCTAssertFalse(MailboxRequest(nonce: Data(repeating: 3, count: 8), expires: issued + 30, seq: 1).isValid(at: now))
        var future = MailboxRequest(nonce: nonce, expires: issued + 30, seq: 1)
        future.v = 2
        XCTAssertFalse(future.isValid(at: now))
    }

    func testRenewal() throws {
        let store = MemoryStore()
        var reader = MailboxReader()
        XCTAssertTrue(reader.renewalDue(now: now))
        XCTAssertTrue(reader.renew(store, cipher: cipher, now: now))
        let first = try XCTUnwrap(reader.latestNonce)
        XCTAssertEqual(first.count, 16)
        let request: MailboxRequest = try XCTUnwrap(Mailbox.open(try XCTUnwrap(store.items[.request]), as: .request, using: cipher))
        XCTAssertEqual(request.nonce, first)
        XCTAssertEqual(request.expires, Mailbox.seconds(now) + 30)
        XCTAssertTrue(request.isValid(at: now))
        XCTAssertFalse(reader.renewalDue(now: now.addingTimeInterval(9)))
        XCTAssertTrue(reader.renewalDue(now: now.addingTimeInterval(10)))
        // The clock went back.
        XCTAssertTrue(reader.renewalDue(now: now.addingTimeInterval(-1)))
        // Every renewal has a new nonce and a larger seq, also within the same millisecond.
        XCTAssertTrue(reader.renew(store, cipher: cipher, now: now))
        let second: MailboxRequest = try XCTUnwrap(Mailbox.open(try XCTUnwrap(store.items[.request]), as: .request, using: cipher))
        XCTAssertNotEqual(second.nonce, first)
        XCTAssertGreaterThan(second.seq, request.seq)
        // A refused write keeps the old request and waits for the next renewal.
        store.refusesWrites = true
        XCTAssertFalse(reader.renew(store, cipher: cipher, now: now.addingTimeInterval(10)))
        XCTAssertEqual(reader.latestNonce, second.nonce)
        XCTAssertFalse(reader.renewalDue(now: now.addingTimeInterval(11)))
    }

    // MARK: Both sides

    func testRoundTripThroughTheMailbox() throws {
        let store = MemoryStore()
        var reader = MailboxReader()
        var responder = MailboxResponder(build: "89")
        // Leftovers of an earlier process go at start.
        store.items[.snapshot] = Data("old".utf8)
        responder.clear(store)
        XCTAssertTrue(store.items.isEmpty)
        XCTAssertEqual(responder.check(store, cipher: cipher, trigger: .poll, now: now), .idle)
        XCTAssertFalse(responder.publish(payload(), to: store, cipher: cipher, now: now))
        XCTAssertEqual(reader.read(store, cipher: cipher, now: now), .empty)

        XCTAssertTrue(reader.renew(store, cipher: cipher, now: now))
        XCTAssertEqual(responder.check(store, cipher: cipher, trigger: .doorbell, now: now), .started)
        XCTAssertTrue(responder.isPublishing)
        XCTAssertTrue(responder.publish(payload(), to: store, cipher: cipher, now: now))
        guard case .accepted(let snapshot) = reader.read(store, cipher: cipher, now: now.addingTimeInterval(0.3)) else {
            return XCTFail("the snapshot should be accepted")
        }
        XCTAssertEqual(snapshot.stats, stats, "the exact cuven.stats.v1 reply")
        XCTAssertEqual(snapshot.build, "89")
        XCTAssertEqual(snapshot.trigger, .doorbell)
        XCTAssertEqual(snapshot.carrier, "https3")
        XCTAssertEqual(snapshot.transport, "cuvenWG")
        XCTAssertEqual(snapshot.requestNonce, reader.latestNonce)
        // Read once: the app deleted it.
        XCTAssertNil(store.items[.snapshot])
        XCTAssertEqual(reader.read(store, cipher: cipher, now: now), .empty)

        // The same request on the next check; the next snapshot replaces the item in place.
        XCTAssertEqual(responder.check(store, cipher: cipher, trigger: .poll, now: now.addingTimeInterval(1)), .continuing)
        XCTAssertTrue(responder.publish(payload(), to: store, cipher: cipher, now: now.addingTimeInterval(1)))
        XCTAssertTrue(responder.publish(payload(), to: store, cipher: cipher, now: now.addingTimeInterval(1)))
        XCTAssertEqual(store.items.count, 2)
        guard case .accepted(let next) = reader.read(store, cipher: cipher, now: now.addingTimeInterval(1)) else {
            return XCTFail("the newer snapshot should be accepted")
        }
        XCTAssertGreaterThan(next.seq, snapshot.seq)
        // The trigger is the one that started the answer.
        XCTAssertEqual(next.trigger, .doorbell)

        // 监控 closes: the app deletes both items, and the extension stops at its next check.
        reader.end(store)
        XCTAssertTrue(store.items.isEmpty)
        XCTAssertNil(reader.latestNonce)
        XCTAssertEqual(responder.check(store, cipher: cipher, trigger: .poll, now: now.addingTimeInterval(2)), .ended)
        XCTAssertFalse(responder.isPublishing)
    }

    /// The extension's reply with its memory figures and the installed DNS (W1 EXT) reaches 监控
    /// unchanged through the mailbox, exactly as it does as a provider message.
    func testExtensionReplyWithMemoryAndDNSPathCrossesTheMailbox() throws {
        let facts = TunnelStatsFacts(
            session: UUID(), phase: .connected, phaseSeconds: 5, connectedSeconds: 5, transport: .cuvenWG,
            reconnects: 0, transportSwitches: 0, alwaysOn: true, includeAllNetworks: true, systemServices: true,
            blockLAN: true, strictInbound: true, dnsPath: .corePlain, requirePostQuantum: false,
            ipv4Tunneled: true, ipv6Tunneled: true
        )
        let memory = TunnelStatsSnapshot.Memory(footprint: 22_020_096, peak: 31_457_280, available: 30_408_704,
                                                goHeap: 9_437_184)
        let reply = try JSONEncoder().encode(
            TunnelStatsSnapshot.make(facts: facts, retired: CoreTotals(), live: nil, uptimeMillis: 7, memory: memory)
        )
        guard case .snapshot(let direct) = StatsReply.classify(.reply(reply)) else {
            return XCTFail("the provider message's reply should decode")
        }
        XCTAssertEqual(direct.memory, memory)
        XCTAssertEqual(direct.protection.dns, "tunnel")
        XCTAssertEqual(direct.protection.dnsPath, "core-plain")

        let store = MemoryStore()
        var reader = MailboxReader()
        var responder = MailboxResponder(build: "89")
        XCTAssertTrue(reader.renew(store, cipher: cipher, now: now))
        XCTAssertEqual(responder.check(store, cipher: cipher, trigger: .poll, now: now), .started)
        XCTAssertTrue(responder.publish(payload(reply), to: store, cipher: cipher, now: now))
        // Still far below the largest item either side opens.
        XCTAssertLessThan(try XCTUnwrap(store.items[.snapshot]).count, 4096)
        guard case .accepted(let snapshot) = reader.read(store, cipher: cipher, now: now) else {
            return XCTFail("the snapshot should be accepted")
        }
        XCTAssertEqual(snapshot.stats, reply, "the exact cuven.stats.v1 reply")
        XCTAssertEqual(StatsReply.classify(.reply(snapshot.stats)), .snapshot(direct))
    }

    func testRenewedRequestAndSupersededSnapshot() throws {
        let store = MemoryStore()
        var reader = MailboxReader()
        var responder = MailboxResponder(build: "89")
        reader.renew(store, cipher: cipher, now: now)
        XCTAssertEqual(responder.check(store, cipher: cipher, trigger: .poll, now: now), .started)
        responder.publish(payload(), to: store, cipher: cipher, now: now)
        // The app renews before it reads: the waiting snapshot answers the request just replaced.
        reader.renew(store, cipher: cipher, now: now.addingTimeInterval(10))
        XCTAssertEqual(reader.read(store, cipher: cipher, now: now.addingTimeInterval(10)), .superseded)
        XCTAssertNil(store.items[.snapshot])
        // The extension sees the new nonce (doorbell or its next tick) and answers it.
        XCTAssertEqual(responder.check(store, cipher: cipher, trigger: .doorbell, now: now.addingTimeInterval(10)), .renewed)
        XCTAssertEqual(responder.trigger, .poll)
        responder.publish(payload(), to: store, cipher: cipher, now: now.addingTimeInterval(10))
        guard case .accepted = reader.read(store, cipher: cipher, now: now.addingTimeInterval(10)) else {
            return XCTFail("the snapshot for the renewed request should be accepted")
        }
    }

    /// A keychain error is not a withdrawal: the request and the waiting snapshot stay, the tick
    /// writes nothing, and the answer resumes when the store can be read again. Past the request's
    /// expiry the error ends it as an expiry would.
    func testExtensionKeepsTheRequestThroughReadErrors() throws {
        let store = MemoryStore()
        var reader = MailboxReader()
        var responder = MailboxResponder(build: "89")
        // Nothing in effect yet: an error is just no request.
        store.failsReads = true
        XCTAssertEqual(responder.check(store, cipher: cipher, trigger: .poll, now: now), .idle)
        store.failsReads = false

        reader.renew(store, cipher: cipher, now: now)
        XCTAssertEqual(responder.check(store, cipher: cipher, trigger: .poll, now: now), .started)
        responder.publish(payload(), to: store, cipher: cipher, now: now)

        store.failsReads = true
        XCTAssertEqual(responder.check(store, cipher: cipher, trigger: .poll, now: now.addingTimeInterval(1)), .unavailable)
        XCTAssertNotNil(store.items[.request], "a read error must not delete the app's request")
        XCTAssertNotNil(store.items[.snapshot])
        XCTAssertTrue(responder.isPublishing)
        // The app cannot read either: no snapshot yet, and nothing deleted.
        XCTAssertEqual(reader.read(store, cipher: cipher, now: now.addingTimeInterval(1)), .empty)
        XCTAssertNotNil(store.items[.snapshot])

        store.failsReads = false
        XCTAssertEqual(responder.check(store, cipher: cipher, trigger: .poll, now: now.addingTimeInterval(2)), .continuing)

        store.failsReads = true
        XCTAssertEqual(responder.check(store, cipher: cipher, trigger: .poll, now: now.addingTimeInterval(31)), .ended)
        XCTAssertTrue(store.items.isEmpty)
        XCTAssertFalse(responder.isPublishing)
    }

    func testExtensionDropsExpiredTamperedAndReplayedRequests() throws {
        let store = MemoryStore()
        var reader = MailboxReader()
        var responder = MailboxResponder(build: "89")
        reader.renew(store, cipher: cipher, now: now)
        let older = try XCTUnwrap(store.items[.request])
        XCTAssertEqual(responder.check(store, cipher: cipher, trigger: .poll, now: now), .started)
        responder.publish(payload(), to: store, cipher: cipher, now: now)

        // Expired: both items go and the answer stops.
        XCTAssertEqual(responder.check(store, cipher: cipher, trigger: .poll, now: now.addingTimeInterval(31)), .ended)
        XCTAssertTrue(store.items.isEmpty)

        // A newer request, then the older one written back (a replay): dropped with the snapshot.
        reader.renew(store, cipher: cipher, now: now.addingTimeInterval(1))
        XCTAssertEqual(responder.check(store, cipher: cipher, trigger: .poll, now: now.addingTimeInterval(1)), .started)
        responder.publish(payload(), to: store, cipher: cipher, now: now.addingTimeInterval(1))
        store.items[.request] = older
        XCTAssertEqual(responder.check(store, cipher: cipher, trigger: .poll, now: now.addingTimeInterval(2)), .ended)
        XCTAssertTrue(store.items.isEmpty)

        // Tampered, or sealed under another key: deleted, never answered.
        reader.renew(store, cipher: cipher, now: now.addingTimeInterval(3))
        store.items[.request]![5] ^= 0x80
        XCTAssertEqual(responder.check(store, cipher: cipher, trigger: .doorbell, now: now.addingTimeInterval(3)), .idle)
        XCTAssertNil(store.items[.request])
        let foreign = try XCTUnwrap(ChaChaPolyMailboxCipher(key: Data(repeating: 9, count: 32)))
        var stranger = MailboxReader()
        stranger.renew(store, cipher: foreign, now: now.addingTimeInterval(4))
        XCTAssertEqual(responder.check(store, cipher: cipher, trigger: .doorbell, now: now.addingTimeInterval(4)), .idle)
        XCTAssertTrue(store.items.isEmpty)
        XCTAssertFalse(responder.isPublishing)
    }

    func testAppRejectsForeignStaleReplayedAndTamperedSnapshots() throws {
        let store = MemoryStore()
        var reader = MailboxReader()
        var responder = MailboxResponder(build: "89")
        reader.renew(store, cipher: cipher, now: now)
        XCTAssertEqual(responder.check(store, cipher: cipher, trigger: .poll, now: now), .started)

        // Tampered.
        responder.publish(payload(), to: store, cipher: cipher, now: now)
        store.items[.snapshot]![20] ^= 0x01
        XCTAssertEqual(reader.read(store, cipher: cipher, now: now), .rejected(.unreadable))
        XCTAssertNil(store.items[.snapshot], "an ignored snapshot is deleted")

        // Sealed under another key.
        let foreign = try XCTUnwrap(ChaChaPolyMailboxCipher(key: Data(repeating: 9, count: 32)))
        var forger = MailboxResponder(build: "89")
        let forged = MemoryStore()
        var forgedReader = MailboxReader()
        forgedReader.renew(forged, cipher: foreign, now: now)
        _ = forger.check(forged, cipher: foreign, trigger: .poll, now: now)
        forger.publish(payload(), to: forged, cipher: foreign, now: now)
        store.items[.snapshot] = forged.items[.snapshot]
        XCTAssertEqual(reader.read(store, cipher: cipher, now: now), .rejected(.unreadable))

        // Under K, but for a request this app did not write.
        forger = MailboxResponder(build: "89")
        let other = MemoryStore()
        var otherReader = MailboxReader()
        otherReader.renew(other, cipher: cipher, now: now)
        _ = forger.check(other, cipher: cipher, trigger: .poll, now: now)
        forger.publish(payload(), to: other, cipher: cipher, now: now)
        store.items[.snapshot] = other.items[.snapshot]
        XCTAssertEqual(reader.read(store, cipher: cipher, now: now), .rejected(.nonce))

        // Written more than 10 s away from now, either way.
        responder.publish(payload(), to: store, cipher: cipher, now: now)
        XCTAssertEqual(reader.read(store, cipher: cipher, now: now.addingTimeInterval(10.5)), .rejected(.stale))
        responder.publish(payload(), to: store, cipher: cipher, now: now.addingTimeInterval(11))
        XCTAssertEqual(reader.read(store, cipher: cipher, now: now), .rejected(.stale))

        // Accepted once, then the same bytes written back: a replay.
        responder.publish(payload(), to: store, cipher: cipher, now: now.addingTimeInterval(12))
        let copy = try XCTUnwrap(store.items[.snapshot])
        guard case .accepted = reader.read(store, cipher: cipher, now: now.addingTimeInterval(12)) else {
            return XCTFail("the fresh snapshot should be accepted")
        }
        store.items[.snapshot] = copy
        XCTAssertEqual(reader.read(store, cipher: cipher, now: now.addingTimeInterval(12)), .rejected(.replay))
        // Before any request of its own, the app accepts nothing.
        var fresh = MailboxReader()
        store.items[.snapshot] = copy
        XCTAssertEqual(fresh.read(store, cipher: cipher, now: now.addingTimeInterval(12)), .rejected(.nonce))
    }

    func testSnapshotSequenceGrowsAcrossExtensionLaunches() throws {
        let store = MemoryStore()
        var reader = MailboxReader()
        reader.renew(store, cipher: cipher, now: now)
        var first = MailboxResponder(build: "89")
        _ = first.check(store, cipher: cipher, trigger: .poll, now: now)
        first.publish(payload(), to: store, cipher: cipher, now: now.addingTimeInterval(1))
        guard case .accepted(let a) = reader.read(store, cipher: cipher, now: now.addingTimeInterval(1)) else {
            return XCTFail("accepted")
        }
        // A new extension process (tunnel restarted) answers the same request: its seq starts from
        // the clock, so the app does not take it for a replay.
        var second = MailboxResponder(build: "89")
        XCTAssertEqual(second.check(store, cipher: cipher, trigger: .poll, now: now.addingTimeInterval(2)), .started)
        second.publish(payload(), to: store, cipher: cipher, now: now.addingTimeInterval(2))
        guard case .accepted(let b) = reader.read(store, cipher: cipher, now: now.addingTimeInterval(2)) else {
            return XCTFail("the new process's snapshot should be accepted")
        }
        XCTAssertGreaterThan(b.seq, a.seq)
    }

    // MARK: Switching 监控 to the mailbox (TunnelStatsModel)

    func testGateFailureMovesToTheMailboxAtTheFirstNil() {
        var policy = StatsChannelPolicy()
        XCTAssertEqual(policy.channel, .message)
        XCTAssertTrue(policy.sendsMessage(now: 0))
        policy.record(.failure(.noReply), signatureFailsGate: true, now: 1)
        XCTAssertEqual(policy.channel, .mailbox)
    }

    func testThreeNilsInARowMoveToTheMailbox() {
        var policy = StatsChannelPolicy()
        policy.record(.failure(.noReply), signatureFailsGate: false, now: 1)
        policy.record(.failure(.noReply), signatureFailsGate: false, now: 2)
        XCTAssertEqual(policy.channel, .message)
        // Another outcome in between starts the count again.
        policy.record(.failure(.timedOut), signatureFailsGate: false, now: 3)
        policy.record(.failure(.noReply), signatureFailsGate: false, now: 4)
        policy.record(.failure(.noReply), signatureFailsGate: false, now: 5)
        XCTAssertEqual(policy.channel, .message)
        XCTAssertEqual(policy.consecutiveNils, 2)
        policy.record(.failure(.noReply), signatureFailsGate: false, now: 6)
        XCTAssertEqual(policy.channel, .mailbox)
    }

    func testOnlyNilMovesToTheMailbox() {
        var policy = StatsChannelPolicy()
        for failure: StatsReadFailure in [.timedOut, .outdatedExtension, .noSession, .incompatible,
                                          .cannotSend(domain: nil, code: nil)] {
            for second in 0..<4 {
                policy.record(.failure(failure), signatureFailsGate: true, now: TimeInterval(second))
            }
            XCTAssertEqual(policy.channel, .message, "\(failure)")
        }
    }

    func testMailboxRetriesTheMessageEvery30Seconds() {
        var policy = StatsChannelPolicy()
        policy.record(.failure(.noReply), signatureFailsGate: true, now: 100)
        XCTAssertFalse(policy.sendsMessage(now: 101))
        XCTAssertFalse(policy.sendsMessage(now: 129.9))
        XCTAssertTrue(policy.sendsMessage(now: 130))
        // The clock went back.
        XCTAssertTrue(policy.sendsMessage(now: 50))
        // The retry fails: still the mailbox, next retry 30 s later.
        policy.record(.failure(.noReply), signatureFailsGate: false, now: 130)
        XCTAssertEqual(policy.channel, .mailbox)
        XCTAssertFalse(policy.sendsMessage(now: 140))
        policy.record(.failure(.timedOut), signatureFailsGate: false, now: 160)
        XCTAssertEqual(policy.channel, .mailbox)
        // A snapshot by message moves the session back.
        let snapshot = TunnelStatsSnapshot(
            v: 1, session: "S", t: 1, phase: "connected", phaseSeconds: 1, transport: "cuvenWG", carrier: nil,
            connectedFor: 1, reconnects: 0, transportSwitches: 0, rttMs: nil, minRttMs: nil, keyExchange: nil,
            up: .init(payload: 0, packets: 0), down: .init(payload: 0, packets: 0),
            protection: .init(alwaysOn: true, includeAllNetworks: true, systemServices: true, blockLAN: false,
                              strictInbound: false, dns: "https", postQuantum: "unknown", ipv4: "tunneled",
                              ipv6: "tunneled")
        )
        policy.record(.snapshot(snapshot), signatureFailsGate: true, now: 190)
        XCTAssertEqual(policy.channel, .message)
        XCTAssertTrue(policy.sendsMessage(now: 191))
    }

    func testMailboxLine() {
        XCTAssertEqual(MailboxLine.make(keyUsable: false, waited: 0, sinceSnapshot: nil), .needsReconnect)
        XCTAssertEqual(MailboxLine.make(keyUsable: false, waited: 60, sinceSnapshot: 1), .needsReconnect)
        XCTAssertEqual(MailboxLine.make(keyUsable: true, waited: 0, sinceSnapshot: nil), .waiting)
        XCTAssertEqual(MailboxLine.make(keyUsable: true, waited: 14.9, sinceSnapshot: nil), .waiting)
        XCTAssertEqual(MailboxLine.make(keyUsable: true, waited: 15, sinceSnapshot: nil), .silent)
        XCTAssertEqual(MailboxLine.make(keyUsable: true, waited: 60, sinceSnapshot: 1), .reading)
        XCTAssertEqual(MailboxLine.make(keyUsable: true, waited: 60, sinceSnapshot: 15), .silent)
        XCTAssertEqual(MailboxLine.reading.text, "经统计中转读取：签名不允许应用直接与隧道扩展通信")
        XCTAssertEqual(MailboxLine.needsReconnect.text, "请断开后重新连接一次以启用统计中转")
        XCTAssertEqual(MailboxLine.waiting.text, "正在通过统计中转读取…")
        XCTAssertEqual(MailboxLine.silent.text, "统计中转没有回应")
        // 「备用通道」 names the TCP carrier only.
        for line in [MailboxLine.reading, .needsReconnect, .waiting, .silent] {
            XCTAssertFalse(line.text.contains("备用通道"), line.text)
        }
        XCTAssertTrue(MailboxLine.reading.linksDiagnostics)
        XCTAssertTrue(MailboxLine.silent.linksDiagnostics)
        XCTAssertFalse(MailboxLine.waiting.linksDiagnostics)
        XCTAssertFalse(MailboxLine.waiting.countsMisses)
        XCTAssertTrue(MailboxLine.silent.countsMisses)
        XCTAssertTrue(MailboxLine.needsReconnect.countsMisses)
    }

    // MARK: Counts for 诊断

    func testTally() {
        var tally = MailboxTally()
        XCTAssertTrue(tally.unused)
        let snapshot = MailboxSnapshot(v: 1, requestNonce: Data(count: 16), seq: 1, at: Mailbox.millis(now), build: "89",
                                       trigger: .poll, stats: stats, carrier: "tcp", transport: "hy2")
        tally.record(wroteRequest: true, read: .empty, at: now)
        tally.record(wroteRequest: false, read: .rejected(.stale), at: now)
        tally.record(wroteRequest: nil, read: .rejected(.stale), at: now)
        tally.record(wroteRequest: nil, read: .superseded, at: now)
        tally.record(wroteRequest: nil, read: .accepted(snapshot), at: now)
        XCTAssertFalse(tally.unused)
        XCTAssertEqual(tally.requestsWritten, 1)
        XCTAssertEqual(tally.requestFailures, 1)
        XCTAssertEqual(tally.accepted, 1)
        XCTAssertEqual(tally.rejected, [.stale: 2])
        XCTAssertEqual(tally.rejectedTotal, 2)
        XCTAssertEqual(tally.lastBuild, "89")
        XCTAssertEqual(tally.lastTrigger, .poll)
        XCTAssertEqual(tally.lastAcceptedAt, now)
        // 当前协议 falls back to it within the same connection while it is fresh.
        XCTAssertEqual(tally.transport(connectedSince: now.addingTimeInterval(-60), now: now.addingTimeInterval(5)), .hy2)
        XCTAssertNil(tally.transport(connectedSince: now.addingTimeInterval(1), now: now.addingTimeInterval(5)))
        XCTAssertNil(tally.transport(connectedSince: now.addingTimeInterval(-60), now: now.addingTimeInterval(11)))
        XCTAssertNil(tally.transport(connectedSince: nil, now: now))
        var noTransport = MailboxTally()
        var unnamed = snapshot
        unnamed.transport = ""
        noTransport.record(wroteRequest: nil, read: .accepted(unnamed), at: now)
        XCTAssertNil(noTransport.transport(connectedSince: now.addingTimeInterval(-60), now: now))
    }
}
