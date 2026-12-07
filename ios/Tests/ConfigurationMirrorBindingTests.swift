import Foundation
import XCTest
@testable import Cuven

/// The re-sign field fix: the keychain mirror version 2 carries K and 例外网络, and the
/// configuration's username binds every mirrored field (R1). A copy another app with the same
/// wildcard keychain group plants, differing in anything, is refused; version 1 configurations
/// keep their old behaviour; the mailbox works end to end with K from the mirror.
final class ConfigurationMirrorBindingTests: XCTestCase {
    private func genuine() throws -> ConfigurationMirror {
        let profile = try JSONEncoder().encode(try VPNProfile(host: "203.0.113.7", transport: .hy2))
        var exemptions = ExemptionSettings()
        exemptions.enabled = true
        exemptions.rules = [ExemptionRule(domain: "bank.example", exact: false)]
        exemptions.revision = 3
        return ConfigurationMirror(
            profile: profile, credential: Data([2]), alternateProfile: nil, alternateCredential: nil,
            automaticFallback: false, notifications: Data([5]), trackers: Data([6]),
            mailboxKey: Data(repeating: 0x4b, count: 32), mailboxKeyCreated: Date(timeIntervalSince1970: 1_800_000_000.25),
            exemptions: exemptions.encoded()
        )
    }

    private func resolve(_ mirror: ConfigurationMirror, username: String?, endpoint: String) -> [String: Any]? {
        StartConfiguration.resolve(provider: nil, passwordReference: Data([2]), serverAddress: endpoint,
                                   username: username) { [mirror] }?.values
    }

    func testAGenuineVersion2MirrorIsUsedWithKAndExemptions() throws {
        let mirror = try genuine()
        let endpoint = try XCTUnwrap(mirror.endpoint)
        XCTAssertTrue(mirror.username.hasPrefix("cuven2:"))
        let start = try XCTUnwrap(StartConfiguration.resolve(provider: nil, passwordReference: Data([2]),
                                                             serverAddress: endpoint, username: mirror.username) { [mirror] })
        XCTAssertTrue(start.fromMirror)
        XCTAssertEqual(start.mirrorVersion, 2)
        XCTAssertEqual(Mailbox.key(in: start.values), mirror.mailboxKey)
        XCTAssertEqual(start.values[TunnelConfiguration.mailboxKeyCreatedKey] as? Date, mirror.mailboxKeyCreated)
        XCTAssertEqual((start.values[TunnelConfiguration.exemptionsKey] as? Data).flatMap(ExemptionSettings.decode)?.revision, 3)
        XCTAssertEqual(start.values[TunnelConfiguration.trackersKey] as? Data, Data([6]))
        // Through the keychain's bytes and back, the digest still matches.
        let decoded = try XCTUnwrap(ConfigurationMirror.decode(try XCTUnwrap(mirror.encoded)))
        XCTAssertEqual(decoded, mirror)
        XCTAssertEqual(decoded.username, mirror.username)
    }

    func testAPlantedCopyThatDiffersInAnyFieldIsRefused() throws {
        let mirror = try genuine()
        let endpoint = try XCTUnwrap(mirror.endpoint)
        let username = mirror.username
        var exemptions = mirror
        var more = ExemptionSettings()
        more.enabled = true
        more.rules = [ExemptionRule(domain: "bank.example", exact: false), ExemptionRule(domain: "victim.example", exact: false)]
        more.revision = 3
        exemptions.exemptions = more.encoded()
        var key = mirror
        key.mailboxKey = Data(repeating: 0x41, count: 32)
        var trackers = mirror
        trackers.trackers = Data([6, 6])
        var created = mirror
        created.mailboxKeyCreated = mirror.mailboxKeyCreated?.addingTimeInterval(1)
        var notifications = mirror
        notifications.notifications = nil
        var fallback = mirror
        fallback.automaticFallback = true
        var alternate = mirror
        alternate.alternateProfile = mirror.profile
        alternate.alternateCredential = Data([3])
        for (name, planted) in [("exemptions", exemptions), ("mailboxKey", key), ("trackers", trackers),
                                ("mailboxKeyCreated", created), ("notifications", notifications),
                                ("automaticFallback", fallback), ("alternate", alternate)] {
            XCTAssertNotEqual(planted.username, username, name)
            XCTAssertNil(resolve(planted, username: username, endpoint: endpoint), name)
        }
        // A planted version 1 copy cannot stand in for a version 2 username either.
        XCTAssertNil(resolve(mirror.legacy, username: username, endpoint: endpoint))
        // Fails closed: with only a planted copy there is no configuration at all.
        XCTAssertNil(StartConfiguration.resolve(provider: nil, passwordReference: Data([2]), serverAddress: endpoint,
                                                username: username) { [exemptions, key] })
        // The genuine one among planted ones is still found.
        XCTAssertNotNil(StartConfiguration.resolve(provider: nil, passwordReference: Data([2]), serverAddress: endpoint,
                                                   username: username) { [exemptions, key, mirror] })
    }

    func testAVersion1ConfigurationKeepsItsOldBehaviour() throws {
        let mirror = try genuine()
        let endpoint = try XCTUnwrap(mirror.endpoint)
        let v1 = mirror.legacy
        XCTAssertEqual(v1.v, 1)
        XCTAssertTrue(v1.username.hasPrefix("cuven:"))
        XCTAssertEqual(v1.username, ConfigurationMirror.username(profile: v1.profile, alternateProfile: nil))
        let values = try XCTUnwrap(resolve(v1, username: v1.username, endpoint: endpoint))
        XCTAssertNil(values[TunnelConfiguration.mailboxKey])
        XCTAssertNil(values[TunnelConfiguration.exemptionsKey])
        XCTAssertEqual(values[TunnelConfiguration.notificationsKey] as? Data, Data([5]))
        // A version 2 mirror read under a version 1 username: the version 1 fields only.
        let stripped = try XCTUnwrap(resolve(mirror, username: v1.username, endpoint: endpoint))
        XCTAssertNil(stripped[TunnelConfiguration.mailboxKey])
        XCTAssertNil(stripped[TunnelConfiguration.exemptionsKey])
        // No username of this app's: as version 1 behaved, without K or 例外网络.
        let bare = try XCTUnwrap(resolve(mirror, username: nil, endpoint: endpoint))
        XCTAssertNil(bare[TunnelConfiguration.exemptionsKey])
        // A version 1 profile digest that does not match is refused as before.
        var other = v1
        other.profile = try JSONEncoder().encode(try VPNProfile(host: "203.0.113.7", transport: .hy2, port: 8443))
        XCTAssertNil(resolve(other, username: v1.username, endpoint: endpoint))
        // Bytes that say version 1 never bring version 2 fields, whatever else they carry.
        var forged = mirror
        forged.v = 1
        let decoded = try XCTUnwrap(ConfigurationMirror.decode(try XCTUnwrap(forged.encoded)))
        XCTAssertNil(decoded.mailboxKey)
        XCTAssertNil(decoded.exemptions)
        var future = mirror
        future.v = 3
        XCTAssertNil(ConfigurationMirror.decode(try XCTUnwrap(future.encoded)))
    }

    func testTheWorstCaseFitsTheBound() throws {
        var mirror = try genuine()
        var settings = ExemptionSettings()
        settings.enabled = true
        settings.revision = .max
        let label = String(repeating: "a", count: 63)
        settings.rules = (0..<ExemptionSettings.maxRules).map { index in
            let name = "\(index)" + [label, label, label, String(repeating: "b", count: 61)].joined(separator: ".")
            return ExemptionRule(domain: String(name.prefix(253)), exact: false)
        }
        let exemptions = settings.encoded()
        XCTAssertLessThanOrEqual(exemptions.count, ExemptionSettings.maxEncodedBytes)
        mirror.exemptions = exemptions
        mirror.alternateProfile = mirror.profile
        mirror.alternateCredential = Data(repeating: 1, count: 200)
        mirror.credential = Data(repeating: 2, count: 200)
        mirror.notifications = Data(repeating: 3, count: 2048)
        mirror.trackers = Data(repeating: 4, count: 8192)
        let encoded = try XCTUnwrap(mirror.encoded)
        XCTAssertLessThanOrEqual(encoded.count, ConfigurationMirror.maxBytes)
        XCTAssertEqual(ConfigurationMirror.decode(encoded), mirror)
    }

    /// End to end on a re-signed install: the extension takes K from the bound mirror, the app takes
    /// the same K from the same mirror, and a snapshot with the running revisions crosses the mailbox.
    func testTheMailboxWorksWithKFromTheMirror() throws {
        final class MemoryStore: MailboxStore {
            var items: [MailboxAccount: Data] = [:]
            func read(_ account: MailboxAccount) throws -> Data? { items[account] }
            func write(_ data: Data, to account: MailboxAccount) -> Bool {
                items[account] = data
                return true
            }
            func delete(_ account: MailboxAccount) { items[account] = nil }
        }
        let mirror = try genuine()
        let endpoint = try XCTUnwrap(mirror.endpoint)
        // Extension: K from the start's values.
        let start = try XCTUnwrap(StartConfiguration.resolve(provider: nil, passwordReference: Data([2]),
                                                             serverAddress: endpoint, username: mirror.username) { [mirror] })
        let extensionCipher = try XCTUnwrap(Mailbox.key(in: start.values).flatMap(ChaChaPolyMailboxCipher.init(key:)))
        // App: the same mirror, bound at load (VPNController.adoptedMirror).
        let adopted = try XCTUnwrap(mirror.bound(serverAddress: endpoint, passwordReference: Data([2]), username: mirror.username))
        let appCipher = try XCTUnwrap(adopted.mailboxKey.flatMap(ChaChaPolyMailboxCipher.init(key:)))

        let store = MemoryStore()
        let now = Date(timeIntervalSince1970: 1_800_000_100)
        var reader = MailboxReader()
        var responder = MailboxResponder(build: "250")
        XCTAssertTrue(reader.renew(store, cipher: appCipher, now: now))
        XCTAssertEqual(responder.check(store, cipher: extensionCipher, trigger: .doorbell, now: now), .started)
        var snapshot = TunnelStatsSnapshot.make(
            facts: TunnelStatsFacts(
                session: UUID(), phase: .connected, phaseSeconds: 5, connectedSeconds: 5, transport: .cuvenWG,
                reconnects: 0, transportSwitches: 0, alwaysOn: true, includeAllNetworks: true, systemServices: true,
                blockLAN: false, strictInbound: false, dnsPath: .corePlain, requirePostQuantum: false,
                ipv4Tunneled: true, ipv6Tunneled: true
            ),
            retired: CoreTotals(), live: nil, uptimeMillis: 1000
        )
        snapshot.running = TunnelStatsSnapshot.Running(notifications: 4, exemptions: 3, trackers: 1, mirror: "v2")
        XCTAssertTrue(responder.publish(MailboxResponder.Payload(stats: try JSONEncoder().encode(snapshot), carrier: "https3", transport: "cuvenWG"),
                                        to: store, cipher: extensionCipher, now: now))
        guard case .accepted(let sealed) = reader.read(store, cipher: appCipher, now: now.addingTimeInterval(0.5)) else {
            return XCTFail("the app opens the extension's snapshot with K from the mirror")
        }
        XCTAssertEqual(sealed.build, "250")
        XCTAssertEqual(sealed.transport, "cuvenWG")
        let read = try JSONDecoder().decode(TunnelStatsSnapshot.self, from: sealed.stats)
        XCTAssertEqual(read.running?.exemptions, 3, "the revision ack: 例外规则 revision 3 is running")
        XCTAssertEqual(read.running?.mirror, "v2")
    }
}
