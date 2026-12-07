import XCTest
@testable import Cuven

/// 追踪器拦截's wiring (handoff/shield.md §1–§3): the shield's start configuration, the
/// `cuven.privacy.v1` exchange, the report in `cuven.stats.v1`, the profile switch's D-11 default,
/// and the app model that pins a remembered 放行 to the name the running shield gave it.
@MainActor
final class TrackerShieldTests: XCTestCase {
    // MARK: Start

    func testShieldConfigFollowsTheMode() throws {
        func config(_ high: Bool, _ smart: Bool) throws -> [String: Any] {
            let json = ShieldStart.configJSON(highSecurity: high, smartMode: smart, sessionHosts: ["relay.example"])
            return try XCTUnwrap(JSONSerialization.jsonObject(with: Data(json.utf8)) as? [String: Any])
        }
        let standard = try config(false, false)
        XCTAssertEqual(standard["mode"] as? String, "standard")
        XCTAssertEqual(standard["dnsInPlace"] as? Bool, true)
        XCTAssertEqual(standard["cname"] as? Bool, true)
        XCTAssertEqual(standard["sessionHosts"] as? [String], ["relay.example"])
        let smart = try config(false, true)
        XCTAssertEqual(smart["mode"] as? String, "smart")
        XCTAssertEqual(smart["dnsInPlace"] as? Bool, false, "the in-place layer serves 标准 only")
        XCTAssertEqual(smart["cname"] as? Bool, false)
        let strict = try config(true, true)
        XCTAssertEqual(strict["mode"] as? String, "strict", "高安全模式 wins over 智能模式")
        XCTAssertEqual(strict["cname"] as? Bool, false)
    }

    func testSessionHostsAreNormalizedAndBounded() {
        XCTAssertEqual(ShieldStart.sessionHosts(["203.0.113.1", nil, " Relay.Example. ", "relay.example", "",
                                                 "[2001:db8::1]", ShieldStart.speedTestHost]),
                       ["203.0.113.1", "relay.example", "2001:db8::1", "speed.cloudflare.com"])
        let many = ShieldStart.sessionHosts((0..<100).map { "h\($0).example" })
        XCTAssertEqual(many.count, ShieldStart.maxSessionHosts)
    }

    // MARK: cuven.privacy.v1

    func testPrivacyMessageRoutesAndReplies() throws {
        let settings = TrackerSettings(revision: 3, allowed: [.init(id: 9, name: "Adjust")])
        let message = try XCTUnwrap(PrivacyControl(settings: settings, rev: 7, pause: 600).message)
        guard case .privacy(let control) = AppMessageRoute.route(message) else { return XCTFail("not routed") }
        let sent = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(control.utf8)) as? [String: Any])
        XCTAssertEqual(sent["rev"] as? Int, 7)
        XCTAssertEqual(sent["pause"] as? Int, 600)
        XCTAssertEqual((sent["allowed"] as? [[String: Any]])?.first?["name"] as? String, "Adjust")
        XCTAssertNil(PrivacyReply.controlJSON(Data("cuven.privacy.v2 {}".utf8)))
        XCTAssertNil(PrivacyReply.controlJSON(Data(("cuven.privacy.v1 " + String(repeating: " ", count: 129 << 10)).utf8)))

        let reply = PrivacyReply.compose(
            applied: true,
            recentJSON: #"[{"service":17,"gate":"tls","category":"attribution","agoSeconds":12}]"#,
            servicesJSON: #"[{"id":17,"name":"AppsFlyer","category":"attribution","verified":true}]"#
        )
        let decoded = try XCTUnwrap(PrivacyReply.decode(reply))
        XCTAssertTrue(decoded.applied)
        XCTAssertEqual(decoded.recent.first?.service, 17)
        XCTAssertEqual(decoded.services, [TrackerService(id: 17, name: "AppsFlyer", category: "attribution", verified: true)])
        let broken = try XCTUnwrap(PrivacyReply.decode(PrivacyReply.compose(applied: false, recentJSON: "x", servicesJSON: "{")))
        XCTAssertEqual(broken, PrivacyReply(applied: false, recent: [], services: []), "malformed parts read as empty")
    }

    /// The app's bounds fit the shield's: at most `maxAllowed` pairs with names of at most 64 bytes,
    /// even names that JSON must escape throughout, stay within shield's 128 KiB control cap
    /// (core/mobile/shield.go maxControlJSON) and the saved settings' own bound.
    func testAFullAllowListFitsTheShieldsControlCap() throws {
        let worst = String(repeating: "\"", count: TrackerSettings.maxNameBytes)
        let settings = TrackerSettings(revision: Int64.max - 1, allowed: (1...TrackerSettings.maxAllowed).map {
            .init(id: 60_000 + $0, name: worst)
        })
        XCTAssertEqual(settings.allowed.count, TrackerSettings.maxAllowed)
        XCTAssertEqual(settings.allowed[0].name.utf8.count, TrackerSettings.maxNameBytes)
        XCTAssertNotNil(settings.encoded, "the saved form fits its bound")
        let control = PrivacyControl(settings: settings, rev: Int64.max, pause: 600,
                                     session: Array(60_000...(60_000 + TrackerSettings.maxAllowed)))
        let json = try XCTUnwrap(control.json)
        XCTAssertLessThanOrEqual(json.utf8.count, 128 << 10)
        let message = try XCTUnwrap(control.message)
        XCTAssertNotNil(PrivacyReply.controlJSON(message), "the extension routes it")
    }

    func testReportTravelsInTheStatsSnapshot() throws {
        let facts = TunnelStatsFacts(
            session: UUID(), phase: .connected, phaseSeconds: 1, connectedSeconds: 1, transport: .cuvenWG,
            reconnects: 0, transportSwitches: 0, alwaysOn: false, includeAllNetworks: true, systemServices: false,
            blockLAN: true, strictInbound: false, dnsPath: .osDoH, requirePostQuantum: false, ipv4Tunneled: true,
            ipv6Tunneled: false)
        let withShield = TunnelStatsSnapshot.make(facts: facts, retired: CoreTotals(), live: nil, uptimeMillis: 1,
                                                  privacy: .unavailable)
        let decoded = try JSONDecoder().decode(TunnelStatsSnapshot.self, from: JSONEncoder().encode(withShield))
        XCTAssertEqual(decoded.privacy?.state, .fault, "a shield that could not start reads as a fault, not 读取中")
        XCTAssertNil(TunnelStatsSnapshot.make(facts: facts, retired: CoreTotals(), live: nil, uptimeMillis: 1).privacy)

        let json = #"{"v":1,"state":"paused","strict":false,"version":3,"services":46,"gates":{"tls":{"checked":9,"blocked":2,"allowed":1,"unchecked":3,"observed":4}},"categories":{"ads":2},"byService":[[17,2]],"uncheckedECH":1,"ownDNS":0,"pauseSeconds":30,"revision":5}"#
        let report = try XCTUnwrap(PrivacyReport.decode(Data(json.utf8)))
        let again = try XCTUnwrap(PrivacyReport.decode(JSONEncoder().encode(report)))
        XCTAssertEqual(again, report, "the extension re-encodes the shield's report in its own shape")
        XCTAssertEqual(again.byService, [PrivacyReport.Service(id: 17, blocked: 2)])
    }

    // MARK: Profile

    func testSwitchDefaultsFollowD11() throws {
        let fresh = try VPNProfile(host: "203.0.113.1", transport: .hy2)
        XCTAssertTrue(fresh.trackerBlocking, "a new configuration prevents bypass, so the switch starts on")
        var fields = try XCTUnwrap(JSONSerialization.jsonObject(with: JSONEncoder().encode(fresh)) as? [String: Any])
        fields.removeValue(forKey: "trackerBlocking")
        fields["preventBypass"] = false
        let older = try VPNProfile.decode(JSONSerialization.data(withJSONObject: fields))
        XCTAssertFalse(older.trackerBlocking, "saved before the switch, without 防止应用绕过 VPN: off")
        fields["preventBypass"] = true
        XCTAssertTrue(try VPNProfile.decode(JSONSerialization.data(withJSONObject: fields)).trackerBlocking)
        let off = try VPNProfile(host: "203.0.113.1", transport: .hy2, trackerBlocking: false)
        XCTAssertFalse(try VPNProfile.decode(JSONEncoder().encode(off)).trackerBlocking, "a saved choice stays")
        XCTAssertFalse(try off.withAlwaysOn(true).trackerBlocking)
    }

    // MARK: App model

    /// Answers like the shield: a control applies only above the last applied revision.
    private final class FakeHost: PrivacyShieldHost {
        var trackerSettings = TrackerSettings()
        var sent: [PrivacyControl] = []
        var services: [TrackerService] = []
        var answers = true
        var syncs = 0
        /// The shield's last applied control.
        var shieldRevision: Int64 = 0
        var shieldAllowed: [TrackerSettings.Allowed] = []
        var shieldSession: [Int] = []
        var pauseSeconds = 0

        func sendPrivacyControl(_ control: PrivacyControl) async -> PrivacyReply? {
            sent.append(control)
            guard answers else { return nil }
            let applied = control.rev > shieldRevision
            if applied {
                shieldRevision = control.rev
                shieldAllowed = control.allowed
                shieldSession = control.session
                pauseSeconds = control.pause
            }
            return PrivacyReply(applied: applied, recent: [], services: services, revision: shieldRevision,
                                pauseSeconds: pauseSeconds)
        }

        func syncTrackersIfNeeded() async { syncs += 1 }
    }

    private func model() -> PrivacyShieldModel {
        let model = PrivacyShieldModel()
        let suite = "cuven.tests.\(UUID().uuidString)"
        model.store = TrackerSettingsStore(defaults: UserDefaults(suiteName: suite)!)
        return model
    }

    func testRememberedAllowIsPinnedToTheShieldsName() async throws {
        let host = FakeHost()
        host.services = [TrackerService(id: 17, name: "AppsFlyer", category: "attribution", verified: true)]
        let model = model()
        await model.refresh(vpn: host)
        XCTAssertEqual(model.name(17), "AppsFlyer")

        await model.setAllowed(17, true, strict: false, vpn: host)
        XCTAssertEqual(host.trackerSettings.allowed, [TrackerSettings.Allowed(id: 17, name: "AppsFlyer")])
        XCTAssertEqual(model.store.load(), host.trackerSettings, "kept between launches")
        let control = try XCTUnwrap(host.sent.last)
        XCTAssertEqual(control.allowed, [TrackerSettings.Allowed(id: 17, name: "AppsFlyer")])
        XCTAssertEqual(host.shieldAllowed, [TrackerSettings.Allowed(id: 17, name: "AppsFlyer")], "applied")
        XCTAssertEqual(host.syncs, 1)
        XCTAssertNil(model.deliveryNote)

        // An id the running shield does not name cannot be remembered: nothing to pin it to.
        await model.setAllowed(99, true, strict: false, vpn: host)
        XCTAssertEqual(host.trackerSettings.allowedIDs, [17])
        XCTAssertEqual(model.deliveryNote, PrivacyShieldModel.notSaved)

        await model.setAllowed(17, false, strict: false, vpn: host)
        XCTAssertEqual(host.trackerSettings.allowed, [])
    }

    func testStrictAllowLastsThisConnectionAndPauseNeedsANewRevision() async throws {
        let host = FakeHost()
        host.trackerSettings = TrackerSettings(revision: 40, allowed: [.init(id: 3, name: "Adjust")])
        let model = model()
        host.shieldRevision = 40
        await model.setAllowed(17, true, strict: true, vpn: host)
        XCTAssertEqual(model.sessionAllowed, [17])
        XCTAssertEqual(host.trackerSettings.revision, 40, "高安全模式 remembers nothing")
        XCTAssertEqual(host.shieldSession, [17])
        XCTAssertEqual(host.sent.last?.rev, 41)

        await model.pause(vpn: host)
        XCTAssertEqual(host.pauseSeconds, PrivacyControl.maxPauseSeconds)
        XCTAssertEqual(host.sent.last?.rev, 42)
        XCTAssertEqual(host.shieldSession, [17], "this connection's 放行 travel with every control")

        host.answers = false
        await model.pause(vpn: host)
        XCTAssertEqual(model.deliveryNote, PrivacyShieldModel.undelivered)

        model.reset()
        XCTAssertEqual(model.sessionAllowed, [], "they end with the connection")
        XCTAssertNil(model.deliveryNote)
    }

    /// A relaunched app (a fresh model) still sends above what the shield applied, and asserts its
    /// own state on refresh: the shield cannot keep a 放行 the app no longer shows.
    func testARelaunchedAppStaysAboveTheShieldsRevision() async throws {
        let host = FakeHost()
        host.services = [TrackerService(id: 17, name: "AppsFlyer", category: "attribution", verified: true)]
        host.trackerSettings = TrackerSettings(revision: 10, allowed: [.init(id: 17, name: "AppsFlyer")])
        // Before the relaunch: pauses and this connection's 放行 took the shield to 12.
        host.shieldRevision = 12
        host.shieldAllowed = host.trackerSettings.allowed
        host.shieldSession = [5]
        let model = model()
        await model.setAllowed(17, false, strict: false, vpn: host)
        XCTAssertEqual(host.shieldAllowed, [], "applied although the model started at 0")
        XCTAssertGreaterThan(host.shieldRevision, 12)
        XCTAssertNil(model.deliveryNote)

        // 高安全模式: after a relaunch the app shows no session 放行, so refresh clears the shield's.
        let fresh = self.model()
        host.shieldSession = [5]
        await fresh.refresh(vpn: host)
        XCTAssertEqual(host.shieldSession, [], "the shield holds what the app shows")
    }

    /// A change of 放行 during a pause keeps the pause's remaining time.
    func testAChangeKeepsAPause() async throws {
        let host = FakeHost()
        host.services = [TrackerService(id: 17, name: "AppsFlyer", category: "attribution", verified: true)]
        let model = model()
        var clock = Date(timeIntervalSinceReferenceDate: 1_000)
        model.now = { clock }
        await model.pause(vpn: host)
        XCTAssertEqual(host.pauseSeconds, 600)
        clock += 100
        await model.setAllowed(17, true, strict: false, vpn: host)
        XCTAssertEqual(host.pauseSeconds, 500, "not ended by a 放行 change")
        clock += 600
        await model.setAllowed(17, false, strict: false, vpn: host)
        XCTAssertEqual(host.pauseSeconds, 0, "an ended pause is not renewed")
    }

    // MARK: Pure parts of the extension and controller wiring

    func testReplyCarriesTheShieldsRevisionAndPause() throws {
        let paused = try XCTUnwrap(PrivacyReply.decode(PrivacyReply.compose(
            applied: false, recentJSON: "[]", servicesJSON: "[]",
            statsJSON: #"{"v":1,"state":"paused","pauseSeconds":30,"revision":5}"#)))
        XCTAssertEqual(paused.revision, 5)
        XCTAssertEqual(paused.pauseSeconds, 30)
        let on = try XCTUnwrap(PrivacyReply.decode(PrivacyReply.compose(
            applied: true, recentJSON: "[]", servicesJSON: "[]",
            statsJSON: #"{"v":1,"state":"on","pauseSeconds":30,"revision":7}"#)))
        XCTAssertEqual(on.revision, 7)
        XCTAssertEqual(on.pauseSeconds, 0, "no pause unless the shield is paused")
        let older = try XCTUnwrap(PrivacyReply.decode(Data(#"{"applied":true,"recent":[],"services":[]}"#.utf8)))
        XCTAssertEqual(older.revision, 0, "an older extension's reply still reads")
    }

    private func batch(_ count: Int) -> Data {
        var packet = Data(repeating: 0, count: 40)
        packet[0] = 0x45
        return PacketBatch.encode(Array(repeating: packet, count: count)[...], mtu: 1280)
    }

    /// The reader delivers the shield's whole queue, skips what does not decode, and stops only on a
    /// closed shield or another session.
    func testShieldReaderKeepsGoing() throws {
        guard case .deliver(let packets, let protocols) = ShieldReading.step(.success(batch(256)), current: true,
                                                                            mtu: 1280) else {
            return XCTFail("a full queue of 256 packets is delivered")
        }
        XCTAssertEqual(packets.count, 256)
        XCTAssertEqual(protocols.count, 256)
        XCTAssertEqual(ShieldReading.step(.success(Data([0xff, 0xff, 0x01])), current: true, mtu: 1280), .skip,
                       "garbage is dropped and the loop goes on")
        guard case .deliver(let capped, _) = ShieldReading.step(.success(batch(257)), current: true, mtu: 1280) else {
            return XCTFail("an over-long batch delivers what fits")
        }
        XCTAssertEqual(capped.count, 256)
        XCTAssertEqual(ShieldReading.step(.success(Data()), current: true, mtu: 1280), .skip)
        struct Closed: Error {}
        XCTAssertEqual(ShieldReading.step(.failure(Closed()), current: true, mtu: 1280), .stop)
        XCTAssertEqual(ShieldReading.step(.success(batch(1)), current: false, mtu: 1280), .stop)
    }

    /// The fault report is built without decoding (nothing on the fault path can trap) and equals
    /// the shield's own fault JSON.
    func testUnavailableReportIsTheFaultJSON() throws {
        XCTAssertEqual(PrivacyReport.unavailable, try XCTUnwrap(PrivacyReport.decode(Data(#"{"v":1,"state":"fault"}"#.utf8))))
        XCTAssertEqual(PrivacyReport.unavailable.state, .fault)
    }

    /// The 例外网络 layer's reader (64 packets a batch): a batch the whole-batch decoder refuses loses
    /// only its bad packets, and the next batch is delivered (the reader used to stop for good).
    func testBypassReaderSurvivesABadPacket() throws {
        var good = Data(repeating: 0, count: 40)
        good[0] = 0x45
        var v6 = Data(repeating: 0, count: 60)
        v6[0] = 0x60
        func frame(_ packet: Data) -> Data { Data([UInt8(packet.count >> 8), UInt8(packet.count & 0xff)]) + packet }
        let unknownVersion = Data([0x15]) + Data(repeating: 0, count: 39)
        let oversize = Data([0x45]) + Data(repeating: 0, count: 1400)
        let mixed = frame(good) + Data([0, 0]) + frame(unknownVersion) + frame(oversize) + frame(v6)
        XCTAssertNil(PacketBatch.decode(mixed, mtu: 1280), "the whole-batch decoder refuses it")
        guard case .deliver(let packets, let protocols) = ShieldReading.step(.success(mixed), current: true, mtu: 1280,
                                                                            maxPackets: PacketBatch.maxPackets) else {
            return XCTFail("the good packets are delivered")
        }
        XCTAssertEqual(packets, [good, v6])
        XCTAssertEqual(protocols.count, 2)
        // Garbage, then a good batch: the loop goes on and delivers it.
        XCTAssertEqual(ShieldReading.step(.success(Data([0xff, 0xff, 0x01])), current: true, mtu: 1280,
                                          maxPackets: PacketBatch.maxPackets), .skip)
        guard case .deliver(let next, _) = ShieldReading.step(.success(batch(3)), current: true, mtu: 1280,
                                                              maxPackets: PacketBatch.maxPackets) else {
            return XCTFail("the next batch is delivered")
        }
        XCTAssertEqual(next.count, 3)
        guard case .deliver(let limited, _) = ShieldReading.step(.success(batch(65)), current: true, mtu: 1280,
                                                                 maxPackets: PacketBatch.maxPackets) else {
            return XCTFail("64 of 65")
        }
        XCTAssertEqual(limited.count, 64)
    }

    /// A configuration save keeps the remembered 放行 (and the other settings carried next to the
    /// profiles), and writes none the user has not set.
    func testASaveCarriesTheRememberedAllows() throws {
        let trackers = TrackerSettings(revision: 4, allowed: [.init(id: 17, name: "AppsFlyer")])
        let carried = ConfigurationCarry.values(notifications: NotificationPreferences(), exemptions: ExemptionSettings(),
                                                trackers: trackers)
        let data = try XCTUnwrap(carried[TunnelConfiguration.trackersKey])
        XCTAssertEqual(TrackerSettings.decode(data), trackers)
        XCTAssertNil(carried[TunnelConfiguration.notificationsKey], "nothing the user has not set")
        XCTAssertNil(carried[TunnelConfiguration.exemptionsKey])
        XCTAssertTrue(ConfigurationCarry.values(notifications: NotificationPreferences(), exemptions: ExemptionSettings(),
                                                trackers: TrackerSettings()).isEmpty)
    }

    func testConnectingPushesTheAppsAllows() {
        XCTAssertTrue(PrivacyShieldModel.refreshes(becameConnected: true, trackerBlocking: true))
        XCTAssertFalse(PrivacyShieldModel.refreshes(becameConnected: false, trackerBlocking: true),
                       "a repeated status read sends nothing")
        XCTAssertFalse(PrivacyShieldModel.refreshes(becameConnected: true, trackerBlocking: false))
    }
}
