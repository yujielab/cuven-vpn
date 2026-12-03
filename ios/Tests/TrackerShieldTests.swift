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
        let json = #"{"v":1,"state":"paused","strict":false,"version":3,"services":46,"gates":{"tls":{"checked":9,"blocked":2,"allowed":1,"unchecked":3,"observed":4}},"categories":{"ads":2},"byService":[[17,2]],"uncheckedECH":1,"ownDNS":0,"pauseSeconds":30,"revision":5}"#
        let report = try XCTUnwrap(PrivacyReport.decode(Data(json.utf8)))
        let again = try XCTUnwrap(PrivacyReport.decode(JSONEncoder().encode(report)))
        XCTAssertEqual(again, report, "the extension re-encodes the shield's report in its own shape")
        XCTAssertEqual(again.byService, [PrivacyReport.Service(id: 17, blocked: 2)])
    }

    // MARK: Profile

    func testSwitchDefaultsFollowD11() throws {
        let fresh = try VPNProfile(host: "203.0.113.1")
        XCTAssertTrue(fresh.trackerBlocking, "a new configuration prevents bypass, so the switch starts on")
        var fields = try XCTUnwrap(JSONSerialization.jsonObject(with: JSONEncoder().encode(fresh)) as? [String: Any])
        fields.removeValue(forKey: "trackerBlocking")
        fields["preventBypass"] = false
        let older = try VPNProfile.decode(JSONSerialization.data(withJSONObject: fields))
        XCTAssertFalse(older.trackerBlocking, "saved before the switch, without 防止应用绕过 VPN: off")
        fields["preventBypass"] = true
        XCTAssertTrue(try VPNProfile.decode(JSONSerialization.data(withJSONObject: fields)).trackerBlocking)
        let off = try VPNProfile(host: "203.0.113.1", trackerBlocking: false)
        XCTAssertFalse(try VPNProfile.decode(JSONEncoder().encode(off)).trackerBlocking, "a saved choice stays")
        XCTAssertFalse(try off.withAlwaysOn(true).trackerBlocking)
    }

    // MARK: App model

    private final class FakeHost: PrivacyShieldHost {
        var trackerSettings = TrackerSettings()
        var sent: [PrivacyControl] = []
        var services: [TrackerService] = []
        var answers = true
        var syncs = 0

        func sendPrivacyControl(_ control: PrivacyControl) async -> PrivacyReply? {
            sent.append(control)
            return answers ? PrivacyReply(applied: true, recent: [], services: services) : nil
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
        XCTAssertGreaterThan(control.rev, host.sent[0].rev, "above every revision the shield has seen")
        XCTAssertEqual(host.syncs, 1)
        XCTAssertNil(model.deliveryNote)

        // An id the running shield does not name cannot be remembered: nothing to pin it to.
        await model.setAllowed(99, true, strict: false, vpn: host)
        XCTAssertEqual(host.trackerSettings.allowedIDs, [17])
        XCTAssertEqual(model.deliveryNote, PrivacyShieldModel.undelivered)

        await model.setAllowed(17, false, strict: false, vpn: host)
        XCTAssertEqual(host.trackerSettings.allowed, [])
    }

    func testStrictAllowLastsThisConnectionAndPauseNeedsANewRevision() async throws {
        let host = FakeHost()
        host.trackerSettings = TrackerSettings(revision: 40, allowed: [.init(id: 3, name: "Adjust")])
        let model = model()
        await model.setAllowed(17, true, strict: true, vpn: host)
        XCTAssertEqual(model.sessionAllowed, [17])
        XCTAssertEqual(host.trackerSettings.revision, 40, "高安全模式 remembers nothing")
        XCTAssertEqual(host.sent.last?.session, [17])
        XCTAssertEqual(host.sent.last?.rev, 41)

        await model.pause(vpn: host)
        XCTAssertEqual(host.sent.last?.pause, PrivacyControl.maxPauseSeconds)
        XCTAssertEqual(host.sent.last?.rev, 42)
        XCTAssertEqual(host.sent.last?.session, [17], "this connection's 放行 travel with every control")

        host.answers = false
        await model.pause(vpn: host)
        XCTAssertEqual(model.deliveryNote, PrivacyShieldModel.undelivered)

        model.reset()
        XCTAssertEqual(model.sessionAllowed, [], "they end with the connection")
        XCTAssertNil(model.deliveryNote)
    }
}
