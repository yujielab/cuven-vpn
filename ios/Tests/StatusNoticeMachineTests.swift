import Foundation
import XCTest
@testable import Cuven

/// The status notifications' pure logic (DESIGN5-notify §9, SPEC5 §17): the notice state machine
/// with plain times, the preference and message codecs, the resend rule, the cross-process gate
/// and alert budget, and the copy.
final class StatusNoticeMachineTests: XCTestCase {
    private let allOn = NotificationPreferences(enabled: true, disabled: [], revision: 1)

    // MARK: Helpers

    private func machine(_ preferences: NotificationPreferences? = nil) -> StatusNoticeMachine {
        StatusNoticeMachine(preferences: preferences ?? allOn)
    }

    /// A session whose first connection was confirmed at 4 s.
    private func connected(
        alwaysOn: Bool = false, preferences: NotificationPreferences? = nil
    ) -> StatusNoticeMachine {
        var notifier = machine(preferences)
        _ = notifier.handle(.started(origin: .system, alwaysOn: alwaysOn), at: 0)
        _ = notifier.handle(.connected, at: 1)
        _ = notifier.handle(.tick, at: 4)
        return notifier
    }

    private func posts(_ actions: [StatusAction]) -> [StatusNotice] {
        actions.compactMap { action -> StatusNotice? in
            guard case .post(let notice) = action else { return nil }
            return notice
        }
    }

    // MARK: Timelines

    func testFirstConfirmedConnectionClearsStaleNotice() {
        var notifier = machine()
        XCTAssertEqual(notifier.handle(.started(origin: .system, alwaysOn: false), at: 0), [])
        XCTAssertEqual(notifier.handle(.connected, at: 1), [])
        XCTAssertEqual(notifier.nextDeadline, 4)
        XCTAssertEqual(notifier.handle(.tick, at: 4), [.remove, .connectionConfirmed])
        XCTAssertEqual(notifier.handle(.tick, at: 100), [])
        XCTAssertNil(notifier.nextDeadline)
    }

    func testShortOutageIsSilent() {
        var notifier = connected()
        XCTAssertEqual(notifier.handle(.connectionLost, at: 100), [])
        XCTAssertEqual(notifier.nextDeadline, 108)
        XCTAssertEqual(notifier.handle(.connected, at: 105), [])
        XCTAssertEqual(notifier.handle(.tick, at: 108), [.connectionConfirmed])
    }

    func testReconnectingAfter8sThenBlockingAfter40s() {
        var notifier = connected()
        _ = notifier.handle(.connectionLost, at: 100)
        XCTAssertEqual(notifier.handle(.tick, at: 107.9), [])
        let reconnecting = posts(notifier.handle(.tick, at: 108))
        XCTAssertEqual(reconnecting.map(\.kind), [.reconnecting])
        XCTAssertEqual(reconnecting.first?.title, "连接正在恢复")
        XCTAssertEqual(reconnecting.first?.level, .active)
        XCTAssertEqual(reconnecting.first?.sound, false)
        XCTAssertEqual(notifier.nextDeadline, 140)
        let blocking = posts(notifier.handle(.tick, at: 140))
        XCTAssertEqual(blocking.map(\.kind), [.blocking])
        XCTAssertEqual(blocking.first?.title, "断网保护正在拦截流量")
        XCTAssertEqual(blocking.first?.sound, true)
    }

    func testOutageClockPausesWithoutNetwork() {
        var notifier = connected()
        _ = notifier.handle(.connectionLost, at: 100)
        _ = notifier.handle(.network(available: false), at: 102)
        XCTAssertNil(notifier.nextDeadline)
        XCTAssertEqual(notifier.handle(.tick, at: 150), [])
        _ = notifier.handle(.network(available: true), at: 160)
        XCTAssertEqual(notifier.handle(.tick, at: 167.9), [])
        XCTAssertEqual(posts(notifier.handle(.tick, at: 168)).map(\.kind), [.reconnecting])
    }

    func testFlapContinuesOutageAndRestoredReplacesItThenLingers() {
        var notifier = connected()
        _ = notifier.handle(.connectionLost, at: 100)
        _ = notifier.handle(.tick, at: 108)
        _ = notifier.handle(.connected, at: 110)
        XCTAssertEqual(notifier.handle(.connectionLost, at: 111), [])
        XCTAssertEqual(posts(notifier.handle(.tick, at: 140)).map(\.kind), [.blocking])
        _ = notifier.handle(.connected, at: 150)
        let restored = StatusNoticeCopy.restored(afterConnect: true)
        XCTAssertEqual(notifier.handle(.tick, at: 153), [.post(restored), .connectionConfirmed])
        XCTAssertEqual(restored.title, "连接已恢复")
        XCTAssertEqual(restored.level, .passive)
        XCTAssertEqual(notifier.handle(.tick, at: 452), [])
        XCTAssertEqual(notifier.handle(.tick, at: 453), [.remove])
    }

    func testRestoredDisabledClearsAtOnce() {
        var preferences = allOn
        preferences.disabled = [.restored]
        var notifier = connected(preferences: preferences)
        _ = notifier.handle(.connectionLost, at: 100)
        _ = notifier.handle(.tick, at: 108)
        _ = notifier.handle(.connected, at: 120)
        XCTAssertEqual(notifier.handle(.tick, at: 123), [.remove, .connectionConfirmed])
        XCTAssertNil(notifier.nextDeadline)
    }

    func testMinimumAlertIntervalDefers() {
        var notifier = connected()
        _ = notifier.handle(.connectionLost, at: 100)
        _ = notifier.handle(.tick, at: 108)
        _ = notifier.handle(.connected, at: 120)
        _ = notifier.handle(.tick, at: 123)
        _ = notifier.handle(.connectionLost, at: 125)
        XCTAssertEqual(notifier.nextDeadline, 138)
        XCTAssertEqual(notifier.handle(.tick, at: 133), [])
        XCTAssertEqual(posts(notifier.handle(.tick, at: 138)).map(\.kind), [.reconnecting])
    }

    func testAlertBudgetDowngradesToQuietUpdates() {
        var notifier = connected()
        var posted: [StatusNotice] = []
        for outage in 0..<5 {
            let start = 100 + Double(outage) * 100
            _ = notifier.handle(.connectionLost, at: start)
            posted += posts(notifier.handle(.tick, at: start + 8))
            _ = notifier.handle(.connected, at: start + 10)
            _ = notifier.handle(.tick, at: start + 13)
        }
        XCTAssertEqual(posted.map(\.kind), Array(repeating: .reconnecting, count: 5))
        XCTAssertEqual(posted.map(\.level), [.active, .active, .active, .active, .passive])
        XCTAssertEqual(Set(posted.map(\.title)), ["连接正在恢复"])
    }

    func testRestoredFullBudgetSilencesTheNextEscalation() {
        // A new extension process restored 4 alerts from the last hour.
        var notifier = StatusNoticeMachine(preferences: allOn, alerts: [1000, 1600, 2200, 2800])
        XCTAssertEqual(notifier.alertTimes, [1000, 1600, 2200, 2800])
        _ = notifier.handle(.started(origin: .system, alwaysOn: true), at: 3000)
        _ = notifier.handle(.failClosedStart, at: 3001)
        let reconnecting = posts(notifier.handle(.tick, at: 3008))
        XCTAssertEqual(reconnecting, [StatusNoticeCopy.reconnecting(afterConnect: false).silenced])
        XCTAssertEqual(notifier.alertTimes, [1000, 1600, 2200, 2800])
        let blocking = posts(notifier.handle(.tick, at: 3040))
        XCTAssertEqual(blocking, [StatusNoticeCopy.blocking().silenced])
        // An hour after the oldest restored alert the budget has room again.
        var later = StatusNoticeMachine(preferences: allOn, alerts: [1000, 1600, 2200, 2800])
        _ = later.handle(.started(origin: .system, alwaysOn: true), at: 4600)
        _ = later.handle(.failClosedStart, at: 4601)
        XCTAssertEqual(posts(later.handle(.tick, at: 4608)).map(\.level), [.active])
        XCTAssertEqual(later.alertTimes, [1600, 2200, 2800, 4608])
    }

    func testRestoredRecentAlertDefersTheNextEscalation() {
        // The earlier process alerted 10 s before this one's first escalation was due.
        var notifier = StatusNoticeMachine(preferences: allOn, alerts: [98])
        _ = notifier.handle(.started(origin: .system, alwaysOn: true), at: 100)
        XCTAssertEqual(notifier.handle(.failClosedStart, at: 108), [])
        XCTAssertEqual(notifier.nextDeadline, 128)
        XCTAssertEqual(notifier.handle(.tick, at: 127.9), [])
        let reconnecting = posts(notifier.handle(.tick, at: 128))
        XCTAssertEqual(reconnecting.map(\.kind), [.reconnecting])
        XCTAssertEqual(reconnecting.first?.level, .active)
        XCTAssertEqual(notifier.alertTimes, [98, 128])
    }

    func testFailClosedStartCountsFromStart() {
        var notifier = machine()
        _ = notifier.handle(.started(origin: .system, alwaysOn: true), at: 0)
        XCTAssertEqual(posts(notifier.handle(.failClosedStart, at: 20)).map(\.title), ["正在连接"])
        XCTAssertEqual(notifier.handle(.tick, at: 40), [])
        XCTAssertEqual(notifier.nextDeadline, 50)
        XCTAssertEqual(posts(notifier.handle(.tick, at: 50)).map(\.kind), [.blocking])
        _ = notifier.handle(.connected, at: 60)
        XCTAssertEqual(
            notifier.handle(.tick, at: 63),
            [.post(StatusNoticeCopy.restored(afterConnect: false)), .connectionConfirmed]
        )
    }

    func testStops() {
        func stop(alwaysOn: Bool, intent: TimeInterval? = nil, outage: Bool = false, _ cause: StopCause,
                  preferences: NotificationPreferences? = nil) -> [StatusAction] {
            var notifier = connected(alwaysOn: alwaysOn, preferences: preferences)
            if outage {
                _ = notifier.handle(.connectionLost, at: 100)
                _ = notifier.handle(.tick, at: 108)
            }
            if let intent {
                _ = notifier.handle(.stopIntent, at: intent)
            }
            return notifier.handle(.stopped(cause), at: 200)
        }
        let paused = posts(stop(alwaysOn: true, .user))
        XCTAssertEqual(paused.map(\.kind), [.alwaysOnPaused])
        XCTAssertEqual(paused.first?.level, .urgent)
        XCTAssertNil(paused.first?.repeatKey)
        // An announced stop removes what is shown and posts nothing; an old intent does not count.
        XCTAssertEqual(stop(alwaysOn: true, intent: 195, outage: true, .user), [.remove])
        XCTAssertEqual(stop(alwaysOn: true, intent: 195, .replaced), [])
        XCTAssertEqual(posts(stop(alwaysOn: true, intent: 170, .user)).map(\.kind), [.alwaysOnPaused])
        XCTAssertEqual(stop(alwaysOn: false, .user), [])
        XCTAssertEqual(stop(alwaysOn: true, outage: true, .silent), [.remove])

        let replaced = posts(stop(alwaysOn: false, .replaced)).first
        XCTAssertEqual(replaced?.kind, .unexpectedStop)
        XCTAssertEqual(replaced?.level, .urgent)
        XCTAssertEqual(replaced?.repeatKey, "unexpectedStop.replaced")
        XCTAssertEqual(replaced?.repeatInterval, 1800)
        XCTAssertEqual(posts(stop(alwaysOn: true, .system)).first?.level, .passive)
        XCTAssertEqual(posts(stop(alwaysOn: false, .system)).first?.level, .urgent)

        var noStops = allOn
        noStops.disabled = [.unexpectedStop]
        XCTAssertEqual(stop(alwaysOn: false, outage: true, .replaced, preferences: noStops), [.remove])
    }

    func testNothingAfterTheSessionEnds() {
        var notifier = connected()
        _ = notifier.handle(.stopped(.system), at: 200)
        XCTAssertEqual(notifier.handle(.connectionLost, at: 201), [])
        XCTAssertEqual(notifier.handle(.connected, at: 202), [])
        XCTAssertEqual(notifier.handle(.tick, at: 300), [])
        XCTAssertNil(notifier.nextDeadline)
    }

    func testStartFailures() {
        func fail(_ origin: StartOrigin, alwaysOn: Bool, _ category: StartFailureCategory?) -> [StatusAction] {
            var notifier = machine()
            _ = notifier.handle(.started(origin: origin, alwaysOn: alwaysOn), at: 0)
            return notifier.handle(.startFailed(category), at: 1)
        }
        for category in StartFailureCategory.allCases {
            XCTAssertEqual(fail(.app, alwaysOn: false, category), [], "the app shows its own start errors")
        }
        let credential = posts(fail(.system, alwaysOn: false, .credential)).first
        XCTAssertEqual(credential?.kind, .startFailed)
        XCTAssertEqual(credential?.level, .urgent)
        XCTAssertEqual(credential?.repeatKey, "startFailed.credential")
        XCTAssertEqual(credential?.repeatInterval, 21600)
        XCTAssertEqual(posts(fail(.system, alwaysOn: true, .configuration)).first?.level, .active)
        XCTAssertEqual(fail(.system, alwaysOn: true, .unreachable), [])
        XCTAssertEqual(fail(.system, alwaysOn: false, nil), [])
    }

    func testTCPFallbackOncePerSession() {
        var notifier = connected()
        _ = notifier.handle(.carrier(.tcp), at: 200)
        XCTAssertEqual(notifier.nextDeadline, 220)
        XCTAssertEqual(notifier.handle(.tick, at: 219.9), [])
        let fallback = posts(notifier.handle(.tick, at: 220))
        XCTAssertEqual(fallback.map(\.kind), [.tcpFallback])
        XCTAssertEqual(fallback.first?.level, .passive)
        XCTAssertEqual(notifier.handle(.carrier(.quic), at: 230), [.remove])
        _ = notifier.handle(.carrier(.tcp), at: 240)
        XCTAssertEqual(notifier.handle(.tick, at: 260), [])
        _ = notifier.handle(.carrier(.quic), at: 300)
        _ = notifier.handle(.tick, at: 900)
        _ = notifier.handle(.carrier(.tcp), at: 901)
        XCTAssertEqual(posts(notifier.handle(.tick, at: 921)).map(\.kind), [.tcpFallback])
    }

    func testTCPTrialThatReturnsToQUICIsSilent() {
        // 自动: the core's TCP A/B carries the traffic for 15 s, sampled every second while 监控 is
        // open, and returns to QUIC when TCP is not faster.
        var notifier = connected()
        var actions: [StatusAction] = []
        for time in stride(from: 200.0, through: 215, by: 1) {
            actions += notifier.handle(.carrier(.tcp), at: time)
            actions += notifier.handle(.tick, at: time + 0.5)
        }
        actions += notifier.handle(.carrier(.quic), at: 216)
        for time in stride(from: 217.0, through: 300, by: 1) {
            actions += notifier.handle(.tick, at: time)
        }
        XCTAssertEqual(actions, [])
    }

    func testPreferTCPNeverPostsTCPFallback() {
        // The extension maps the core's carrier name; under 优先 TCP, TCP is the expected carrier.
        XCTAssertEqual(TunnelCarrier(reported: "tcp", preferTCP: true), .quic)
        XCTAssertEqual(TunnelCarrier(reported: "tcp", preferTCP: false), .tcp)
        for carrier in ["https3", "udp", "hy2"] {
            XCTAssertEqual(TunnelCarrier(reported: carrier, preferTCP: true), .quic, carrier)
            XCTAssertEqual(TunnelCarrier(reported: carrier, preferTCP: false), .quic, carrier)
        }
        XCTAssertNil(TunnelCarrier(reported: "", preferTCP: true))
        XCTAssertNil(TunnelCarrier(reported: nil, preferTCP: false))

        // A whole 优先 TCP session on TCP, with QUIC only while TCP failed once: no TCP notice.
        var notifier = machine()
        var actions = notifier.handle(.started(origin: .system, alwaysOn: false), at: 0)
        actions += notifier.handle(.connected, at: 1)
        func sample(_ name: String, at time: TimeInterval) {
            if let carrier = TunnelCarrier(reported: name, preferTCP: true) {
                actions += notifier.handle(.carrier(carrier), at: time)
            }
        }
        sample("tcp", at: 1)
        for time in stride(from: 2.0, through: 2000, by: 1) {
            sample(time > 600 && time < 700 ? "https3" : "tcp", at: time)
            actions += notifier.handle(.tick, at: time + 0.5)
        }
        XCTAssertFalse(posts(actions).contains { $0.kind == .tcpFallback })
        XCTAssertEqual(posts(actions), [])
    }

    func testPreferencesGate() {
        // Never set up: nothing is posted or removed, not even a stale notice.
        var off = connected(preferences: NotificationPreferences())
        var actions = off.handle(.connectionLost, at: 100)
        for time in stride(from: 101.0, through: 200, by: 1) {
            actions += off.handle(.tick, at: time)
        }
        actions += off.handle(.stopped(.replaced), at: 201)
        XCTAssertEqual(actions, [])

        // Turning the master switch off, or the shown kind, removes the notice.
        var notifier = connected()
        _ = notifier.handle(.connectionLost, at: 100)
        _ = notifier.handle(.tick, at: 108)
        var masterOff = allOn
        masterOff.enabled = false
        masterOff.revision = 2
        XCTAssertEqual(notifier.handle(.preferences(masterOff), at: 110), [.remove])
        XCTAssertEqual(notifier.handle(.tick, at: 140), [])

        var kindOff = connected()
        _ = kindOff.handle(.connectionLost, at: 100)
        _ = kindOff.handle(.tick, at: 108)
        var noReconnecting = allOn
        noReconnecting.disabled = [.reconnecting]
        noReconnecting.revision = 2
        XCTAssertEqual(kindOff.handle(.preferences(noReconnecting), at: 110), [.remove])

        // With 正在重新连接 off an outage is first reported at 40 s.
        var late = connected(preferences: noReconnecting)
        _ = late.handle(.connectionLost, at: 100)
        XCTAssertEqual(late.nextDeadline, 140)
        XCTAssertEqual(late.handle(.tick, at: 108), [])
        XCTAssertEqual(posts(late.handle(.tick, at: 140)).map(\.kind), [.blocking])
    }

    // MARK: Codecs, gate, copy

    func testPreferencesCodec() {
        let preferences = NotificationPreferences(enabled: true, disabled: [.tcpFallback, .restored], revision: 1_764_528_000_000)
        let data = preferences.encoded()
        XCTAssertEqual(
            String(decoding: data, as: UTF8.self),
            #"{"off":["restored","tcpFallback"],"on":true,"rev":1764528000000,"v":1}"#
        )
        XCTAssertEqual(NotificationPreferences.decode(data), preferences)

        func decode(_ text: String) -> NotificationPreferences? {
            NotificationPreferences.decode(Data(text.utf8))
        }
        XCTAssertEqual(decode(#"{"v":1,"on":true,"off":["later"],"rev":2}"#), NotificationPreferences(enabled: true, disabled: [], revision: 2))
        XCTAssertEqual(decode(#"{"v":1,"on":false,"rev":3}"#), NotificationPreferences(enabled: false, disabled: [], revision: 3))
        XCTAssertNil(decode(#"{"v":2,"on":true,"rev":2}"#))
        XCTAssertNil(decode(#"{"v":1,"rev":2}"#))
        XCTAssertNil(decode(#"{"v":1,"on":"yes","rev":2}"#))
        XCTAssertNil(decode(#"{"v":1,"on":true}"#))
        let tooMany = (0..<17).map { #""k\#($0)""# }.joined(separator: ",")
        XCTAssertNil(decode(#"{"v":1,"on":true,"off":[\#(tooMany)],"rev":2}"#))
        let padded = #"{"v":1,"on":true,"rev":2}"# + String(repeating: " ", count: 1000)
        XCTAssertNil(decode(padded))

        let older = NotificationPreferences(enabled: true, disabled: [], revision: 1)
        let newer = NotificationPreferences(enabled: false, disabled: [], revision: 2)
        XCTAssertEqual(NotificationPreferences.newest(older, nil, newer), newer)
        XCTAssertEqual(NotificationPreferences.newest(nil, nil), NotificationPreferences())
        XCTAssertFalse(NotificationPreferences().enabled)
    }

    func testNotificationMessages() {
        let preferences = NotificationPreferences(enabled: true, disabled: [.blocking], revision: 7)
        let message = NotificationMessage.preferences(preferences)
        XCTAssertTrue(message.encoded().starts(with: Data("cuven.notify.prefs\n".utf8)))
        XCTAssertEqual(NotificationMessage.decode(message.encoded()), message)
        XCTAssertEqual(NotificationMessage.decode(Data("cuven.notify.stop-intent".utf8)), .stopIntent)
        XCTAssertEqual(NotificationMessage.stopIntent.encoded(), Data("cuven.notify.stop-intent".utf8))
        XCTAssertNil(NotificationMessage.decode(Data("cuven.active-transport".utf8)))
        XCTAssertNil(NotificationMessage.decode(TunnelStatsSnapshot.messageData))
        XCTAssertNil(NotificationMessage.decode(Data("cuven.notify.prefs".utf8)))
        XCTAssertNil(NotificationMessage.decode(Data("cuven.notify.prefs\n{}".utf8)))
        XCTAssertNil(NotificationMessage.decode(Data([0xFF, 0x00, 0x7B])))
        XCTAssertEqual(NotificationMessage.preferencesReply(revision: 7), Data("ok 7".utf8))
    }

    func testNeedsResendTruthTable() {
        // (current, applied, connected) -> resend
        let table: [(UInt64, UInt64, Bool, Bool)] = [
            (5, 4, true, true),
            (5, 0, true, true),
            (5, 5, true, false),
            (5, 6, true, false),
            (5, 4, false, false),
            (5, 0, false, false),
            (0, 0, true, false),
            (0, 0, false, false),
        ]
        for (current, applied, connected, expected) in table {
            XCTAssertEqual(
                NotificationDelivery.needsResend(current: current, applied: applied, connected: connected), expected,
                "current \(current), applied \(applied), connected \(connected)"
            )
        }
    }

    func testAlertBudgetStoreDropsOldAndFutureEntries() throws {
        let suite = "dev.cuven.vpn.tests.\(UUID().uuidString)"
        let defaults = try XCTUnwrap(UserDefaults(suiteName: suite))
        defer { defaults.removePersistentDomain(forName: suite) }
        let store = AlertBudgetStore(defaults: defaults)
        let now = Date(timeIntervalSince1970: 1_800_000_000)
        let time = now.timeIntervalSince1970
        XCTAssertEqual(store.load(now: now), [])

        // Older than an hour, exactly an hour, in the future (the clock changed), within the hour.
        defaults.set([time - 7200, time - 3600, time + 60, time - 10, time - 3599], forKey: AlertBudgetStore.storageKey)
        XCTAssertEqual(store.load(now: now), [time - 3599, time - 10])
        XCTAssertEqual(store.load(now: now + 3600), [time + 60])
        // At most 4 are kept, the newest.
        store.save([time - 50, time - 40, time - 30, time - 20, time - 10])
        XCTAssertEqual(store.load(now: now), [time - 40, time - 30, time - 20, time - 10])
        XCTAssertEqual((defaults.array(forKey: AlertBudgetStore.storageKey) ?? []).count, 4)
        // Garbage under the key is ignored.
        defaults.set(["x", time - 5], forKey: AlertBudgetStore.storageKey)
        XCTAssertEqual(store.load(now: now), [time - 5])
        defaults.set("x", forKey: AlertBudgetStore.storageKey)
        XCTAssertEqual(store.load(now: now), [])
    }

    func testTerminalGateLimitsAcrossInstances() throws {
        let suite = "dev.cuven.vpn.tests.\(UUID().uuidString)"
        let defaults = try XCTUnwrap(UserDefaults(suiteName: suite))
        defer { defaults.removePersistentDomain(forName: suite) }
        let key = "startFailed.credential"
        let start = Date(timeIntervalSince1970: 1_800_000_000)
        XCTAssertTrue(TerminalNoticeGate(defaults: defaults).admit(key: key, interval: 21600, now: start))
        XCTAssertFalse(TerminalNoticeGate(defaults: defaults).admit(key: key, interval: 21600, now: start + 3600))
        XCTAssertTrue(TerminalNoticeGate(defaults: defaults).admit(key: key, interval: 21600, now: start + 21600))
        // The clock was set back: the stored time is in the future and counts as expired.
        XCTAssertTrue(TerminalNoticeGate(defaults: defaults).admit(key: key, interval: 21600, now: start))
        let stored = defaults.dictionary(forKey: TerminalNoticeGate.storageKey) ?? [:]
        XCTAssertEqual(Set(stored.keys), [key])
        TerminalNoticeGate(defaults: defaults).reset()
        XCTAssertTrue(TerminalNoticeGate(defaults: defaults).admit(key: key, interval: 21600, now: start + 60))
    }

    func testNoticeCopyIsGenericAndShort() {
        // Notices name neither VPN nor the app (iOS shows the app's name), and carry no numbers.
        func checkGeneric(_ text: String) {
            XCTAssertFalse(text.isEmpty)
            XCTAssertNil(text.range(of: "VPN|IP|Cuven|Solomon", options: [.regularExpression, .caseInsensitive]), text)
            XCTAssertNil(text.range(of: "[0-9%:]", options: .regularExpression), text)
        }
        // 19 with the LocalNet notice (TunnelCrack, localNetwork).
        XCTAssertEqual(StatusNoticeCopy.all.count, 19)
        for notice in StatusNoticeCopy.all {
            checkGeneric(notice.title)
            checkGeneric(notice.body)
            XCTAssertLessThanOrEqual(notice.title.count, 16, notice.title)
            XCTAssertLessThanOrEqual(notice.body.count, 60, notice.body)
        }
        checkGeneric(StatusNoticeCopy.hiddenPreviewsPlaceholder)
        XCTAssertEqual(StatusNoticeCopy.hiddenPreviewsPlaceholder, "状态有更新")
    }
}
