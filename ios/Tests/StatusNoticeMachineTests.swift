import Foundation
import XCTest
@testable import Cuven

/// The status notifications' pure logic (DESIGN5-notify §9): the notice state machine with plain
/// times, the preference and message codecs, the cross-process gate and the copy.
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
        XCTAssertEqual(reconnecting.first?.title, "VPN 正在重新连接")
        XCTAssertEqual(reconnecting.first?.level, .active)
        XCTAssertEqual(reconnecting.first?.sound, false)
        XCTAssertEqual(notifier.nextDeadline, 140)
        let blocking = posts(notifier.handle(.tick, at: 140))
        XCTAssertEqual(blocking.map(\.kind), [.blocking])
        XCTAssertEqual(blocking.first?.title, "断网保护拦截中")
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
        XCTAssertEqual(restored.title, "VPN 已恢复连接")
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
        XCTAssertEqual(Set(posted.map(\.title)), ["VPN 正在重新连接"])
    }

    func testFailClosedStartCountsFromStart() {
        var notifier = machine()
        _ = notifier.handle(.started(origin: .system, alwaysOn: true), at: 0)
        XCTAssertEqual(posts(notifier.handle(.failClosedStart, at: 20)).map(\.title), ["VPN 正在连接"])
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
        XCTAssertEqual(notifier.handle(.tick, at: 209.9), [])
        let fallback = posts(notifier.handle(.tick, at: 210))
        XCTAssertEqual(fallback.map(\.kind), [.tcpFallback])
        XCTAssertEqual(fallback.first?.level, .passive)
        XCTAssertEqual(notifier.handle(.carrier(.quic), at: 230), [.remove])
        _ = notifier.handle(.carrier(.tcp), at: 240)
        XCTAssertEqual(notifier.handle(.tick, at: 260), [])
        _ = notifier.handle(.carrier(.quic), at: 300)
        _ = notifier.handle(.tick, at: 900)
        _ = notifier.handle(.carrier(.tcp), at: 901)
        XCTAssertEqual(posts(notifier.handle(.tick, at: 911)).map(\.kind), [.tcpFallback])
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
        let forbidden = CharacterSet(charactersIn: "0123456789%:")
        for notice in StatusNoticeCopy.all {
            for text in [notice.title, notice.body] {
                XCTAssertFalse(text.isEmpty)
                XCTAssertNil(text.rangeOfCharacter(from: forbidden), text)
                XCTAssertFalse(text.replacingOccurrences(of: "Cuven Solomon", with: "").contains("Cuven"), text)
            }
            XCTAssertLessThanOrEqual(notice.title.count, 16, notice.title)
            XCTAssertLessThanOrEqual(notice.body.count, 60, notice.body)
        }
        XCTAssertEqual(StatusNoticeCopy.hiddenPreviewsPlaceholder, "状态有更新")
    }
}
