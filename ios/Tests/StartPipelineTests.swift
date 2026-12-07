import XCTest
@testable import Cuven

/// DESIGN19 REL-5 (实验性 提前安装隧道设置): when the extension installs the tunnel settings while the
/// carrier dials, and what a connection that comes up does about them.
final class StartPipelineTests: XCTestCase {
    func testPreinstallsOnlyOnAFixedProfilesFirstAttempt() {
        func pre(enabled: Bool = true, routes: Bool = false, alternate: Bool = false,
                 state: StartPipeline.EarlySettings = .off) -> Bool {
            StartPipeline.preinstalls(enabled: enabled, routesInstalled: routes, hasAlternate: alternate, state: state)
        }
        XCTAssertTrue(pre())
        XCTAssertFalse(pre(enabled: false), "off by default")
        XCTAssertFalse(pre(routes: true), "a reconnect keeps the routes it has")
        XCTAssertFalse(pre(alternate: true), "fallback: the other profile may bring other settings")
        for state in [StartPipeline.EarlySettings.pending, .done, .failed] {
            XCTAssertFalse(pre(state: state), "once per session (the next address reuses it)")
        }
    }

    func testAConnectionWaitsForAPendingInstall() {
        func next(_ early: StartPipeline.EarlySettings, current: Bool, routes: Bool = false) -> StartPipeline.Next {
            StartPipeline.next(early: early, settingsCurrent: current, routesInstalled: routes)
        }
        XCTAssertEqual(next(.pending, current: false), .wait)
        XCTAssertEqual(next(.pending, current: true), .wait)
        XCTAssertEqual(next(.pending, current: true, routes: true), .activate,
                       "once routes count (fail-closed start), a reconnect never waits for it")
        XCTAssertEqual(next(.pending, current: false, routes: true), .install)
        XCTAssertEqual(next(.done, current: true), .activate)
        XCTAssertEqual(next(.done, current: false), .install, "superseded by a later apply: install its own")
        XCTAssertEqual(next(.failed, current: false), .install, "as today")
        XCTAssertEqual(next(.off, current: false), .install, "as today")
        XCTAssertEqual(next(.off, current: true, routes: true), .activate, "a reconnect, as today")
        XCTAssertEqual(StartPipeline.settingsWait, 8)
    }

    /// 始终开启's fail-closed start never puts a second install beside a pending early one.
    func testFailClosedStartUsesOrAwaitsTheEarlyInstall() {
        XCTAssertEqual(StartPipeline.failClosed(early: .pending, settingsCurrent: false), .awaitEarly)
        XCTAssertEqual(StartPipeline.failClosed(early: .done, settingsCurrent: true), .useEarly)
        XCTAssertEqual(StartPipeline.failClosed(early: .done, settingsCurrent: false), .install)
        XCTAssertEqual(StartPipeline.failClosed(early: .failed, settingsCurrent: false), .install)
        XCTAssertEqual(StartPipeline.failClosed(early: .off, settingsCurrent: false), .install, "as today")
    }

    /// The 实验性功能 row is locked (and the core refuses it) with a second profile configured, where
    /// the extension would do nothing.
    func testRowIsLockedWithFallback() throws {
        let row = ExperimentalCatalog.decode("""
        [{"id":"early-settings","title":"提前安装隧道设置","detail":"一行","info":"说明。","memory":"内存。",\
        "section":"连接","requires":[],"relayBit":-1,"failsClosed":false,"comparable":true,"profile":false,\
        "excludes":["fallback","smart"],"locked":"开启自动切换或智能模式时不可用：备用服务器可能使用不同的路由和 DNS。"}]
        """)[0]
        typealias C = ExperimentalCatalog.Configuration
        XCTAssertNil(ExperimentalCatalog.unavailableReason(row, in: C(transport: .hy2, smartMode: false)))
        XCTAssertEqual(ExperimentalCatalog.unavailableReason(row, in: C(transport: .hy2, smartMode: false, fallback: true)),
                       "开启自动切换或智能模式时不可用：备用服务器可能使用不同的路由和 DNS。")
        XCTAssertEqual(ExperimentalCatalog.unavailableReason(row, in: C(transport: .cuvenWG, smartMode: true)),
                       "开启自动切换或智能模式时不可用：备用服务器可能使用不同的路由和 DNS。", "a smart pair has a second profile too")
        let profile = try VPNProfile(host: "203.0.113.1", experiments: ["early-settings"])
        XCTAssertEqual(ExperimentalStart.coreArguments(profile: profile, option: nil, fallback: true).conditions, "hy2,fallback")
        XCTAssertEqual(ExperimentalStart.coreArguments(profile: profile, option: nil).conditions, "hy2",
                       "no new condition without fallback")
    }

    /// REL-B: with the switch off nothing changes: no redial without a probe, today's rule and backoff.
    func testWakeSwitchOffKeepsTodaysRule() {
        for idle: Int64 in [-1, 0, 30, 31, 3600] {
            XCTAssertFalse(WakeCheck.redialsWithoutProbe(enabled: false, idle: idle))
        }
        XCTAssertTrue(WakeCheck.redials(idle: -1, verifies: true))
        XCTAssertFalse(WakeCheck.redials(idle: 3600, verifies: true))
        XCTAssertTrue(WakeCheck.redials(idle: 31, verifies: false))
        XCTAssertFalse(WakeCheck.redials(idle: 30, verifies: false))
        XCTAssertEqual((0...6).map { WakeCheck.retryDelay(attempts: $0, immediate: false) }, [1, 2, 4, 8, 16, 30, 30])
    }

    /// REL-B: with the switch on a connection idle past the limit (or with no reading) redials at once,
    /// one idle for at most the limit keeps the probe.
    func testWakeSwitchOnRedialsLongIdleAtOnce() {
        XCTAssertTrue(WakeCheck.redialsWithoutProbe(enabled: true, idle: 31))
        XCTAssertTrue(WakeCheck.redialsWithoutProbe(enabled: true, idle: -1))
        XCTAssertFalse(WakeCheck.redialsWithoutProbe(enabled: true, idle: 30))
        XCTAssertFalse(WakeCheck.redialsWithoutProbe(enabled: true, idle: 0))
        XCTAssertEqual(WakeCheck.retryDelay(attempts: 4, immediate: true), 0)
    }

    /// REL-B: the switch acts only on Cuven Solomon (not after a smart pair or fallback moved the
    /// connection to Hysteria 2) and only with a usable path.
    func testWakeSwitchAppliesOnlyToSolomonWithAPath() {
        XCTAssertTrue(WakeCheck.applies(enabled: true, solomon: true, pathAvailable: true))
        XCTAssertFalse(WakeCheck.applies(enabled: true, solomon: false, pathAvailable: true))
        XCTAssertFalse(WakeCheck.applies(enabled: true, solomon: true, pathAvailable: false))
        XCTAssertFalse(WakeCheck.applies(enabled: false, solomon: true, pathAvailable: true))
    }
}
