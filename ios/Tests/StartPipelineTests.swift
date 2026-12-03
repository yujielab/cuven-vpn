import XCTest
@testable import Cuven

/// DESIGN19 REL-5 (实验性 提前安装隧道设置): when the extension installs the tunnel settings while the
/// carrier dials, and what a connection that comes up does about them.
final class StartPipelineTests: XCTestCase {
    func testPreinstallsOnlyOnAFixedProfilesFirstAttempt() {
        func pre(enabled: Bool = true, routes: Bool = false, alternate: Bool = false, adaptive: Bool = false,
                 state: StartPipeline.EarlySettings = .off) -> Bool {
            StartPipeline.preinstalls(enabled: enabled, routesInstalled: routes, hasAlternate: alternate,
                                      adaptive: adaptive, state: state)
        }
        XCTAssertTrue(pre())
        XCTAssertFalse(pre(enabled: false), "off by default")
        XCTAssertFalse(pre(routes: true), "a reconnect keeps the routes it has")
        XCTAssertFalse(pre(alternate: true), "fallback: the other profile may bring other settings")
        XCTAssertFalse(pre(adaptive: true), "smart pair: the transport may change")
        for state in [StartPipeline.EarlySettings.pending, .done, .failed] {
            XCTAssertFalse(pre(state: state), "once per session (the next address reuses it)")
        }
    }

    func testAConnectionWaitsForAPendingInstall() {
        XCTAssertEqual(StartPipeline.next(early: .pending, settingsCurrent: false), .wait)
        XCTAssertEqual(StartPipeline.next(early: .pending, settingsCurrent: true), .wait)
        XCTAssertEqual(StartPipeline.next(early: .done, settingsCurrent: true), .activate)
        XCTAssertEqual(StartPipeline.next(early: .done, settingsCurrent: false), .install,
                       "superseded by a later apply: install its own")
        XCTAssertEqual(StartPipeline.next(early: .failed, settingsCurrent: false), .install, "as today")
        XCTAssertEqual(StartPipeline.next(early: .off, settingsCurrent: false), .install, "as today")
        XCTAssertEqual(StartPipeline.next(early: .off, settingsCurrent: true), .activate, "a reconnect, as today")
    }
}
