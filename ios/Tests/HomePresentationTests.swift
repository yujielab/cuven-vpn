import NetworkExtension
import XCTest
@testable import Cuven

/// 主屏幕's pure presentation rules (SPEC11 §1, SPEC10 §1, VISUAL11 §3.1): the connection card's
/// table, when the speed test may start and what its subtitle says, and the server rows' texts.
final class HomePresentationTests: XCTestCase {
    private typealias Kind = ConnectionAppearance.Kind

    private func kind(loaded: Bool = true, busy: Bool = false, applying: Bool = false, hasServer: Bool = true,
                      status: NEVPNStatus = .disconnected, paused: Bool = false, failed: Bool = false,
                      waiting: Bool = false) -> Kind {
        Kind.make(loaded: loaded, busy: busy, applying: applying, hasServer: hasServer, status: status,
                  paused: paused, failed: failed, waiting: waiting)
    }

    func testTheCardFollowsTheControllersPrecedence() {
        XCTAssertEqual(kind(loaded: false, busy: true), .reading)
        XCTAssertEqual(kind(loaded: false), .unreadable)
        XCTAssertEqual(kind(applying: true, status: .connected), .applying)
        XCTAssertEqual(kind(hasServer: false), .noServer)
        XCTAssertEqual(kind(status: .connected, failed: true), .connected)
        XCTAssertEqual(kind(status: .connecting), .connecting)
        XCTAssertEqual(kind(status: .reasserting), .reconnecting)
        XCTAssertEqual(kind(status: .disconnecting), .disconnecting)
        XCTAssertEqual(kind(paused: true, failed: true, waiting: true), .paused)
        XCTAssertEqual(kind(failed: true, waiting: true), .failed)
        XCTAssertEqual(kind(waiting: true), .waiting)
        XCTAssertEqual(kind(), .disconnected)
    }

    func testDisconnectedIsNeutralAndOnlyFailuresAreRed() {
        let hero = HeroState(title: "未连接", subtitle: "流量未经 VPN 直接发出", glyph: .idle, pill: "未受保护", tone: .critical)
        let idle = ConnectionAppearance.make(hero: hero, kind: .disconnected, serverName: nil)
        XCTAssertEqual(idle.tone, .neutral)
        XCTAssertEqual(idle.title, "未连接")
        XCTAssertEqual(idle.subtitle, "流量未经 VPN 直接发出")

        let failed = ConnectionAppearance.make(
            hero: HeroState(title: "连接失败", subtitle: "握手超时", glyph: .failed, pill: nil, tone: .critical),
            kind: .failed, serverName: nil)
        XCTAssertEqual(failed.tone, .critical)
        XCTAssertEqual(failed.subtitle, "握手超时")

        let paused = ConnectionAppearance.make(hero: hero, kind: .paused, serverName: nil)
        XCTAssertEqual(paused.tone, .neutral)
        XCTAssertEqual(paused.title, "未连接")
    }

    func testReconnectingSaysTrafficIsBlocked() {
        let hero = HeroState(title: "正在重新连接", subtitle: "流量已阻断，不会绕过 VPN 发出", glyph: .progress(nil),
                             pill: "已阻断", tone: .warning, halo: true)
        let look = ConnectionAppearance.make(hero: hero, kind: .reconnecting, serverName: "东京")
        XCTAssertEqual(look.tone, .warning)
        XCTAssertEqual(look.subtitle, "流量已阻断，不会绕过 VPN 发出")
        let connecting = ConnectionAppearance.make(hero: hero, kind: .connecting, serverName: "东京")
        XCTAssertEqual(connecting.symbol, .progress)
        XCTAssertEqual(connecting.subtitle, "东京")
        let connected = ConnectionAppearance.make(
            hero: HeroState(title: "已连接", subtitle: "x", glyph: .done, pill: "受保护", tone: .success),
            kind: .connected, serverName: "东京")
        XCTAssertEqual(connected.tone, .success)
        XCTAssertNil(connected.subtitle, "the card draws the uptime itself")
    }

    func testSpeedTestAvailability() {
        XCTAssertEqual(SpeedTestAvailability.make(status: .connected, applying: false, serverName: "东京"),
                       SpeedTestAvailability(canStart: true, subtitle: "东京"))
        XCTAssertEqual(SpeedTestAvailability.make(status: .disconnected, applying: false, serverName: "东京"),
                       SpeedTestAvailability(canStart: true, subtitle: "未连接 · 直连测速"))
        XCTAssertEqual(SpeedTestAvailability.make(status: .invalid, applying: false, serverName: nil),
                       SpeedTestAvailability(canStart: true, subtitle: "未连接 · 直连测速"))
        XCTAssertEqual(SpeedTestAvailability.make(status: .connecting, applying: false, serverName: nil),
                       SpeedTestAvailability(canStart: false, subtitle: "正在连接，稍后再测"))
        // Fail-closed reconnect: no test while traffic is blocked.
        XCTAssertEqual(SpeedTestAvailability.make(status: .reasserting, applying: false, serverName: nil),
                       SpeedTestAvailability(canStart: false, subtitle: "正在重连，暂不能测速"))
        XCTAssertFalse(SpeedTestAvailability.make(status: .connected, applying: true, serverName: nil).canStart)
        XCTAssertFalse(SpeedTestAvailability.make(status: .disconnecting, applying: false, serverName: nil).canStart)
    }

    func testServerRowTexts() throws {
        XCTAssertEqual(ServerLetterTile.letter("东京 1"), "东")
        XCTAssertEqual(ServerLetterTile.letter("  tokyo"), "T")
        XCTAssertEqual(ServerLetterTile.letter("—"), "·")
    }
}
