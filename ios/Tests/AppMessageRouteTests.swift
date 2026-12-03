import Foundation
import XCTest
@testable import Cuven

/// The extension's message routing (AppMessageRoute, RESEARCH7-ipc-code §6.5) against the literal
/// bytes of every message the app sends, `cuven.ping` and its reply, and the kind 诊断 counts each
/// message under. Logic only.
final class AppMessageRouteTests: XCTestCase {
    private func route(_ text: String) -> AppMessageRoute {
        AppMessageRoute.route(Data(text.utf8))
    }

    func testLiteralMessages() throws {
        XCTAssertEqual(route("cuven.ping"), .ping)
        XCTAssertEqual(route("cuven.stats.v1"), .stats)
        XCTAssertEqual(route("cuven.active-transport"), .activeTransport)
        XCTAssertEqual(route("cuven.notify.stop-intent"), .notification(.stopIntent))
        XCTAssertEqual(route("cuven.exempt.capture\n" + #"{"id":"A1","op":"status","v":1}"#),
                       .capture(#"{"id":"A1","op":"status","v":1}"#))
        XCTAssertEqual(route("cuven.exempt.capture\n" + #"{"id":"","op":"start","v":1}"#),
                       .capture(#"{"id":"","op":"start","v":1}"#))

        let preferences = NotificationPreferences(revision: 7)
        let prefsJSON = String(decoding: preferences.encoded(), as: UTF8.self)
        XCTAssertEqual(route("cuven.notify.prefs\n" + prefsJSON), .notification(.preferences(preferences)))

        let settings = ExemptionSettings(revision: 9)
        let settingsJSON = String(decoding: settings.encoded(), as: UTF8.self)
        XCTAssertEqual(route("cuven.exempt.settings\n" + settingsJSON), .exemptionSettings(settings))
    }

    func testWhatTheAppEncodesRoutesTheSame() {
        XCTAssertEqual(AppMessageRoute.route(ExtensionPing.messageData), .ping)
        XCTAssertEqual(AppMessageRoute.route(TunnelStatsSnapshot.messageData), .stats)
        XCTAssertEqual(AppMessageRoute.route(NotificationMessage.stopIntent.encoded()), .notification(.stopIntent))
        for operation in [CaptureMessage.Operation.start, .status, .stop, .result, .discard] {
            guard case .capture = AppMessageRoute.route(CaptureMessage.encode(operation, id: UUID().uuidString)) else {
                return XCTFail("capture \(operation)")
            }
        }
        let settings = ExemptionSettings(revision: 3)
        XCTAssertEqual(AppMessageRoute.route(ExemptionMessage.encode(settings)), .exemptionSettings(settings))
        let preferences = NotificationPreferences(revision: 2)
        XCTAssertEqual(AppMessageRoute.route(NotificationMessage.preferences(preferences).encoded()),
                       .notification(.preferences(preferences)))
    }

    func testNearMissesAreUnknown() {
        for text in ["", "cuven.ping\n", "cuven.pingx", "cuven.stats.v2", "cuven.stats.v1\n", "cuven.active-transport ",
                     "cuven.notify.prefs\n", "cuven.notify.prefs\n{", "cuven.exempt.settings\n", "cuven.exempt.settings\nnot json",
                     "cuven.exempt.capture\n", "cuven.notify.stop-intent\n", "CUVEN.PING"] {
            XCTAssertEqual(route(text), .unknown, text)
        }
        // A capture request longer than the extension accepts, or not UTF-8, goes no further.
        XCTAssertEqual(route("cuven.exempt.capture\n" + String(repeating: " ", count: 257)), .unknown)
        XCTAssertEqual(AppMessageRoute.route(Data("cuven.exempt.capture\n".utf8) + Data([0xff, 0xfe])), .unknown)
    }

    // MARK: cuven.ping

    func testPingReplyRoundTrip() throws {
        let ping = ExtensionPing(build: "85", process: "0a1b2c3d", board: .starting)
        XCTAssertEqual(ExtensionPing.decode(ping.encoded), ping)
        let literal = try XCTUnwrap(ExtensionPing.decode(Data(#"{"v":1,"build":"85","process":"0a1b2c3d","board":"ready"}"#.utf8)))
        XCTAssertEqual(literal.build, "85")
        XCTAssertEqual(literal.process, "0a1b2c3d")
        XCTAssertEqual(literal.board, .ready)
        let object = try XCTUnwrap(JSONSerialization.jsonObject(with: ping.encoded) as? [String: Any])
        XCTAssertEqual(Set(object.keys), ["v", "build", "process", "board"])
    }

    func testPingReplyRejectsOtherData() {
        XCTAssertNil(ExtensionPing.decode(nil))
        XCTAssertNil(ExtensionPing.decode(Data()))
        XCTAssertNil(ExtensionPing.decode(Data("ok".utf8)))
        XCTAssertNil(ExtensionPing.decode(Data(#"{"v":2,"build":"85","process":"0","board":"ready"}"#.utf8)))
        XCTAssertNil(ExtensionPing.decode(Data(#"{"v":1,"build":"85","process":"0","board":"busy"}"#.utf8)))
        XCTAssertNil(ExtensionPing.decode(Data(repeating: 0x20, count: 2048)))
    }

    func testPingBuildIsBoundedAndTokenIsEightHexDigits() {
        XCTAssertEqual(ExtensionPing(build: String(repeating: "9", count: 100), process: "", board: .none).build.count,
                       ExtensionPing.maxBuildLength)
        for _ in 0..<50 {
            let token = ExtensionPing.makeProcessToken()
            XCTAssertEqual(token.count, 8)
            XCTAssertTrue(token.allSatisfy { $0.isHexDigit })
        }
    }

    // MARK: Kinds counted by 诊断

    func testKindsOfEveryMessage() {
        XCTAssertEqual(ProviderMessageKind(message: ExtensionPing.messageData), .ping)
        XCTAssertEqual(ProviderMessageKind(message: TunnelStatsSnapshot.messageData), .stats)
        XCTAssertEqual(ProviderMessageKind(message: Data("cuven.active-transport".utf8)), .activeTransport)
        XCTAssertEqual(ProviderMessageKind(message: NotificationMessage.stopIntent.encoded()), .notify)
        XCTAssertEqual(ProviderMessageKind(message: NotificationMessage.preferences(NotificationPreferences()).encoded()), .notify)
        XCTAssertEqual(ProviderMessageKind(message: ExemptionMessage.encode(ExemptionSettings())), .exemptSettings)
        XCTAssertEqual(ProviderMessageKind(message: CaptureMessage.encode(.status, id: "A")), .capture)
        XCTAssertEqual(ProviderMessageKind(message: Data("something".utf8)), .other)
    }
}
