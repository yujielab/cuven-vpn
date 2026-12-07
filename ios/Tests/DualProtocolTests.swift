import Foundation
import XCTest
@testable import Cuven

/// One server, two protocols (the owner's final IPA): a 2-in-1 CUVEN1 code imports one server
/// carrying Solomon and Rome; the 协议 picker offers both and switches live through the extension
/// (`ProtocolSwitch`); the keychain mirror binds the server's profile with both.
final class DualProtocolTests: XCTestCase {
    static let link = "ROME1:eyJub3QiOiJhLXJlYWwtbGluayJ9"
    static let summary = #"{"name":"","hosts":2,"port":443,"sni":"relay.example.com","pinned":true,"carriers":"qt"}"#

    /// The Go package's golden `wg` code (CuvenPayloadTests.golden), here with members added.
    static let golden = "CUVEN1:eyJ2IjoxLCJ0Ijoid2ciLCJuIjoiaG9tZS1yZWxheSIsImgiOiIyMDMuMC4xMTMuMTAiLCJwIjo0NDMsInNuaSI6InJlbGF5LmV4YW1wbGUuY29tIiwicGluIjoiNmZiNzAzODJhZTZlOThmNTQ4MzA1OWU1Y2Y1ZWY3MWYxNjcwMTZmNDIwMjE0MzI3MTgxYTI1Njg5ZjE2Yjg3MiIsImsiOiJXcHZMUG9PdjIwa1R0NTcwVndBWjEza1BPQllubERJVmJVWll3TzRBU3k0PSIsInBrIjoiQm1Ba01WL3dRQnBzU2tQcHhwa1YzdmxPeGQvNFdRajYwbVV2OXg3RDJZQT0iLCJwc2siOiJoNlZPZlBFU2cxZ3B0RDQ2cUlIT1MxNFUxeUpZb2Q5WDlzaEE4ZXVVNmtrPSIsInJrIjoiUHVyMlNCWXhGZzlTRlducCtvZW5hVHFjMVJKNlFCRW9yWkxoV0FCZlJxdz0iLCJhIjpbIjEwLjY2LjY2LjIvMzIiLCJmZDY2OjY2OjoyLzEyOCJdfQ"

    /// The golden code with `"r": value` (raw JSON) added.
    static func code(r value: String) -> String {
        var base64 = String(golden.dropFirst(CuvenPayload.prefix.count))
            .replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
        while base64.count % 4 != 0 { base64 += "=" }
        let json = String(decoding: Data(base64Encoded: base64) ?? Data(), as: UTF8.self)
        let extended = String(json.dropLast()) + ",\"r\":" + value + "}"
        return CuvenPayload.prefix + Data(extended.utf8).base64EncodedString()
            .replacingOccurrences(of: "+", with: "-").replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }

    private func dualCode() -> String { Self.code(r: "\"\(Self.link)\"") }

    // MARK: Import (three forms)

    func testATwoInOneCodeImportsOneServerWithBothProtocols() throws {
        let payload = try CuvenPayload.decode(dualCode())
        XCTAssertEqual(payload.romeLink, Self.link)
        let scanned = try ScannedConfiguration(payload: payload) { _ in Self.summary }
        let server = scanned.server
        XCTAssertTrue(server.hasBothProtocols)
        XCTAssertEqual(server.transport, .cuvenWG, "Solomon in use first")
        XCTAssertEqual(server.host, "203.0.113.10", "the card shows Solomon's address, not the entrances")
        XCTAssertEqual(server.endpoint, "203.0.113.10:443")
        let credential = try WireGuardCredential.decode(scanned.credential)
        XCTAssertEqual(credential.romeLink, Self.link, "one keychain item holds both")
        let profile = try server.defaultProfile()
        XCTAssertTrue(profile.hasBothProtocols)
        let rome = try profile.withTransport(.rome)
        XCTAssertEqual(rome.transport, .rome)
        XCTAssertNotNil(rome.wireGuard, "switching back finds Solomon")
        XCTAssertEqual(rome.https3Camouflage, profile.https3Camouflage)
        XCTAssertEqual(try VPNProfile.decode(JSONEncoder().encode(rome)), rome)
    }

    func testSolomonOnlyAndBareRomeStillImport() throws {
        let solomon = try ScannedConfiguration(payload: try CuvenPayload.decode(Self.golden)) { _ in
            XCTFail("no Rome link to summarize")
            return ""
        }
        XCTAssertFalse(solomon.server.hasBothProtocols)
        XCTAssertNil(try WireGuardCredential.decode(solomon.credential).romeLink)
        let rome = try ScannedConfiguration(romeLink: Self.link) { _ in Self.summary }
        XCTAssertEqual(rome.server.transport, .rome)
        XCTAssertFalse(rome.server.hasBothProtocols)
        XCTAssertEqual(rome.credential, Self.link)
    }

    /// core/cuvenpayload's "r" on the enroll kind (wire 792abddc): the Go package's enroll golden code
    /// with "r" added decodes with the link; a code without it is unchanged.
    func testAnEnrollCodeCarriesTheRomeLinkToo() throws {
        var root = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
        while !FileManager.default.fileExists(atPath: root.appendingPathComponent("core/cuvenpayload/testdata").path) {
            guard root.pathComponents.count > 1 else { throw XCTSkip("testdata not found") }
            root.deleteLastPathComponent()
        }
        let line = try String(contentsOf: root.appendingPathComponent("core/cuvenpayload/testdata/enroll-golden.txt"),
                              encoding: .utf8).trimmingCharacters(in: .whitespacesAndNewlines)
        guard case .multiDevice(let plain) = try CuvenPayload.decodeAny(line) else { return XCTFail("enroll kind") }
        XCTAssertNil(plain.romeLink)
        var base64 = String(line.dropFirst(CuvenPayload.prefix.count))
            .replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
        while base64.count % 4 != 0 { base64 += "=" }
        let json = String(decoding: Data(base64Encoded: base64) ?? Data(), as: UTF8.self)
        let code = CuvenPayload.prefix + Data((String(json.dropLast()) + ",\"r\":\"\(Self.link)\"}").utf8)
            .base64EncodedString().replacingOccurrences(of: "+", with: "-").replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
        guard case .multiDevice(let dual) = try CuvenPayload.decodeAny(code) else { return XCTFail("enroll kind") }
        XCTAssertEqual(dual.romeLink, Self.link)
        XCTAssertLessThanOrEqual(code.utf8.count, CuvenPayload.maximumLength, "a typical 2-in-1 code fits 2048")
    }

    /// Swift = core: every negative vector of core/cuvenpayload/testdata is refused here too, and the
    /// goldens still decode, with the "r" key added to the decoder.
    func testTheCoresVectorsStillHold() throws {
        var root = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
        while !FileManager.default.fileExists(atPath: root.appendingPathComponent("core/cuvenpayload/testdata").path) {
            guard root.pathComponents.count > 1 else { throw XCTSkip("testdata not found") }
            root.deleteLastPathComponent()
        }
        let data = root.appendingPathComponent("core/cuvenpayload/testdata")
        for file in ["invalid.txt", "enroll-invalid.txt"] {
            let lines = try String(contentsOf: data.appendingPathComponent(file), encoding: .utf8)
                .split(separator: "\n").filter { !$0.hasPrefix("#") && !$0.isEmpty }
            XCTAssertFalse(lines.isEmpty, file)
            for line in lines {
                let parts = line.split(separator: "\t", maxSplits: 1)
                guard parts.count == 2 else { continue }
                XCTAssertThrowsError(try CuvenPayload.decodeAny(String(parts[1])), "\(file) \(parts[0])")
            }
        }
        for file in ["golden.txt", "enroll-golden.txt"] {
            let line = try String(contentsOf: data.appendingPathComponent(file), encoding: .utf8)
                .trimmingCharacters(in: .whitespacesAndNewlines)
            XCTAssertNoThrow(try CuvenPayload.decodeAny(line), file)
        }
    }

    func testABadRomeLinkInAnOtherwiseValidCodeIsRefused() {
        for raw in [#""""#, #""rome1:eyJ4IjoxfQ""#, #""ROME1:eyJ4IjoxfQ ""#, #""ROME1:eyJ4IjoxfQ=""#, "1"] {
            XCTAssertThrowsError(try CuvenPayload.decode(Self.code(r: raw)), raw) {
                XCTAssertEqual($0 as? CuvenPayloadError, .field(.romeLink), raw)
            }
        }
        XCTAssertThrowsError(try CuvenPayload.decode(Self.code(r: #""not-rome""#))) {
            XCTAssertEqual($0 as? CuvenPayloadError, .field(.romeLink))
        }
        XCTAssertThrowsError(try ScannedConfiguration(payload: try CuvenPayload.decode(dualCode())) { _ in
            throw ProfileError.rome
        }) { XCTAssertEqual($0 as? ProfileError, .rome, "never the link's text") }
    }

    // MARK: Picker

    func testThePickerOffersBothOnATwoInOneServer() {
        let rows = ProtocolChoice.options(for: ProtocolCode(https3: true, transport: .cuvenWG, both: true))
        XCTAssertEqual(rows.map(\.choice), [.cuvenHTTPS3, .cuvenRome])
        XCTAssertTrue(rows.allSatisfy(\.isEnabled))
        let smart = ProtocolChoice.options(for: ProtocolCode(https3: true, transport: .cuvenWG, both: true, smartMode: true))
        XCTAssertFalse(smart[1].isEnabled, "no Rome in 智能模式")
        XCTAssertEqual(ProtocolChoice.options(for: ProtocolCode(https3: true)).count, 1, "one protocol, one row")

        let state = ProtocolSwitch.State(active: "rome", draining: "solomon", lastError: "", ok: true)
        XCTAssertEqual(ProtocolChoice.activeNote(for: .rome, state: state, switching: nil), "正在使用")
        XCTAssertEqual(ProtocolChoice.activeNote(for: .cuvenWG, state: state, switching: nil), "进行中的连接正在结束")
        XCTAssertEqual(ProtocolChoice.activeNote(for: .rome, state: nil, switching: .rome), "切换中…")
    }

    // MARK: Switch messages

    func testSwitchMessagesAndReplies() throws {
        let message = try XCTUnwrap(ProtocolSwitch.message(.rome))
        XCTAssertEqual(String(decoding: message, as: UTF8.self), "cuven.protocol.switch rome")
        XCTAssertEqual(AppMessageRoute.route(message), .switchProtocol(.rome))
        XCTAssertEqual(AppMessageRoute.route(try XCTUnwrap(ProtocolSwitch.message(.cuvenWG))), .switchProtocol(.cuvenWG))
        XCTAssertNil(ProtocolSwitch.message(.hy2))
        XCTAssertEqual(AppMessageRoute.route(Data("cuven.protocol.switch hy2".utf8)), .unknown)

        // Success: the new protocol carries new flows, the old one drains.
        let ok = try XCTUnwrap(ProtocolSwitch.State.decode(reply: ProtocolSwitch.State(
            active: "rome", draining: "solomon", lastError: "", ok: true).encoded))
        XCTAssertEqual(ok.activeTransport, .rome)
        XCTAssertEqual(ok.drainingTransport, .cuvenWG)
        // Failure: still on the old protocol, with the reason.
        let failed = try XCTUnwrap(ProtocolSwitch.State.decode(reply: ProtocolSwitch.State(
            active: "solomon", draining: "", lastError: "timeout", ok: false).encoded))
        XCTAssertEqual(failed.ok, false)
        XCTAssertEqual(failed.activeTransport, .cuvenWG)
        // The engine's own JSON (no ok), as the snapshot carries it.
        let engine = try XCTUnwrap(ProtocolSwitch.State.decode(#"{"active":"solomon","draining":"","lastError":""}"#))
        XCTAssertNil(engine.ok)
        XCTAssertNil(ProtocolSwitch.State.decode(""), "an older engine")
        XCTAssertNil(ProtocolSwitch.State.decode(reply: nil))
    }

    // MARK: Re-sign mode

    func testTheMirrorBindsATwoInOneProfile() throws {
        let scanned = try ScannedConfiguration(payload: try CuvenPayload.decode(dualCode())) { _ in Self.summary }
        let profile = try scanned.server.defaultProfile()
        let data = try JSONEncoder().encode(profile)
        let mirror = ConfigurationMirror(profile: data, credential: Data([7]), alternateProfile: nil,
                                         alternateCredential: nil, automaticFallback: false, notifications: nil,
                                         trackers: nil, mailboxKey: Data(repeating: 1, count: 32))
        let endpoint = try XCTUnwrap(mirror.endpoint)
        let start = try XCTUnwrap(StartConfiguration.resolve(provider: nil, passwordReference: Data([7]),
                                                             serverAddress: endpoint, username: mirror.username) { [mirror] })
        let read = try VPNProfile.decode(try XCTUnwrap(start.values[TunnelConfiguration.profileKey] as? Data))
        XCTAssertTrue(read.hasBothProtocols, "a re-signed install can use Rome: the link is in the bound credential")
        // A planted copy that drops Rome, or makes Rome the protocol in use, is refused.
        for planted in [try profile.withTransport(.rome)] {
            var copy = mirror
            copy.profile = try JSONEncoder().encode(planted)
            XCTAssertNil(StartConfiguration.resolve(provider: nil, passwordReference: Data([7]), serverAddress: endpoint,
                                                    username: mirror.username) { [copy] })
        }
    }
}
