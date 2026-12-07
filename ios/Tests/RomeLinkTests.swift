import XCTest
@testable import Cuven

/// Cuven Rome's `ROME1:` import (ROME-CLIENT §7): the core's secret-free summary describes the
/// server, the whole link becomes the credential, and every failure is one fixed message that never
/// contains the link.
final class RomeLinkTests: XCTestCase {
    static let link = "ROME1:eyJzZWNyZXQiOiJub3QtYS1yZWFsLWxpbmsifQ"
    static let summary = #"{"name":"tokyo-1","hosts":2,"port":443,"sni":"example.com","pinned":true,"carriers":"qt"}"#

    func testALinkBecomesARomeServerWithTheLinkAsCredential() throws {
        let scanned = try ScannedConfiguration(romeLink: Self.link) { _ in Self.summary }
        XCTAssertEqual(scanned.credential, Self.link)
        let server = scanned.server
        XCTAssertEqual(server.transport, .rome)
        XCTAssertEqual(server.host, VPNProfile.romeHost)
        XCTAssertEqual(server.port, 443)
        XCTAssertEqual(server.name, "tokyo-1")
        XCTAssertEqual(server.rome, RomeSummary(entrances: 2, sni: "example.com", pinned: true, carriers: "qt"))
        XCTAssertEqual(server.endpoint, "2 个入口 · 端口 443")
        XCTAssertEqual(server.protocolTitle, "Cuven Rome")
        XCTAssertEqual(server.certificateDetail, "example.com（并校验证书指纹）")
        XCTAssertNil(server.certificatePin)
        XCTAssertNil(server.wireGuard)

        let profile = try server.defaultProfile()
        XCTAssertEqual(profile.transport, .rome)
        XCTAssertFalse(profile.smartMode)
        XCTAssertFalse(profile.highSecurity)
        XCTAssertTrue(profile.alwaysOn)
        XCTAssertEqual(try VPNProfile.decode(JSONEncoder().encode(profile)), profile, "the summary survives a save")
        XCTAssertTrue(server.matches(profile))
    }

    func testPinOnlyLinks() throws {
        let decoded = try RomeLink.summary(#"{"name":"","hosts":1,"port":8443,"sni":"","pinned":true,"carriers":"t"}"#)
        XCTAssertNil(decoded.name)
        XCTAssertNil(decoded.summary.sni)
        XCTAssertEqual(decoded.summary.authenticationTitle, "仅证书指纹")
        XCTAssertEqual(decoded.summary.carriersTitle, "仅 TCP")
        let named = try RomeLink.summary(#"{"name":"东京\u202e","hosts":1,"port":443,"sni":"","pinned":true,"carriers":"q"}"#)
        XCTAssertNil(named.name, "a name a profile cannot hold is dropped, not shown")
        // Defence in depth beside mobilerome's own stripping: C0 controls and DEL never reach a card.
        for name in ["tokyo\n1", "\u{1B}[31mred", "a\u{7F}b", "a\u{0}b", "a\tb"] {
            let json = String(decoding: try JSONSerialization.data(withJSONObject: [
                "name": name, "hosts": 1, "port": 443, "sni": "", "pinned": true, "carriers": "q",
            ] as [String: Any]), as: UTF8.self)
            XCTAssertNil(try RomeLink.summary(json).name, name.debugDescription)
        }
    }

    func testEveryFailureIsTheFixedMessage() {
        let refused: [(String, (String) throws -> String)] = [
            ("the core refuses it", { _ in throw NSError(domain: "core", code: 1, userInfo: [NSLocalizedDescriptionKey: Self.link]) }),
            ("an empty summary", { _ in "" }),
            ("no entrances", { _ in #"{"name":"","hosts":0,"port":443,"sni":"a.example","pinned":false,"carriers":"q"}"# }),
            ("neither sni nor pin", { _ in #"{"name":"","hosts":1,"port":443,"sni":"","pinned":false,"carriers":"q"}"# }),
            ("unknown carriers", { _ in #"{"name":"","hosts":1,"port":443,"sni":"a.example","pinned":false,"carriers":"x"}"# }),
            ("port 0", { _ in #"{"name":"","hosts":1,"port":0,"sni":"a.example","pinned":false,"carriers":"q"}"# }),
        ]
        for (name, summarize) in refused {
            XCTAssertThrowsError(try ScannedConfiguration(romeLink: Self.link, summarize: summarize), name) { error in
                XCTAssertEqual(error as? ProfileError, .rome, name)
                XCTAssertEqual(error.localizedDescription, "Cuven Rome 二维码无效。", name)
                XCTAssertFalse(error.localizedDescription.contains("ROME1"), name)
            }
        }
        let long = RomeLink.prefix + String(repeating: "A", count: RomeLink.maxBytes)
        XCTAssertThrowsError(try RomeLink.decode(long) { _ in
            XCTFail("an over-long link never reaches the core")
            return Self.summary
        })
    }

    func testRomeHasHighSecurityButNotSmartMode() throws {
        let rome = RomeSummary(entrances: 1, sni: "a.example", pinned: false, carriers: "q")
        XCTAssertThrowsError(try VPNProfile(host: VPNProfile.romeHost, transport: .rome, rome: rome, smartMode: true)) {
            XCTAssertEqual($0 as? ProfileError, .romeSmart)
        }
        let strict = try VPNProfile(host: VPNProfile.romeHost, transport: .rome, rome: rome, highSecurity: true)
        XCTAssertTrue(strict.strict, "the link's entrances are always IPs, so no lookup check applies")
        XCTAssertNil(strict.certificatePin)
        XCTAssertThrowsError(try VPNProfile(host: "203.0.113.1", transport: .rome, rome: rome), "the app never holds Rome's addresses") {
            XCTAssertEqual($0 as? ProfileError, .rome)
        }
        XCTAssertThrowsError(try VPNProfile(host: VPNProfile.romeHost, transport: .rome)) {
            XCTAssertEqual($0 as? ProfileError, .rome)
        }
    }

    func testConditionsNameRome() {
        XCTAssertEqual(ExperimentalStart.conditions(transport: .rome, smartMode: false, https3: false), ["rome"])
        XCTAssertFalse(ExperimentalStart.conditions(transport: .rome, smartMode: false, https3: false).contains("cuven"),
                       "Solomon-only features stay off for Rome")
    }
}
