import XCTest
@testable import Cuven

/// Hysteria 2 is no longer supported: its links are refused with the removal notice, a saved
/// Hysteria 2 configuration is recognised for removal, a Cuven Solomon one is kept with its old
/// automatic-fallback alternate's key dropped, and nothing here decodes a profile fully.
final class HysteriaRemovalTests: XCTestCase {
    func testHysteriaLinksAreRefusedWithTheNotice() {
        for link in ["hysteria2://secret@203.0.113.1:443?sni=example.com", "hy2://secret@203.0.113.1:443", "HY2://x@h:1"] {
            XCTAssertThrowsError(try ScannedCode.parse(link)) { error in
                XCTAssertEqual(error.localizedDescription, "Hysteria 2 已不再支持，请扫描 Cuven Solomon 或 Cuven Rome 的二维码")
            }
        }
        XCTAssertThrowsError(try ScannedCode.parse("https://example.com")) { error in
            XCTAssertNotEqual(error.localizedDescription, ProfileError.hysteriaRemovedText, "other text is just not a Cuven code")
        }
    }

    func testTheDefaultTransportIsCuvenSolomon() {
        XCTAssertThrowsError(try VPNProfile(host: "203.0.113.1"), "a Solomon profile needs its peer") { error in
            XCTAssertEqual(error as? ProfileError, .wireGuard)
        }
    }

    func testOnlyAnHysteriaPrimaryIsRemoved() {
        let hy2 = Data(#"{"transport":"hy2","host":"203.0.113.1"}"#.utf8)
        let cuven = Data(#"{"transport":"cuvenWG","host":"203.0.113.1"}"#.utf8)
        XCTAssertTrue(HysteriaMigration.removes([TunnelConfiguration.profileKey: hy2]))
        XCTAssertFalse(HysteriaMigration.removes([TunnelConfiguration.profileKey: cuven]))
        XCTAssertFalse(HysteriaMigration.removes([TunnelConfiguration.profileKey: Data("{}".utf8)]),
                       "no transport: not guessed")
        XCTAssertFalse(HysteriaMigration.removes([TunnelConfiguration.profileKey: Data("not json".utf8)]))
        XCTAssertFalse(HysteriaMigration.removes([:]))

        let withAlternate: [String: Any] = [TunnelConfiguration.profileKey: cuven,
                                            TunnelConfiguration.alternateProfileKey: hy2,
                                            TunnelConfiguration.alternateCredentialKey: Data([7])]
        XCTAssertFalse(HysteriaMigration.removes(withAlternate), "the Cuven Solomon primary stays")
        XCTAssertEqual(HysteriaMigration.alternateCredential(withAlternate), Data([7]), "its alternate's key goes")
        XCTAssertNil(HysteriaMigration.alternateCredential([TunnelConfiguration.profileKey: cuven]))
    }

    func testNoHysteriaConditionReachesTheCore() {
        XCTAssertFalse(ExperimentalStart.conditions(transport: .hy2, smartMode: false, https3: false).contains("hy2"))
        XCTAssertEqual(ExperimentalStart.conditions(transport: .cuvenWG, smartMode: true, https3: true),
                       ["cuven", "https3", "smart"])
    }
}
