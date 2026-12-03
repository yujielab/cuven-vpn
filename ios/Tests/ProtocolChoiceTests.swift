import XCTest
@testable import Cuven

final class ProtocolChoiceTests: XCTestCase {
    func testDeriveChoice() {
        let table: [(VPNTransport?, Bool, Bool, ProtocolChoice)] = [
            (.cuvenWG, true, false, .cuvenHTTPS3),
            (.cuvenWG, false, false, .cuvenLegacyUDP),
            (.hy2, false, false, .hysteria2),
            // HY2 has no HTTPS/3 carrier; the flag never applies to it.
            (.hy2, true, false, .hysteria2),
            (.cuvenWG, true, true, .automatic),
            (.hy2, false, true, .automatic),
            (nil, false, false, .automatic),
        ]
        for (primary, https3, fallback, expected) in table {
            XCTAssertEqual(
                ProtocolChoice.derive(primary: primary, https3: https3, fallbackActive: fallback), expected,
                "\(String(describing: primary)) https3=\(https3) fallback=\(fallback)"
            )
        }
    }

    func testSingleCodeOffersAutomaticDisabled() {
        let options = ProtocolChoice.options(for: [ProtocolCode(transport: .cuvenWG, https3: true)], fallbackAllowed: false)
        XCTAssertEqual(options.map(\.choice), [.automatic, .cuvenHTTPS3])
        XCTAssertEqual(options[0].reason, ProtocolChoice.singleProtocolReason)
        XCTAssertNil(options[1].reason)
        XCTAssertFalse(options.contains { $0.choice == .cuvenTCP })
    }

    func testTwoCodesWithFallbackEnableAutomatic() {
        let codes = [ProtocolCode(transport: .hy2, https3: false), ProtocolCode(transport: .cuvenWG, https3: true)]
        let options = ProtocolChoice.options(for: codes, fallbackAllowed: true)
        // Cuven Solomon is listed before Hysteria 2 whichever is the primary.
        XCTAssertEqual(options.map(\.choice), [.automatic, .cuvenHTTPS3, .hysteria2])
        XCTAssertTrue(options.allSatisfy(\.isEnabled))
    }

    func testTwoCodesThatDoNotPairExplainWhy() {
        let codes = [ProtocolCode(transport: .cuvenWG, https3: true), ProtocolCode(transport: .hy2, https3: false)]
        let options = ProtocolChoice.options(for: codes, fallbackAllowed: false)
        XCTAssertEqual(options.first?.reason, ProtocolChoice.pairingReason)
        XCTAssertEqual(options.count, 3)
    }

    func testFallbackFlagNeedsTwoProtocols() {
        let options = ProtocolChoice.options(for: [ProtocolCode(transport: .hy2, https3: false)], fallbackAllowed: true)
        XCTAssertEqual(options.first?.reason, ProtocolChoice.singleProtocolReason)
    }

    func testLegacyCodeAndSmartModeNote() {
        let codes = [
            ProtocolCode(transport: .cuvenWG, https3: false),
            ProtocolCode(transport: .hy2, https3: false, turnsOffSmartMode: true),
        ]
        let options = ProtocolChoice.options(for: codes, fallbackAllowed: false)
        XCTAssertEqual(options.map(\.choice), [.automatic, .cuvenLegacyUDP, .hysteria2])
        XCTAssertTrue(options[2].detail.hasSuffix(ProtocolChoice.domainSmartModeNote))
        XCTAssertFalse(options[1].detail.contains(ProtocolChoice.domainSmartModeNote))
    }

    func testNoCodesOffersOnlyAutomatic() {
        let options = ProtocolChoice.options(for: [], fallbackAllowed: false)
        XCTAssertEqual(options.map(\.choice), [.automatic])
        XCTAssertNotNil(options[0].reason)
    }

    func testTCPFallbackDetail() {
        // SPEC4: the core falls back to TLS over TCP by itself; TCP is never a separate option.
        XCTAssertTrue(CoreFeatures.tcpFallback)
        XCTAssertEqual(ProtocolChoice.cuvenHTTPS3.detail, "默认先用 HTTP/3（QUIC），网络阻断或限制 UDP 时自动改用 TCP 443 上的 TLS；可在「传输方式」中更改。")
        let codes = [ProtocolCode(transport: .cuvenWG, https3: true), ProtocolCode(transport: .hy2, https3: false)]
        XCTAssertFalse(ProtocolChoice.options(for: codes, fallbackAllowed: true).contains { $0.choice == .cuvenTCP })
    }

    func testUserFacingNames() {
        XCTAssertEqual(VPNTransport.cuvenWG.title, "Cuven Solomon")
        XCTAssertEqual(VPNTransport.hy2.title, "Hysteria 2")
        XCTAssertEqual(ProtocolChoice.cuvenHTTPS3.title, "Cuven Solomon · HTTPS/3")
        XCTAssertEqual(ProtocolChoice.cuvenTCP.transport, .cuvenWG)
        XCTAssertNil(ProtocolChoice.automatic.transport)
    }
}
