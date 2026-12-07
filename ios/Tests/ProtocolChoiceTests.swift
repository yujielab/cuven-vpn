import XCTest
@testable import Cuven

/// The 协议 picker after Hysteria 2's removal: Cuven Solomon only (Cuven Rome joins as another
/// choice), no automatic fallback between protocols.
final class ProtocolChoiceTests: XCTestCase {
    func testOnlyCuvenSolomonIsOffered() {
        XCTAssertEqual(ProtocolChoice.allCases, [.cuvenHTTPS3, .cuvenTCP, .cuvenLegacyUDP])
        XCTAssertTrue(ProtocolChoice.allCases.allSatisfy { $0.transport == .cuvenWG })
        XCTAssertFalse(ProtocolChoice.allCases.contains { $0.title.contains("Hysteria") || $0.title.contains("自动") })
    }

    func testTheScannedCodeIsTheOnlyRow() {
        XCTAssertEqual(ProtocolChoice.options(for: nil), [], "no code, no rows")
        let https3 = ProtocolChoice.options(for: ProtocolCode(https3: true))
        XCTAssertEqual(https3.map(\.choice), [.cuvenHTTPS3])
        XCTAssertTrue(https3.allSatisfy(\.isEnabled))
        XCTAssertEqual(ProtocolChoice.options(for: ProtocolCode(https3: false)).map(\.choice), [.cuvenLegacyUDP],
                       "an early version's raw UDP code")
        XCTAssertEqual(ProtocolChoice.concrete(https3: true), .cuvenHTTPS3)
    }
}
