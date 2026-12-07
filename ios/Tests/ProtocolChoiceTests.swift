import XCTest
@testable import Cuven

/// The 协议 picker after Hysteria 2's removal: Cuven Solomon and Cuven Rome, one row for the scanned
/// code, no automatic fallback between protocols.
final class ProtocolChoiceTests: XCTestCase {
    func testOnlySolomonAndRomeAreOffered() {
        XCTAssertEqual(ProtocolChoice.allCases, [.cuvenHTTPS3, .cuvenTCP, .cuvenLegacyUDP, .cuvenRome])
        XCTAssertTrue(ProtocolChoice.allCases.allSatisfy { $0.transport == ($0 == .cuvenRome ? .rome : .cuvenWG) })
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
        XCTAssertEqual(ProtocolChoice.options(for: ProtocolCode(https3: false, transport: .rome)).map(\.choice), [.cuvenRome],
                       "a Rome link has one row")
        XCTAssertEqual(ProtocolChoice.concrete(transport: .rome, https3: true), .cuvenRome)
    }
}
