import XCTest
@testable import Cuven

/// mobileexempt.Risk's JSON (core/mobileexempt/exempt.go) as the 例外网络 pages read it.
final class ExemptionRiskTests: XCTestCase {
    func testDecodesFlagsAndTheUnavailableModel() {
        let risk = ExemptionRisk.decode(#"{"flags":[{"code":"dga","detail":"bigramNLL"},{"code":"typo","detail":"apple.com"}]}"#)
        XCTAssertEqual(risk.flags.map(\.code), ["dga", "typo"])
        XCTAssertEqual(risk.flags.first?.detail, "bigramNLL")
        XCTAssertTrue(risk.risky)
        XCTAssertFalse(risk.modelUnavailable, "omitted when the check ran")
        let off = ExemptionRisk.decode(#"{"flags":[],"modelUnavailable":true}"#)
        XCTAssertFalse(off.risky)
        XCTAssertTrue(off.modelUnavailable)
    }

    func testMalformedWarnsAboutNothing() {
        XCTAssertEqual(ExemptionRisk.decode("not json"), .none)
        XCTAssertEqual(ExemptionRisk.decode("{}"), .none)
    }
}
