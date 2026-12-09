import XCTest
@testable import Cuven

/// What the app keeps about the saved server between connections (`ServerHints`).
final class ServerHintsTests: XCTestCase {
    func testNothingKeptChangesNothing() {
        XCTAssertEqual(ServerHints.decode(nil), ServerHints())
        XCTAssertFalse(ServerHints.decode(nil).speculativeGranted, "without a grant the core never speculates")
        XCTAssertEqual(ServerHints.decode(Data("not json".utf8)), ServerHints(), "unreadable data gives the defaults")
    }

    func testAGrantRoundTrips() {
        let kept = ServerHints(speculativeGranted: true)
        XCTAssertEqual(ServerHints.decode(kept.encoded), kept)
    }
}
