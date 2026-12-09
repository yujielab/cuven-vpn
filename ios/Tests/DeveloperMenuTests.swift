import XCTest
@testable import Cuven

/// 设置 › 关于 › 版本: seven taps show 开发者, and the flag that keeps it is a declared preference.
final class DeveloperMenuTests: XCTestCase {
    func testSevenTapsUnlock() {
        XCTAssertFalse(DeveloperMenu.unlocks(afterTaps: 0))
        XCTAssertFalse(DeveloperMenu.unlocks(afterTaps: 6))
        XCTAssertTrue(DeveloperMenu.unlocks(afterTaps: 7))
        XCTAssertTrue(DeveloperMenu.unlocks(afterTaps: 8))
    }

    func testTheFlagIsInTheStorageManifest() {
        XCTAssertEqual(StorageManifest.defaultsKey(named: DeveloperMenu.storageKey)?.site, .app)
    }
}
