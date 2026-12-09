import Foundation
import XCTest
@testable import Cuven

/// APP.md: two pages in a fixed order with ⌘1–⌘2, 主屏幕 at launch, and the three sections of
/// 设置 › 诊断. Replaces the three-page structure (主屏幕, 诊断与安全, 设置).
final class ShellNavigationTests: XCTestCase {
    func testTwoPagesInOrder() {
        XCTAssertEqual(Destination.allCases, [.home, .settings])
        XCTAssertEqual(Destination.allCases.map(\.title), ["主屏幕", "设置"])
        XCTAssertEqual(Destination.allCases.map(\.systemImage), ["house", "gearshape"])
    }

    func testShortcutsAreCommandOneToTwo() {
        XCTAssertEqual(Destination.allCases.map(\.shortcutDigit), ["1", "2"])
        XCTAssertEqual(Set(Destination.allCases.map(\.shortcutDigit)).count, Destination.allCases.count)
    }

    func testTheAppOpensOnHome() {
        XCTAssertEqual(Destination.launch, .home)
    }

    func testDiagnosticsSectionsInOrder() {
        XCTAssertEqual(SecuritySection.allCases, [.diagnostics, .components, .models])
        XCTAssertEqual(SecuritySection.allCases.map(\.title), ["诊断", "安全组件", "模型"])
        XCTAssertEqual(SecuritySection.initial, .diagnostics)
    }

    func testStoredSectionIsRestored() {
        for section in SecuritySection.allCases {
            XCTAssertEqual(SecuritySection.restored(section.rawValue), section)
        }
        // A value from another version (「monitor」 from before 监控 moved to 主屏幕 included), or
        // nothing stored yet, opens the first section.
        XCTAssertEqual(SecuritySection.restored(""), .diagnostics)
        XCTAssertEqual(SecuritySection.restored("monitor"), .diagnostics)
        XCTAssertEqual(SecuritySection.restored("neural"), .diagnostics)
    }
}
