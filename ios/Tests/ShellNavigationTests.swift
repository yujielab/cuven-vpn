import Foundation
import XCTest
@testable import Cuven

/// SPEC11 §1: three pages in a fixed order with ⌘1–⌘3, 主屏幕 at launch, and the four sections of
/// 诊断与安全. Replaces the four-tab structure (连接, 监控, 服务器, 设置).
final class ShellNavigationTests: XCTestCase {
    func testThreePagesInOrder() {
        XCTAssertEqual(Destination.allCases, [.home, .security, .settings])
        XCTAssertEqual(Destination.allCases.map(\.title), ["主屏幕", "诊断与安全", "设置"])
        XCTAssertEqual(Destination.allCases.map(\.systemImage), ["house", "checkmark.shield", "gearshape"])
    }

    func testShortcutsAreCommandOneToThree() {
        XCTAssertEqual(Destination.allCases.map(\.shortcutDigit), ["1", "2", "3"])
        XCTAssertEqual(Set(Destination.allCases.map(\.shortcutDigit)).count, Destination.allCases.count)
    }

    func testTheAppOpensOnHome() {
        XCTAssertEqual(Destination.launch, .home)
    }

    func testSecuritySectionsInOrder() {
        XCTAssertEqual(SecuritySection.allCases, [.monitor, .diagnostics, .components, .models])
        XCTAssertEqual(SecuritySection.allCases.map(\.title), ["监控", "诊断", "安全组件", "模型"])
        XCTAssertEqual(SecuritySection.initial, .monitor)
    }

    func testStoredSectionIsRestored() {
        for section in SecuritySection.allCases {
            XCTAssertEqual(SecuritySection.restored(section.rawValue), section)
        }
        // A value from another version, or nothing stored yet, opens the first section.
        XCTAssertEqual(SecuritySection.restored(""), .monitor)
        XCTAssertEqual(SecuritySection.restored("neural"), .monitor)
    }
}
