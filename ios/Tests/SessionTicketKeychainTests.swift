#if canImport(Security)
import Security
#endif
import XCTest
@testable import Cuven

/// DECISIONS.md #7: the TLS session ticket item is never synchronized, readable after the first
/// unlock on this device only, bounded, listed in the storage manifest, and removed with the other
/// items by 删除配置和密钥.
final class SessionTicketKeychainTests: XCTestCase {
    func testTheItemIsNeverSynchronizedAndStaysOnThisDevice() {
        let store = SessionTicketKeychain(accessGroup: "group.test")
        XCTAssertEqual(store.query[kSecAttrSynchronizable as String] as? Bool, false)
        XCTAssertEqual(store.query[kSecAttrAccessGroup as String] as? String, "group.test")
        let added = store.addition(Data([1, 2, 3]))
        XCTAssertEqual(added[kSecAttrSynchronizable as String] as? Bool, false)
        XCTAssertEqual(added[kSecAttrAccessible as String] as? String,
                       kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly as String)
        XCTAssertEqual(added[kSecValueData as String] as? Data, Data([1, 2, 3]))
    }

    func testTheManifestListsItAsASecret() throws {
        for service in [SessionTicketKeychain.service, SessionTicketKeychain.romeService] {
            let row = try XCTUnwrap(StorageManifest.keychainService(service))
            XCTAssertEqual(row.holds, .secret)
            XCTAssertEqual(row.accessibility, .afterFirstUnlockThisDeviceOnly)
        }
    }

    func testTheRomeItemIsASeparateItemOfTheSameKind() {
        let store = SessionTicketKeychain.rome(accessGroup: "group.test")
        XCTAssertEqual(store.query[kSecAttrService as String] as? String, "dev.cuven.vpn.rome-tickets")
        XCTAssertEqual(store.query[kSecAttrSynchronizable as String] as? Bool, false)
        XCTAssertEqual(store.addition(Data([1]))[kSecAttrAccessible as String] as? String,
                       kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly as String)
        XCTAssertEqual(SessionTicketKeychain(accessGroup: "g").query[kSecAttrService as String] as? String,
                       SessionTicketKeychain.service)
    }

    /// 删除配置和密钥 (and a launch without any configuration) removes the item in every access group:
    /// the removal names the service only.
    func testRemovalCoversEveryAccessGroup() throws {
        let removal = SessionTicketKeychain.removalQuery
        XCTAssertEqual(removal[kSecAttrService as String] as? String, SessionTicketKeychain.service)
        XCTAssertNil(removal[kSecAttrAccessGroup as String])
        XCTAssertNil(removal[kSecAttrAccount as String])
        var root = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
        while !FileManager.default.fileExists(atPath: root.appendingPathComponent("ios/App").path) {
            guard root.pathComponents.count > 1 else { throw XCTSkip("sources not found") }
            root.deleteLastPathComponent()
        }
        let source = try String(contentsOf: root.appendingPathComponent("ios/App/VPNController.swift"), encoding: .utf8)
        XCTAssertEqual(source.components(separatedBy: "SessionTicketKeychain.removeAll()").count - 1, 3,
                       "the removal paths of VPNController (no configuration, 删除配置和密钥, a removed Hysteria 2 configuration) remove the tickets")
        let rome = SessionTicketKeychain.removalQuery(service: SessionTicketKeychain.romeService)
        XCTAssertEqual(rome[kSecAttrService as String] as? String, "dev.cuven.vpn.rome-tickets")
        XCTAssertNil(rome[kSecAttrAccessGroup as String])
        let shared = try String(contentsOf: root.appendingPathComponent("ios/Shared/SessionTicketKeychain.swift"), encoding: .utf8)
        XCTAssertTrue(shared.contains("for service in [service, romeService, hintsService, alternatesService]"), "removeAll removes Rome's and the hints item too")
    }

    func testTheBoundIsTheCoresExportAndTheProfileKey() {
        XCTAssertEqual(SessionTicketKeychain.maxBytes, 16 * 1024 + 32)
    }
}
