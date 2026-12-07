#if canImport(Security)
import Security
import XCTest
@testable import Cuven

/// R1 P1/P2 on the keychain mirror: only this app's mirrors are ever removed (another copy of Cuven
/// may share a wildcard group), and a save puts the new mirror in place before the old one goes.
final class ConfigurationMirrorKeychainTests: XCTestCase {
    func testOnlyThisAppsMirrorsAreRemoved() {
        XCTAssertTrue(ConfigurationMirrorKeychain.isOwn(label: "dev.cuven.vpn", ownerTag: "dev.cuven.vpn"))
        XCTAssertTrue(ConfigurationMirrorKeychain.isOwn(label: nil, ownerTag: "dev.cuven.vpn"), "saved before tags")
        XCTAssertFalse(ConfigurationMirrorKeychain.isOwn(label: "com.other.cuven", ownerTag: "dev.cuven.vpn"))
    }

    func testTheNewMirrorIsInPlaceBeforeTheOldOneGoes() throws {
        var root = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
        while !FileManager.default.fileExists(atPath: root.appendingPathComponent("ios/Shared").path) {
            guard root.pathComponents.count > 1 else { throw XCTSkip("sources not found") }
            root.deleteLastPathComponent()
        }
        let source = try String(contentsOf: root.appendingPathComponent("ios/Shared/ConfigurationMirrorKeychain.swift"),
                                encoding: .utf8)
        let body = try XCTUnwrap(source.components(separatedBy: "static func write(").dropFirst().first)
            .components(separatedBy: "static func readAll").first ?? ""
        let update = try XCTUnwrap(body.range(of: "SecItemUpdate"))
        let add = try XCTUnwrap(body.range(of: "SecItemAdd"))
        let remove = try XCTUnwrap(body.range(of: "removeOwn("))
        XCTAssertLessThan(update.lowerBound, remove.lowerBound)
        XCTAssertLessThan(add.lowerBound, remove.lowerBound)
        XCTAssertFalse(body.contains("removeAll()"), "never every mirror in every group")
    }
}
#endif
