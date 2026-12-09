import XCTest
@testable import Cuven

/// The upgrade cleanup of 实验性功能 and 对比测试 (`LegacyCleanup`), .
final class LegacyCleanupTests: XCTestCase {
    func testRemovesTheComparisonFilesAndTheDeveloperFlag() throws {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString, isDirectory: true)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: directory) }
        for name in StorageManifest.Retired.comparisonFiles + ["servers.json"] {
            try Data("x".utf8).write(to: directory.appendingPathComponent(name))
        }
        let suite = "LegacyCleanupTests-" + UUID().uuidString
        let defaults = try XCTUnwrap(UserDefaults(suiteName: suite))
        defer { defaults.removePersistentDomain(forName: suite) }
        defaults.set(true, forKey: StorageManifest.Retired.developerFlag)

        LegacyCleanup.run(defaults: defaults, directory: directory)

        let left = try FileManager.default.contentsOfDirectory(atPath: directory.path)
        XCTAssertEqual(left, ["servers.json"], "only the retired files go")
        XCTAssertNil(defaults.object(forKey: StorageManifest.Retired.developerFlag))
        // Nothing left to remove is not an error.
        LegacyCleanup.run(defaults: defaults, directory: directory)
    }
}
