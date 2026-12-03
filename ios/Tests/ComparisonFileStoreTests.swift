import XCTest
@testable import Cuven

/// 对比测试's record file: written through a protected temporary file, renamed over the record.
final class ComparisonFileStoreTests: XCTestCase {
    func testSaveLeavesOnlyTheRecordAndRemoveDeletesBoth() throws {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent("cuven-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: directory) }
        let store = ComparisonFileStore(directory: directory)
        let record = directory.appendingPathComponent(ComparisonFileStore.fileName)
        let temporary = directory.appendingPathComponent(ComparisonFileStore.temporaryName)
        store.save(Data("one".utf8))
        store.save(Data("two".utf8))
        XCTAssertEqual(store.load(), Data("two".utf8))
        XCTAssertFalse(FileManager.default.fileExists(atPath: temporary.path), "no temporary file is left")
        try Data("stale".utf8).write(to: temporary)
        store.remove()
        XCTAssertFalse(FileManager.default.fileExists(atPath: record.path))
        XCTAssertFalse(FileManager.default.fileExists(atPath: temporary.path))
    }

    func testAFailedSaveLeavesNoTemporaryFile() {
        let missing = FileManager.default.temporaryDirectory.appendingPathComponent("cuven-missing-\(UUID().uuidString)")
        let store = ComparisonFileStore(directory: missing)
        store.save(Data("x".utf8))
        XCTAssertNil(store.load())
        XCTAssertFalse(FileManager.default.fileExists(atPath: missing.appendingPathComponent(ComparisonFileStore.temporaryName).path))
    }
}
