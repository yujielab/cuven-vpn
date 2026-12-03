import Foundation

/// 对比测试's record on disk: Application Support/Comparison.json, excluded from backup, with
/// complete file protection (readable only while the device is unlocked; the app reads it in the
/// foreground, and a write while locked fails quietly and is repeated by the next one). It holds
/// a `ComparisonRecord`: the feature id and per-arm aggregates.
struct ComparisonFileStore: ComparisonStoring {
    static let fileName = "Comparison.json"

    static func url() -> URL? {
        guard let support = try? FileManager.default.url(for: .applicationSupportDirectory, in: .userDomainMask,
                                                         appropriateFor: nil, create: true) else { return nil }
        return support.appendingPathComponent(fileName, isDirectory: false)
    }

    func load() -> Data? {
        guard let url = Self.url() else { return nil }
        return try? Data(contentsOf: url)
    }

    func save(_ data: Data) {
        guard var url = Self.url() else { return }
        do {
            try data.write(to: url, options: [.atomic, .completeFileProtection])
            var values = URLResourceValues()
            values.isExcludedFromBackup = true
            try url.setResourceValues(values)
        } catch {
            // Locked, or the disk is full: the next change writes the whole record again.
        }
    }

    func remove() {
        guard let url = Self.url() else { return }
        try? FileManager.default.removeItem(at: url)
    }
}
