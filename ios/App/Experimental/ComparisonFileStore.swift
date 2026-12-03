import Foundation

/// 对比测试's record on disk: Application Support/Comparison.json, excluded from backup, with
/// complete file protection (readable only while the device is unlocked; the app reads it in the
/// foreground, and a write while locked fails quietly and is repeated by the next one). It holds
/// a `ComparisonRecord`: the feature id and per-arm aggregates.
struct ComparisonFileStore: ComparisonStoring {
    static let fileName = "Comparison.json"

    /// The folder: Application Support, or a test's.
    var directory: URL? = try? FileManager.default.url(for: .applicationSupportDirectory, in: .userDomainMask,
                                                       appropriateFor: nil, create: true)

    var url: URL? { directory?.appendingPathComponent(Self.fileName, isDirectory: false) }

    func load() -> Data? {
        guard let url else { return nil }
        return try? Data(contentsOf: url)
    }

    /// Written first, with its protection and backup exclusion, then renamed over the record, so
    /// the record never exists without them (a rename keeps both).
    static let temporaryName = fileName + ".tmp"

    func save(_ data: Data) {
        guard let url else { return }
        var temporary = url.deletingLastPathComponent().appendingPathComponent(Self.temporaryName, isDirectory: false)
        do {
            try data.write(to: temporary, options: [.completeFileProtection])
            var values = URLResourceValues()
            values.isExcludedFromBackup = true
            try temporary.setResourceValues(values)
            guard rename(temporary.path, url.path) == 0 else {
                try? FileManager.default.removeItem(at: temporary)
                return
            }
        } catch {
            // Locked, or the disk is full: the next change writes the whole record again.
            try? FileManager.default.removeItem(at: temporary)
        }
    }

    func remove() {
        guard let url else { return }
        try? FileManager.default.removeItem(at: url)
        try? FileManager.default.removeItem(at: url.deletingLastPathComponent().appendingPathComponent(Self.temporaryName))
    }
}
