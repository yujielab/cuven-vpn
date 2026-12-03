import Foundation

enum ModuleDirectory {
    static func url(_ base: URL) throws -> URL {
        let directory = base.appendingPathComponent("Modules", isDirectory: true)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true,
                                                attributes: [.protectionKey: FileProtectionType.complete])
        return directory
    }

    static func save(_ data: Data, to url: URL) throws {
        try data.write(to: url, options: [.atomic, .completeFileProtection])
    }

    static let session = URLSession(configuration: .ephemeral)
}
