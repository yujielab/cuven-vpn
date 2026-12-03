import Foundation

// The reviewed move (REVIEWED_WRITES): the temporary file is written with complete protection, then renamed.
func saveComparison(_ data: Data, to url: URL) throws {
    let temporary = url.appendingPathExtension("tmp")
    try data.write(to: temporary, options: [.atomic, .completeFileProtection])
    _ = rename(temporary.path, url.path)
}

// A Swift method named like a POSIX call, with a labelled first argument, is not a file write.
struct Legend {
    func link(encrypted: Bool) -> String { encrypted ? "a" : "b" }
    var text: String { link(encrypted: true) }
}
