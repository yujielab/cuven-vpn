import Foundation

/// Where module updates come from (SPEC11 §3.2, §3.5): one base URL holding `index.json`,
/// `index.json.sig` and `packages/…`. The URL is the core's `ModulesSourceDefault()`, a single
/// constant in core/modules, so moving the source to Cloudflare R2 changes nothing here.
struct ModuleSource: Equatable, Sendable {
    /// Size caps (core/modules: the index ≤ 256 KB, a package ≤ 8 MB, a signature ≤ 1 KB).
    static let maxIndexBytes = 256 << 10
    static let maxSignatureBytes = 1 << 10
    static let maxPackageBytes = 8 << 20

    let base: URL

    /// nil unless `base` is an https URL with a host; the base path always ends with "/".
    init?(_ string: String) {
        let text = string.hasSuffix("/") ? string : string + "/"
        guard let url = URL(string: text), url.scheme?.lowercased() == "https", let host = url.host, !host.isEmpty
        else { return nil }
        base = url
    }

    var indexURL: URL { base.appendingPathComponent("index.json") }
    var signatureURL: URL { base.appendingPathComponent("index.json.sig") }

    /// 模块来源 on the page: the host only (VISUAL11: no paths, hashes or keys on primary surfaces).
    var host: String { base.host ?? "" }

    /// The package's URL for a file path from the verified index, or nil when the path is not a
    /// plain `packages/<name>` (no "..", no scheme, no query), so a signed index cannot point the
    /// download anywhere else.
    func packageURL(file: String) -> URL? {
        guard Self.isPackagePath(file) else { return nil }
        return base.appendingPathComponent(file)
    }

    /// `packages/` followed by 1–96 of `[a-z0-9._-]`, starting with a letter or digit, without "..":
    /// the same rule core/modules applies to index entries.
    static func isPackagePath(_ file: String) -> Bool {
        let prefix = "packages/"
        guard file.hasPrefix(prefix), !file.contains("..") else { return false }
        let name = file.dropFirst(prefix.count)
        guard (1...96).contains(name.count), let first = name.unicodeScalars.first,
              isLowerAlphanumeric(first) else { return false }
        return name.unicodeScalars.allSatisfy { isLowerAlphanumeric($0) || $0 == "." || $0 == "_" || $0 == "-" }
    }

    private static func isLowerAlphanumeric(_ scalar: Unicode.Scalar) -> Bool {
        ("a"..."z").contains(scalar) || ("0"..."9").contains(scalar)
    }

    /// The `file` of `id` at `version` in index bytes the core has just verified. The core's
    /// check result does not carry the path, so it is read here from the same bytes; the core
    /// verifies the package's size and SHA-256 against the signed entry when it is staged.
    static func packageFile(id: String, version: Int64, inIndex index: Data) -> String? {
        struct Index: Decodable {
            struct Entry: Decodable {
                let id: String
                let version: Int64
                let file: String
            }
            let modules: [Entry]
        }
        guard let parsed = try? JSONDecoder().decode(Index.self, from: index) else { return nil }
        return parsed.modules.first { $0.id == id && $0.version == version }?.file
    }
}
