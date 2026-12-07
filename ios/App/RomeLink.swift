import Foundation

/// Cuven Rome's `ROME1:` link as the app sees it (ROME-CLIENT §7): the core decodes it and returns a
/// secret-free summary (core/mobilerome's `LinkSummary`). The app keeps
/// the whole link only as the keychain credential and never shows, logs or echoes its text.
enum RomeLink {
    static let prefix = "ROME1:"
    /// The format's bound; a longer text is refused before the core sees it.
    static let maxBytes = 2048

    struct Decoded: Equatable {
        let name: String?
        let port: Int
        let summary: RomeSummary
    }

    /// Decodes `link` (already trimmed) with `summarize`. Every failure is `ProfileError.rome`.
    static func decode(_ link: String, summarize: (String) throws -> String) throws -> Decoded {
        guard link.utf8.starts(with: prefix.utf8), link.utf8.count <= maxBytes else { throw ProfileError.rome }
        let json: String
        do { json = try summarize(link) } catch { throw ProfileError.rome }
        return try summary(json)
    }

    /// The core's JSON: {"name", "hosts", "port", "sni", "pinned", "carriers"}. Unknown keys are
    /// ignored; a missing or out-of-range field is `ProfileError.rome`.
    static func summary(_ json: String) throws -> Decoded {
        struct Wire: Decodable {
            let name: String
            let hosts: Int
            let port: Int
            let sni: String
            let pinned: Bool
            let carriers: String
        }
        guard let wire = try? JSONDecoder().decode(Wire.self, from: Data(json.utf8)),
              (1...65535).contains(wire.port) else { throw ProfileError.rome }
        let summary = try RomeSummary(
            entrances: wire.hosts, sni: wire.sni.isEmpty ? nil : wire.sni, pinned: wire.pinned, carriers: wire.carriers
        ).validated()
        // A display name a profile cannot hold (VPNProfile.isName: ASCII letters, digits, ".", "_",
        // "-"; so never a C0 control, DEL or a bidi control, whatever mobilerome strips) is dropped,
        // not a reason to refuse the link; the card then shows a placeholder.
        return Decoded(name: VPNProfile.isName(wire.name) ? wire.name : nil, port: wire.port, summary: summary)
    }
}
