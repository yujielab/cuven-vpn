import Foundation

// 实验性功能 at tunnel start (ROADMAP16 decision 30): which experimental features one connection
// runs with. The extension hands the list to the core's `ExperimentalSet` before the engine starts;
// the core ignores ids it does not have, so a list can never turn on something this build lacks.

extension TunnelConfiguration {
    /// startVPNTunnel option key: experimental feature ids, comma-separated, to turn on for this
    /// connection only, on top of the saved configuration's. 对比测试's arm B; the app passes it
    /// only for connections it starts itself.
    static let experimentsKey = "cuven.experiments"
}

enum ExperimentalStart {
    /// The longest option value the extension reads; ids are short tokens.
    static let maxLength = 512

    /// The ids of the start option `value`: comma-separated tokens of letters, digits and "-",
    /// without repeats, in order. Anything else (too long, other characters) is dropped, so a
    /// malformed option turns nothing on.
    static func ids(fromOption value: Any?) -> [String] {
        guard let text = value as? String, text.utf8.count <= maxLength else { return [] }
        var seen = Set<String>()
        return text.split(separator: ",").compactMap { part in
            let id = part.trimmingCharacters(in: .whitespaces)
            guard !id.isEmpty, id.unicodeScalars.allSatisfy(isTokenScalar), seen.insert(id).inserted else { return nil }
            return id
        }
    }

    /// The core's `ExperimentalSet` arguments for a connection: the saved ids and the option's arm
    /// ids, kept apart so the core can hold arm ids to its stricter rule.
    static func coreArguments(saved: [String], option: Any?) -> (saved: String, arm: String) {
        (saved.joined(separator: ","), ids(fromOption: option).joined(separator: ","))
    }

    private static func isTokenScalar(_ scalar: Unicode.Scalar) -> Bool {
        switch scalar {
        case "a"..."z", "A"..."Z", "0"..."9", "-": true
        default: false
        }
    }
}
