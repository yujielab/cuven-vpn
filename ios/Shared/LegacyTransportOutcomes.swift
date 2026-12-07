import Foundation

/// The per-protocol success and failure counts smart mode kept in the extension's defaults to pick
/// between Cuven Solomon and Hysteria 2. Hysteria 2 is no longer supported, so nothing records them;
/// the extension removes the old key at every start.
enum LegacyTransportOutcomes {
    static let storageKey = "AdaptiveTransportOutcomes"

    static func remove(from defaults: UserDefaults = .standard) {
        defaults.removeObject(forKey: storageKey)
    }
}
