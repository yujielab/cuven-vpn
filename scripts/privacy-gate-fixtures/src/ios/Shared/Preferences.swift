import Foundation

struct PreferencesStore {
    static let storageKey = "Preferences"
    private let defaults: UserDefaults

    init(defaults: UserDefaults = .standard) { self.defaults = defaults }

    func load() -> Data? { defaults.data(forKey: Self.storageKey) }
}

struct PreferenceLog {
    static let storageKey = "PreferenceLog"
    private let defaults: UserDefaults

    init(defaults: UserDefaults = .standard) { self.defaults = defaults }

    func clear() { defaults.removeObject(forKey: Self.storageKey) }
}
