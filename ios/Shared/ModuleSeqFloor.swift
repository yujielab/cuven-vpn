import Foundation

/// The extension's module seq floor (decide's N8a handoff): the seq of the module index it last
/// accepted, so a stale or replayed module item is refused (`ModulesImportWithFloor`). One number in
/// the extension's own UserDefaults, never in the keychain item the modules travel in; clearing it is
/// safe (the next import sets it again). Listed in 本机保存的内容 as 「模块索引序号（扩展）」.
struct ModuleSeqFloor {
    static let key = "moduleSeqFloor"

    let defaults: UserDefaults

    init(defaults: UserDefaults = .standard) {
        self.defaults = defaults
    }

    /// 0 the first time.
    var value: Int64 {
        Int64(max(0, defaults.integer(forKey: Self.key)))
    }

    /// Stores what the core returned; the floor never goes down.
    func store(_ floor: Int64) {
        guard floor > value else { return }
        defaults.set(Int(floor), forKey: Self.key)
    }

    func clear() {
        defaults.removeObject(forKey: Self.key)
    }
}
