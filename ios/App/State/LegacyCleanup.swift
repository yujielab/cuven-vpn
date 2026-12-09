import Foundation
import Security

/// Deletes what 实验性功能 and 对比测试 stored in earlier versions (`StorageManifest.Retired`). It runs
/// at every launch and does nothing once the items are gone, so a delete that failed (the device was
/// locked) is repeated by the next launch. The profile's own fields are dropped by `VPNProfile`, which
/// no longer reads or writes them: the next save of the configuration leaves them out.
enum LegacyCleanup {
    static func run(defaults: UserDefaults = .standard,
                    directory: URL? = try? FileManager.default.url(for: .applicationSupportDirectory,
                                                                    in: .userDomainMask, appropriateFor: nil,
                                                                    create: false)) {
        defaults.removeObject(forKey: StorageManifest.Retired.developerFlag)
        removeFiles(in: directory)
        removeKey()
    }

    /// 对比测试's record and its temporary file.
    static func removeFiles(in directory: URL?) {
        guard let directory else { return }
        for name in StorageManifest.Retired.comparisonFiles {
            try? FileManager.default.removeItem(at: directory.appendingPathComponent(name, isDirectory: false))
        }
    }

    /// 对比测试's day key, in whichever of the app's keychain groups holds it.
    static func removeKey() {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: StorageManifest.Retired.comparisonKeychainService,
            kSecAttrSynchronizable as String: kSecAttrSynchronizableAny,
        ]
        SecItemDelete(query as CFDictionary)
    }
}
