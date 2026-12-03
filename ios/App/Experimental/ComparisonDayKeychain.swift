import Foundation
import Security

/// The key of 对比测试's day tokens (ComparisonRecorder): a generic password of its own service in
/// this app's private access group `<team>.<bundle id>` (never the shared group the extension and
/// other copies of the app use, so one copy can never read or delete another's key), its account
/// naming the bundle identifier too; readable only while the device is unlocked, on this device
/// only, never synchronized. It exists only while a run does. That the item lands in the private
/// group is a device-only check (G-list in handoff/app.md).
struct ComparisonDayKeychain: ComparisonDayKeyStoring {
    static let service = "dev.cuven.vpn.comparison"

    /// The private group, worked out once; nil when the keychain cannot tell (then no key is
    /// stored and the run keeps its key in memory only).
    private static let group: String? = try? KeychainCredential.privateAccessGroup(service: service)

    private var query: [String: Any]? {
        guard let group = Self.group, let bundle = Bundle.main.bundleIdentifier else { return nil }
        return [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: Self.service,
            kSecAttrAccount as String: "day." + bundle,
            kSecAttrAccessGroup as String: group,
            kSecAttrSynchronizable as String: false,
        ]
    }

    func load() -> Data? {
        guard var query else { return nil }
        query[kSecReturnData as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne
        var result: CFTypeRef?
        guard SecItemCopyMatching(query as CFDictionary, &result) == errSecSuccess,
              let data = result as? Data, data.count == 32 else { return nil }
        return data
    }

    func create() -> Data? {
        guard var item = query else { return nil }
        remove()
        let key = ComparisonRecorder.randomKey()
        item[kSecValueData as String] = key
        item[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
        guard SecItemAdd(item as CFDictionary, nil) == errSecSuccess else { return nil }
        return key
    }

    func remove() {
        guard let query else { return }
        SecItemDelete(query as CFDictionary)
    }
}
