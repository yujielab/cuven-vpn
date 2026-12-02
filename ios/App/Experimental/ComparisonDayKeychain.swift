import Foundation
import Security

/// The key of 对比测试's day tokens (ComparisonRecorder): a generic password of its own service,
/// readable only while the device is unlocked, on this device only, never synchronized and never in
/// a shared access group. It exists only while a run does.
struct ComparisonDayKeychain: ComparisonDayKeyStoring {
    static let service = "dev.cuven.vpn.comparison"
    static let account = "day"

    private var query: [String: Any] {
        [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: Self.service,
            kSecAttrAccount as String: Self.account,
            kSecAttrSynchronizable as String: false,
        ]
    }

    func load() -> Data? {
        var query = query
        query[kSecReturnData as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne
        var result: CFTypeRef?
        guard SecItemCopyMatching(query as CFDictionary, &result) == errSecSuccess,
              let data = result as? Data, data.count == 32 else { return nil }
        return data
    }

    func create() -> Data? {
        remove()
        let key = ComparisonRecorder.randomKey()
        var item = query
        item[kSecValueData as String] = key
        item[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
        guard SecItemAdd(item as CFDictionary, nil) == errSecSuccess else { return nil }
        return key
    }

    func remove() {
        SecItemDelete(query as CFDictionary)
    }
}
