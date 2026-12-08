import Foundation
import Security

/// The ConfigurationMirror's keychain item: a generic password in the credential's access group,
/// after first unlock, this device only, never synchronized. The extension finds it without
/// knowing the group (a query without kSecAttrAccessGroup searches every group it is entitled to).
enum ConfigurationMirrorKeychain {
    static let service = "dev.cuven.vpn.config-mirror"
    static let account = "current"

    /// Replaces this app's mirror in `accessGroup`, tagged with the app's owner tag (as credentials
    /// are). The new copy is in place before an older one goes (R1 P2): updated in place when the group
    /// holds one, else added; only then are this app's copies in other groups removed. A failure
    /// leaves the previous mirror.
    @discardableResult
    static func write(_ mirror: ConfigurationMirror, accessGroup: String,
                      ownerTag: String? = KeychainCredential.ownerTag) -> Bool {
        guard let data = mirror.encoded, data.count <= ConfigurationMirror.maxBytes else { return false }
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecAttrAccessGroup as String: accessGroup,
            kSecAttrSynchronizable as String: false,
        ]
        var changes: [String: Any] = [kSecValueData as String: data]
        if let ownerTag { changes[kSecAttrLabel as String] = ownerTag }
        var status = SecItemUpdate(query as CFDictionary, changes as CFDictionary)
        if status == errSecItemNotFound {
            var item = query
            item.merge(changes) { _, new in new }
            item[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
            status = SecItemAdd(item as CFDictionary, nil)
        }
        guard status == errSecSuccess else { return false }
        // One mirror of this app's only, whatever group an earlier save used.
        removeOwn(ownerTag: ownerTag, keepingGroup: accessGroup)
        return true
    }

    /// Every mirror in any group this process can reach (a wildcard group may hold another app's
    /// too): the caller takes only one that matches its configuration.
    static func readAll() -> [ConfigurationMirror] {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecReturnPersistentRef as String: true,
            kSecMatchLimit as String: kSecMatchLimitAll,
        ]
        var result: CFTypeRef?
        guard SecItemCopyMatching(query as CFDictionary, &result) == errSecSuccess,
              let references = result as? [Data] else { return [] }
        return references.prefix(16).compactMap { reference in
            let one: [String: Any] = [
                kSecValuePersistentRef as String: reference,
                kSecReturnData as String: true,
                kSecMatchLimit as String: kSecMatchLimitOne,
            ]
            var data: CFTypeRef?
            guard SecItemCopyMatching(one as CFDictionary, &data) == errSecSuccess, let bytes = data as? Data else { return nil }
            return ConfigurationMirror.decode(bytes)
        }
    }

    /// 删除配置和密钥 and a launch without any configuration: this app's mirrors in every group it can
    /// reach (R1 P1). Another copy of Cuven under another bundle identifier may share a wildcard
    /// group; its mirrors carry its own tag and stay.
    static func removeAll() {
        removeOwn(ownerTag: KeychainCredential.ownerTag, keepingGroup: nil)
    }

    /// Whether `write`/`removeAll` treat an item tagged `label` as this app's: its own tag, or none
    /// (a mirror saved before tags, which only this app's earlier versions wrote).
    static func isOwn(label: String?, ownerTag: String?) -> Bool {
        label == nil || label == ownerTag
    }

    /// Removes this app's mirrors, except the one in `keepingGroup`. Reads attributes only.
    static func removeOwn(ownerTag: String?, keepingGroup: String?) {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecReturnAttributes as String: true,
            kSecReturnPersistentRef as String: true,
            kSecMatchLimit as String: kSecMatchLimitAll,
        ]
        var result: CFTypeRef?
        guard SecItemCopyMatching(query as CFDictionary, &result) == errSecSuccess,
              let items = result as? [[String: Any]] else { return }
        for item in items {
            guard let reference = item[kSecValuePersistentRef as String] as? Data,
                  isOwn(label: item[kSecAttrLabel as String] as? String, ownerTag: ownerTag) else { continue }
            if let keepingGroup, item[kSecAttrAccessGroup as String] as? String == keepingGroup { continue }
            SecItemDelete([kSecValuePersistentRef as String: reference] as CFDictionary)
        }
    }
}
