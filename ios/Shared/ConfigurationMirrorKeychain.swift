import Foundation
import Security

/// The ConfigurationMirror's keychain item: a generic password in the credential's access group,
/// after first unlock, this device only, never synchronized. The extension finds it without
/// knowing the group (a query without kSecAttrAccessGroup searches every group it is entitled to).
enum ConfigurationMirrorKeychain {
    static let service = "dev.cuven.vpn.config-mirror"
    static let account = "current"

    /// Replaces the mirror in `accessGroup`.
    @discardableResult
    static func write(_ mirror: ConfigurationMirror, accessGroup: String) -> Bool {
        guard let data = mirror.encoded, data.count <= ConfigurationMirror.maxBytes else { return false }
        // One mirror only, whatever group an earlier save used.
        removeAll()
        let item: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecAttrAccessGroup as String: accessGroup,
            kSecAttrSynchronizable as String: false,
            kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
            kSecValueData as String: data,
        ]
        return SecItemAdd(item as CFDictionary, nil) == errSecSuccess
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

    /// 删除配置和密钥: the mirror in every group this process can reach.
    static func removeAll() {
        SecItemDelete([kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: service] as CFDictionary)
    }
}
