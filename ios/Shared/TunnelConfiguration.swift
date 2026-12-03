import Foundation
import Security

// Module delivery between the app and the tunnel extension (SPEC11 §3.5). There is no App Group
// (re-signing services break them), so the app writes the core's export of the active modules
// into one keychain item of the credential's access group, and the extension reads it when the
// tunnel starts and hands it to the core's `ModulesImport`, which re-verifies every signature,
// hash and bound. Changing the item can make the extension use only versions the owner signed that
// pass those checks (the extension keeps no state, so one rolled back or whose index expired may be
// among them), or fall back to built-in versions; it can never make it run unsigned data.

extension TunnelConfiguration {
    /// Keychain service of the module item; never the credential's or the mailbox's service.
    static let moduleService = "dev.cuven.vpn.modules"
    /// Its only account.
    static let moduleAccount = "active"
    /// The largest blob either side accepts (core/modules `MaxExportSize`).
    static let maxModuleBlobBytes = 32 << 20
}

/// The module item: a generic password of `TunnelConfiguration.moduleService` in the shared access
/// group, readable after the first unlock, on this device only and never synchronized.
struct ModuleKeychainItem: Sendable {
    let accessGroup: String

    private var query: [String: Any] {
        [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: TunnelConfiguration.moduleService,
            kSecAttrAccount as String: TunnelConfiguration.moduleAccount,
            kSecAttrAccessGroup as String: accessGroup,
            kSecAttrSynchronizable as String: false,
        ]
    }

    /// The blob, nil when there is none or it cannot be read.
    func read() -> Data? {
        var query = query
        query[kSecReturnData as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne
        var result: CFTypeRef?
        guard SecItemCopyMatching(query as CFDictionary, &result) == errSecSuccess,
              let data = result as? Data, data.count <= TunnelConfiguration.maxModuleBlobBytes else { return nil }
        return data
    }

    /// Replaces the blob in place, so the item never accumulates.
    @discardableResult
    func write(_ data: Data) -> Bool {
        guard data.count <= TunnelConfiguration.maxModuleBlobBytes else { return false }
        let status = SecItemUpdate(query as CFDictionary, [kSecValueData as String: data] as CFDictionary)
        if status == errSecSuccess { return true }
        guard status == errSecItemNotFound else { return false }
        var item = query
        item[kSecValueData as String] = data
        item[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        return SecItemAdd(item as CFDictionary, nil) == errSecSuccess
    }

    /// Deletes the module item in every access group this process can reach: 删除配置 removes it
    /// with the other Cuven items.
    static func removeAll() {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: TunnelConfiguration.moduleService,
        ]
        SecItemDelete(query as CFDictionary)
    }
}
