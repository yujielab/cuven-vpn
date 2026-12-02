import Foundation
import Security

/// The module service's accounts in the credential's access group (KTX, ModuleTransfer.swift):
/// generic passwords readable after the first unlock, on this device only, never synchronized.
/// A read or a delete is one keychain call; a write is an update, then an add when the item is new.
/// The E2 enumeration (Tests/ModuleTransferTests.swift) interrupts the writer at each of them.
struct KeychainModuleAccounts: ModuleAccountStore {
    let accessGroup: String

    private func query(_ account: String) -> [String: Any] {
        [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: TunnelConfiguration.moduleService,
            kSecAttrAccount as String: account,
            kSecAttrAccessGroup as String: accessGroup,
            kSecAttrSynchronizable as String: false,
        ]
    }

    func read(_ account: String, maxBytes: Int) -> ModuleAccountRead {
        var query = query(account)
        query[kSecReturnData as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne
        var result: CFTypeRef?
        switch SecItemCopyMatching(query as CFDictionary, &result) {
        case errSecSuccess:
            guard let data = result as? Data, data.count <= maxBytes else { return .unreadable }
            return .data(data)
        case errSecItemNotFound:
            return .missing
        case errSecInteractionNotAllowed:
            return .locked
        default:
            return .unreadable
        }
    }

    /// Replaces the item in place, so accounts never accumulate.
    @discardableResult
    func write(_ data: Data, to account: String) -> Bool {
        let query = query(account)
        let status = SecItemUpdate(query as CFDictionary, [kSecValueData as String: data] as CFDictionary)
        if status == errSecSuccess { return true }
        guard status == errSecItemNotFound else { return false }
        var item = query
        item[kSecValueData as String] = data
        item[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        return SecItemAdd(item as CFDictionary, nil) == errSecSuccess
    }

    func delete(_ account: String) {
        SecItemDelete(query(account) as CFDictionary)
    }
}
