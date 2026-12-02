import Foundation
import Security

/// The mailbox items in the keychain (SPEC8-mailbox): generic passwords of service
/// `TunnelConfiguration.mailboxService` in the access group the credential is stored in, readable
/// after the first unlock, on this device only and never synchronized. Each value is sealed under
/// K (Mailbox.swift); nothing else is stored.
final class KeychainMailboxStore: MailboxStore, @unchecked Sendable {
    let accessGroup: String

    init(accessGroup: String) {
        self.accessGroup = accessGroup
    }

    private func query(_ account: MailboxAccount) -> [String: Any] {
        [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: TunnelConfiguration.mailboxService,
            kSecAttrAccount as String: account.rawValue,
            kSecAttrAccessGroup as String: accessGroup,
            kSecAttrSynchronizable as String: false,
        ]
    }

    /// A keychain status other than success or "not found".
    struct ReadError: Error {
        let status: OSStatus
    }

    func read(_ account: MailboxAccount) throws -> Data? {
        var query = query(account)
        query[kSecReturnData as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne
        var result: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        if status == errSecItemNotFound { return nil }
        guard status == errSecSuccess else { throw ReadError(status: status) }
        return result as? Data
    }

    @discardableResult
    func write(_ data: Data, to account: MailboxAccount) -> Bool {
        let query = query(account)
        // Replaced in place, so the item never accumulates.
        let status = SecItemUpdate(query as CFDictionary, [kSecValueData as String: data] as CFDictionary)
        if status == errSecSuccess { return true }
        guard status == errSecItemNotFound else { return false }
        var item = query
        item[kSecValueData as String] = data
        item[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        return SecItemAdd(item as CFDictionary, nil) == errSecSuccess
    }

    func delete(_ account: MailboxAccount) {
        SecItemDelete(query(account) as CFDictionary)
    }

    /// Deletes the mailbox items in every access group this process can reach: 删除配置, and a
    /// launch without any configuration.
    static func removeAll() {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: TunnelConfiguration.mailboxService,
        ]
        SecItemDelete(query as CFDictionary)
    }
}
