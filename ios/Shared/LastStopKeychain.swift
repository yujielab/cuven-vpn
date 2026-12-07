import Foundation
import Security

/// The record's keychain item: a generic password in the credential's access group (the channel the
/// statistics mailbox uses, since an app group is not guaranteed on a re-signed build), after first
/// unlock, this device only, never synchronized. 删除配置和密钥 removes it.
struct LastStopKeychain: Sendable {
    static let service = "dev.cuven.vpn.last-stop"
    static let account = "last"

    let accessGroup: String
    /// The start these records describe read the keychain mirror: every record says so.
    var fromMirror = false

    var query: [String: Any] {
        [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: Self.service,
            kSecAttrAccount as String: Self.account,
            kSecAttrAccessGroup as String: accessGroup,
            kSecAttrSynchronizable as String: false,
        ]
    }

    func read() -> LastStopRecord? {
        var query = query
        query[kSecReturnData as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne
        var result: CFTypeRef?
        guard SecItemCopyMatching(query as CFDictionary, &result) == errSecSuccess,
              let data = result as? Data else { return nil }
        return LastStopRecord.decode(data)
    }

    func write(_ record: LastStopRecord) {
        var record = record
        record.fromMirror = fromMirror ? true : nil
        guard let data = record.encoded else { return }
        let status = SecItemUpdate(query as CFDictionary, [kSecValueData as String: data] as CFDictionary)
        if status == errSecItemNotFound {
            var item = query
            item[kSecValueData as String] = data
            item[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
            SecItemAdd(item as CFDictionary, nil)
        }
    }

    /// The item in every access group this process can reach.
    static func removeAll() {
        SecItemDelete([kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: service] as CFDictionary)
    }
}
