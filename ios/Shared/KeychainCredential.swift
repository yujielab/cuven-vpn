import Foundation
import Security

enum KeychainCredential {
    private static let service = "dev.cuven.vpn.credential"

    static func store(_ credential: String) throws -> Data {
        try store(credential, service: service)
    }

    /// Stores the credential in the access group most likely shared with the tunnel extension.
    ///
    /// The app can only check its own entitlements, so the extension must be signed with the same
    /// group; otherwise it cannot find the credential when the tunnel starts. Only the app stores
    /// credentials; the extension reads them by persistent reference. Takes the service only so
    /// tests can use their own items and never touch Cuven's credentials in the test host.
    static func store(_ credential: String, service: String) throws -> Data {
        try VPNProfile.validateCredential(credential)
        let defaultGroup = try defaultAccessGroup(service: service)
        let candidates = accessGroupCandidates(
            defaultGroup: defaultGroup, bundleIdentifier: Bundle.main.bundleIdentifier
        )
        for group in candidates {
            do {
                return try add(credential, service: service, group: group)
            } catch CredentialError.keychain(let status) where status == errSecMissingEntitlement {
                continue // This signature does not grant the group; try the next one.
            }
        }
        throw CredentialError.keychainSharingUnavailable
    }

    /// The access groups to store a credential in, most preferred first.
    ///
    /// Re-signing can change the team prefix and replace or rename the keychain-access-groups
    /// entitlement, so the group is worked out at run time from the default group, the one the
    /// keychain gives an item added without a group:
    /// 1. `<team>.dev.cuven.vpn.shared`, where `<team>` is the default group's prefix: the group
    ///    project.yml declares.
    /// 2. The default group itself: the first entitled group, when a re-signing tool renamed the
    ///    declared one or copied a provisioning profile's `<team>.*` into the signature. The
    ///    keychain treats a signed `<team>.*` as a literal group name, not a pattern, so it only
    ///    works when the extension carries the same literal entitlement. It is left out when it is
    ///    the app's own application identifier, which the extension cannot reach, and when it is
    ///    a bare "*".
    static func accessGroupCandidates(defaultGroup: String, bundleIdentifier: String?) -> [String] {
        var candidates: [String] = []
        if let dot = defaultGroup.firstIndex(of: "."), dot != defaultGroup.startIndex {
            candidates.append(String(defaultGroup[..<dot]) + "." + TunnelConfiguration.sharedKeychainGroup)
            let rest = defaultGroup[defaultGroup.index(after: dot)...]
            if rest.isEmpty || (bundleIdentifier.map { rest == $0 } ?? false) {
                return candidates
            }
        } else if defaultGroup.isEmpty || defaultGroup == "*" {
            return candidates
        }
        if !candidates.contains(defaultGroup) { candidates.append(defaultGroup) }
        return candidates
    }

    /// `<team>.<bundle id>`: this app's own application-identifier group, which the tunnel
    /// extension and other copies of the app (another bundle identifier) cannot reach. For items
    /// only this app may read and delete.
    static func privateAccessGroup(service: String) throws -> String {
        let group = try defaultAccessGroup(service: service)
        guard let dot = group.firstIndex(of: "."), dot != group.startIndex,
              let bundle = Bundle.main.bundleIdentifier, !bundle.isEmpty else {
            throw CredentialError.keychainSharingUnavailable
        }
        return String(group[..<dot]) + "." + bundle
    }

    /// Adds and deletes a placeholder item to learn the access group the keychain assigns by
    /// default: the first keychain-access-groups entry, or the application identifier without one.
    private static func defaultAccessGroup(service: String) throws -> String {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: "probe-\(UUID().uuidString)"
        ]
        var item = query
        item[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        item[kSecReturnAttributes as String] = true
        var result: CFTypeRef?
        let status = SecItemAdd(item as CFDictionary, &result)
        guard status == errSecSuccess else { throw CredentialError.keychain(status) }
        SecItemDelete(query as CFDictionary)
        guard let attributes = result as? [String: Any],
              let group = attributes[kSecAttrAccessGroup as String] as? String
        else { throw CredentialError.keychainSharingUnavailable }
        return group
    }

    /// The tag `store` puts on every item (`kSecAttrLabel`): the bundle identifier of the app that
    /// stored it. Another copy of Cuven Solomon installed under another identifier (a signing tool
    /// can rename it) may share the access group, and its configuration, which this app cannot
    /// see, still refers to its items; the cleanup at launch removes only this app's own.
    static var ownerTag: String? { Bundle.main.bundleIdentifier }

    private static func add(_ credential: String, service: String, group: String) throws -> Data {
        let account = UUID().uuidString
        var item: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecAttrAccessGroup as String: group,
            kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
            kSecValueData as String: Data(credential.utf8),
            kSecReturnPersistentRef as String: true
        ]
        if let ownerTag { item[kSecAttrLabel as String] = ownerTag }
        var result: CFTypeRef?
        let status = SecItemAdd(item as CFDictionary, &result)
        guard status == errSecSuccess else { throw CredentialError.keychain(status) }
        guard let reference = result as? Data else {
            let query: [String: Any] = [
                kSecClass as String: kSecClassGenericPassword,
                kSecAttrService as String: service,
                kSecAttrAccount as String: account,
                kSecAttrAccessGroup as String: group
            ]
            SecItemDelete(query as CFDictionary)
            throw CredentialError.missing
        }
        return reference
    }

    static func load(reference: Data) throws -> String {
        var query = query(for: reference)
        query[kSecReturnData as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne
        var result: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        guard status == errSecSuccess else { throw CredentialError.keychain(status) }
        guard let data = result as? Data, let credential = String(data: data, encoding: .utf8) else {
            throw CredentialError.missing
        }
        try VPNProfile.validateCredential(credential)
        return credential
    }

    static func remove(reference: Data) {
        SecItemDelete(query(for: reference) as CFDictionary)
    }

    /// The access group the item is stored in, for 诊断; nil when it cannot be read. Reads the
    /// item's attributes only, never the credential.
    static func accessGroup(reference: Data) -> String? {
        var query = query(for: reference)
        query[kSecReturnAttributes as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne
        var result: CFTypeRef?
        guard SecItemCopyMatching(query as CFDictionary, &result) == errSecSuccess,
              let attributes = result as? [String: Any] else { return nil }
        return attributes[kSecAttrAccessGroup as String] as? String
    }


    /// Deletes the Cuven credential items, in every access group this process can reach, whose
    /// tag (`ownerTag` of the app that stored them; nil for an item saved before tags) `shouldRemove`
    /// accepts. Reads attributes only, never a credential.
    static func removeItems(where shouldRemove: (String?) -> Bool) throws {
        try removeItems(service: service, where: shouldRemove)
    }

    /// Takes the service only so tests delete their own items, not Cuven's credentials.
    static func removeItems(service: String, where shouldRemove: (String?) -> Bool) throws {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecReturnAttributes as String: true,
            kSecReturnPersistentRef as String: true,
            kSecMatchLimit as String: kSecMatchLimitAll
        ]
        var result: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        if status == errSecItemNotFound { return }
        guard status == errSecSuccess else { throw CredentialError.keychain(status) }
        guard let items = result as? [[String: Any]] else { return }
        for item in items where shouldRemove(item[kSecAttrLabel as String] as? String) {
            guard let reference = item[kSecValuePersistentRef as String] as? Data else { continue }
            remove(reference: reference)
        }
    }

    /// Takes the service only so tests delete their own items, not Cuven's credentials.
    static func removeAll(service: String) throws {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service
        ]
        let status = SecItemDelete(query as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else {
            throw CredentialError.keychain(status)
        }
    }

    private static func query(for reference: Data) -> [String: Any] {
        [kSecValuePersistentRef as String: reference]
    }
}

enum CredentialError: LocalizedError {
    case missing
    case keychain(OSStatus)
    case keychainSharingUnavailable
    case reentryRequired

    var errorDescription: String? {
        switch self {
        case .missing: "找不到连接凭据，请重新扫描二维码。"
        case .keychain(let status) where status == errSecItemNotFound: "找不到连接凭据，请重新扫描二维码。"
        case .keychain(let status): "无法访问连接凭据（\(status)）。"
        case .keychainSharingUnavailable:
            "签名缺少共享钥匙串权限：主应用和隧道扩展的 keychain-access-groups 需要包含同一个组，例如团队ID.dev.cuven.vpn.shared。"
        case .reentryRequired: "服务器已更改，请重新扫描二维码。已保存的凭据不会发往新的服务器。"
        }
    }
}
