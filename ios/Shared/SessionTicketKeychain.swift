import Foundation
import Security

/// TLS session tickets kept across extension restarts (DECISIONS.md #7): the core's export
/// (`MobileEngine.sessionTickets`, core/mobile/tickets.go) for the HTTPS/3 and TCP carriers of the
/// Cuven Solomon profile last started outside 高安全模式, so the first connect after a restart can
/// resume TLS (and, with 快速恢复连接 on, send 0-RTT under its unchanged rules). One generic
/// password in the credential's access group, readable after the first unlock, on this device only,
/// never synchronized. The core binds the bytes to the profile's relay, pin and key, so a changed
/// profile imports nothing and the next save replaces them; 删除配置和密钥 removes the item.
///
/// Cuven Rome's resumption state (`MobileEngine.romeTickets`, ROME-CLIENT §4: at most two Rome
/// tickets, the TLS session state and the server's SETTINGS) is a second item of the same kind under
/// `romeService`. The core seals it with a key derived from the link's seed and binds it to the
/// link, so the bytes alone are useless and a changed link imports nothing.
struct SessionTicketKeychain: Sendable {
    static let service = "dev.cuven.vpn.session-tickets"
    static let romeService = "dev.cuven.vpn.rome-tickets"
    /// What the app keeps about the server between connections (`ServerHints`), the same kind of item.
    static let hintsService = "dev.cuven.vpn.server-hints"
    /// The alternate relay addresses the server sent inside the tunnel: "host:port" separated by commas, as the
    /// core returns them (`Engine.learnedAlternateEndpoints`).
    static let alternatesService = "dev.cuven.vpn.alternate-endpoints"
    static let account = "cuven"
    /// The core's bound (wg.MaxTicketExport) plus the profile key; anything larger is never kept.
    static let maxBytes = (16 << 10) + 32

    let accessGroup: String
    var service: String = SessionTicketKeychain.service

    /// The Cuven Rome item in `accessGroup`.
    static func rome(accessGroup: String) -> Self {
        Self(accessGroup: accessGroup, service: romeService)
    }

    /// The server hints item in `accessGroup`.
    static func hints(accessGroup: String) -> Self {
        Self(accessGroup: accessGroup, service: hintsService)
    }

    /// The alternate endpoints item in `accessGroup`.
    static func alternates(accessGroup: String) -> Self {
        Self(accessGroup: accessGroup, service: alternatesService)
    }

    /// The item's attributes. Never synchronized; accessibility is set when it is added.
    var query: [String: Any] {
        [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: Self.account,
            kSecAttrAccessGroup as String: accessGroup,
            kSecAttrSynchronizable as String: false,
        ]
    }

    /// The attributes of a new item.
    func addition(_ data: Data) -> [String: Any] {
        var item = query
        item[kSecValueData as String] = data
        item[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        return item
    }

    /// The kept tickets, or nil (none, unreadable, or larger than expected).
    func read() -> Data? {
        var query = query
        query[kSecReturnData as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne
        var result: CFTypeRef?
        guard SecItemCopyMatching(query as CFDictionary, &result) == errSecSuccess,
              let data = result as? Data, !data.isEmpty, data.count <= Self.maxBytes else { return nil }
        return data
    }

    /// Keeps `data`, replacing what was kept; nil or empty data (nothing to keep, 高安全模式) and
    /// data over the bound remove the item instead.
    func save(_ data: Data?) {
        guard let data, !data.isEmpty, data.count <= Self.maxBytes else {
            SecItemDelete(query as CFDictionary)
            return
        }
        let status = SecItemUpdate(query as CFDictionary, [kSecValueData as String: data] as CFDictionary)
        if status == errSecItemNotFound {
            SecItemAdd(addition(data) as CFDictionary, nil)
        }
    }

    /// What 删除配置和密钥 and a launch without any configuration delete: the item in every access
    /// group this process can reach.
    static var removalQuery: [String: Any] { removalQuery(service: service) }

    static func removalQuery(service: String) -> [String: Any] {
        [kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: service]
    }

    /// Removes the items (Solomon's tickets, Rome's, the server hints, the alternate endpoints), in every access group.
    static func removeAll() {
        for service in [service, romeService, hintsService, alternatesService] {
            SecItemDelete(removalQuery(service: service) as CFDictionary)
        }
    }
}
