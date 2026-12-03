import Foundation
import Security
enum KeychainCredential {
    static func store(_ credential: String) throws -> Data { Data() }
    static func store(_ credential: String, service: String) throws -> Data { Data() }
    static func load(reference: Data) throws -> String { "" }
    static func remove(reference: Data) {}
    static func removeAll() throws {}
    static func accessGroup(reference: Data) -> String? { nil }
    static var ownerTag: String? { nil }
    static func removeItems(where shouldRemove: (String?) -> Bool) throws {}
    static func removeItems(service: String, where shouldRemove: (String?) -> Bool) throws {}
    static func removeAll(service: String) throws {}
    static func accessGroupCandidates(defaultGroup: String, bundleIdentifier: String?) -> [String] { [] }
    static func privateAccessGroup(service: String) throws -> String { "" }
}
enum CredentialError: LocalizedError {
    case missing
    case keychain(OSStatus)
    case keychainSharingUnavailable
    case reentryRequired
}
