import Foundation
import NetworkExtension
import Security

/// Reads what the app stores, for 「本机保存的内容」 (DESIGN13 H12): names and attributes only.
///
/// - Preferences: the names in the app's own domain (`persistentDomain`), not the global domain.
/// - Files: every regular file under Documents, Library and tmp of the container, with its
///   protection class and whether it, or a folder above it, is excluded from backup.
/// - Keychain: every item of every class the app can reach, synchronizing ones included, by
///   service, protection class and synchronization (`kSecReturnAttributes`, never data).
/// - The VPN configuration: the keys of `providerConfiguration` of the app's configurations.
///
/// Only when the page opens or 「重新核对」 is tapped; nothing is kept.
enum StorageInventoryReader {
    /// Beyond this many files the walk stops and the files are reported as not fully read.
    static let fileLimit = 4096

    static func read() async -> StorageInventory {
        let local = await Task.detached(priority: .userInitiated) { readLocal() }.value
        var inventory = local
        if let configuration = await readConfiguration() {
            inventory.configurationKeys = configuration.keys
            inventory.configurations = configuration.count
        } else {
            inventory.configurationKeys = nil
        }
        return inventory
    }

    private static func readLocal() -> StorageInventory {
        var inventory = StorageInventory()
        inventory.defaultsKeys = readDefaults()
        let files = readFiles(home: URL(fileURLWithPath: NSHomeDirectory(), isDirectory: true))
        inventory.files = files.records
        if !files.complete { inventory.unreadable.insert(.files) }
        let keychain = readKeychain()
        inventory.keychain = keychain.items
        if !keychain.complete { inventory.unreadable.insert(.keychain) }
        return inventory
    }

    // MARK: Preferences

    private static func readDefaults() -> Set<String> {
        guard let domain = Bundle.main.bundleIdentifier,
              let values = UserDefaults.standard.persistentDomain(forName: domain) else { return [] }
        return Set(values.keys)
    }

    // MARK: Files

    private static func readFiles(home: URL) -> (records: [StorageInventory.File], complete: Bool) {
        let manager = FileManager.default
        var records: [StorageInventory.File] = []
        var excludedFolders: [String: Bool] = [:]

        /// Whether `relative` (a folder) or a folder above it is excluded from backup.
        func folderExcluded(_ relative: String) -> Bool {
            if relative.isEmpty { return false }
            if let known = excludedFolders[relative] { return known }
            let own = (try? home.appendingPathComponent(relative, isDirectory: true)
                .resourceValues(forKeys: [.isExcludedFromBackupKey]))?.isExcludedFromBackup ?? false
            let parent = (relative as NSString).deletingLastPathComponent
            let excluded = own || folderExcluded(parent)
            excludedFolders[relative] = excluded
            return excluded
        }

        for top in ["Documents", "Library", "tmp"] {
            guard let enumerator = manager.enumerator(atPath: home.appendingPathComponent(top).path) else { continue }
            while let inner = enumerator.nextObject() as? String {
                guard enumerator.fileAttributes?[.type] as? FileAttributeType == .typeRegular else { continue }
                let relative = top + "/" + inner
                let url = home.appendingPathComponent(relative)
                let attributes = try? manager.attributesOfItem(atPath: url.path)
                let own = (try? url.resourceValues(forKeys: [.isExcludedFromBackupKey]))?.isExcludedFromBackup
                let folder = folderExcluded((relative as NSString).deletingLastPathComponent)
                records.append(StorageInventory.File(
                    path: relative,
                    protection: protection(attributes?[.protectionKey] as? FileProtectionType),
                    excludedFromBackup: own.map { $0 || folder }
                ))
                if records.count >= fileLimit { return (records, false) }
            }
        }
        return (records, true)
    }

    private static func protection(_ type: FileProtectionType?) -> StorageManifest.Protection? {
        guard let type else { return nil }
        switch type.rawValue {
        case FileProtectionType.complete.rawValue: return .complete
        case FileProtectionType.completeUnlessOpen.rawValue: return .completeUnlessOpen
        case FileProtectionType.completeUntilFirstUserAuthentication.rawValue: return .completeUntilFirstUserAuthentication
        case FileProtectionType.none.rawValue: return StorageManifest.Protection.none
        default: return .other
        }
    }

    // MARK: Keychain

    private static let itemClasses: [(CFString, StorageInventory.KeychainItem.ItemClass)] = [
        (kSecClassGenericPassword, .genericPassword),
        (kSecClassInternetPassword, .internetPassword),
        (kSecClassKey, .key),
        (kSecClassCertificate, .certificate),
        (kSecClassIdentity, .identity),
    ]

    private static func readKeychain() -> (items: [StorageInventory.KeychainItem], complete: Bool) {
        var items: [StorageInventory.KeychainItem] = []
        var complete = true
        for (secClass, itemClass) in itemClasses {
            let query: [String: Any] = [
                kSecClass as String: secClass,
                kSecMatchLimit as String: kSecMatchLimitAll,
                kSecReturnAttributes as String: true,
                // Synchronizing items too: they are what the check looks for.
                kSecAttrSynchronizable as String: kSecAttrSynchronizableAny,
            ]
            var result: CFTypeRef?
            let status = SecItemCopyMatching(query as CFDictionary, &result)
            if status == errSecItemNotFound { continue }
            guard status == errSecSuccess, let found = result as? [[String: Any]] else {
                complete = false
                continue
            }
            for attributes in found {
                let accessible = attributes[kSecAttrAccessible as String] as? String
                let synchronizable = (attributes[kSecAttrSynchronizable as String] as? NSNumber)?.boolValue ?? false
                items.append(StorageInventory.KeychainItem(
                    itemClass: itemClass,
                    service: attributes[kSecAttrService as String] as? String,
                    accessibility: Self.accessibility(accessible),
                    synchronizable: synchronizable
                ))
            }
        }
        return (items, complete)
    }

    // MARK: VPN configuration

    private static func readConfiguration() async -> (keys: Set<String>, count: Int)? {
        guard let managers = try? await NETunnelProviderManager.loadAllFromPreferences() else { return nil }
        var keys = Set<String>()
        for manager in managers {
            guard let configuration = manager.protocolConfiguration as? NETunnelProviderProtocol else { continue }
            keys.formUnion((configuration.providerConfiguration ?? [:]).keys)
        }
        return (keys, managers.count)
    }

    /// The manifest's name for an item's kSecAttrAccessible value.
    static func accessibility(_ value: String?) -> StorageManifest.Accessibility {
        if value == (kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly as String) { return .afterFirstUnlockThisDeviceOnly }
        if value == (kSecAttrAccessibleWhenUnlockedThisDeviceOnly as String) { return .whenUnlockedThisDeviceOnly }
        return .other
    }
}
