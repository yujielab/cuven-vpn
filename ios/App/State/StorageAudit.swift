import Foundation

// 本机保存的内容 (DESIGN13 H12) and the module directory's protection (H9), as plain values.
//
// - `StorageInventory` is what the app found: names and attributes only, never a value.
//   `StorageInventoryReader` (live, Security and NetworkExtension) fills it when the page opens.
// - `StorageAudit.report` compares it with `StorageManifest`: each declared entry with how many
//   exist, and every difference (an undeclared item, a file that is not completely protected or
//   is backed up, a keychain item that synchronizes or is readable before the first unlock) by
//   kind and place. The report never carries a name the manifest does not declare.
// - `StorageProtection.seal` gives a directory and its files complete protection and excludes
//   them from backup; `ModuleUpdater` runs it after every call that may write the module
//   directory.
//
// Foundation only, so the comparison is tested on Linux.

/// What the app's storage holds, read without values.
struct StorageInventory: Equatable, Sendable {
    /// One regular file of the container (Documents, Library, tmp).
    struct File: Equatable, Sendable {
        /// Relative to the container, `/`-separated.
        let path: String
        /// nil when the platform does not report it.
        let protection: StorageManifest.Protection?
        /// Excluded from backup by itself or by a folder above it; nil when not reported.
        let excludedFromBackup: Bool?
    }

    /// One keychain item the app can reach, by its attributes.
    struct KeychainItem: Equatable, Sendable {
        enum ItemClass: String, Sendable {
            case genericPassword, internetPassword, key, certificate, identity
        }

        let itemClass: ItemClass
        let service: String?
        let accessibility: StorageManifest.Accessibility
        let synchronizable: Bool
    }

    var defaultsKeys: Set<String> = []
    var files: [File] = []
    var keychain: [KeychainItem] = []
    /// The keys of the app's VPN configurations; nil when they could not be read.
    var configurationKeys: Set<String>? = []
    /// How many VPN configurations of the app exist.
    var configurations = 0
    /// Parts that could not be read completely (the device is locked, too many files).
    var unreadable: Set<StorageAuditReport.Area> = []
}

/// What 「本机保存的内容」 shows: the declared entries that exist and every difference.
struct StorageAuditReport: Equatable, Sendable {
    enum Area: String, CaseIterable, Sendable {
        case keychain, defaults, files, configuration

        var title: String {
            switch self {
            case .keychain: "钥匙串"
            case .defaults: "偏好设置"
            case .files: "文件"
            case .configuration: "系统 VPN 配置"
            }
        }
    }

    /// A declared entry (one row): how many of it exist.
    struct Entry: Equatable, Identifiable, Sendable {
        enum Unit: Sendable { case items, files, saved }

        let id: String
        let area: Area
        let title: String
        let detail: String
        let holds: StorageManifest.Holds
        let count: Int
        let unit: Unit

        /// 「2 项」, 「6 个文件」 or 「已保存」.
        var value: String {
            switch unit {
            case .items: "\(count) 项"
            case .files: "\(count) 个文件"
            case .saved: "已保存"
            }
        }
    }

    /// A difference from the manifest, by kind and place, never by name.
    struct Finding: Equatable, Identifiable, Sendable {
        enum Problem: String, Sendable {
            /// Not in the manifest.
            case undeclared
            /// A file without complete protection.
            case notComplete
            /// A file that goes into device backups.
            case backedUp
            /// A keychain item that synchronizes to iCloud.
            case synchronizable
            /// A keychain item with another protection class.
            case accessibility
        }

        let area: Area
        let problem: Problem
        /// Where, in words: 「模块文件夹」, 「连接凭据」, 「网络缓存」.
        let place: String
        let count: Int

        var id: String { "\(area.rawValue).\(problem.rawValue).\(place)" }

        /// A synchronizing or wrongly protected secret is a failure; the rest are warnings.
        var isFailure: Bool { problem == .synchronizable || problem == .accessibility }

        var title: String {
            switch (area, problem) {
            case (.files, .undeclared): "\(count) 个未声明的文件"
            case (.defaults, .undeclared): "\(count) 个未声明的偏好设置项"
            case (.keychain, .undeclared): "\(count) 个未声明的钥匙串项"
            case (.configuration, .undeclared): "系统 VPN 配置中有 \(count) 个未声明的项"
            case (_, .notComplete): "\(count) 个文件没有完全保护"
            case (_, .backedUp): "\(count) 个文件会进入设备备份"
            case (_, .synchronizable): "\(count) 个钥匙串项会同步到 iCloud"
            case (_, .accessibility): "\(count) 个钥匙串项的保护级别不符"
            }
        }

        var hint: String {
            switch problem {
            case .undeclared:
                area == .defaults
                    ? "位置：\(place)。名称和内容都不显示；也可能是 iOS 写入的。"
                    : "位置：\(place)。名称和内容都不显示。"
            case .notComplete: "位置：\(place)。应为完全保护，锁屏后不可读。"
            case .backedUp: "位置：\(place)。应排除在设备备份之外。"
            case .synchronizable: "位置：\(place)。应只保存在本机。"
            case .accessibility: "位置：\(place)。保护级别应与声明一致，且仅限本机。"
            }
        }
    }

    var entries: [Entry] = []
    var findings: [Finding] = []
    /// Preferences iOS wrote into the app's domain.
    var systemDefaults = 0
    /// Files iOS keeps in the container (snapshots, interface state, caches, temporary files).
    var systemFiles = 0
    var configurations = 0
    var unreadable: [Area] = []

    var mismatches: Int { findings.reduce(0) { $0 + $1.count } }
    var consistent: Bool { findings.isEmpty && unreadable.isEmpty }

    /// 「与声明一致」, 「3 项与声明不符」, or 「部分内容无法读取」.
    var headline: String {
        if !findings.isEmpty { return "\(mismatches) 项与声明不符" }
        if !unreadable.isEmpty { return "部分内容无法读取" }
        return "与声明一致"
    }

    func entries(in area: Area) -> [Entry] { entries.filter { $0.area == area } }
}

enum StorageAudit {
    /// Compares `inventory` with the manifest. `bundleIdentifier` names the app's preferences file.
    static func report(_ inventory: StorageInventory, bundleIdentifier: String) -> StorageAuditReport {
        var report = StorageAuditReport()
        var findings = FindingTally()
        report.entries += keychainEntries(inventory.keychain, findings: &findings)
        report.entries += defaultsEntries(inventory.defaultsKeys, systemCount: &report.systemDefaults,
                                          findings: &findings)
        report.entries += fileEntries(inventory.files, bundleIdentifier: bundleIdentifier,
                                      systemCount: &report.systemFiles, findings: &findings)
        if let keys = inventory.configurationKeys {
            report.entries += configurationEntries(keys, findings: &findings)
        }
        report.configurations = inventory.configurations
        report.findings = findings.findings
        var unreadable = inventory.unreadable
        if inventory.configurationKeys == nil { unreadable.insert(.configuration) }
        report.unreadable = StorageAuditReport.Area.allCases.filter(unreadable.contains)
        return report
    }

    // MARK: Keychain

    private static func keychainEntries(_ items: [StorageInventory.KeychainItem],
                                        findings: inout FindingTally) -> [StorageAuditReport.Entry] {
        var counts: [String: Int] = [:]
        for item in items {
            guard item.itemClass == .genericPassword, let service = item.service,
                  let declared = StorageManifest.keychainService(service) else {
                findings.add(.keychain, .undeclared, "钥匙串")
                continue
            }
            counts[service, default: 0] += 1
            if item.synchronizable { findings.add(.keychain, .synchronizable, declared.title) }
            if item.accessibility != declared.accessibility { findings.add(.keychain, .accessibility, declared.title) }
        }
        return StorageManifest.keychain.filter(\.site.inApp).compactMap { service in
            guard let count = counts[service.service], count > 0 else { return nil }
            return StorageAuditReport.Entry(id: "keychain." + service.service, area: .keychain, title: service.title,
                                            detail: service.detail, holds: service.holds, count: count, unit: .items)
        }
    }

    // MARK: Preferences

    private static func defaultsEntries(_ keys: Set<String>, systemCount: inout Int,
                                        findings: inout FindingTally) -> [StorageAuditReport.Entry] {
        for key in keys where StorageManifest.defaultsKey(named: key)?.site.inApp != true {
            if StorageManifest.isSystemDefault(key) {
                systemCount += 1
            } else {
                findings.add(.defaults, .undeclared, "偏好设置")
            }
        }
        return StorageManifest.defaults.filter { $0.site.inApp && keys.contains($0.name) }.map { key in
            StorageAuditReport.Entry(id: "defaults." + key.name, area: .defaults, title: key.title,
                                     detail: key.detail, holds: key.holds, count: 1, unit: .saved)
        }
    }

    // MARK: Files

    /// Where a file of the container belongs.
    enum FilePlace: Equatable, Sendable {
        /// A declared area (index into `StorageManifest.files`).
        case declared(Int)
        /// The app's preferences file.
        case preferences
        /// Written by iOS.
        case system
        /// Neither: reported with the place's name.
        case undeclared(String)
    }

    static func place(of path: String, bundleIdentifier: String) -> FilePlace {
        let parts = path.split(separator: "/").map(String.init)
        for store in StorageManifest.networkStores {
            if store.anywhere ? parts.contains(store.match) : isInside(path, store.match) {
                return .undeclared(store.place)
            }
        }
        // The innermost declared area that holds the file claims it: a listed name is declared,
        // anything else undeclared there. The one exception: a com.apple. folder directly under
        // Application Support, which a system framework writes; the app owns no folder of that name.
        let holding = StorageManifest.files.enumerated()
            .filter { isInside(path, $0.element.path) }
            .max { $0.element.path.count < $1.element.path.count }
        if let (index, area) = holding {
            let name = String(path.dropFirst(area.path.count + 1))
            if !name.contains("/") && area.names.contains(where: { StorageManifest.matches(name, pattern: $0) }) {
                return .declared(index)
            }
            let systemFolder = parts.count > 3 && parts[0] == "Library" && parts[1] == "Application Support"
                && parts[2].hasPrefix("com.apple.") && area.path == "Library/Application Support"
            return systemFolder ? .system : .undeclared(area.place)
        }
        if path == StorageManifest.preferencesFile(bundleIdentifier: bundleIdentifier) { return .preferences }
        if StorageManifest.systemFileAreas.contains(where: { isInside(path, $0) })
            || parts.contains(where: { $0.hasPrefix("com.apple.") }) {
            return .system
        }
        switch parts.first {
        case "Documents": return .undeclared("文稿")
        case "tmp": return .system
        default:
            if parts.count > 1, parts[1] == "Preferences" { return .undeclared("偏好设置文件夹") }
            if parts.count > 1, parts[1] == "Application Support" { return .undeclared("应用支持文件夹") }
            return .undeclared("资料库")
        }
    }

    private static func isInside(_ path: String, _ folder: String) -> Bool {
        path.hasPrefix(folder + "/")
    }

    private static func fileEntries(_ files: [StorageInventory.File], bundleIdentifier: String, systemCount: inout Int,
                                    findings: inout FindingTally) -> [StorageAuditReport.Entry] {
        var counts: [Int: Int] = [:]
        var preferences = false
        for file in files {
            switch place(of: file.path, bundleIdentifier: bundleIdentifier) {
            case .declared(let index):
                let area = StorageManifest.files[index]
                counts[index, default: 0] += 1
                if let required = area.protection, let protection = file.protection, protection != required {
                    findings.add(.files, .notComplete, area.place)
                }
                if area.excludedFromBackup, file.excludedFromBackup == false {
                    findings.add(.files, .backedUp, area.place)
                }
            case .preferences:
                preferences = true
            case .system:
                systemCount += 1
            case .undeclared(let place):
                findings.add(.files, .undeclared, place)
            }
        }
        var entries = StorageManifest.files.enumerated().compactMap { index, area -> StorageAuditReport.Entry? in
            guard let count = counts[index], count > 0 else { return nil }
            return StorageAuditReport.Entry(id: "files." + area.path, area: .files, title: area.title,
                                            detail: area.detail, holds: area.holds, count: count, unit: .files)
        }
        if preferences {
            entries.append(StorageAuditReport.Entry(
                id: "files.preferences", area: .files, title: "偏好设置文件",
                detail: "上面「偏好设置」各项所在的文件，iOS 维护，会进入设备备份", holds: .setting, count: 1, unit: .files
            ))
        }
        return entries
    }

    // MARK: VPN configuration

    private static func configurationEntries(_ keys: Set<String>,
                                             findings: inout FindingTally) -> [StorageAuditReport.Entry] {
        for key in keys where StorageManifest.configurationKey(named: key) == nil {
            findings.add(.configuration, .undeclared, "系统 VPN 配置")
        }
        var entries: [StorageAuditReport.Entry] = []
        for key in StorageManifest.configuration where keys.contains(key.name) {
            guard !entries.contains(where: { $0.title == key.group }) else { continue }
            entries.append(StorageAuditReport.Entry(id: "configuration." + key.group, area: .configuration,
                                                    title: key.group, detail: key.detail, holds: key.holds,
                                                    count: 1, unit: .saved))
        }
        return entries
    }

    /// Findings counted by (area, problem, place), in the order first seen.
    private struct FindingTally {
        private(set) var findings: [StorageAuditReport.Finding] = []

        mutating func add(_ area: StorageAuditReport.Area, _ problem: StorageAuditReport.Finding.Problem,
                          _ place: String) {
            if let index = findings.firstIndex(where: { $0.area == area && $0.problem == problem && $0.place == place }) {
                let found = findings[index]
                findings[index] = StorageAuditReport.Finding(area: area, problem: problem, place: place,
                                                             count: found.count + 1)
            } else {
                findings.append(StorageAuditReport.Finding(area: area, problem: problem, place: place, count: 1))
            }
        }
    }
}

/// The module directory's protection (DESIGN13 H9): complete data protection (unreadable from
/// about 10 seconds after the device locks; the app has no background mode) and no backup, for
/// the folder and every file in it. A file replaced atomically (temporary file and rename) is a
/// new file, so this runs again after every write. New files also inherit the folder's class.
enum StorageProtection {
    /// Seals `directory` and every file below it. Returns how many items could not be sealed;
    /// a platform without data protection (Linux) reports none and changes nothing.
    @discardableResult
    static func seal(_ directory: URL) -> Int {
        let manager = FileManager.default
        var failures = 0
        var items = [directory]
        if let enumerator = manager.enumerator(at: directory, includingPropertiesForKeys: nil) {
            for case let url as URL in enumerator { items.append(url) }
        }
        for item in items {
            do {
                try manager.setAttributes([.protectionKey: FileProtectionType.complete], ofItemAtPath: item.path)
                var values = URLResourceValues()
                values.isExcludedFromBackup = true
                var url = item
                try url.setResourceValues(values)
            } catch {
                // Gone meanwhile (a temporary file renamed), or refused; the audit reports the rest.
                failures += manager.fileExists(atPath: item.path) ? 1 : 0
            }
        }
        return failures
    }
}
