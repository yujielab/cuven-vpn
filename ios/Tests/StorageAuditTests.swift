import XCTest
@testable import Cuven

/// 本机保存的内容 (DESIGN13 H12) and the module directory's protection (H9): the manifest matches the
/// code's names, the audit reports every difference by kind and place and never by name, and the
/// module directory is sealed after every write. Reading a real device's storage is a device check.
final class StorageAuditTests: XCTestCase {
    private static let bundle = "dev.cuven.vpn"

    // MARK: Manifest

    func testTheManifestDeclaresTheNamesTheCodeStores() {
        // Preferences, with the process that writes each.
        let defaults: [(String, StorageManifest.Site)] = [
            (ExemptionSettingsStore.storageKey, .both),
            (TrackerSettingsStore.storageKey, .app),
            ("screen.romeAutomatic", .app),
            (NotificationPreferencesStore.storageKey, .both),
            (TerminalNoticeGate.storageKey, .tunnel),
            (AlertBudgetStore.storageKey, .tunnel),
            (LegacyTransportOutcomes.storageKey, .tunnel),
        ]
        for (name, site) in defaults {
            XCTAssertEqual(StorageManifest.defaultsKey(named: name)?.site, site, name)
        }
        // The system VPN configuration's keys.
        for name in [TunnelConfiguration.profileKey, TunnelConfiguration.credentialKey,
                     TunnelConfiguration.automaticFallbackKey, TunnelConfiguration.alternateProfileKey,
                     TunnelConfiguration.alternateCredentialKey, TunnelConfiguration.notificationsKey,
                     TunnelConfiguration.exemptionsKey, TunnelConfiguration.mailboxKey,
                     TunnelConfiguration.mailboxKeyCreatedKey, TunnelConfiguration.trackersKey] {
            XCTAssertNotNil(StorageManifest.configurationKey(named: name), name)
        }
        XCTAssertNotNil(StorageManifest.keychainService(TunnelConfiguration.mailboxService))
        #if canImport(Security)
        XCTAssertNotNil(StorageManifest.keychainService(TunnelConfiguration.moduleService))
        XCTAssertNotNil(StorageManifest.keychainService(DeviceIdentityStore.service))
        XCTAssertNotNil(StorageManifest.keychainService(SessionTicketKeychain.hintsService))
        XCTAssertNotNil(StorageManifest.keychainService(SessionTicketKeychain.alternatesService))
        #endif
        // What 实验性功能 and 对比测试 stored is retired: nothing declares it any more.
        XCTAssertNil(StorageManifest.keychainService(StorageManifest.Retired.comparisonKeychainService))
        XCTAssertNil(StorageManifest.defaultsKey(named: StorageManifest.Retired.developerFlag))
        XCTAssertFalse(StorageManifest.files.contains { $0.names.contains(StorageManifest.Retired.comparisonFiles[0]) })
        #if canImport(UIKit)
        XCTAssertEqual(StorageManifest.defaultsKey(named: AppAppearance.storageKey)?.site, .app)
        #endif
    }

    func testManifestNamesAreUniqueAndNeverLookLikeTheSystems() {
        let names = StorageManifest.defaults.map(\.name)
        XCTAssertEqual(Set(names).count, names.count)
        for name in names {
            XCTAssertFalse(StorageManifest.isSystemDefault(name), name)
        }
        let services = StorageManifest.keychain.map(\.service)
        XCTAssertEqual(Set(services).count, services.count)
        let keys = StorageManifest.configuration.map(\.name)
        XCTAssertEqual(Set(keys).count, keys.count)
        // Every keychain item of the app is on this device only: readable after the first unlock,
        // or only while unlocked (对比测试's key).
        XCTAssertTrue(StorageManifest.keychain.allSatisfy { $0.accessibility != .other })
        // Every file the app writes is completely protected and kept out of backups.
        XCTAssertTrue(StorageManifest.files.allSatisfy { $0.protection == .complete && $0.excludedFromBackup })
        // What holds sites or secrets is said so.
        XCTAssertEqual(StorageManifest.defaultsKey(named: "ExemptionSettings")?.holds, .sites)
        XCTAssertEqual(StorageManifest.configurationKey(named: "MailboxKey")?.holds, .secret)
    }

    func testFileNamePatterns() {
        XCTAssertTrue(StorageManifest.matches("package-shaper-2.json", pattern: "package-*.json"))
        XCTAssertTrue(StorageManifest.matches("index-12.sig", pattern: "index-*.sig"))
        XCTAssertFalse(StorageManifest.matches("index-12.sig", pattern: "index-*.json"))
        XCTAssertTrue(StorageManifest.matches(".tmp-123456", pattern: ".tmp-*"))
        XCTAssertTrue(StorageManifest.matches("state.json", pattern: "state.json"))
        XCTAssertFalse(StorageManifest.matches("state.json.bak", pattern: "state.json"))
        XCTAssertFalse(StorageManifest.matches("aba", pattern: "ab*ba"))
        XCTAssertTrue(StorageManifest.matches("abba", pattern: "ab*ba"))
        XCTAssertTrue(StorageManifest.matches("a-x-b-y-c", pattern: "a*b*c"))
        XCTAssertFalse(StorageManifest.matches("a-x-c", pattern: "a*b*c"))
    }

    // MARK: Places

    func testFilesAreSortedIntoTheirPlaces() {
        func place(_ path: String) -> StorageAudit.FilePlace {
            StorageAudit.place(of: path, bundleIdentifier: Self.bundle)
        }
        for name in ["state.json", "history.json", "package-shaper-2.json", "index-3.json", "index-3.sig", ".tmp-81"] {
            XCTAssertEqual(place("Library/Application Support/Modules/" + name), .declared(0), name)
        }
        XCTAssertEqual(place("Library/Application Support/Modules/notes.txt"), .undeclared("模块文件夹"))
        XCTAssertEqual(place("Library/Application Support/Modules/sub/state.json"), .undeclared("模块文件夹"))
        XCTAssertEqual(place("Library/Preferences/dev.cuven.vpn.plist"), .preferences)
        XCTAssertEqual(place("Library/Preferences/com.apple.EmojiCache.plist"), .system)
        XCTAssertEqual(place("Library/Preferences/other.plist"), .undeclared("偏好设置文件夹"))
        XCTAssertEqual(place("Library/SplashBoard/Snapshots/sceneID/A.ktx"), .system)
        XCTAssertEqual(place("Library/Saved Application State/dev.cuven.vpn.savedState/data.data"), .system)
        XCTAssertEqual(place("Library/Caches/com.apple.dyld/x"), .system)
        XCTAssertEqual(place("tmp/photo.heic"), .system)
        // Network stores are reported wherever they are, system areas included.
        XCTAssertEqual(place("Library/Caches/dev.cuven.vpn/Cache.db"), .undeclared("网络缓存"))
        XCTAssertEqual(place("Library/Caches/dev.cuven.vpn/fsCachedData/0A1B"), .undeclared("网络缓存"))
        XCTAssertEqual(place("Library/Cookies/Cookies.binarycookies"), .undeclared("Cookie"))
        XCTAssertEqual(place("Library/HTTPStorages/dev.cuven.vpn/httpstorages.sqlite"), .undeclared("网络存储"))
        XCTAssertEqual(place("Documents/export.json"), .undeclared("文稿"))
        XCTAssertEqual(place("Library/Application Support/servers.json"), .undeclared("应用支持文件夹"))
        XCTAssertEqual(place("Library/Application Support/Comparison.json"), .undeclared("应用支持文件夹"), "retired")
        XCTAssertEqual(place("Library/Application Support/Modules/state.json"), .declared(0), "the deeper area wins")
        XCTAssertEqual(place("Library/Application Support/com.apple.foo/bar"), .system,
                       "a framework's folder under Application Support stays the system's")
        XCTAssertEqual(place("Library/Application Support/Modules/com.apple.x.json"), .undeclared("模块文件夹"),
                       "nothing hides in a folder the app owns")
        XCTAssertEqual(place("Library/Application Support/Modules/com.apple.dir/package-1.json"), .undeclared("模块文件夹"))
        XCTAssertEqual(place("Library/Application Support/com.apple.x.json"), .system,
                       "the app declares no file directly in Application Support, so a com.apple. name there is the system's")
        XCTAssertEqual(place("Library/Logs/run.log"), .undeclared("资料库"))
    }

    // MARK: Report

    func testAStorageThatMatchesTheManifestIsConsistent() {
        let report = StorageAudit.report(Self.consistentInventory(), bundleIdentifier: Self.bundle)
        XCTAssertTrue(report.consistent)
        XCTAssertEqual(report.headline, "与声明一致")
        XCTAssertEqual(report.findings, [])
        XCTAssertEqual(report.systemDefaults, 2)
        XCTAssertEqual(report.systemFiles, 2)
        XCTAssertEqual(report.entries(in: .keychain).map(\.title), ["连接凭据", "设备密钥", "交给隧道扩展的模块"])
        XCTAssertEqual(report.entries(in: .keychain).first?.value, "2 项")
        XCTAssertEqual(report.entries(in: .defaults).map(\.title), ["外观", "例外网络", "通知偏好"])
        XCTAssertEqual(report.entries(in: .defaults).first?.value, "已保存")
        XCTAssertEqual(report.entries(in: .files).map(\.value), ["4 个文件", "1 个文件"])
        XCTAssertEqual(report.entries(in: .configuration).map(\.title),
                       ["服务器配置", "凭据引用", "自动切换", "例外网络", "统计中转密钥"])
    }

    func testEveryDifferenceIsReportedByKindAndPlaceNeverByName() {
        var inventory = Self.consistentInventory()
        inventory.defaultsKeys.formUnion(["lastServer.relay.example.com", "visited", "StatusNoticeLog"])
        inventory.files += [
            file("Library/Application Support/Modules/package-shaper-3.json", .completeUntilFirstUserAuthentication),
            file("Library/Application Support/Modules/history.json", .complete, excluded: false),
            file("Library/Application Support/Modules/secret-notes.txt"),
            file("Library/Caches/dev.cuven.vpn/Cache.db"),
            file("Documents/relay.example.com.json"),
        ]
        inventory.keychain += [
            .init(itemClass: .genericPassword, service: "dev.cuven.vpn.credential", accessibility: .other,
                  synchronizable: true),
            .init(itemClass: .genericPassword, service: "relay.example.com", accessibility: .other, synchronizable: false),
            .init(itemClass: .internetPassword, service: nil, accessibility: .other, synchronizable: false),
        ]
        inventory.configurationKeys?.insert("LastAddress")
        let report = StorageAudit.report(inventory, bundleIdentifier: Self.bundle)

        XCTAssertFalse(report.consistent)
        let found = Dictionary(uniqueKeysWithValues: report.findings.map { ($0.id, $0.count) })
        XCTAssertEqual(found, [
            "keychain.synchronizable.连接凭据": 1,
            "keychain.accessibility.连接凭据": 1,
            "keychain.undeclared.钥匙串": 2,
            // A tunnel-only name in the app's own domain is not the app's to write.
            "defaults.undeclared.偏好设置": 3,
            "files.notComplete.模块文件夹": 1,
            "files.backedUp.模块文件夹": 1,
            "files.undeclared.模块文件夹": 1,
            "files.undeclared.网络缓存": 1,
            "files.undeclared.文稿": 1,
            "configuration.undeclared.系统 VPN 配置": 1,
        ])
        XCTAssertEqual(report.mismatches, 13)
        XCTAssertEqual(report.headline, "13 项与声明不符")
        let undeclaredDefaults = report.findings.first { $0.area == .defaults }
        XCTAssertEqual(undeclaredDefaults?.title, "3 个未声明的偏好设置项")
        XCTAssertEqual(report.findings.filter(\.isFailure).map(\.problem), [.synchronizable, .accessibility])
        // Nothing the manifest does not declare appears anywhere in the report.
        let text = String(describing: report)
        for name in ["lastServer", "visited", "secret-notes", "relay.example.com", "LastAddress"] {
            XCTAssertFalse(text.contains(name), name)
        }
    }

    func testAPartThatCannotBeReadIsSaid() {
        var inventory = Self.consistentInventory()
        inventory.configurationKeys = nil
        inventory.unreadable = [.keychain]
        let report = StorageAudit.report(inventory, bundleIdentifier: Self.bundle)
        XCTAssertEqual(report.unreadable, [.keychain, .configuration])
        XCTAssertFalse(report.consistent)
        XCTAssertEqual(report.headline, "部分内容无法读取")
        XCTAssertTrue(report.entries(in: .configuration).isEmpty)
    }

    func testAnEmptyStorageIsConsistent() {
        let report = StorageAudit.report(StorageInventory(), bundleIdentifier: Self.bundle)
        XCTAssertTrue(report.consistent)
        XCTAssertTrue(report.entries.isEmpty)
    }

    // MARK: H9 protection

    func testSealingIsHarmlessWhereThePlatformHasNoDataProtection() throws {
        let directory = FileManager.default.temporaryDirectory
            .appendingPathComponent("cuven-seal-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: directory) }
        try Data("{}".utf8).write(to: directory.appendingPathComponent("state.json"))
        XCTAssertEqual(StorageProtection.seal(directory), 0)
        XCTAssertEqual(StorageProtection.seal(directory.appendingPathComponent("missing")), 0)
        XCTAssertTrue(FileManager.default.fileExists(atPath: directory.appendingPathComponent("state.json").path))
    }

    @MainActor
    func testTheModuleDirectoryIsSealedAfterEveryWrite() async {
        let log = CallLog()
        let core = SealingCore(log: log)
        let directory = URL(fileURLWithPath: "/tmp/cuven-modules-seal-test")
        let updater = ModuleUpdater(core: core, transport: EchoTransport(), delivery: NoDelivery(),
                                    directory: { directory }, seal: { url in log.note("seal " + url.path) })
        await updater.load()
        XCTAssertEqual(log.calls.prefix(2), ["initialize", "seal /tmp/cuven-modules-seal-test"])

        // Accepting an index stores it and its signature.
        log.reset()
        await updater.checkForUpdates()
        XCTAssertEqual(log.calls, ["checkIndex", "seal /tmp/cuven-modules-seal-test"])

        await updater.rollback("shaper")
        let afterRollback = log.calls.drop { $0 != "rollback" }
        XCTAssertEqual(afterRollback.prefix(2), ["rollback", "seal /tmp/cuven-modules-seal-test"])

        // A refused write is sealed too: the core may have replaced a file before refusing.
        core.refuse = true
        log.reset()
        await updater.rollback("shaper")
        XCTAssertEqual(Array(log.calls.prefix(2)), ["rollback", "seal /tmp/cuven-modules-seal-test"])
    }

    // MARK: Fixtures

    private func file(_ path: String, _ protection: StorageManifest.Protection? = .complete,
                      excluded: Bool? = true) -> StorageInventory.File {
        StorageInventory.File(path: path, protection: protection, excludedFromBackup: excluded)
    }

    private static func consistentInventory() -> StorageInventory {
        let modules = "Library/Application Support/Modules/"
        var inventory = StorageInventory()
        inventory.defaultsKeys = ["cuven.appearance", "ExemptionSettings", "NotificationPreferences",
                                  "AppleLanguages", "AddingEmojiKeybordHandled"]
        inventory.files = [
            .init(path: modules + "state.json", protection: .complete, excludedFromBackup: true),
            .init(path: modules + "history.json", protection: .complete, excludedFromBackup: true),
            .init(path: modules + "index-2.json", protection: .complete, excludedFromBackup: true),
            .init(path: modules + "index-2.sig", protection: .complete, excludedFromBackup: true),
            .init(path: "Library/Preferences/dev.cuven.vpn.plist", protection: .completeUntilFirstUserAuthentication,
                  excludedFromBackup: false),
            .init(path: "Library/SplashBoard/Snapshots/main/A.ktx", protection: .completeUntilFirstUserAuthentication,
                  excludedFromBackup: false),
            .init(path: "tmp/picked.heic", protection: nil, excludedFromBackup: nil),
        ]
        func item(_ service: String) -> StorageInventory.KeychainItem {
            .init(itemClass: .genericPassword, service: service, accessibility: .afterFirstUnlockThisDeviceOnly,
                  synchronizable: false)
        }
        inventory.keychain = [item("dev.cuven.vpn.credential"), item("dev.cuven.vpn.credential"),
                              item("dev.cuven.vpn.device-identity"), item("dev.cuven.vpn.modules")]
        inventory.configurationKeys = ["Profile", "Credential", "AutomaticFallback", "Exemptions", "MailboxKey",
                                       "MailboxKeyCreated"]
        inventory.configurations = 1
        return inventory
    }

    private final class CallLog: @unchecked Sendable {
        private let lock = NSLock()
        private var _calls: [String] = []

        var calls: [String] {
            lock.lock()
            defer { lock.unlock() }
            return _calls
        }

        func note(_ call: String) {
            lock.lock()
            _calls.append(call)
            lock.unlock()
        }

        func reset() {
            lock.lock()
            _calls = []
            lock.unlock()
        }
    }

    /// A registry with the shaper on a downloaded version, so it can be rolled back.
    private final class SealingCore: ModuleCore, @unchecked Sendable {
        let log: CallLog
        var refuse = false

        init(log: CallLog) {
            self.log = log
        }

        func initialize(directory: String) throws { log.note("initialize") }
        func list() -> String {
            #"[{"id":"shaper","title":"整形","kind":"model","group":"","notes":"","builtinVersion":1,"activeVersion":2,"stagedVersions":[],"status":"active","notice":""}]"#
        }
        func checkIndex(_ index: Data, signature: Data) throws -> String {
            log.note("checkIndex")
            return #"{"seq":1,"available":[]}"#
        }
        func stage(id: String, version: Int64, package: Data) throws { log.note("stage") }
        func evaluate(id: String, version: Int64) throws -> String { throw ModuleCoreError("没有候选") }
        func activate(id: String, version: Int64) throws { log.note("activate") }
        func rollback(id: String) throws {
            log.note("rollback")
            if refuse { throw ModuleCoreError("无法恢复") }
        }
        func history() -> String { "[]" }
        func exportForExtension() throws -> Data { Data("blob".utf8) }
        func sourceDefault() -> String { "https://example.invalid/modules/" }
    }

    private struct EchoTransport: ModuleTransport {
        func fetch(_ url: URL, maxBytes: Int) async throws -> Data { Data(url.lastPathComponent.utf8) }
    }

    private struct NoDelivery: ModuleExtensionDelivery {
        func deliver(_ blob: Data) async -> ModuleDeliveryResult { .delivered }
    }
}
