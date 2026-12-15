import Foundation

// 本机保存的内容 (DESIGN13 H12; ROADMAP16 W1, lane HARDEN-UI): everything Cuven Solomon keeps on the
// device, declared once.
//
// - The app's 「本机保存的内容」 compares what is really stored with this list (`StorageAudit`): the
//   names in its preferences, the files in its container with their protection class and backup
//   flag, the attributes of its keychain items and the keys of its VPN configuration. It never
//   reads a value.
// - The privacy gate (DESIGN13 H10, `scripts/privacy-gate.sh`) checks that every UserDefaults key
//   in the code appears here, so each stored name is a literal in a `DefaultsKey(name: "…"` line.
//   `StorageManifestTests` checks the literals against the code's constants.
// - The tunnel extension has its own container, which the app cannot read: its entries are
//   declared (site `.tunnel` or `.both`) but only the app's side is checked.
//
// Changing what is stored means changing this file in the same commit, and README's 本机保存
// paragraph with it. Foundation only: the app and the tunnel compile it.

enum StorageManifest {
    /// Which process stores an entry.
    enum Site: String, Sendable, Equatable {
        case app
        case tunnel
        /// Each process keeps its own copy in its own container.
        case both

        var inApp: Bool { self != .tunnel }
    }

    /// What an entry holds, in the terms of the privacy promise: never traffic, and sites,
    /// addresses and keys only where named here.
    enum Holds: String, Sendable, Equatable {
        /// Settings and state flags: no site, address, key or traffic. May hold names of services
        /// from the tracker catalogue (追踪器放行), never sites the user visited.
        case setting
        /// Names of sites: the 例外规则 the user added (DESIGN13 H6 moves them into a sealed
        /// keychain item in W3).
        case sites
        /// The server's address, port and certificate pin, from its QR code.
        case server
        /// A secret: a credential, a private key or the statistics mailbox key.
        case secret
        /// A reference to a keychain item, not the secret itself.
        case reference
        /// Signed module data, downloaded only when the user asks.
        case modules
    }

    // MARK: Preferences (UserDefaults, the process's own domain)

    struct DefaultsKey: Sendable, Equatable {
        let name: String
        let site: Site
        let title: String
        let detail: String
        let holds: Holds
    }

    static let defaults: [DefaultsKey] = [
        DefaultsKey(name: "cuven.appearance", site: .app, title: "外观",
                    detail: "浅色、深色或跟随系统", holds: .setting),
        DefaultsKey(name: "screen.romeAutomatic", site: .app, title: "智能模式（Cuven Rome）",
                    detail: "Cuven Rome 是否由应用自动设置：开、关或未选择", holds: .setting),
        DefaultsKey(name: "RemovedSettingsNoticeShown", site: .app, title: "提示已读",
                    detail: "是否看过「旧版设置已移除」的提示", holds: .setting),
        DefaultsKey(name: "PendingCredentialWipe", site: .app, title: "待完成的删除",
                    detail: "钥匙串中的密钥没能删完时记下，下次打开应用再删", holds: .setting),
        DefaultsKey(name: "ExemptionSettings", site: .both, title: "例外网络",
                    detail: "开关和你添加的例外域名", holds: .sites),
        DefaultsKey(name: "TrackerSettings", site: .app, title: "追踪器放行",
                    detail: "你放行的追踪服务在追踪器列表中的编号和名称", holds: .setting),
        DefaultsKey(name: "NotificationPreferences", site: .both, title: "通知偏好",
                    detail: "哪些状态通知开启", holds: .setting),
        DefaultsKey(name: "StatusNoticeLog", site: .tunnel, title: "通知限频记录",
                    detail: "通知类型和时间；超过 24 小时的在下次记录时删除", holds: .setting),
        DefaultsKey(name: "StatusNoticeAlerts", site: .tunnel, title: "提醒次数",
                    detail: "最近一小时内的提醒时间，最多 4 个", holds: .setting),
        DefaultsKey(name: "AdaptiveTransportOutcomes", site: .tunnel, title: "传输方式记录",
                    detail: "早期版本智能模式记录的两种协议的成功和失败次数，不含地址或时间；此版本不再记录，扩展启动时删除", holds: .setting),
        DefaultsKey(name: "ConfigurationGeneration", site: .tunnel, title: "配置编号（扩展）",
                    detail: "扩展最近启动过的配置的随机编号（最多 4 个）；配置换新（如删除后重新添加）时，先清除扩展保存的例外规则、通知偏好、通知记录、提醒次数和传输方式记录", holds: .setting),
        DefaultsKey(name: "moduleSeqFloor", site: .tunnel, title: "模块索引序号（扩展）",
                    detail: "扩展用过的最新模块索引序号，用来拒绝旧的模块数据；只是一个数字，保留到卸载应用", holds: .setting),
    ]

    /// Name prefixes of preferences iOS and its frameworks write into an app's own domain
    /// (keyboard, languages, Siri, Wallet, accounts, content ratings). They are counted as the
    /// system's, never shown. None of the app's names starts with one of them
    /// (`StorageManifestTests`).
    static let systemDefaultsPrefixes = [
        "Apple", "NS", "AK", "IN", "PK", "MSV", "CK", "GEO", "TVRC", "WebKit", "UI", "_UI", "kCF",
        "com.apple.", "Keyboard", "AddingEmoji",
    ]

    // MARK: Keychain (generic passwords)

    /// The protection of an item: this device only and never synchronized, readable after the
    /// first unlock, or (an item only the app in the foreground needs) only while unlocked.
    enum Accessibility: String, Sendable, Equatable {
        case afterFirstUnlockThisDeviceOnly
        case whenUnlockedThisDeviceOnly
        /// Anything else, as read from an item.
        case other
    }

    struct KeychainService: Sendable, Equatable {
        let service: String
        let site: Site
        let title: String
        let detail: String
        let holds: Holds
        let accessibility: Accessibility
    }

    static let keychain: [KeychainService] = [
        KeychainService(service: "dev.cuven.vpn.credential", site: .app, title: "连接凭据",
                        detail: "Cuven Solomon 的 WireGuard 私钥、预共享密钥和封装密钥，和/或 Cuven Rome 的完整链接（含密钥和入口地址）", holds: .secret,
                        accessibility: .afterFirstUnlockThisDeviceOnly),
        KeychainService(service: "dev.cuven.vpn.device-identity", site: .app, title: "设备密钥",
                        detail: "多设备二维码为本机生成的密钥，每个二维码一个", holds: .secret,
                        accessibility: .afterFirstUnlockThisDeviceOnly),
        KeychainService(service: "dev.cuven.vpn.modules", site: .app, title: "交给隧道扩展的模块",
                        detail: "已启用模块的签名数据", holds: .modules,
                        accessibility: .afterFirstUnlockThisDeviceOnly),
        KeychainService(service: "dev.cuven.vpn.mailbox", site: .both, title: "统计中转",
                        detail: "打开「连接详情」时的一次请求和回复，已加密，用完即删", holds: .setting,
                        accessibility: .afterFirstUnlockThisDeviceOnly),
        // SessionTicketKeychain: written by the tunnel extension in the credential's group (DECISIONS.md #7).
        KeychainService(service: "dev.cuven.vpn.session-tickets", site: .app, title: "TLS 会话票据",
                        detail: "Cuven Solomon 用于下次快速恢复连接的 TLS 会话票据，只对应当前服务器；高安全模式不保存，删除服务器时删除",
                        holds: .secret, accessibility: .afterFirstUnlockThisDeviceOnly),
        // SessionTicketKeychain.rome: written by the tunnel extension in the credential's group (ROME-CLIENT §4).
        KeychainService(service: "dev.cuven.vpn.rome-tickets", site: .app, title: "Cuven Rome 恢复票据",
                        detail: "Cuven Rome 用于下次快速恢复连接的票据和 TLS 会话状态，以二维码中的密钥加密，只对应当前服务器；高安全模式不保存，删除服务器时删除",
                        holds: .secret, accessibility: .afterFirstUnlockThisDeviceOnly),
        // SessionTicketKeychain.hints: written by the tunnel extension in the credential's group (ServerHints).
        KeychainService(service: "dev.cuven.vpn.server-hints", site: .app, title: "服务器提示",
                        detail: "服务器在连接后告知的信息：是否允许更快的首次连接（是或否），以及给出这项许可的服务器的 WireGuard 公钥（不是密钥）。服务器不再允许时清除，删除服务器时删除",
                        holds: .setting, accessibility: .afterFirstUnlockThisDeviceOnly),
        // SessionTicketKeychain.alternates: written by the tunnel extension in the credential's group.
        KeychainService(service: "dev.cuven.vpn.alternate-endpoints", site: .app, title: "备用中继地址",
                        detail: "服务器在连接后告知的备用中继地址（IP 和端口），每次连接刷新，只对应当前服务器；删除服务器时删除",
                        holds: .server, accessibility: .afterFirstUnlockThisDeviceOnly),
        // ConfigurationMirrorKeychain: written by the app on every save, read by the extension only
        // when iOS starts it with a configuration that lost its providerConfiguration.
        // Version 2 adds the statistics mailbox key K and 例外规则, so it is listed as a secret: with a
        // wildcard keychain group, apps signed with the same certificate can read it.
        KeychainService(service: "dev.cuven.vpn.config-mirror", site: .app, title: "VPN 配置副本",
                        detail: "为兼容重签名保存的一份 VPN 配置：服务器地址、端口、证书指纹和开关、通知与追踪器放行设置、例外规则、统计中转密钥，以及凭据的引用（不含连接密钥）；删除服务器时删除",
                        holds: .secret, accessibility: .afterFirstUnlockThisDeviceOnly),
        // LastStopKeychain: written by the tunnel extension in the credential's group, for 诊断.
        KeychainService(service: "dev.cuven.vpn.last-stop", site: .app, title: "上次结束记录",
                        detail: "隧道最近一次启动或停止的结果（事件、代码和时间，精确到分钟），供诊断显示；删除服务器时删除",
                        holds: .setting, accessibility: .afterFirstUnlockThisDeviceOnly),
    ]

    // MARK: Retired items (removed with 实验性功能 and 对比测试, 2026-12-09)

    /// What earlier versions stored for 实验性功能 and 对比测试. `LegacyCleanup` deletes each once at the
    /// next launch; none is written any more, so a copy left behind shows up in 本机保存的内容 as
    /// undeclared.
    enum Retired {
        /// The preference that remembered the unlocked 开发者 section.
        static let developerFlag = "cuven.developer"
        /// 对比测试's day key: a keychain generic password of this service in the app's private group.
        static let comparisonKeychainService = "dev.cuven.vpn.comparison"
        /// 对比测试's record and its temporary file in Library/Application Support.
        static let comparisonFiles = ["Comparison.json", "Comparison.json.tmp"]
        /// VPNProfile fields dropped from the saved configuration at its next save: the experimental
        /// switches' ids and the shaping switch.
        static let profileFields = ["experiments", "experimentalShaping"]
    }

    // MARK: Files (the app's container)

    /// Data protection classes, from the strongest.
    enum Protection: String, Sendable, Equatable {
        /// Unreadable from about 10 seconds after the device locks.
        case complete
        case completeUnlessOpen
        case completeUntilFirstUserAuthentication
        case none
        case other
    }

    struct FileArea: Sendable, Equatable {
        /// Relative to the container (the app's home directory).
        let path: String
        /// File names allowed directly in it; `*` matches any run of characters.
        let names: [String]
        let title: String
        let detail: String
        /// The folder in words, for a difference found in it.
        let place: String
        let holds: Holds
        /// Every file needs this class (nil: the system writes it and chooses).
        let protection: Protection?
        /// Every file must be excluded from device backups.
        let excludedFromBackup: Bool
    }

    static let files: [FileArea] = [
        // core/modules registry.go: the state, the history, packages, indexes, their signatures
        // and the temporary file of an atomic replace (DESIGN13 H9).
        FileArea(path: "Library/Application Support/Modules",
                 names: ["state.json", "history.json", "package-*.json", "index-*.json", "index-*.sig", ".tmp-*"],
                 title: "模块文件", detail: "已下载的模块、更新索引和启用记录", place: "模块文件夹", holds: .modules,
                 protection: .complete, excludedFromBackup: true),
    ]

    /// The app's preferences file, written by iOS for UserDefaults (the names above). It goes
    /// into device backups.
    static func preferencesFile(bundleIdentifier: String) -> String {
        "Library/Preferences/\(bundleIdentifier).plist"
    }

    /// Places iOS itself writes in every app's container: launch and app switcher snapshots,
    /// restored interface state (`@SceneStorage`, e.g. 诊断与安全's last section), caches of
    /// system frameworks and temporary files (a photo picked to read a QR code). Outside the areas
    /// the manifest declares, any path part starting with `com.apple.` is the system's too; inside
    /// them, only a `com.apple.` folder directly under `Library/Application Support` is
    /// (`StorageAudit.place`). Counted, never judged, except the network stores in `networkStores`.
    static let systemFileAreas = [
        "Library/SplashBoard", "Library/Saved Application State", "Library/Caches", "tmp",
    ]

    /// Stores that only a URLSession with cookie, cache or credential storage leaves. Every
    /// session of the app is ephemeral without them (SPEC11 §3.5, DESIGN13 H9), so a file here is
    /// reported wherever it is, system areas included.
    struct NetworkStore: Sendable, Equatable {
        /// A folder relative to the container, or a single path part matched anywhere.
        let match: String
        let anywhere: Bool
        let place: String
    }

    static let networkStores: [NetworkStore] = [
        NetworkStore(match: "Library/Cookies", anywhere: false, place: "Cookie"),
        NetworkStore(match: "Library/HTTPStorages", anywhere: false, place: "网络存储"),
        NetworkStore(match: "Cache.db", anywhere: true, place: "网络缓存"),
        NetworkStore(match: "Cache.db-wal", anywhere: true, place: "网络缓存"),
        NetworkStore(match: "Cache.db-shm", anywhere: true, place: "网络缓存"),
        NetworkStore(match: "fsCachedData", anywhere: true, place: "网络缓存"),
    ]

    // MARK: The system VPN configuration (providerConfiguration of the app's configuration)

    struct ConfigurationKey: Sendable, Equatable {
        let name: String
        /// Keys shown as one row share a group title.
        let group: String
        let detail: String
        let holds: Holds
    }

    static let configuration: [ConfigurationKey] = [
        ConfigurationKey(name: "Profile", group: "服务器配置",
                         detail: "地址、端口和证书指纹（来自二维码；Cuven Rome 只有入口数量、端口和服务器名称，地址留在钥匙串的凭据中），以及你设置的各项开关", holds: .server),
        ConfigurationKey(name: "AlternateProfile", group: "服务器配置",
                         detail: "地址、端口和证书指纹（来自二维码），以及你设置的各项开关", holds: .server),
        ConfigurationKey(name: "Credential", group: "凭据引用",
                         detail: "指向钥匙串中的凭据，本身不是密钥", holds: .reference),
        ConfigurationKey(name: "AlternateCredential", group: "凭据引用",
                         detail: "指向钥匙串中的凭据，本身不是密钥", holds: .reference),
        ConfigurationKey(name: "AutomaticFallback", group: "自动切换",
                         detail: "是否在主服务器受阻时切换到备用服务器", holds: .setting),
        ConfigurationKey(name: "Exemptions", group: "例外网络",
                         detail: "开关和例外域名，供隧道扩展启动时读取", holds: .sites),
        ConfigurationKey(name: "Trackers", group: "追踪器放行",
                         detail: "你放行的追踪服务在追踪器列表中的编号和名称，供隧道扩展读取", holds: .setting),
        ConfigurationKey(name: "Notifications", group: "通知偏好",
                         detail: "供隧道扩展发送状态通知时读取", holds: .setting),
        ConfigurationKey(name: "Generation", group: "配置编号",
                         detail: "新建配置时生成的随机编号，让隧道扩展知道配置已换新", holds: .setting),
        ConfigurationKey(name: "MailboxKey", group: "统计中转密钥",
                         detail: "加密统计中转的随机密钥和生成时间", holds: .secret),
        ConfigurationKey(name: "MailboxKeyCreated", group: "统计中转密钥",
                         detail: "加密统计中转的随机密钥和生成时间", holds: .secret),
    ]

    // MARK: Lookups

    static func defaultsKey(named name: String) -> DefaultsKey? {
        defaults.first { $0.name == name }
    }

    static func keychainService(_ service: String) -> KeychainService? {
        keychain.first { $0.service == service }
    }

    static func configurationKey(named name: String) -> ConfigurationKey? {
        configuration.first { $0.name == name }
    }

    /// Whether `name` is a preference iOS or a system framework wrote.
    static func isSystemDefault(_ name: String) -> Bool {
        systemDefaultsPrefixes.contains { name.hasPrefix($0) }
    }

    /// Whether `name` matches `pattern`, where `*` stands for any run of characters (none
    /// included) and every other character for itself.
    static func matches(_ name: String, pattern: String) -> Bool {
        let parts = pattern.split(separator: "*", omittingEmptySubsequences: false).map(String.init)
        guard parts.count > 1 else { return name == pattern }
        guard name.hasPrefix(parts[0]) else { return false }
        var rest = Substring(name.dropFirst(parts[0].count))
        for (index, part) in parts.enumerated().dropFirst() {
            if index == parts.count - 1 {
                return part.isEmpty || (rest.count >= part.count && rest.hasSuffix(part))
            }
            guard !part.isEmpty else { continue }
            guard let range = rest.range(of: part) else { return false }
            rest = rest[range.upperBound...]
        }
        return true
    }
}
