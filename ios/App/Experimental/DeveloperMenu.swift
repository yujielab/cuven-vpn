import Foundation

/// 设置's hidden 开发者 section (实验性功能 and 对比测试, the owner's field tools; APP.md). Tapping 版本
/// `tapsToUnlock` times shows it, and it stays shown (a flag in the app's preferences, listed in
/// StorageManifest). Foundation only, so the rule runs in the Linux XCTests.
enum DeveloperMenu {
    /// The preference that remembers the unlock.
    static let storageKey = "cuven.developer"

    static let tapsToUnlock = 7

    static func unlocks(afterTaps taps: Int) -> Bool {
        taps >= tapsToUnlock
    }
}
