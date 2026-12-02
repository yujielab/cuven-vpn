import Foundation

/// Which of this app's saved VPN configurations `VPNController.load` uses when there is more than
/// one (RESEARCH7-ipc-code §6.2): the one whose tunnel runs, then the enabled one, then one that
/// names this app's extension, then the first. Pure, so the order is tested without
/// NetworkExtension.
enum ConfigurationChoice {
    struct Candidate: Equatable, Sendable {
        /// Its tunnel is connecting, connected or reconnecting.
        var running: Bool
        var enabled: Bool
        /// Its `providerBundleIdentifier` is the extension found in this app's PlugIns.
        var namesExtension: Bool
    }

    /// The index of the configuration to use; nil without any.
    static func preferred(_ candidates: [Candidate]) -> Int? {
        var best: Int?
        for index in candidates.indices {
            guard let current = best else {
                best = index
                continue
            }
            if rank(candidates[index]) > rank(candidates[current]) { best = index }
        }
        return best
    }

    private static func rank(_ candidate: Candidate) -> Int {
        (candidate.running ? 4 : 0) + (candidate.enabled ? 2 : 0) + (candidate.namesExtension ? 1 : 0)
    }
}

/// Which keychain credential items `VPNController` deletes without being asked (RESEARCH7-ipc-code
/// §6.2, RESEARCH7-ipc-verdict §6 item 3). Only items this app can prove nothing refers to: a
/// re-signed copy of Cuven Solomon under another bundle identifier can share the access group,
/// and `loadAllFromPreferences` never shows its configurations. 删除配置 is the user's own choice
/// and deletes this app's items and items without an owner, never another copy's
/// (`removesOnDelete`). Pure, so it is tested without a keychain.
enum CredentialCleanup {
    /// At launch: an item goes only when this app has no configuration at all and the item carries
    /// this app's own tag (`KeychainCredential.ownerTag`). An item without a tag (saved before tags)
    /// or with another copy's tag stays.
    static func removesAtLaunch(configurationCount: Int, itemTag: String?, ownTag: String?) -> Bool {
        guard configurationCount == 0, let ownTag, !ownTag.isEmpty else { return false }
        return itemTag == ownTag
    }

    /// 删除配置: an item goes when it carries this app's tag, or no tag at all (saved by a build
    /// before tags, so nothing tells whose it is; deleting it is what the user asked for). An item
    /// that another copy of Cuven Solomon tagged stays: that copy's configuration still refers to it.
    static func removesOnDelete(itemTag: String?, ownTag: String?) -> Bool {
        guard let itemTag, !itemTag.isEmpty else { return true }
        return itemTag == ownTag
    }

    /// At launch, after a 删除配置 whose keychain step failed (`pendingWipe`): with no configuration
    /// of this app left, the 删除配置 rule applies again, so untagged items go too.
    static func removesAtLaunch(configurationCount: Int, itemTag: String?, ownTag: String?, pendingWipe: Bool) -> Bool {
        if configurationCount == 0, pendingWipe { return removesOnDelete(itemTag: itemTag, ownTag: ownTag) }
        return removesAtLaunch(configurationCount: configurationCount, itemTag: itemTag, ownTag: ownTag)
    }

    /// After duplicate configurations were removed: the credential references they held that no
    /// configuration still refers to. `kept` holds the references of the configuration in use and
    /// of any duplicate that could not be removed.
    static func orphanedReferences(removed: [[Data]], kept: Set<Data>) -> [Data] {
        var orphaned: [Data] = []
        for reference in removed.joined() where !kept.contains(reference) && !orphaned.contains(reference) {
            orphaned.append(reference)
        }
        return orphaned
    }
}
