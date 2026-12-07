import CryptoKit
import Foundation

/// A copy of what the tunnel needs from the saved configuration, for re-signed installs where iOS
/// starts the extension with a configuration that has lost its providerConfiguration (or returns it
/// as a plain NEVPNProtocol): the owner's field bug under a single-App-ID re-signing. The app
/// writes it on every save into the credential's access group; the extension reads it only when the
/// configuration iOS hands it carries no profile, and only at start. It holds the server profiles
/// (address, port, certificate pin and switches), the credential references (persistent references,
/// not the secrets), the automatic-fallback flag, the notification and tracker settings (service ids
/// and names the user allowed), and from version 2 the statistics mailbox key K with its creation
/// time and the 例外网络 settings (switch and rule domains). Never the configuration's generation.
/// 删除配置和密钥 removes it, and so does a launch that finds no configuration (one deleted in iOS
/// Settings).
///
/// Binding (R1). With a wildcard keychain group, any app signed with the same certificate can read
/// the mirror and write another. The configuration's NEVPNProtocol.username, which only this app can
/// set, carries a digest of the mirror; the extension uses a mirror only when the digest matches.
/// Version 2 (「cuven2:」) digests every mirrored field in a canonical encoding, so a copy that
/// differs in anything (例外规则, K, 放行, …) is refused. A configuration saved by version 1 carries
/// 「cuven:」 and a digest of the profiles only; such a mirror is used as before, without the version
/// 2 fields, which therefore only ever come from a mirror bound by a version 2 username.
struct ConfigurationMirror: Codable, Equatable, Sendable {
    static let version = 2
    /// Larger than any real mirror: two profiles of a few hundred bytes and 例外网络's settings at
    /// their bound (`ExemptionSettings.maxEncodedBytes`, 64 KiB).
    static let maxBytes = 96 << 10

    var v = Self.version
    var profile: Data
    var credential: Data
    var alternateProfile: Data?
    var alternateCredential: Data?
    var automaticFallback: Bool
    var notifications: Data?
    var trackers: Data?
    /// Version 2: the statistics mailbox key K (SPEC8-mailbox) and when it was made.
    var mailboxKey: Data? = nil
    var mailboxKeyCreated: Date? = nil
    /// Version 2: the 例外网络 settings (`ExemptionSettings` JSON).
    var exemptions: Data? = nil

    /// The providerConfiguration keys the extension reads, from the mirror.
    var values: [String: Any] {
        var values: [String: Any] = [
            TunnelConfiguration.profileKey: profile,
            TunnelConfiguration.credentialKey: credential,
            TunnelConfiguration.automaticFallbackKey: automaticFallback,
        ]
        if let notifications { values[TunnelConfiguration.notificationsKey] = notifications }
        if let trackers { values[TunnelConfiguration.trackersKey] = trackers }
        if let alternateProfile, let alternateCredential {
            values[TunnelConfiguration.alternateProfileKey] = alternateProfile
            values[TunnelConfiguration.alternateCredentialKey] = alternateCredential
        }
        if let mailboxKey { values[TunnelConfiguration.mailboxKey] = mailboxKey }
        if let mailboxKeyCreated { values[TunnelConfiguration.mailboxKeyCreatedKey] = mailboxKeyCreated }
        if let exemptions { values[TunnelConfiguration.exemptionsKey] = exemptions }
        return values
    }

    var encoded: Data? { try? PropertyListEncoder().encode(self) }

    /// Version 1's username prefix: a digest of the profiles only.
    static let usernamePrefix = "cuven:"
    /// Version 2's: a digest of every mirrored field.
    static let boundUsernamePrefix = "cuven2:"

    /// Version 1's digest, as configurations saved before version 2 carry it.
    static func username(profile: Data, alternateProfile: Data?) -> String {
        var hash = SHA256()
        hash.update(data: profile)
        hash.update(data: Data([0]))
        if let alternateProfile { hash.update(data: alternateProfile) }
        return usernamePrefix + hash.finalize().map { String(format: "%02x", $0) }.joined()
    }

    /// The username the app saves with this mirror: version 2's over every field.
    var username: String { v >= 2 ? boundUsername : legacyUsername }

    var legacyUsername: String { Self.username(profile: profile, alternateProfile: alternateProfile) }

    var boundUsername: String {
        Self.boundUsernamePrefix + SHA256.hash(data: canonical).map { String(format: "%02x", $0) }.joined()
    }

    /// Every mirrored field in a fixed order: the version byte 2, then per field its tag, 0 (absent)
    /// or 1 and its length (4 bytes, big-endian) and bytes. Dates as the bit pattern of their
    /// interval since the reference date (what the property list stores), big-endian.
    var canonical: Data {
        var out = Data([2])
        func field(_ tag: UInt8, _ data: Data?) {
            out.append(tag)
            guard let data else {
                out.append(0)
                return
            }
            out.append(1)
            withUnsafeBytes(of: UInt32(data.count).bigEndian) { out.append(contentsOf: $0) }
            out.append(data)
        }
        field(1, profile)
        field(2, credential)
        field(3, alternateProfile)
        field(4, alternateCredential)
        field(5, Data([automaticFallback ? 1 : 0]))
        field(6, notifications)
        field(7, trackers)
        field(8, mailboxKey)
        field(9, mailboxKeyCreated.map { date in
            withUnsafeBytes(of: date.timeIntervalSinceReferenceDate.bitPattern.bigEndian) { Data($0) }
        })
        field(10, exemptions)
        return out
    }

    /// The mirror as version 1 used it: without K and 例外网络.
    var legacy: ConfigurationMirror {
        var mirror = self
        mirror.v = 1
        mirror.mailboxKey = nil
        mirror.mailboxKeyCreated = nil
        mirror.exemptions = nil
        return mirror
    }

    /// The profile's server endpoint, as the configuration's serverAddress holds it.
    var endpoint: String? { (try? VPNProfile.decode(profile))?.endpoint }

    /// This mirror as the configuration iOS handed may use it, or nil when it does not belong to it:
    /// same server endpoint and the same credential reference when the configuration still has one;
    /// then with a version 2 username, the whole mirror when its digest matches (else nil); with a
    /// version 1 username, the `legacy` mirror when the profiles' digest matches (else nil); with no
    /// username of this app's, the `legacy` mirror, as version 1 behaved.
    func bound(serverAddress: String?, passwordReference: Data?, username configured: String?) -> ConfigurationMirror? {
        guard let serverAddress, endpoint == serverAddress else { return nil }
        if let passwordReference, passwordReference != credential { return nil }
        if let configured, configured.hasPrefix(Self.boundUsernamePrefix) {
            return v >= 2 && configured == boundUsername ? self : nil
        }
        if let configured, configured.hasPrefix(Self.usernamePrefix) {
            return configured == legacyUsername ? legacy : nil
        }
        return legacy
    }

    func matches(serverAddress: String?, passwordReference: Data?, username configured: String?) -> Bool {
        bound(serverAddress: serverAddress, passwordReference: passwordReference, username: configured) != nil
    }

    /// Version 1 or 2. A version 1 mirror never carries the version 2 fields, whatever its bytes say.
    static func decode(_ data: Data) -> ConfigurationMirror? {
        guard data.count <= maxBytes, let mirror = try? PropertyListDecoder().decode(Self.self, from: data),
              (1...version).contains(mirror.v) else { return nil }
        return mirror.v == 1 ? mirror.legacy : mirror
    }
}

/// Where a start's configuration values come from.
enum StartConfiguration {
    /// The values `begin()` reads and the credential reference: the configuration's own when it
    /// carries the profile; otherwise a mirror (read only then) that `matches` the configuration;
    /// nil when neither applies.
    static func resolve(provider: [String: Any]?, passwordReference: Data?, serverAddress: String?,
                        username: String?, mirrors: () -> [ConfigurationMirror])
        -> (values: [String: Any], credential: Data, fromMirror: Bool, mirrorVersion: Int)? {
        if let provider, provider[TunnelConfiguration.profileKey] is Data,
           let credential = passwordReference ?? provider[TunnelConfiguration.credentialKey] as? Data {
            return (provider, credential, false, 0)
        }
        // Every mirror any reachable group holds; only one that belongs to this configuration, as
        // its binding allows it (`bound`).
        guard let mirror = mirrors().lazy.compactMap({
            $0.bound(serverAddress: serverAddress, passwordReference: passwordReference, username: username)
        }).first else { return nil }
        // The mirror's profile goes with the mirror's credential, never with another configuration's.
        return (mirror.values, mirror.credential, true, mirror.v)
    }
}
