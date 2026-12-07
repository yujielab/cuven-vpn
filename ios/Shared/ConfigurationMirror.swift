import CryptoKit
import Foundation

/// A copy of what the tunnel needs from the saved configuration, for re-signed installs where iOS
/// starts the extension with a configuration that has lost its providerConfiguration (or returns it
/// as a plain NEVPNProtocol): the owner's field bug under a single-App-ID re-signing. The app
/// writes it on every save into the credential's access group; the extension reads it only when the
/// configuration iOS hands it carries no profile. It holds the server profiles (address, port,
/// certificate pin and switches), the credential references (persistent references, not the
/// secrets), the automatic-fallback flag, and the notification and tracker settings (service ids and
/// names the user allowed). Never the configuration's generation, the mailbox key or 例外规则: the
/// statistics mailbox and 例外网络 stay off when the mirror is used. 删除配置和密钥 removes it, and so
/// does a launch that finds no configuration (one deleted in iOS Settings).
struct ConfigurationMirror: Codable, Equatable, Sendable {
    static let version = 1
    /// Larger than any real mirror (two profiles of a few hundred bytes).
    static let maxBytes = 64 << 10

    var v = Self.version
    var profile: Data
    var credential: Data
    var alternateProfile: Data?
    var alternateCredential: Data?
    var automaticFallback: Bool
    var notifications: Data?
    var trackers: Data?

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
        return values
    }

    var encoded: Data? { try? PropertyListEncoder().encode(self) }

    /// The configuration's NEVPNProtocol.username: 「cuven:」 and the SHA-256 of the mirrored
    /// profiles. It ties a mirror to the configuration this app saved, so a mirror another app with
    /// the same keychain group planted is refused.
    static let usernamePrefix = "cuven:"

    static func username(profile: Data, alternateProfile: Data?) -> String {
        var hash = SHA256()
        hash.update(data: profile)
        hash.update(data: Data([0]))
        if let alternateProfile { hash.update(data: alternateProfile) }
        return usernamePrefix + hash.finalize().map { String(format: "%02x", $0) }.joined()
    }

    var username: String { Self.username(profile: profile, alternateProfile: alternateProfile) }

    /// The profile's server endpoint, as the configuration's serverAddress holds it.
    var endpoint: String? { (try? VPNProfile.decode(profile))?.endpoint }

    /// Whether this mirror belongs to the configuration iOS handed the extension: same server
    /// endpoint, same credential reference when the configuration still has one, and the same
    /// profile digest when the configuration carries this app's username.
    func matches(serverAddress: String?, passwordReference: Data?, username configured: String?) -> Bool {
        guard let serverAddress, endpoint == serverAddress else { return false }
        if let passwordReference, passwordReference != credential { return false }
        if let configured, configured.hasPrefix(Self.usernamePrefix), configured != username { return false }
        return true
    }

    static func decode(_ data: Data) -> ConfigurationMirror? {
        guard data.count <= maxBytes, let mirror = try? PropertyListDecoder().decode(Self.self, from: data),
              mirror.v == version else { return nil }
        return mirror
    }
}

/// Where a start's configuration values come from.
enum StartConfiguration {
    /// The values `begin()` reads and the credential reference: the configuration's own when it
    /// carries the profile; otherwise a mirror (read only then) that `matches` the configuration;
    /// nil when neither applies.
    static func resolve(provider: [String: Any]?, passwordReference: Data?, serverAddress: String?,
                        username: String?, mirrors: () -> [ConfigurationMirror])
        -> (values: [String: Any], credential: Data, fromMirror: Bool)? {
        if let provider, provider[TunnelConfiguration.profileKey] is Data,
           let credential = passwordReference ?? provider[TunnelConfiguration.credentialKey] as? Data {
            return (provider, credential, false)
        }
        // Every mirror any reachable group holds; only one that belongs to this configuration.
        guard let mirror = mirrors().first(where: {
            $0.matches(serverAddress: serverAddress, passwordReference: passwordReference, username: username)
        }) else { return nil }
        // The mirror's profile goes with the mirror's credential, never with another configuration's.
        return (mirror.values, mirror.credential, true)
    }
}
