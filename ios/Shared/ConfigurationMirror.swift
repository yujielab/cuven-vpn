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

    static func decode(_ data: Data) -> ConfigurationMirror? {
        guard data.count <= maxBytes, let mirror = try? PropertyListDecoder().decode(Self.self, from: data),
              mirror.v == version else { return nil }
        return mirror
    }
}

/// Where a start's configuration values come from.
enum StartConfiguration {
    /// The values `begin()` reads and the credential reference: the configuration's own when it
    /// carries the profile; otherwise the mirror (read only then); nil when neither has a profile.
    static func resolve(provider: [String: Any]?, passwordReference: Data?,
                        mirror: () -> ConfigurationMirror?)
        -> (values: [String: Any], credential: Data, fromMirror: Bool)? {
        if let provider, provider[TunnelConfiguration.profileKey] is Data,
           let credential = passwordReference ?? provider[TunnelConfiguration.credentialKey] as? Data {
            return (provider, credential, false)
        }
        guard let mirror = mirror() else { return nil }
        // The mirror's profile goes with the mirror's credential, never with another configuration's.
        return (mirror.values, mirror.credential, true)
    }
}
