import Foundation

/// Hysteria 2 is no longer supported (the client keeps Cuven Solomon, and Cuven Rome joins it). A
/// configuration an earlier version saved for it is removed when the app loads it, unless it carries
/// a Cuven Solomon alternate for automatic fallback: that alternate becomes the primary, with its key.
/// A Cuven Solomon configuration keeps working, and the Hysteria 2 alternate it may carry is dropped.
/// Decoding never fails on these: they are read as plain values.
enum HysteriaMigration {
    /// The saved primary profile is Hysteria 2's (`"transport": "hy2"`).
    static func removes(_ values: [String: Any]) -> Bool {
        guard let data = values[TunnelConfiguration.profileKey] as? Data else { return false }
        return transport(of: data) == VPNTransport.hy2.rawValue
    }

    /// A Cuven Solomon alternate an earlier version saved behind a Hysteria 2 primary (its README
    /// recommended that pair for automatic fallback): the values with it as the primary and no
    /// alternate, and its keychain reference. Nil when the primary is not Hysteria 2's, or the
    /// alternate is not Cuven Solomon's or has no key.
    static func promotedAlternate(_ values: [String: Any]) -> (values: [String: Any], reference: Data)? {
        guard removes(values),
              let profile = values[TunnelConfiguration.alternateProfileKey] as? Data,
              transport(of: profile) == VPNTransport.cuvenWG.rawValue,
              let reference = values[TunnelConfiguration.alternateCredentialKey] as? Data else { return nil }
        var promoted = values
        promoted[TunnelConfiguration.profileKey] = profile
        promoted[TunnelConfiguration.credentialKey] = reference
        promoted[TunnelConfiguration.alternateProfileKey] = nil
        promoted[TunnelConfiguration.alternateCredentialKey] = nil
        promoted[TunnelConfiguration.automaticFallbackKey] = nil
        return (promoted, reference)
    }

    /// Shown once when a Cuven Solomon alternate replaced a Hysteria 2 primary.
    static let promotedText = "Hysteria 2 已不再支持，已改用你保存的 Cuven Solomon 备用服务器。"

    /// The keychain reference of an automatic-fallback alternate an earlier version saved, if any.
    static func alternateCredential(_ values: [String: Any]) -> Data? {
        guard values[TunnelConfiguration.alternateProfileKey] != nil else { return nil }
        return values[TunnelConfiguration.alternateCredentialKey] as? Data
    }

    /// The profile's transport as stored, without decoding the whole profile.
    static func transport(of profile: Data) -> String? {
        guard let fields = (try? JSONSerialization.jsonObject(with: profile)) as? [String: Any] else { return nil }
        return fields["transport"] as? String
    }
}
