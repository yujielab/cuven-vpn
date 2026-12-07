import Foundation

/// Hysteria 2 is no longer supported (the client keeps Cuven Solomon, and Cuven Rome joins it). A
/// configuration an earlier version saved for it is removed when the app loads it; a Cuven Solomon
/// configuration keeps working, and the Hysteria 2 alternate it may carry for automatic fallback is
/// dropped. Decoding never fails on these: they are read as plain values.
enum HysteriaMigration {
    /// The saved primary profile is Hysteria 2's (`"transport": "hy2"`).
    static func removes(_ values: [String: Any]) -> Bool {
        guard let data = values[TunnelConfiguration.profileKey] as? Data else { return false }
        return transport(of: data) == VPNTransport.hy2.rawValue
    }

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
