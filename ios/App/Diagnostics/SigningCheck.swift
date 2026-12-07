import Foundation

// The checks of block A (RESEARCH7-ipc-verdict §5) on what CodeSignature read, and the masking of
// team identifiers. Pure values, Foundation only.

/// What one bundle, the app or the packet tunnel extension, is signed with.
struct BundleSigning: Equatable, Sendable {
    /// `CFBundleIdentifier` from the bundle's Info.plist (A1).
    var bundleIdentifier: String?
    /// `CFBundleVersion` (C5).
    var build: String?
    /// Info.plist `CuvenCommit`: the commit CI built it from.
    var commit: String?
    var signature: CodeSignature
    var profile: ProvisioningProfile.Reading

    init(bundleIdentifier: String?, build: String?, signature: CodeSignature, profile: ProvisioningProfile.Reading) {
        self.bundleIdentifier = bundleIdentifier
        self.build = build
        self.commit = nil
        self.signature = signature
        self.profile = profile
    }

    /// Reads the bundle's executable and embedded.mobileprovision. Call it off the main actor.
    static func read(_ bundle: Bundle) -> BundleSigning {
        var reading = BundleSigning(
            bundleIdentifier: bundle.bundleIdentifier,
            build: bundle.object(forInfoDictionaryKey: "CFBundleVersion") as? String,
            signature: CodeSignature.read(contentsOf: bundle.executableURL),
            profile: ProvisioningProfile.read(contentsOf: bundle.bundleURL.appendingPathComponent("embedded.mobileprovision"))
        )
        reading.commit = bundle.object(forInfoDictionaryKey: AppVersionText.commitKey) as? String
        return reading
    }

    var applicationIdentifier: String? { signature.entitlements?.applicationIdentifier }

    /// A4, the gate check nesessionmanager makes before it lets the app talk to its provider.
    var passesGate: Bool {
        SigningCheck.passesGate(applicationIdentifier: applicationIdentifier, signingIdentifier: signature.identifier)
    }

    /// A5: the NetworkExtension entitlement has a value the gate accepts.
    var allowsProviderIPC: Bool {
        SigningCheck.allowsProviderIPC(signature.entitlements?.networkExtension)
    }

    /// The team the signature names: the CodeDirectory's, else the entitlement's.
    var team: String? { signature.teamID ?? signature.entitlements?.teamIdentifier }
}

enum SigningCheck {
    /// The NetworkExtension values that open the gate (bit 1 and bit 2 of NEGetEntitlement).
    static let providerIPCValues: Set<String> = [
        "packet-tunnel-provider", "packet-tunnel-provider-systemextension",
        "app-proxy-provider", "app-proxy-provider-systemextension",
    ]

    /// The gate check as the decompiled `nesessionmanager` makes it (RESEARCH7-ipc-web §2.3): the
    /// App ID without its 10-character prefix and dot must begin with the configuration's plugin
    /// type, which is the app's signing identifier. A missing App ID fails.
    static func passesGate(applicationIdentifier: String?, signingIdentifier: String?) -> Bool {
        guard let appID = applicationIdentifier, let signingIdentifier, !signingIdentifier.isEmpty else { return false }
        return appID.count >= 12 && appID.dropFirst(11).hasPrefix(signingIdentifier)
    }

    static func allowsProviderIPC(_ values: [String]?) -> Bool {
        values?.contains(where: providerIPCValues.contains) ?? false
    }

    /// The App ID prefix of a team-prefixed value (`TEAM.rest` → `TEAM`), or nil.
    static func prefix(of value: String) -> String? {
        guard let dot = value.firstIndex(of: "."), dot != value.startIndex else { return nil }
        return String(value[..<dot])
    }

    /// A string that looks like an Apple team identifier: 10 uppercase letters and digits.
    static func isTeamIdentifier(_ value: String) -> Bool {
        value.count == 10 && value.unicodeScalars.allSatisfy { ("A"..."Z").contains($0) || ("0"..."9").contains($0) }
    }
}

/// Masks team identifiers for the screen and the copied text: `ABCDE12345` → `AB…45`; in a
/// team-prefixed value only the prefix is masked (`AB…45.dev.cuven.vpn`), the bundle identifier
/// stays readable.
struct IdentifierMask: Sendable {
    /// Every team identifier seen in the signatures; each is masked wherever it appears.
    private let teams: [String]

    init(teams: Set<String>) {
        // Longest first, so a team that contains another is replaced whole.
        self.teams = teams.filter { !$0.isEmpty }.sorted { ($0.count, $0) > ($1.count, $1) }
    }

    /// The teams named by these signatures: the CodeDirectory's, the entitlement's, and every
    /// prefix of an App ID, a keychain group or a profile's App ID that looks like a team.
    init(signatures: [BundleSigning], extra: [String] = []) {
        var teams = Set<String>()
        var prefixed = extra
        for signing in signatures {
            if let team = signing.signature.teamID { teams.insert(team) }
            if let team = signing.signature.entitlements?.teamIdentifier { teams.insert(team) }
            prefixed += [signing.applicationIdentifier].compactMap { $0 }
            prefixed += signing.signature.entitlements?.keychainAccessGroups ?? []
            if case .profile(let profile) = signing.profile, let pattern = profile.applicationIdentifier {
                prefixed.append(pattern)
            }
        }
        for value in prefixed {
            if let prefix = SigningCheck.prefix(of: value), SigningCheck.isTeamIdentifier(prefix) { teams.insert(prefix) }
        }
        self.init(teams: teams)
    }

    /// `ABCDE12345` → `AB…45`; four characters or fewer are hidden entirely.
    static func team(_ value: String) -> String {
        guard value.count > 4 else { return "…" }
        return String(value.prefix(2)) + "…" + String(value.suffix(2))
    }

    /// Masks the part before the first dot (`TEAM.rest` → `TE…AM.rest`); a value without a dot is
    /// masked whole, a bare `*` stays.
    static func prefixed(_ value: String) -> String {
        if value == "*" { return value }
        guard let dot = value.firstIndex(of: ".") else { return team(value) }
        guard dot != value.startIndex else { return value }
        return team(String(value[..<dot])) + String(value[dot...])
    }

    /// `text` with every known team identifier masked.
    func apply(_ text: String) -> String {
        var result = text
        for team in teams where result.contains(team) {
            result = result.replacingOccurrences(of: team, with: Self.team(team))
        }
        return result
    }
}
