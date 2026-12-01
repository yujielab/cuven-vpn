import Foundation

// Block A of 诊断 (RESEARCH7-ipc-verdict §5): what a binary is signed with, read from the file
// itself. The Mach-O load commands (thin, or the arm64 slice of a fat file), the LC_CODE_SIGNATURE
// SuperBlob, its CodeDirectory (identifier and team) and the XML entitlements, plus the bundle's
// embedded.mobileprovision. Foundation only: no Security framework and no IPC, so a re-signed copy
// reads what its own signer applied. Every offset and size is checked against the bytes at hand;
// a malformed file gives a status, never a trap. Nothing read here is logged or stored.

/// The entitlements in a signature, as far as 诊断 needs them.
struct SignedEntitlements: Equatable, Sendable {
    /// `application-identifier`, or `com.apple.application-identifier` without it: the key the IPC
    /// gate reads (an inference from the decompiled gate, RESEARCH7-ipc-web §2.3).
    var applicationIdentifier: String?
    /// `com.apple.developer.networking.networkextension`; nil when absent.
    var networkExtension: [String]?
    /// `keychain-access-groups`; nil when absent.
    var keychainAccessGroups: [String]?
    /// `com.apple.developer.team-identifier`.
    var teamIdentifier: String?

    init(applicationIdentifier: String? = nil, networkExtension: [String]? = nil,
         keychainAccessGroups: [String]? = nil, teamIdentifier: String? = nil) {
        self.applicationIdentifier = applicationIdentifier
        self.networkExtension = networkExtension
        self.keychainAccessGroups = keychainAccessGroups
        self.teamIdentifier = teamIdentifier
    }

    /// Keeps only the keys above; everything else in the dictionary is dropped.
    init(plist: [String: Any]) {
        applicationIdentifier = plist["application-identifier"] as? String
            ?? plist["com.apple.application-identifier"] as? String
        networkExtension = plist["com.apple.developer.networking.networkextension"] as? [String]
        keychainAccessGroups = plist["keychain-access-groups"] as? [String]
        teamIdentifier = plist["com.apple.developer.team-identifier"] as? String
    }
}

/// A binary's code signature.
struct CodeSignature: Equatable, Sendable {
    enum Status: Equatable, Sendable {
        case ok
        /// No LC_CODE_SIGNATURE, or no CodeDirectory in it (an unsigned build).
        case noSignature
        /// Signed, but without an XML entitlements blob.
        case noEntitlements
        /// The file could not be read, is not Mach-O, or a structure in it is out of bounds.
        case unreadable(Problem)
    }

    enum Problem: String, Equatable, Sendable {
        /// The file is missing or cannot be read.
        case file
        case notMachO
        /// A structure ends past the end of the data.
        case truncated
        /// A field holds an impossible value, or the entitlements are not a property list.
        case malformed
    }

    var status: Status
    /// The CodeDirectory's identifier: the signing identifier, which NetworkExtension compares.
    var identifier: String?
    /// The CodeDirectory's team identifier (CodeDirectory version 0x20200 and later).
    var teamID: String?
    var entitlements: SignedEntitlements?

    init(status: Status, identifier: String? = nil, teamID: String? = nil, entitlements: SignedEntitlements? = nil) {
        self.status = status
        self.identifier = identifier
        self.teamID = teamID
        self.entitlements = entitlements
    }

    // MARK: Constants (mach-o/loader.h, mach-o/fat.h, Security/CSCommon.h)

    static let fatMagic: UInt32 = 0xcafe_babe
    static let fatMagic64: UInt32 = 0xcafe_babf
    static let machMagic: UInt32 = 0xfeed_face
    static let machMagic64: UInt32 = 0xfeed_facf
    static let cpuTypeARM64: UInt32 = 0x0100_000c
    static let loadCodeSignature: UInt32 = 0x1d
    static let superBlobMagic: UInt32 = 0xfade_0cc0
    static let codeDirectoryMagic: UInt32 = 0xfade_0c02
    static let entitlementsMagic: UInt32 = 0xfade_7171
    /// The first CodeDirectory version with a team identifier.
    static let teamVersion: UInt32 = 0x20200

    /// Upper bounds that no real signature reaches.
    static let maxFatArchitectures = 64
    static let maxBlobs = 256
    static let maxEntitlementsSize = 1 << 20
    static let maxStringLength = 1024

    // MARK: Reading

    /// Reads the executable at `url` (mapped, so only the pages touched are loaded).
    static func read(contentsOf url: URL?) -> CodeSignature {
        guard let url, let data = try? Data(contentsOf: url, options: .alwaysMapped) else {
            return CodeSignature(status: .unreadable(.file))
        }
        return parse(data)
    }

    /// Parses a Mach-O file: thin, or fat with the arm64 slice (else the first slice).
    static func parse(_ data: Data) -> CodeSignature {
        let file = ByteView(data)
        guard let magic = file.u32(0, bigEndian: true) else { return CodeSignature(status: .unreadable(.truncated)) }
        if magic == fatMagic || magic == fatMagic64 {
            switch fatSlice(file, wide: magic == fatMagic64) {
            case .success(let slice): return parseThin(slice)
            case .failure(let error): return CodeSignature(status: .unreadable(error.problem))
            }
        }
        return parseThin(file)
    }

    private static func fatSlice(_ file: ByteView, wide: Bool) -> Result<ByteView, ProblemError> {
        guard let count = file.u32(4, bigEndian: true) else { return .failure(.truncated) }
        guard count >= 1, count <= maxFatArchitectures else { return .failure(.malformed) }
        let entrySize = wide ? 32 : 20
        var first: ByteView?
        for index in 0..<Int(count) {
            let base = 8 + index * entrySize
            // fat_arch: cputype, cpusubtype, offset, size, align (32-bit fields); fat_arch_64 has
            // 64-bit offset and size.
            let offset = wide ? file.u64(base + 8, bigEndian: true) : file.u32(base + 8, bigEndian: true).map(UInt64.init)
            let size = wide ? file.u64(base + 16, bigEndian: true) : file.u32(base + 12, bigEndian: true).map(UInt64.init)
            guard let cpu = file.u32(base, bigEndian: true), let offset, let size else { return .failure(.truncated) }
            guard let slice = file.slice(offset, size) else { return .failure(.truncated) }
            if cpu == cpuTypeARM64 { return .success(slice) }
            if first == nil { first = slice }
        }
        guard let first else { return .failure(.malformed) }
        return .success(first)
    }

    private static func parseThin(_ slice: ByteView) -> CodeSignature {
        guard let raw = slice.u32(0, bigEndian: false) else { return CodeSignature(status: .unreadable(.truncated)) }
        let bigEndian: Bool
        let headerSize: Int
        switch raw {
        case machMagic64: (bigEndian, headerSize) = (false, 32)
        case machMagic: (bigEndian, headerSize) = (false, 28)
        case machMagic64.byteSwapped: (bigEndian, headerSize) = (true, 32)
        case machMagic.byteSwapped: (bigEndian, headerSize) = (true, 28)
        default: return CodeSignature(status: .unreadable(.notMachO))
        }
        guard let commandCount = slice.u32(16, bigEndian: bigEndian),
              let commandsSize = slice.u32(20, bigEndian: bigEndian) else {
            return CodeSignature(status: .unreadable(.truncated))
        }
        guard let commands = slice.slice(UInt64(headerSize), UInt64(commandsSize)) else {
            return CodeSignature(status: .unreadable(.truncated))
        }
        var offset = 0
        for _ in 0..<commandCount {
            guard let command = commands.u32(offset, bigEndian: bigEndian),
                  let size = commands.u32(offset + 4, bigEndian: bigEndian),
                  size >= 8, Int(size) <= commands.count - offset else {
                return CodeSignature(status: .unreadable(.malformed))
            }
            if command == loadCodeSignature {
                guard size >= 16,
                      let dataOffset = commands.u32(offset + 8, bigEndian: bigEndian),
                      let dataSize = commands.u32(offset + 12, bigEndian: bigEndian) else {
                    return CodeSignature(status: .unreadable(.malformed))
                }
                guard let blob = slice.slice(UInt64(dataOffset), UInt64(dataSize)) else {
                    return CodeSignature(status: .unreadable(.truncated))
                }
                return parseSuperBlob(blob)
            }
            offset += Int(size)
        }
        return CodeSignature(status: .noSignature)
    }

    /// The embedded signature: big-endian, whatever the Mach-O byte order.
    private static func parseSuperBlob(_ blob: ByteView) -> CodeSignature {
        guard let magic = blob.u32(0, bigEndian: true), let length = blob.u32(4, bigEndian: true),
              let count = blob.u32(8, bigEndian: true) else {
            return CodeSignature(status: .unreadable(.truncated))
        }
        guard magic == superBlobMagic, length >= 12 else { return CodeSignature(status: .unreadable(.malformed)) }
        guard let superBlob = blob.slice(0, UInt64(length)) else { return CodeSignature(status: .unreadable(.truncated)) }
        guard count <= maxBlobs, 12 + Int(count) * 8 <= superBlob.count else {
            return CodeSignature(status: .unreadable(.malformed))
        }
        var codeDirectory: ByteView?
        var entitlements: ByteView?
        for index in 0..<Int(count) {
            guard let slot = superBlob.u32(12 + index * 8, bigEndian: true),
                  let offset = superBlob.u32(16 + index * 8, bigEndian: true),
                  let blobMagic = superBlob.u32(Int(offset), bigEndian: true),
                  let blobLength = superBlob.u32(Int(offset) + 4, bigEndian: true), blobLength >= 8,
                  let item = superBlob.slice(UInt64(offset), UInt64(blobLength)) else {
                return CodeSignature(status: .unreadable(.malformed))
            }
            switch blobMagic {
            case codeDirectoryMagic:
                // Slot 0 is the primary CodeDirectory; alternates (SHA-256) name the same identifier.
                if codeDirectory == nil || slot == 0 { codeDirectory = item }
            case entitlementsMagic:
                entitlements = item.slice(8, UInt64(item.count - 8))
            default:
                break
            }
        }
        guard let codeDirectory else { return CodeSignature(status: .noSignature) }
        guard let version = codeDirectory.u32(8, bigEndian: true),
              let identifierOffset = codeDirectory.u32(20, bigEndian: true),
              let identifier = codeDirectory.cString(Int(identifierOffset), limit: maxStringLength) else {
            return CodeSignature(status: .unreadable(.malformed))
        }
        var teamID: String?
        if version >= teamVersion, let teamOffset = codeDirectory.u32(48, bigEndian: true), teamOffset != 0 {
            guard let team = codeDirectory.cString(Int(teamOffset), limit: maxStringLength) else {
                return CodeSignature(status: .unreadable(.malformed), identifier: identifier)
            }
            teamID = team
        }
        guard let entitlements else {
            return CodeSignature(status: .noEntitlements, identifier: identifier, teamID: teamID)
        }
        guard entitlements.count <= maxEntitlementsSize,
              let plist = (try? PropertyListSerialization.propertyList(
                  from: entitlements.bytes, options: [], format: nil
              )) as? [String: Any] else {
            return CodeSignature(status: .unreadable(.malformed), identifier: identifier, teamID: teamID)
        }
        return CodeSignature(status: .ok, identifier: identifier, teamID: teamID,
                             entitlements: SignedEntitlements(plist: plist))
    }

    private enum ProblemError: Error {
        case truncated, malformed

        var problem: Problem { self == .truncated ? .truncated : .malformed }
    }
}

/// What a bundle's embedded.mobileprovision allows. Only three things are kept: the App ID
/// pattern, the profile type and the expiry. The profile's name, its devices, its team name and
/// its certificates are never read out of the parsed dictionary.
struct ProvisioningProfile: Equatable, Sendable {
    enum Kind: String, Equatable, Sendable {
        /// `get-task-allow` is on.
        case development
        /// `ProvisionsAllDevices` (in-house).
        case enterprise
        /// Ad hoc or App Store: neither of the above.
        case distribution

        var title: String {
            switch self {
            case .development: "开发"
            case .enterprise: "企业"
            case .distribution: "分发"
            }
        }
    }

    enum Reading: Equatable, Sendable {
        /// The bundle has no embedded.mobileprovision.
        case missing
        case unreadable
        case profile(ProvisioningProfile)
    }

    /// Largest profile read; real ones are a few tens of kilobytes.
    static let maxSize = 1 << 20

    /// `Entitlements.application-identifier`: the App ID the profile allows, possibly a wildcard.
    var applicationIdentifier: String?
    var kind: Kind
    var expiration: Date?

    static func read(contentsOf url: URL?) -> Reading {
        guard let url, FileManager.default.fileExists(atPath: url.path) else { return .missing }
        guard let data = try? Data(contentsOf: url), data.count <= maxSize else { return .unreadable }
        return parse(data).map(Reading.profile) ?? .unreadable
    }

    /// The profile is a CMS envelope around an XML property list; only the list between `<?xml`
    /// and `</plist>` is parsed.
    static func parse(_ data: Data) -> ProvisioningProfile? {
        guard data.count <= maxSize,
              let start = data.range(of: Data("<?xml".utf8)),
              let end = data.range(of: Data("</plist>".utf8), in: start.lowerBound..<data.endIndex),
              let plist = (try? PropertyListSerialization.propertyList(
                  from: data.subdata(in: start.lowerBound..<end.upperBound), options: [], format: nil
              )) as? [String: Any] else { return nil }
        let entitlements = plist["Entitlements"] as? [String: Any]
        let kind: Kind
        if plist["ProvisionsAllDevices"] as? Bool == true {
            kind = .enterprise
        } else if entitlements?["get-task-allow"] as? Bool == true {
            kind = .development
        } else {
            kind = .distribution
        }
        return ProvisioningProfile(
            applicationIdentifier: entitlements?["application-identifier"] as? String,
            kind: kind,
            expiration: plist["ExpirationDate"] as? Date
        )
    }

    /// The profile's App ID covers `bundleIdentifier`: exactly, or as a wildcard (`TEAM.*`,
    /// `TEAM.com.example.*`). The first 11 characters are the App ID prefix and its dot.
    func covers(bundleIdentifier: String) -> Bool {
        guard let pattern = applicationIdentifier, pattern.count >= 12 else { return false }
        let rest = pattern.dropFirst(11)
        if rest.hasSuffix("*") { return bundleIdentifier.hasPrefix(String(rest.dropLast())) }
        return rest == Substring(bundleIdentifier)
    }
}

/// A bounded view into a file's bytes. Every read returns nil when it would leave the view.
private struct ByteView {
    private let data: Data
    /// This view's first byte, counted from `data.startIndex`.
    private let start: Int
    let count: Int

    init(_ data: Data) {
        self.data = data
        start = 0
        count = data.count
    }

    private init(data: Data, start: Int, count: Int) {
        self.data = data
        self.start = start
        self.count = count
    }

    /// `length` bytes from `offset`, or nil when they do not all lie inside this view.
    func slice(_ offset: UInt64, _ length: UInt64) -> ByteView? {
        guard offset <= UInt64(count), length <= UInt64(count) - offset else { return nil }
        return ByteView(data: data, start: start + Int(offset), count: Int(length))
    }

    func byte(_ offset: Int) -> UInt8? {
        guard offset >= 0, offset < count else { return nil }
        return data[data.startIndex + start + offset]
    }

    func u32(_ offset: Int, bigEndian: Bool) -> UInt32? {
        guard offset >= 0, count >= 4, offset <= count - 4 else { return nil }
        var value: UInt32 = 0
        for index in 0..<4 {
            value = value << 8 | UInt32(data[data.startIndex + start + offset + (bigEndian ? index : 3 - index)])
        }
        return value
    }

    func u64(_ offset: Int, bigEndian: Bool) -> UInt64? {
        guard let first = u32(offset, bigEndian: bigEndian), let second = u32(offset + 4, bigEndian: bigEndian) else {
            return nil
        }
        return bigEndian ? UInt64(first) << 32 | UInt64(second) : UInt64(second) << 32 | UInt64(first)
    }

    /// A NUL-terminated UTF-8 string starting at `offset`, at most `limit` bytes long.
    func cString(_ offset: Int, limit: Int) -> String? {
        guard offset >= 0, offset < count else { return nil }
        var end = offset
        while true {
            guard let value = byte(end), end - offset <= limit else { return nil }
            if value == 0 { break }
            end += 1
        }
        let first = data.startIndex + start + offset
        return String(data: data.subdata(in: first..<(first + end - offset)), encoding: .utf8)
    }

    /// A copy of the bytes.
    var bytes: Data {
        let first = data.startIndex + start
        return data.subdata(in: first..<(first + count))
    }
}
