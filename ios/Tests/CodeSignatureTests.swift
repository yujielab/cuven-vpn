import Foundation
import XCTest
@testable import Cuven

/// 诊断 block A (CodeSignature.swift): the Mach-O and code signature parser on synthetic files
/// built byte by byte here (thin and fat, both byte orders), the embedded.mobileprovision reader,
/// and malformed input of every kind, which must give a status and never trap. Logic only.
final class CodeSignatureTests: XCTestCase {
    private static let team = "ABCDE12345"

    private static let entitlementsXML = """
    <?xml version="1.0" encoding="UTF-8"?>
    <!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
    <plist version="1.0">
    <dict>
        <key>application-identifier</key><string>ABCDE12345.dev.cuven.vpn</string>
        <key>com.apple.developer.networking.networkextension</key><array><string>packet-tunnel-provider</string></array>
        <key>com.apple.developer.team-identifier</key><string>ABCDE12345</string>
        <key>keychain-access-groups</key><array><string>ABCDE12345.dev.cuven.vpn.shared</string></array>
        <key>get-task-allow</key><true/>
    </dict>
    </plist>
    """

    private func signedBinary(identifier: String = "dev.cuven.vpn", team: String? = CodeSignatureTests.team,
                              version: UInt32 = 0x20400, entitlements: String? = CodeSignatureTests.entitlementsXML) -> [UInt8] {
        var blobs: [(UInt32, [UInt8])] = [(0, MachOFixture.codeDirectory(identifier: identifier, team: team, version: version))]
        if let entitlements { blobs.append((5, MachOFixture.entitlements(entitlements))) }
        return MachOFixture.thin(signature: MachOFixture.superBlob(blobs))
    }

    // MARK: Well-formed files

    func testThinSignatureWithTeamAndEntitlements() {
        let signature = CodeSignature.parse(Data(signedBinary()))
        XCTAssertEqual(signature.status, .ok)
        XCTAssertEqual(signature.identifier, "dev.cuven.vpn")
        XCTAssertEqual(signature.teamID, Self.team)
        XCTAssertEqual(signature.entitlements?.applicationIdentifier, "ABCDE12345.dev.cuven.vpn")
        XCTAssertEqual(signature.entitlements?.networkExtension, ["packet-tunnel-provider"])
        XCTAssertEqual(signature.entitlements?.keychainAccessGroups, ["ABCDE12345.dev.cuven.vpn.shared"])
        XCTAssertEqual(signature.entitlements?.teamIdentifier, Self.team)
    }

    func testCodeDirectoryBeforeTeamVersionHasNoTeam() {
        let signature = CodeSignature.parse(Data(signedBinary(version: 0x20100)))
        XCTAssertEqual(signature.status, .ok)
        XCTAssertEqual(signature.identifier, "dev.cuven.vpn")
        XCTAssertNil(signature.teamID)
        // A team offset of 0 means none, also in a new CodeDirectory.
        XCTAssertNil(CodeSignature.parse(Data(signedBinary(team: nil))).teamID)
    }

    func testFatFilePicksTheArm64Slice() {
        let x86 = signedBinary(identifier: "wrong.slice")
        let arm = signedBinary(identifier: "dev.cuven.vpn")
        for wide in [false, true] {
            let fat = MachOFixture.fat([(0x0100_0007, x86), (0x0100_000c, arm)], wide: wide)
            let signature = CodeSignature.parse(Data(fat))
            XCTAssertEqual(signature.status, .ok, "wide \(wide)")
            XCTAssertEqual(signature.identifier, "dev.cuven.vpn", "wide \(wide)")
        }
        // Without an arm64 slice the first one is read.
        let only = MachOFixture.fat([(0x0100_0007, x86)], wide: false)
        XCTAssertEqual(CodeSignature.parse(Data(only)).identifier, "wrong.slice")
    }

    func testBigEndianMachO() {
        let signature = MachOFixture.superBlob([(0, MachOFixture.codeDirectory(identifier: "dev.cuven.vpn", team: Self.team))])
        let binary = MachOFixture.thin(signature: signature, bigEndian: true)
        let parsed = CodeSignature.parse(Data(binary))
        XCTAssertEqual(parsed.status, .noEntitlements)
        XCTAssertEqual(parsed.identifier, "dev.cuven.vpn")
    }

    func testDataSliceWithOffsetStartIndex() {
        // A Data slice whose startIndex is not 0 reads the same.
        let padded = Data([0xAA, 0xBB, 0xCC] + signedBinary())
        let slice = padded[padded.startIndex + 3 ..< padded.endIndex]
        XCTAssertEqual(CodeSignature.parse(slice).identifier, "dev.cuven.vpn")
    }

    func testAlternateCodeDirectoryDoesNotReplaceThePrimary() {
        let blobs: [(UInt32, [UInt8])] = [
            (0x1000, MachOFixture.codeDirectory(identifier: "alternate", team: Self.team)),
            (0, MachOFixture.codeDirectory(identifier: "dev.cuven.vpn", team: Self.team)),
        ]
        let parsed = CodeSignature.parse(Data(MachOFixture.thin(signature: MachOFixture.superBlob(blobs))))
        XCTAssertEqual(parsed.identifier, "dev.cuven.vpn")
    }

    // MARK: Statuses

    func testUnsignedAndUnentitled() {
        XCTAssertEqual(CodeSignature.parse(Data(MachOFixture.thin(signature: nil))).status, .noSignature)
        let noDirectory = MachOFixture.thin(signature: MachOFixture.superBlob([(5, MachOFixture.entitlements(Self.entitlementsXML))]))
        XCTAssertEqual(CodeSignature.parse(Data(noDirectory)).status, .noSignature)
        let unentitled = CodeSignature.parse(Data(signedBinary(entitlements: nil)))
        XCTAssertEqual(unentitled.status, .noEntitlements)
        XCTAssertEqual(unentitled.identifier, "dev.cuven.vpn")
        XCTAssertNil(unentitled.entitlements)
    }

    func testReadsTheHostExecutable() {
        // The test host's own executable: a Mach-O on Apple platforms (signed or not), an ELF file
        // where the Linux runner builds these tests. Either way a status, never a trap.
        let signature = CodeSignature.read(contentsOf: Bundle.main.executableURL)
        #if canImport(Darwin)
        XCTAssertNotEqual(signature.status, .unreadable(.notMachO))
        XCTAssertNotEqual(signature.status, .unreadable(.file))
        #else
        XCTAssertEqual(signature.status, .unreadable(.notMachO))
        #endif
    }

    func testNotMachOAndEmpty() {
        XCTAssertEqual(CodeSignature.parse(Data()).status, .unreadable(.truncated))
        XCTAssertEqual(CodeSignature.parse(Data("hello, world".utf8)).status, .unreadable(.notMachO))
        XCTAssertEqual(CodeSignature.read(contentsOf: nil).status, .unreadable(.file))
        let missing = URL(fileURLWithPath: "/nonexistent/\(UUID().uuidString)")
        XCTAssertEqual(CodeSignature.read(contentsOf: missing).status, .unreadable(.file))
    }

    func testMalformedStructuresGiveAStatus() {
        // The code signature points past the end of the file.
        var outside = MachOFixture.thin(signature: [0, 0, 0, 0])
        outside.removeLast(4)
        XCTAssertEqual(CodeSignature.parse(Data(outside)).status, .unreadable(.truncated))
        // A load command of size 0 would loop forever.
        XCTAssertEqual(CodeSignature.parse(Data(MachOFixture.thin(signature: nil, zeroSizedCommand: true))).status,
                       .unreadable(.malformed))
        // The commands claim more bytes than the file has.
        var commands = MachOFixture.thin(signature: nil)
        commands.replaceSubrange(20..<24, with: MachOFixture.le32(1 << 30))
        XCTAssertEqual(CodeSignature.parse(Data(commands)).status, .unreadable(.truncated))
        // Wrong SuperBlob magic.
        var magic = MachOFixture.superBlob([(0, MachOFixture.codeDirectory(identifier: "x", team: nil))])
        magic[3] = 0
        XCTAssertEqual(CodeSignature.parse(Data(MachOFixture.thin(signature: magic))).status, .unreadable(.malformed))
        // A blob count far beyond the SuperBlob.
        var count = MachOFixture.superBlob([(0, MachOFixture.codeDirectory(identifier: "x", team: nil))])
        count.replaceSubrange(8..<12, with: MachOFixture.be32(0xffff_ffff))
        XCTAssertEqual(CodeSignature.parse(Data(MachOFixture.thin(signature: count))).status, .unreadable(.malformed))
        // A blob offset outside the SuperBlob.
        var offset = MachOFixture.superBlob([(0, MachOFixture.codeDirectory(identifier: "x", team: nil))])
        offset.replaceSubrange(16..<20, with: MachOFixture.be32(0x7fff_0000))
        XCTAssertEqual(CodeSignature.parse(Data(MachOFixture.thin(signature: offset))).status, .unreadable(.malformed))
        // The identifier offset outside the CodeDirectory.
        var identifier = MachOFixture.codeDirectory(identifier: "dev.cuven.vpn", team: nil)
        identifier.replaceSubrange(20..<24, with: MachOFixture.be32(0xffff))
        XCTAssertEqual(CodeSignature.parse(Data(MachOFixture.thin(signature: MachOFixture.superBlob([(0, identifier)])))).status,
                       .unreadable(.malformed))
        // An identifier without its terminating NUL.
        var unterminated = MachOFixture.codeDirectory(identifier: "dev.cuven.vpn", team: nil)
        unterminated.removeLast()
        unterminated.replaceSubrange(4..<8, with: MachOFixture.be32(UInt32(unterminated.count)))
        XCTAssertEqual(CodeSignature.parse(Data(MachOFixture.thin(signature: MachOFixture.superBlob([(0, unterminated)])))).status,
                       .unreadable(.malformed))
        // Entitlements that are not a property list.
        let garbage = CodeSignature.parse(Data(signedBinary(entitlements: "<plist><dict><key>")))
        XCTAssertEqual(garbage.status, .unreadable(.malformed))
        XCTAssertEqual(garbage.identifier, "dev.cuven.vpn")
    }

    func testMalformedFatHeaders() {
        let arm = signedBinary()
        var none = MachOFixture.fat([(0x0100_000c, arm)], wide: false)
        none.replaceSubrange(4..<8, with: MachOFixture.be32(0))
        XCTAssertEqual(CodeSignature.parse(Data(none)).status, .unreadable(.malformed))
        var many = MachOFixture.fat([(0x0100_000c, arm)], wide: false)
        many.replaceSubrange(4..<8, with: MachOFixture.be32(0xffff_ffff))
        XCTAssertEqual(CodeSignature.parse(Data(many)).status, .unreadable(.malformed))
        var outside = MachOFixture.fat([(0x0100_000c, arm)], wide: false)
        outside.replaceSubrange(16..<20, with: MachOFixture.be32(0xffff_fff0))
        XCTAssertEqual(CodeSignature.parse(Data(outside)).status, .unreadable(.truncated))
        var wideOutside = MachOFixture.fat([(0x0100_000c, arm)], wide: true)
        wideOutside.replaceSubrange(16..<24, with: MachOFixture.be64(UInt64.max))
        XCTAssertEqual(CodeSignature.parse(Data(wideOutside)).status, .unreadable(.truncated))
        // Cut inside the architecture table.
        let cut = MachOFixture.fat([(0x0100_000c, arm)], wide: false).prefix(10)
        XCTAssertEqual(CodeSignature.parse(Data(cut)).status, .unreadable(.truncated))
    }

    func testEveryTruncationAndBitFlipIsSafe() {
        let files = [
            signedBinary(),
            MachOFixture.fat([(0x0100_0007, signedBinary()), (0x0100_000c, signedBinary())], wide: false),
            MachOFixture.fat([(0x0100_000c, signedBinary())], wide: true),
        ]
        for file in files {
            for length in 0..<file.count {
                let parsed = CodeSignature.parse(Data(file.prefix(length)))
                XCTAssertNotEqual(parsed.status, .ok, "a cut file never parses as complete (\(length))")
            }
            // Deterministic pseudo-random corruption: every outcome is a status, never a trap.
            var seed: UInt64 = 0x9E37_79B9_7F4A_7C15
            for _ in 0..<2000 {
                var corrupted = file
                for _ in 0..<3 {
                    seed = seed &* 6_364_136_223_846_793_005 &+ 1_442_695_040_888_963_407
                    let index = Int(seed >> 33) % corrupted.count
                    corrupted[index] = UInt8(truncatingIfNeeded: seed >> 17)
                }
                _ = CodeSignature.parse(Data(corrupted))
            }
        }
    }

    // MARK: embedded.mobileprovision

    private static let profileXML = """
    <?xml version="1.0" encoding="UTF-8"?>
    <plist version="1.0">
    <dict>
        <key>Name</key><string>Private Profile Name</string>
        <key>TeamName</key><string>Private Team Name</string>
        <key>ExpirationDate</key><date>2027-03-01T00:00:00Z</date>
        <key>Entitlements</key>
        <dict>
            <key>application-identifier</key><string>ABCDE12345.*</string>
            <key>get-task-allow</key><true/>
        </dict>
        <key>ProvisionedDevices</key><array><string>00008110-001A2B3C4D5E6F70</string></array>
    </dict>
    </plist>
    """

    func testProfileReadsOnlyTheAppIDTypeAndExpiry() throws {
        // The property list sits inside a binary CMS envelope.
        let envelope = Data([0x30, 0x82, 0x0f, 0x00, 0x06, 0x09]) + Data(Self.profileXML.utf8) + Data([0x00, 0xa0, 0x82])
        let profile = try XCTUnwrap(ProvisioningProfile.parse(envelope))
        XCTAssertEqual(profile.applicationIdentifier, "ABCDE12345.*")
        XCTAssertEqual(profile.kind, .development)
        XCTAssertEqual(profile.expiration, Date(timeIntervalSince1970: 1_803_859_200))
        XCTAssertTrue(profile.covers(bundleIdentifier: "dev.cuven.vpn"))
        // Nothing else of the profile is kept.
        let kept = String(describing: profile)
        XCTAssertFalse(kept.contains("Private"))
        XCTAssertFalse(kept.contains("00008110"))
    }

    func testProfileKindsAndCoverage() throws {
        func profile(_ entitlements: String, extra: String = "") throws -> ProvisioningProfile {
            try XCTUnwrap(ProvisioningProfile.parse(Data("""
            <?xml version="1.0"?><plist version="1.0"><dict>\(extra)<key>Entitlements</key><dict>\(entitlements)</dict></dict></plist>
            """.utf8)))
        }
        let enterprise = try profile("<key>application-identifier</key><string>ABCDE12345.com.other.app</string>",
                                     extra: "<key>ProvisionsAllDevices</key><true/>")
        XCTAssertEqual(enterprise.kind, .enterprise)
        XCTAssertFalse(enterprise.covers(bundleIdentifier: "dev.cuven.vpn"))
        XCTAssertTrue(enterprise.covers(bundleIdentifier: "com.other.app"))
        let distribution = try profile("<key>application-identifier</key><string>ABCDE12345.dev.cuven.*</string>")
        XCTAssertEqual(distribution.kind, .distribution)
        XCTAssertTrue(distribution.covers(bundleIdentifier: "dev.cuven.vpn"))
        XCTAssertFalse(distribution.covers(bundleIdentifier: "com.other.app"))
        XCTAssertNil(distribution.expiration)
        let short = try profile("<key>application-identifier</key><string>ABCDE12345.</string>")
        XCTAssertFalse(short.covers(bundleIdentifier: ""))
    }

    func testProfileWithoutPlistOrMissing() {
        XCTAssertNil(ProvisioningProfile.parse(Data()))
        XCTAssertNil(ProvisioningProfile.parse(Data("<?xml no end".utf8)))
        XCTAssertNil(ProvisioningProfile.parse(Data("<?xml version=\"1.0\"?><plist><dict><key></plist>".utf8)))
        XCTAssertEqual(ProvisioningProfile.read(contentsOf: nil), .missing)
        let missing = URL(fileURLWithPath: "/nonexistent/\(UUID().uuidString)/embedded.mobileprovision")
        XCTAssertEqual(ProvisioningProfile.read(contentsOf: missing), .missing)
    }
}

/// Builds Mach-O files and code signatures byte by byte, laid out as mach-o/loader.h, mach-o/fat.h
/// and the code signing headers describe them.
enum MachOFixture {
    static func be32(_ value: UInt32) -> [UInt8] {
        [UInt8(value >> 24), UInt8(value >> 16 & 0xff), UInt8(value >> 8 & 0xff), UInt8(value & 0xff)]
    }

    static func le32(_ value: UInt32) -> [UInt8] { be32(value).reversed() }

    static func be64(_ value: UInt64) -> [UInt8] {
        be32(UInt32(value >> 32)) + be32(UInt32(value & 0xffff_ffff))
    }

    /// A CodeDirectory up to its team offset (52 bytes), then the identifier and the team.
    static func codeDirectory(identifier: String, team: String?, version: UInt32 = 0x20400) -> [UInt8] {
        let headerSize = 52
        var strings = Array(identifier.utf8) + [0]
        var teamOffset = 0
        if let team {
            teamOffset = headerSize + strings.count
            strings += Array(team.utf8) + [0]
        }
        var bytes = be32(0xfade_0c02) + be32(UInt32(headerSize + strings.count)) + be32(version)
        bytes += be32(0) + be32(0) + be32(UInt32(headerSize))  // flags, hashOffset, identOffset
        bytes += be32(0) + be32(0) + be32(0)                   // nSpecialSlots, nCodeSlots, codeLimit
        bytes += [32, 2, 0, 12] + be32(0) + be32(0)            // hash size and type, platform, page size; spare2; scatterOffset
        bytes += be32(UInt32(teamOffset))
        return bytes + strings
    }

    static func entitlements(_ xml: String) -> [UInt8] {
        be32(0xfade_7171) + be32(UInt32(8 + xml.utf8.count)) + Array(xml.utf8)
    }

    static func superBlob(_ blobs: [(UInt32, [UInt8])]) -> [UInt8] {
        let headerSize = 12 + 8 * blobs.count
        var index: [UInt8] = []
        var body: [UInt8] = []
        for (slot, bytes) in blobs {
            index += be32(slot) + be32(UInt32(headerSize + body.count))
            body += bytes
        }
        return be32(0xfade_0cc0) + be32(UInt32(headerSize + body.count)) + be32(UInt32(blobs.count)) + index + body
    }

    /// A 64-bit Mach-O: a symbol table command, then LC_CODE_SIGNATURE pointing at `signature`
    /// placed after the commands. Without a signature only the first command is written.
    static func thin(signature: [UInt8]?, bigEndian: Bool = false, zeroSizedCommand: Bool = false) -> [UInt8] {
        let word: (UInt32) -> [UInt8] = bigEndian ? be32 : le32
        var commands = word(0x2) + word(zeroSizedCommand ? 0 : 24) + [UInt8](repeating: 0, count: 16)
        var count: UInt32 = 1
        let headerSize = 32
        let signatureOffset = headerSize + commands.count + 16 + 16  // after both commands, plus padding
        if let signature {
            commands += word(0x1d) + word(16) + word(UInt32(signatureOffset)) + word(UInt32(signature.count))
            count += 1
        }
        var file = word(0xfeed_facf) + word(0x0100_000c) + word(0) + word(2)
        file += word(count) + word(UInt32(commands.count)) + word(0) + word(0)
        file += commands
        if let signature {
            file += [UInt8](repeating: 0, count: signatureOffset - file.count)
            file += signature
        }
        return file
    }

    static func fat(_ slices: [(UInt32, [UInt8])], wide: Bool) -> [UInt8] {
        let entrySize = wide ? 32 : 20
        var offset = 8 + entrySize * slices.count
        var header = be32(wide ? 0xcafe_babf : 0xcafe_babe) + be32(UInt32(slices.count))
        var body: [UInt8] = []
        for (cpu, bytes) in slices {
            header += be32(cpu) + be32(0)
            header += wide ? be64(UInt64(offset)) + be64(UInt64(bytes.count)) : be32(UInt32(offset)) + be32(UInt32(bytes.count))
            header += be32(0) + (wide ? be32(0) : [])
            body += bytes
            offset += bytes.count
        }
        return header + body
    }
}
