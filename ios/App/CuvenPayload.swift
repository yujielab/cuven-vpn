import Foundation
#if canImport(Darwin)
import Darwin
#else
import Glibc
#endif

/// A Cuven WG configuration read from a `CUVEN1:` QR code.
///
/// The text is `CUVEN1:` followed by unpadded base64url of a compact UTF-8 JSON object, at most
/// 2048 bytes in all. The format and its checks match the Go package `core/cuvenpayload`:
/// decoding rejects anything else, including padding, duplicate or unknown keys and values of
/// the wrong type. Error messages never contain the text, because it carries private keys.
///
/// The same format carries a second kind, `"t":"enroll"`: a multi-device code (`MultiDeviceCode`),
/// which `decodeAny(_:)` reads.
struct CuvenPayload: Equatable, Sendable {
    /// The JSON keys of both kinds, in the order the encoder writes them.
    enum Field: String, CaseIterable, Sendable {
        case version = "v"
        case kind = "t"
        case name = "n"
        case host = "h"
        /// Up to two additional numeric relay addresses for multi-address IP-block recovery (optional). A pre-"ha"
        /// app rejects a code that has it (unknown key), like the later "r".
        case altHosts = "ha"
        case port = "p"
        case serverName = "sni"
        case certificatePin = "pin"
        /// The client private key of a `wg` code; the code secret of an `enroll` code.
        case privateKey = "k"
        case peerPublicKey = "pk"
        case presharedKey = "psk"
        case relayKey = "rk"
        case tunnelAddresses = "a"
        /// A 2-in-1 code of either kind: the same server's whole `ROME1:` link (core/cuvenpayload
        /// RomeLink, validated by rome.ParseLink; the app checks it with the core's summary at import).
        case romeLink = "r"

        var title: String {
            switch self {
            case .version: "版本"
            case .kind: "服务器类型"
            case .name: "名称"
            case .host: "服务器地址"
            case .altHosts: "备用服务器地址"
            case .port: "端口"
            case .serverName: "证书域名"
            case .certificatePin: "证书指纹"
            case .privateKey: "客户端私钥"
            case .peerPublicKey: "服务器公钥"
            case .presharedKey: "预共享密钥"
            case .relayKey: "封装密钥"
            case .tunnelAddresses: "隧道地址"
            case .romeLink: "Cuven Rome 链接"
            }
        }
    }

    /// The kinds of code, by their `t` value.
    enum Kind: String, Sendable {
        case wireGuard = "wg"
        case multiDevice = "enroll"

        /// The keys a code of this kind may contain.
        var fields: Set<Field> {
            switch self {
            case .wireGuard: Set(Field.allCases)
            case .multiDevice: Set(Field.allCases).subtracting([.presharedKey, .relayKey, .tunnelAddresses])
            }
        }
    }

    static let prefix = "CUVEN1:"
    static let maximumLength = 2048

    let name: String?
    /// Numeric IPv4 or IPv6 address, without brackets or zone.
    let host: String
    /// Up to two additional numeric relay addresses (optional), each the rules of `host`, distinct from `host`
    /// and one another. Empty when the code has no "ha".
    let altHosts: [String]
    let port: Int
    /// Lowercase DNS name the server certificate is issued for.
    let serverName: String?
    /// Lowercase hex SHA-256 of the server's leaf certificate. At least one of `serverName` and
    /// `certificatePin` is present.
    let certificatePin: String?
    let privateKey: String
    let peerPublicKey: String
    let presharedKey: String?
    let relayKey: String
    let tunnelAddresses: [String]
    /// The same server's Cuven Rome link (a 2-in-1 code); nil for a Solomon-only code. The core
    /// checks it again (`RomeLink`); here only its form and size.
    let romeLink: String?

    /// Decodes a `wg` code. Any other kind, a multi-device code included, throws `.unsupportedKind`.
    static func decode(_ text: String) throws -> CuvenPayload {
        let (fields, kind) = try decodeFields(text)
        guard kind == .wireGuard else { throw CuvenPayloadError.unsupportedKind }
        return try CuvenPayload(fields: fields)
    }

    /// Decodes either kind, in the order of the Go decoder: the text, one flat JSON object of
    /// known keys, `v`, `t`, the key set of that kind, then the fields.
    static func decodeAny(_ text: String) throws -> DecodedCuvenCode {
        let (fields, kind) = try decodeFields(text)
        switch kind {
        case .wireGuard: return .wireGuard(try CuvenPayload(fields: fields))
        case .multiDevice: return .multiDevice(try MultiDeviceCode(fields: fields))
        }
    }

    /// The steps both kinds share, up to the key set of the kind.
    private static func decodeFields(_ text: String) throws -> (PayloadFields, Kind) {
        let bytes = Array(text.utf8)
        guard bytes.count <= maximumLength else { throw CuvenPayloadError.tooLong }
        let prefixBytes = Array(prefix.utf8)
        guard bytes.starts(with: prefixBytes) else { throw CuvenPayloadError.notCuven }
        guard let json = decodeBase64URL(bytes[prefixBytes.count...]) else { throw CuvenPayloadError.encoding }
        // Every valid payload is ASCII: the keys are, and every field only allows ASCII. Rejecting
        // other bytes therefore rejects invalid UTF-8 without changing which payloads are valid.
        guard json.allSatisfy({ $0 < 0x80 }) else { throw CuvenPayloadError.encoding }
        var parser = PayloadJSONParser(json)
        let object = try parser.parseObject()
        // Keys that no kind knows are refused first, as in the Go decoder.
        let present = try object.keys.map { key in
            guard let field = Field(rawValue: key) else { throw CuvenPayloadError.format }
            return field
        }
        let fields = PayloadFields(values: object)
        guard case .integer(1)? = fields[.version] else { throw CuvenPayloadError.unsupportedVersion }
        guard case .string(let kindName)? = fields[.kind], let kind = Kind(rawValue: kindName) else {
            throw CuvenPayloadError.unsupportedKind
        }
        guard present.allSatisfy(kind.fields.contains) else { throw CuvenPayloadError.format }
        return (fields, kind)
    }

    private init(fields: PayloadFields) throws {
        let server = try fields.server()
        name = server.name
        host = server.host
        altHosts = try fields.hostAlternates(host: server.host)
        port = server.port
        serverName = server.serverName
        certificatePin = server.certificatePin

        privateKey = try fields.key(.privateKey)
        peerPublicKey = try fields.key(.peerPublicKey)
        presharedKey = try fields.optionalKey(.presharedKey)
        relayKey = try fields.key(.relayKey)

        guard case .strings(let addresses)? = fields[.tunnelAddresses],
              addresses.allSatisfy(Self.hasCanonicalPrefixLength),
              (try? WireGuardProfile(tunnelAddresses: addresses, peerPublicKey: peerPublicKey).validated()) != nil
        else { throw CuvenPayloadError.field(.tunnelAddresses) }
        tunnelAddresses = addresses

        romeLink = try fields.romeLink()
    }

    /// Canonical standard base64 (with padding) of 32 bytes that are not all zero.
    static func isKey(_ text: String) -> Bool {
        guard let data = Data(base64Encoded: text), data.count == 32, data.contains(where: { $0 != 0 }) else {
            return false
        }
        return data.base64EncodedString() == text
    }

    /// A lowercase DNS name of at most 253 characters without a trailing dot, whose labels hold 1
    /// to 63 characters from a-z, 0-9 and "-" and neither start nor end with "-". The last label
    /// is not all digits, so no IP address passes.
    static func isServerName(_ name: String) -> Bool {
        guard (1...253).contains(name.utf8.count) else { return false }
        let labels = name.utf8.split(separator: 46, omittingEmptySubsequences: false)
        guard let last = labels.last, !last.allSatisfy({ (48...57).contains($0) }) else { return false }
        return labels.allSatisfy { label in
            (1...63).contains(label.count) && label.first != 45 && label.last != 45 &&
                label.allSatisfy { (48...57).contains($0) || (97...122).contains($0) || $0 == 45 }
        }
    }

    /// 64 lowercase hexadecimal digits.
    static func isPin(_ pin: String) -> Bool {
        pin.utf8.count == 64 && pin.utf8.allSatisfy { (48...57).contains($0) || (97...102).contains($0) }
    }

    /// A single-host tunnel address as the server writes it: "a.b.c.d/32", or an IPv6 address
    /// with "/128" in the canonical form of RFC 5952 (as Go's netip prints it). IPv4-mapped IPv6
    /// addresses are refused. A `wg` code allows other prefix lengths; a registration does not.
    static func isTunnelAddress(_ address: String) -> Bool {
        let parts = address.split(separator: "/", omittingEmptySubsequences: false)
        guard parts.count == 2 else { return false }
        let host = String(parts[0])
        guard VPNProfile.isIP(host) else { return false }
        guard host.contains(":") else { return parts[1] == "32" }
        guard parts[1] == "128" else { return false }
        var address6 = in6_addr()
        guard host.withCString({ inet_pton(AF_INET6, $0, &address6) }) == 1 else { return false }
        let bytes = withUnsafeBytes(of: &address6) { Array($0) }
        let mapped = bytes[0..<10].allSatisfy { $0 == 0 } && bytes[10] == 0xFF && bytes[11] == 0xFF
        return !mapped && canonicalIPv6(bytes) == host
    }

    /// RFC 5952 text of 16 bytes: lowercase hex groups without leading zeros, and the first
    /// longest run of at least two zero groups written as "::".
    private static func canonicalIPv6(_ bytes: [UInt8]) -> String {
        let groups = (0..<8).map { UInt16(bytes[2 * $0]) << 8 | UInt16(bytes[2 * $0 + 1]) }
        var runStart = -1
        var runLength = 1
        var index = 0
        while index < groups.count {
            guard groups[index] == 0 else {
                index += 1
                continue
            }
            var end = index
            while end < groups.count && groups[end] == 0 { end += 1 }
            if end - index > runLength {
                runStart = index
                runLength = end - index
            }
            index = end
        }
        func text(_ range: Range<Int>) -> String {
            groups[range].map { String($0, radix: 16) }.joined(separator: ":")
        }
        guard runStart >= 0 else { return text(0..<8) }
        return text(0..<runStart) + "::" + text((runStart + runLength)..<8)
    }

    /// The prefix length after "/" is written in plain decimal digits without a leading zero, so
    /// "+32" or "032" are rejected. WireGuardProfile checks the address and the range.
    private static func hasCanonicalPrefixLength(_ address: String) -> Bool {
        guard let slash = address.utf8.firstIndex(of: 47) else { return false }
        let digits = address.utf8[address.utf8.index(after: slash)...]
        return !digits.isEmpty && digits.first != 48 && digits.allSatisfy { (48...57).contains($0) }
    }

    /// Strict unpadded base64url: only the URL-safe alphabet, no "=", no whitespace, and the
    /// unused bits of the last character must be zero, so each payload has a single encoding.
    private static func decodeBase64URL(_ text: ArraySlice<UInt8>) -> [UInt8]? {
        guard !text.isEmpty, text.count % 4 != 1 else { return nil }
        var output: [UInt8] = []
        output.reserveCapacity(text.count * 3 / 4)
        var buffer: UInt32 = 0
        var bits = 0
        for character in text {
            let value: UInt8
            switch character {
            case 65...90: value = character - 65
            case 97...122: value = character - 97 + 26
            case 48...57: value = character - 48 + 52
            case 45: value = 62
            case 95: value = 63
            default: return nil
            }
            buffer = ((buffer << 6) | UInt32(value)) & 0xFFFF
            bits += 6
            if bits >= 8 {
                bits -= 8
                output.append(UInt8(truncatingIfNeeded: buffer >> UInt32(bits)))
            }
        }
        guard buffer & ((1 << UInt32(bits)) - 1) == 0 else { return nil }
        return output
    }
}

/// A decoded multi-device code (`CUVEN1`, "t":"enroll"). `codeSecret` is never shown, logged or stored.
struct MultiDeviceCode: Equatable, Sendable {
    let name: String?
    let host: String
    /// Up to two additional numeric relay addresses (optional), as CuvenPayload.altHosts.
    let altHosts: [String]
    let port: Int
    let serverName: String?
    let certificatePin: String?
    let peerPublicKey: String   // canonical base64 of 32 bytes
    let codeSecret: Data        // 32 bytes, not all zero
    /// The same server's Cuven Rome link (a 2-in-1 code), read at import; nil without one.
    let romeLink: String?

    fileprivate init(fields: PayloadFields) throws {
        let server = try fields.server()
        name = server.name
        host = server.host
        altHosts = try fields.hostAlternates(host: server.host)
        port = server.port
        serverName = server.serverName
        certificatePin = server.certificatePin

        let secret: String?
        do {
            secret = try fields.string(.privateKey)
        } catch {
            throw CuvenPayloadError.codeSecret
        }
        guard let secret, CuvenPayload.isKey(secret), let bytes = Data(base64Encoded: secret) else {
            throw CuvenPayloadError.codeSecret
        }
        peerPublicKey = try fields.key(.peerPublicKey)
        codeSecret = bytes
        romeLink = try fields.romeLink()
    }
}

/// What a `CUVEN1:` text holds.
enum DecodedCuvenCode: Equatable, Sendable {
    case wireGuard(CuvenPayload)
    case multiDevice(MultiDeviceCode)
}

enum CuvenPayloadError: LocalizedError, Equatable {
    case notCuven
    case tooLong
    case encoding
    case format
    case unsupportedVersion
    case unsupportedKind
    case field(CuvenPayload.Field)
    case noCertificate
    /// The code secret of a multi-device code.
    case codeSecret

    var errorDescription: String? {
        switch self {
        case .notCuven: "这不是 Cuven Solomon 配置二维码。"
        case .tooLong: "二维码内容过长。"
        case .encoding, .format: "二维码中的配置已损坏。"
        case .unsupportedVersion: "二维码的配置版本不受支持，请更新 Cuven Solomon。"
        case .unsupportedKind: "二维码中的服务器类型不受支持，请更新 Cuven Solomon。"
        case .field(let field): "二维码中的\(field.title)无效。"
        case .noCertificate: "二维码缺少证书域名或证书指纹。"
        case .codeSecret: "二维码中的登记密钥无效。"
        }
    }
}

/// The members of a decoded object, with the reads both kinds share. A value of the wrong JSON
/// type is an invalid field.
private struct PayloadFields {
    let values: [String: PayloadJSONParser.Value]

    subscript(field: CuvenPayload.Field) -> PayloadJSONParser.Value? { values[field.rawValue] }

    func string(_ field: CuvenPayload.Field) throws -> String? {
        switch self[field] {
        case nil: return nil
        case .string(let text)?: return text
        default: throw CuvenPayloadError.field(field)
        }
    }

    func required(_ field: CuvenPayload.Field) throws -> String {
        guard let text = try string(field) else { throw CuvenPayloadError.field(field) }
        return text
    }

    func optionalKey(_ field: CuvenPayload.Field) throws -> String? {
        guard let text = try string(field) else { return nil }
        guard CuvenPayload.isKey(text) else { throw CuvenPayloadError.field(field) }
        return text
    }

    /// The optional "ha": up to two numeric relay alternates, each the rules of "h", distinct from `host` and one
    /// another. Absent gives []; present-but-empty, more than two, non-numeric, zoned or duplicate is invalid.
    /// Mirrors the Go `validHostAlternates`.
    func hostAlternates(host: String) throws -> [String] {
        switch self[.altHosts] {
        case nil:
            return []
        case .strings(let alts)?:
            guard !alts.isEmpty, alts.count <= 2 else { throw CuvenPayloadError.field(.altHosts) }
            var seen = Set([host])
            for alt in alts {
                guard VPNProfile.isIP(alt), !seen.contains(alt) else { throw CuvenPayloadError.field(.altHosts) }
                seen.insert(alt)
            }
            return alts
        default:
            throw CuvenPayloadError.field(.altHosts)
        }
    }

    /// The optional "r": a whole ROME1: link within its bound (the core validates it at import).
    func romeLink() throws -> String? {
        switch self[.romeLink] {
        case nil:
            return nil
        case .string(let link)? where link.utf8.starts(with: RomeLink.prefix.utf8) && link.utf8.count <= RomeLink.maxBytes
            && link.utf8.count > RomeLink.prefix.utf8.count
            && link.utf8.dropFirst(RomeLink.prefix.utf8.count).allSatisfy(Self.isBase64URL):
            return link
        default:
            throw CuvenPayloadError.field(.romeLink)
        }
    }

    /// Unpadded base64url's alphabet: what follows "ROME1:" (the core checks the rest).
    private static func isBase64URL(_ byte: UInt8) -> Bool {
        (65...90).contains(byte) || (97...122).contains(byte) || (48...57).contains(byte) || byte == 45 || byte == 95
    }

    func key(_ field: CuvenPayload.Field) throws -> String {
        guard let text = try optionalKey(field) else { throw CuvenPayloadError.field(field) }
        return text
    }

    /// The server fields both kinds share, checked in this order: name, host, port, server name,
    /// pin, and that a server name or a pin is present.
    func server() throws -> (name: String?, host: String, port: Int, serverName: String?, certificatePin: String?) {
        let name = try string(.name)
        if let name, !VPNProfile.isName(name) { throw CuvenPayloadError.field(.name) }

        let host = try required(.host)
        guard VPNProfile.isIP(host) else { throw CuvenPayloadError.field(.host) }

        guard case .integer(let port)? = self[.port], (1...65535).contains(port) else {
            throw CuvenPayloadError.field(.port)
        }

        let serverName = try string(.serverName)
        if let serverName, !CuvenPayload.isServerName(serverName) { throw CuvenPayloadError.field(.serverName) }
        let certificatePin = try string(.certificatePin)
        if let certificatePin, !CuvenPayload.isPin(certificatePin) {
            throw CuvenPayloadError.field(.certificatePin)
        }
        guard serverName != nil || certificatePin != nil else { throw CuvenPayloadError.noCertificate }
        return (name, host, port, serverName, certificatePin)
    }
}

/// Parses the flat JSON object of a payload: string, integer and string-array values only.
/// Insignificant whitespace is allowed, as in any JSON; duplicate keys, other value types,
/// fractions and exponents are not. The input is ASCII.
private struct PayloadJSONParser {
    enum Value: Equatable {
        case string(String)
        case integer(Int)
        case strings([String])
    }

    private static let quote = UInt8(ascii: "\"")
    private static let backslash = UInt8(ascii: "\\")
    private static let comma = UInt8(ascii: ",")

    private let bytes: [UInt8]
    private var index = 0

    init(_ bytes: [UInt8]) {
        self.bytes = bytes
    }

    mutating func parseObject() throws -> [String: Value] {
        skipWhitespace()
        try expect(UInt8(ascii: "{"))
        var object: [String: Value] = [:]
        skipWhitespace()
        if peek() == UInt8(ascii: "}") {
            index += 1
        } else {
            while true {
                skipWhitespace()
                let key = try parseString()
                skipWhitespace()
                try expect(UInt8(ascii: ":"))
                skipWhitespace()
                let value = try parseValue()
                // Keys are compared after unescaping, so an escaped "v" duplicates "v".
                guard object.updateValue(value, forKey: key) == nil else { throw CuvenPayloadError.format }
                skipWhitespace()
                let next = try take()
                if next == Self.comma { continue }
                guard next == UInt8(ascii: "}") else { throw CuvenPayloadError.format }
                break
            }
        }
        skipWhitespace()
        guard index == bytes.count else { throw CuvenPayloadError.format }
        return object
    }

    private mutating func parseValue() throws -> Value {
        guard let first = peek() else { throw CuvenPayloadError.format }
        switch first {
        case Self.quote: return try .string(parseString())
        case UInt8(ascii: "["): return try .strings(parseStringArray())
        case UInt8(ascii: "-"), 48...57: return try .integer(parseInteger())
        default: throw CuvenPayloadError.format // objects, true, false and null
        }
    }

    private mutating func parseInteger() throws -> Int {
        let start = index
        if peek() == UInt8(ascii: "-") { index += 1 }
        let first = try take()
        guard (48...57).contains(first) else { throw CuvenPayloadError.format }
        if first != 48 {
            while let digit = peek(), (48...57).contains(digit) { index += 1 }
        }
        if let next = peek(), next == UInt8(ascii: ".") || next == UInt8(ascii: "e") || next == UInt8(ascii: "E") {
            throw CuvenPayloadError.format
        }
        // Int returns nil on overflow.
        guard let value = Int(String(decoding: bytes[start..<index], as: UTF8.self)) else {
            throw CuvenPayloadError.format
        }
        return value
    }

    private mutating func parseString() throws -> String {
        try expect(Self.quote)
        var scalars = String.UnicodeScalarView()
        while true {
            let byte = try take()
            switch byte {
            case Self.quote:
                return String(scalars)
            case Self.backslash:
                let escaped = try take()
                switch escaped {
                case Self.quote, Self.backslash, UInt8(ascii: "/"): scalars.append(Unicode.Scalar(escaped))
                case UInt8(ascii: "b"): scalars.append(Unicode.Scalar(UInt8(0x08)))
                case UInt8(ascii: "f"): scalars.append(Unicode.Scalar(UInt8(0x0C)))
                case UInt8(ascii: "n"): scalars.append(Unicode.Scalar(UInt8(0x0A)))
                case UInt8(ascii: "r"): scalars.append(Unicode.Scalar(UInt8(0x0D)))
                case UInt8(ascii: "t"): scalars.append(Unicode.Scalar(UInt8(0x09)))
                case UInt8(ascii: "u"):
                    // No valid key or value contains a non-ASCII character, so a \u escape
                    // beyond ASCII (and any surrogate) is rejected here.
                    let unit = try parseHexQuad()
                    guard unit < 0x80 else { throw CuvenPayloadError.format }
                    scalars.append(Unicode.Scalar(UInt8(unit)))
                default:
                    throw CuvenPayloadError.format
                }
            case 0..<0x20:
                throw CuvenPayloadError.format // control characters must be escaped
            default:
                scalars.append(Unicode.Scalar(byte))
            }
        }
    }

    private mutating func parseHexQuad() throws -> UInt16 {
        var value: UInt16 = 0
        for _ in 0..<4 {
            let byte = try take()
            let digit: UInt8
            switch byte {
            case 48...57: digit = byte - 48
            case 97...102: digit = byte - 97 + 10
            case 65...70: digit = byte - 65 + 10
            default: throw CuvenPayloadError.format
            }
            value = value << 4 | UInt16(digit)
        }
        return value
    }

    private mutating func parseStringArray() throws -> [String] {
        try expect(UInt8(ascii: "["))
        var items: [String] = []
        skipWhitespace()
        if peek() == UInt8(ascii: "]") {
            index += 1
            return items
        }
        while true {
            skipWhitespace()
            guard peek() == Self.quote else { throw CuvenPayloadError.format }
            items.append(try parseString())
            skipWhitespace()
            let next = try take()
            if next == Self.comma { continue }
            guard next == UInt8(ascii: "]") else { throw CuvenPayloadError.format }
            return items
        }
    }

    private func peek() -> UInt8? {
        index < bytes.count ? bytes[index] : nil
    }

    private mutating func take() throws -> UInt8 {
        guard index < bytes.count else { throw CuvenPayloadError.format }
        defer { index += 1 }
        return bytes[index]
    }

    private mutating func expect(_ byte: UInt8) throws {
        guard try take() == byte else { throw CuvenPayloadError.format }
    }

    private mutating func skipWhitespace() {
        while let byte = peek(), byte == 0x20 || byte == 0x09 || byte == 0x0A || byte == 0x0D {
            index += 1
        }
    }
}
