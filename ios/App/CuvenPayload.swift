import Foundation

/// A Cuven WG configuration read from a `CUVEN1:` QR code.
///
/// The text is `CUVEN1:` followed by unpadded base64url of a compact UTF-8 JSON object, at most
/// 2048 bytes in all. The format and its checks match the Go package `core/cuvenpayload`:
/// decoding rejects anything else, including padding, duplicate or unknown keys and values of
/// the wrong type. Error messages never contain the text, because it carries private keys.
struct CuvenPayload: Equatable, Sendable {
    /// The JSON keys, in the order the encoder writes them.
    enum Field: String, CaseIterable, Sendable {
        case version = "v"
        case kind = "t"
        case name = "n"
        case host = "h"
        case port = "p"
        case serverName = "sni"
        case certificatePin = "pin"
        case privateKey = "k"
        case peerPublicKey = "pk"
        case presharedKey = "psk"
        case relayKey = "rk"
        case tunnelAddresses = "a"

        var title: String {
            switch self {
            case .version: "版本"
            case .kind: "服务器类型"
            case .name: "名称"
            case .host: "服务器地址"
            case .port: "端口"
            case .serverName: "证书域名"
            case .certificatePin: "证书指纹"
            case .privateKey: "客户端私钥"
            case .peerPublicKey: "服务器公钥"
            case .presharedKey: "预共享密钥"
            case .relayKey: "封装密钥"
            case .tunnelAddresses: "隧道地址"
            }
        }
    }

    static let prefix = "CUVEN1:"
    static let maximumLength = 2048

    let name: String?
    /// Numeric IPv4 or IPv6 address, without brackets or zone.
    let host: String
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

    static func decode(_ text: String) throws -> CuvenPayload {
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
        let known = Set(Field.allCases.map(\.rawValue))
        guard object.keys.allSatisfy({ known.contains($0) }) else { throw CuvenPayloadError.format }
        return try CuvenPayload(fields: object)
    }

    private init(fields: [String: PayloadJSONParser.Value]) throws {
        func value(_ field: Field) -> PayloadJSONParser.Value? { fields[field.rawValue] }
        func string(_ field: Field) throws -> String? {
            switch value(field) {
            case nil: return nil
            case .string(let text)?: return text
            default: throw CuvenPayloadError.field(field)
            }
        }
        func required(_ field: Field) throws -> String {
            guard let text = try string(field) else { throw CuvenPayloadError.field(field) }
            return text
        }
        func optionalKey(_ field: Field) throws -> String? {
            guard let text = try string(field) else { return nil }
            guard Self.isKey(text) else { throw CuvenPayloadError.field(field) }
            return text
        }
        func key(_ field: Field) throws -> String {
            guard let text = try optionalKey(field) else { throw CuvenPayloadError.field(field) }
            return text
        }

        guard case .integer(1)? = value(.version) else { throw CuvenPayloadError.unsupportedVersion }
        guard case .string("wg")? = value(.kind) else { throw CuvenPayloadError.unsupportedKind }

        name = try string(.name)
        if let name, !VPNProfile.isName(name) { throw CuvenPayloadError.field(.name) }

        host = try required(.host)
        guard VPNProfile.isIP(host) else { throw CuvenPayloadError.field(.host) }

        guard case .integer(let port)? = value(.port), (1...65535).contains(port) else {
            throw CuvenPayloadError.field(.port)
        }
        self.port = port

        serverName = try string(.serverName)
        if let serverName, !Self.isServerName(serverName) { throw CuvenPayloadError.field(.serverName) }
        certificatePin = try string(.certificatePin)
        if let certificatePin, !Self.isPin(certificatePin) { throw CuvenPayloadError.field(.certificatePin) }
        guard serverName != nil || certificatePin != nil else { throw CuvenPayloadError.noCertificate }

        privateKey = try key(.privateKey)
        peerPublicKey = try key(.peerPublicKey)
        presharedKey = try optionalKey(.presharedKey)
        relayKey = try key(.relayKey)

        guard case .strings(let addresses)? = value(.tunnelAddresses),
              addresses.allSatisfy(Self.hasCanonicalPrefixLength),
              (try? WireGuardProfile(tunnelAddresses: addresses, peerPublicKey: peerPublicKey).validated()) != nil
        else { throw CuvenPayloadError.field(.tunnelAddresses) }
        tunnelAddresses = addresses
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

enum CuvenPayloadError: LocalizedError, Equatable {
    case notCuven
    case tooLong
    case encoding
    case format
    case unsupportedVersion
    case unsupportedKind
    case field(CuvenPayload.Field)
    case noCertificate

    var errorDescription: String? {
        switch self {
        case .notCuven: "这不是 Cuven Solomon 配置二维码。"
        case .tooLong: "二维码内容过长。"
        case .encoding, .format: "二维码中的配置已损坏。"
        case .unsupportedVersion: "二维码的配置版本不受支持，请更新 Cuven Solomon。"
        case .unsupportedKind: "二维码中的服务器类型不受支持，请更新 Cuven Solomon。"
        case .field(let field): "二维码中的\(field.title)无效。"
        case .noCertificate: "二维码缺少证书域名或证书指纹。"
        }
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
