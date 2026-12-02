// Linux test double for the parts of Apple's CryptoKit the mailbox uses. SHA256 and HMAC are real
// (FIPS 180-4, RFC 2104), so HMAC test vectors hold on both platforms. ChaChaPoly is NOT the real
// cipher: it is an authenticated stand-in with the same API and the same failure behaviour (a
// SHA256 keystream and an HMAC tag over nonce, associated data and ciphertext), enough for the
// mailbox's logic tests. On iOS the tests run against the real CryptoKit.
import Foundation

public protocol HashFunction {
    static var blockByteCount: Int { get }
    init()
    mutating func update(data: Data)
    func finalize() -> [UInt8]
}

public struct SHA256: HashFunction {
    public static var blockByteCount: Int { 64 }
    private var buffer = Data()
    public init() {}
    public mutating func update(data: Data) { buffer.append(data) }
    public func finalize() -> [UInt8] { SHA256.digest(Array(buffer)) }

    static func digest(_ message: [UInt8]) -> [UInt8] {
        let k: [UInt32] = [
            0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
            0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
            0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
            0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
            0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
            0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
            0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
            0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
        ]
        var h: [UInt32] = [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19]
        var data = message
        let bitLength = UInt64(message.count) * 8
        data.append(0x80)
        while data.count % 64 != 56 { data.append(0) }
        for shift in stride(from: 56, through: 0, by: -8) { data.append(UInt8(truncatingIfNeeded: bitLength >> UInt64(shift))) }
        func rotr(_ x: UInt32, _ n: UInt32) -> UInt32 { (x >> n) | (x << (32 - n)) }
        for chunk in stride(from: 0, to: data.count, by: 64) {
            var w = [UInt32](repeating: 0, count: 64)
            for i in 0..<16 {
                let j = chunk + i * 4
                w[i] = UInt32(data[j]) << 24 | UInt32(data[j + 1]) << 16 | UInt32(data[j + 2]) << 8 | UInt32(data[j + 3])
            }
            for i in 16..<64 {
                let s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >> 3)
                let s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >> 10)
                w[i] = w[i - 16] &+ s0 &+ w[i - 7] &+ s1
            }
            var (a, b, c, d, e, f, g, hh) = (h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7])
            for i in 0..<64 {
                let s1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25)
                let ch = (e & f) ^ (~e & g)
                let t1 = hh &+ s1 &+ ch &+ k[i] &+ w[i]
                let s0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22)
                let maj = (a & b) ^ (a & c) ^ (b & c)
                let t2 = s0 &+ maj
                hh = g; g = f; f = e; e = d &+ t1; d = c; c = b; b = a; a = t1 &+ t2
            }
            h[0] = h[0] &+ a; h[1] = h[1] &+ b; h[2] = h[2] &+ c; h[3] = h[3] &+ d
            h[4] = h[4] &+ e; h[5] = h[5] &+ f; h[6] = h[6] &+ g; h[7] = h[7] &+ hh
        }
        return h.flatMap { word in (0..<4).map { UInt8(truncatingIfNeeded: word >> UInt32(24 - 8 * $0)) } }
    }

    public static func hash<D: DataProtocol>(data: D) -> [UInt8] { digest(Array(data)) }
}

public struct SymmetricKey: Sendable, Equatable {
    let bytes: [UInt8]
    public init<D: ContiguousBytes>(data: D) { bytes = data.withUnsafeBytes { Array($0) } }
    public var bitCount: Int { bytes.count * 8 }
}

public struct HashedAuthenticationCode<H: HashFunction>: Sequence, Equatable {
    let bytes: [UInt8]
    public func makeIterator() -> Array<UInt8>.Iterator { bytes.makeIterator() }
}

public struct HMAC<H: HashFunction> {
    public typealias MAC = HashedAuthenticationCode<H>
    public static func authenticationCode<D: DataProtocol>(for data: D, using key: SymmetricKey) -> MAC {
        let block = H.blockByteCount
        var k = key.bytes
        if k.count > block { var hash = H(); hash.update(data: Data(k)); k = hash.finalize() }
        k += [UInt8](repeating: 0, count: block - k.count)
        var inner = H()
        inner.update(data: Data(k.map { $0 ^ 0x36 }))
        inner.update(data: Data(data))
        var outer = H()
        outer.update(data: Data(k.map { $0 ^ 0x5c }))
        outer.update(data: Data(inner.finalize()))
        return MAC(bytes: outer.finalize())
    }
}

public enum CryptoKitError: Error {
    case incorrectKeySize
    case incorrectParameterSize
    case authenticationFailure
}

public enum ChaChaPoly {
    public struct Nonce: Sendable {
        let bytes: [UInt8]
        public init() {
            var generator = SystemRandomNumberGenerator()
            bytes = (0..<12).map { _ in UInt8.random(in: 0...255, using: &generator) }
        }
    }

    public struct SealedBox: Sendable {
        let nonce: [UInt8]
        let ciphertext: [UInt8]
        let tag: [UInt8]
        public init<D: DataProtocol>(combined: D) throws {
            let bytes = Array(combined)
            guard bytes.count >= 28 else { throw CryptoKitError.incorrectParameterSize }
            nonce = Array(bytes[0..<12])
            ciphertext = Array(bytes[12..<(bytes.count - 16)])
            tag = Array(bytes[(bytes.count - 16)...])
        }
        init(nonce: [UInt8], ciphertext: [UInt8], tag: [UInt8]) {
            self.nonce = nonce; self.ciphertext = ciphertext; self.tag = tag
        }
        public var combined: Data { Data(nonce + ciphertext + tag) }
    }

    static func keystream(_ key: SymmetricKey, _ nonce: [UInt8], count: Int) -> [UInt8] {
        var out: [UInt8] = []
        var counter: UInt32 = 0
        while out.count < count {
            let block = key.bytes + nonce + withUnsafeBytes(of: counter.bigEndian) { Array($0) }
            out += SHA256.digest(block)
            counter += 1
        }
        return Array(out.prefix(count))
    }

    static func tag(_ key: SymmetricKey, _ nonce: [UInt8], _ ad: [UInt8], _ ciphertext: [UInt8]) -> [UInt8] {
        let length = withUnsafeBytes(of: UInt64(ad.count).bigEndian) { Array($0) }
        return Array(HMAC<SHA256>.authenticationCode(for: Data(nonce + length + ad + ciphertext), using: key).bytes.prefix(16))
    }

    public static func seal<Plaintext: DataProtocol, AuthenticatedData: DataProtocol>(
        _ message: Plaintext, using key: SymmetricKey, nonce: ChaChaPoly.Nonce? = nil,
        authenticating authenticatedData: AuthenticatedData
    ) throws -> SealedBox {
        guard key.bytes.count == 32 else { throw CryptoKitError.incorrectKeySize }
        let n = (nonce ?? Nonce()).bytes
        let plain = Array(message)
        let ciphertext = zip(plain, keystream(key, n, count: plain.count)).map { $0 ^ $1 }
        return SealedBox(nonce: n, ciphertext: ciphertext, tag: tag(key, n, Array(authenticatedData), ciphertext))
    }

    public static func open<AuthenticatedData: DataProtocol>(
        _ sealedBox: SealedBox, using key: SymmetricKey, authenticating authenticatedData: AuthenticatedData
    ) throws -> Data {
        guard key.bytes.count == 32 else { throw CryptoKitError.incorrectKeySize }
        guard tag(key, sealedBox.nonce, Array(authenticatedData), sealedBox.ciphertext) == sealedBox.tag else {
            throw CryptoKitError.authenticationFailure
        }
        return Data(zip(sealedBox.ciphertext, keystream(key, sealedBox.nonce, count: sealedBox.ciphertext.count)).map { $0 ^ $1 })
    }
}
