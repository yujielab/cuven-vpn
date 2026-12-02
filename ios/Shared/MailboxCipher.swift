import CryptoKit
import Foundation

/// The mailbox's cipher (SPEC8-mailbox): ChaChaPoly with a random 12-byte nonce for each item, and
/// HMAC-SHA256 for the doorbell name, both under K. K comes from this app's VPN configuration and
/// is never logged or written anywhere else.
struct ChaChaPolyMailboxCipher: MailboxCipher {
    private let key: SymmetricKey

    /// nil unless `key` is `Mailbox.keyLength` bytes.
    init?(key: Data) {
        guard key.count == Mailbox.keyLength else { return nil }
        self.key = SymmetricKey(data: key)
    }

    func seal(_ plaintext: Data, authenticating associatedData: Data) throws -> Data {
        try ChaChaPoly.seal(plaintext, using: key, nonce: ChaChaPoly.Nonce(), authenticating: associatedData).combined
    }

    func open(_ sealed: Data, authenticating associatedData: Data) throws -> Data {
        try ChaChaPoly.open(ChaChaPoly.SealedBox(combined: sealed), using: key, authenticating: associatedData)
    }

    func authenticationCode(for message: Data) -> Data {
        Data(HMAC<SHA256>.authenticationCode(for: message, using: key))
    }
}
