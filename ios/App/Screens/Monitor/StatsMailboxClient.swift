import Foundation

/// The app's side of the statistics mailbox for one 监控 page session (SPEC8-mailbox,
/// Mailbox.swift): it writes the request every 10 seconds and rings the doorbell, reads the
/// snapshot once a second and deletes it after every read, and deletes both items when the page
/// session ends. The keychain calls run on its own queue, never on the main actor.
final class StatsMailboxClient: @unchecked Sendable {
    /// One tick's work: whether a request was written (nil when none was due), and what was read.
    struct Exchange: Equatable, Sendable {
        var wroteRequest: Bool?
        var read: MailboxReader.Read
    }

    let key: Data
    let accessGroup: String
    private let queue = DispatchQueue(label: "dev.cuven.vpn.mailbox", qos: .userInitiated)
    private let store: KeychainMailboxStore
    private let cipher: ChaChaPolyMailboxCipher
    private let doorbell: String
    /// Used on `queue` only.
    private var reader = MailboxReader()

    /// nil unless `key` is a valid K.
    init?(key: Data, accessGroup: String) {
        guard let cipher = ChaChaPolyMailboxCipher(key: key) else { return nil }
        self.key = key
        self.accessGroup = accessGroup
        self.cipher = cipher
        store = KeychainMailboxStore(accessGroup: accessGroup)
        doorbell = Mailbox.doorbellName(using: cipher)
    }

    /// Renews the request when due and rings the doorbell after writing it, then reads the
    /// snapshot.
    func exchange(now: Date) async -> Exchange {
        await withCheckedContinuation { (continuation: CheckedContinuation<Exchange, Never>) in
            queue.async {
                var wrote: Bool?
                if self.reader.renewalDue(now: now) {
                    let written = self.reader.renew(self.store, cipher: self.cipher, now: now)
                    if written { MailboxDoorbell.ring(self.doorbell) }
                    wrote = written
                }
                let read = self.reader.read(self.store, cipher: self.cipher, now: now)
                continuation.resume(returning: Exchange(wroteRequest: wrote, read: read))
            }
        }
    }

    /// Deletes both items: 监控 closed, the session moved back to messages, or the tunnel went down.
    func end() {
        queue.async { self.reader.end(self.store) }
    }
}
