import CryptoKit
import Foundation

// KTX (DESIGN13 §3.12 C11, ROADMAP16 decision 28): module payloads of any size reach the tunnel
// extension through the keychain, in 16 KiB chunks, with no App Group.
//
// Layout, all generic passwords of `TunnelConfiguration.moduleService` (so 「删除配置和密钥」 and
// `ModuleKeychainItem.removeAll` delete every one of them):
// - two slots, A and B: chunks in accounts `A.0 … A.n` and a manifest in `A.m`
//   `{"v":1,"gen":7,"size":40000,"total":"<sha256>","chunks":["<sha256>",…]}`;
// - `head` `{"v":1,"gen":7,"slot":"A"}` names the slot to read.
//
// The writer (app) fills the slot `head` does not name, writes its manifest, and flips `head` last,
// so a crash after any keychain call leaves either the old generation or the new one readable,
// never a mix (the E2 enumeration in Tests/ModuleTransferTests.swift). The reader (extension) trusts
// only the manifest: it checks sizes before it allocates, reads one chunk per keychain call, checks
// each chunk's hash and the total, and hands the chunks to the core one at a time. A read that loses
// a race with the writer starts again from `head`, at most `maxAttempts` times; after that the
// extension runs on built-in modules (`fallback`, reason `transfer`). The core re-verifies every
// signature, hash and bound either way, so a changed item can at most drop modules back to built-in.
//
// Without `head`, the reader takes the v1 single item (`active`), which an earlier app wrote.

extension TunnelConfiguration {
    /// The account that names the slot to read.
    static let moduleHeadAccount = "head"
    /// The bytes per chunk item.
    static let moduleChunkBytes = 16 << 10
    /// The largest transfer either side accepts: the extension's 2 MiB compressed module cap plus
    /// headroom for a v1 export (base64 JSON). The reader checks it against the manifest before it
    /// reads a chunk; the keychain itself copies an item whole, so each read is bounded only by
    /// what writers of the access group (this app) put there.
    static let maxModuleTransferBytes = 3 << 20
    /// The largest v1 item the extension reads (an earlier app's export): the same bound, inside the
    /// extension's memory budget, instead of the app's 32 MiB.
    static let maxLegacyModuleBlobBytes = maxModuleTransferBytes
}

/// One keychain account of the module service, as KTX uses it. `KeychainModuleAccounts` is the
/// real one; tests count and interrupt its calls. Every method is one keychain call.
protocol ModuleAccountStore {
    func read(_ account: String, maxBytes: Int) -> ModuleAccountRead
    @discardableResult func write(_ data: Data, to account: String) -> Bool
    func delete(_ account: String)
}

enum ModuleAccountRead: Equatable {
    case data(Data)
    case missing
    /// Before the first unlock after a restart.
    case locked
    /// Larger than `maxBytes`, or any other failure.
    case unreadable
}

/// The two slots.
enum ModuleSlot: String, Codable, Sendable {
    case a = "A"
    case b = "B"

    var other: ModuleSlot { self == .a ? .b : .a }

    func chunk(_ index: Int) -> String { "\(rawValue).\(index)" }
    var manifest: String { "\(rawValue).m" }
}

struct ModuleTransferHead: Codable, Equatable, Sendable {
    var v = 1
    var gen: Int64
    var slot: ModuleSlot

    static let maxBytes = 256
}

struct ModuleTransferManifest: Codable, Equatable, Sendable {
    var v = 1
    var gen: Int64
    /// The signed index's seq of the export, for display only (decision 28: the KTX manifest
    /// carries seq). It is unsigned and never used as the anti-rollback floor: the floor comes only
    /// from the verified index inside the container (the core's AdmitWithFloor, committed with
    /// ModulesImportCommit(floor)). 0 when unknown.
    var seq: Int64 = 0
    var size: Int
    /// Lowercase hex SHA-256 of the whole blob.
    var total: String
    /// Lowercase hex SHA-256 of each chunk, in order.
    var chunks: [String]

    /// Enough for `maxModuleTransferBytes` in 16 KiB chunks (65 hex hashes each).
    static let maxBytes = 32 << 10

    /// The manifest describes a blob the reader may accept: within the cap, one hash per 16 KiB.
    /// Size 0 is an empty export: built-in modules everywhere.
    var isWellFormed: Bool {
        v == 1 && size >= 0 && size <= TunnelConfiguration.maxModuleTransferBytes
            && chunks.count == (size + TunnelConfiguration.moduleChunkBytes - 1) / TunnelConfiguration.moduleChunkBytes
            && ([total] + chunks).allSatisfy(ModuleTransfer.isDigest)
    }

    /// The length of chunk `index`.
    func length(of index: Int) -> Int {
        min(TunnelConfiguration.moduleChunkBytes, size - index * TunnelConfiguration.moduleChunkBytes)
    }
}

/// Where the reader hands the blob, one chunk at a time. The core's streaming import
/// (`ModulesImportBegin/Chunk/Commit`) is the target; until it is in the core, the extension uses
/// a sink that collects the chunks and calls `ModulesImport` once.
protocol ModuleImportSink: AnyObject {
    /// A new attempt of `size` bytes begins; anything handed before is dropped.
    func begin(size: Int)
    func chunk(_ data: Data)
    /// Every chunk arrived and the total hash matched.
    func commit()
    /// The attempt failed; drop what was handed.
    func abort()
}

enum ModuleTransfer {
    /// Read attempts from `head` before the extension falls back to built-in modules.
    static let maxAttempts = 3

    /// What the reader found.
    enum ReadOutcome: Equatable {
        /// The sink received and committed a blob of this many bytes from KTX.
        case transferred(Int)
        /// No head: the v1 item, possibly empty (built-ins everywhere).
        case legacy(Data?)
        /// The keychain is locked (before the first unlock): built-ins, status reason `locked`.
        case locked
        /// Every attempt failed: built-ins, status reason `transfer`.
        case failed
    }

    // MARK: Writer (app)

    /// Writes `blob` as the next generation and flips `head` to it. Returns false, with the
    /// generation `head` names untouched, when a keychain call fails or `head` cannot be read (the
    /// writer never guesses which slot is live). An empty blob (built-ins everywhere) is written as
    /// such, so the extension stops using the previous generation. Not reentrant: the app runs one
    /// delivery at a time (ModuleUpdater's delivery chain).
    @discardableResult
    static func write(_ blob: Data, seq: Int64 = 0, to store: ModuleAccountStore) -> Bool {
        guard blob.count <= TunnelConfiguration.maxModuleTransferBytes else { return false }
        let slot: ModuleSlot
        let gen: Int64
        switch store.read(TunnelConfiguration.moduleHeadAccount, maxBytes: ModuleTransferHead.maxBytes) {
        case .missing:
            (slot, gen) = (.a, 1)
        case .data(let data):
            if let head = try? JSONDecoder().decode(ModuleTransferHead.self, from: data), head.v == 1,
               head.gen >= 0, head.gen < Int64.max {
                (slot, gen) = (head.slot.other, head.gen + 1)
            } else {
                // A head this app cannot use (corrupt, or written by a newer app before a downgrade) names
                // no generation a reader here would accept: recover from the manifests, never writing over
                // the slot with the newest one, so a later valid head still finds it.
                guard let recovered = recover(store) else { return false }
                (slot, gen) = recovered
            }
        case .locked, .unreadable:
            // Possibly transient: never guess which slot is live.
            return false
        }
        // The slot's previous manifest says how many of its chunk items may remain.
        let previous = readManifest(slot, store)
        // The manifest goes first: a slot without a valid manifest is never read, so the chunks
        // can be replaced in any order.
        store.delete(slot.manifest)
        var digests: [String] = []
        var index = 0
        var offset = 0
        while offset < blob.count {
            let end = min(offset + TunnelConfiguration.moduleChunkBytes, blob.count)
            let chunk = blob.subdata(in: offset..<end)
            guard store.write(chunk, to: slot.chunk(index)) else { return false }
            digests.append(hex(SHA256.hash(data: chunk)))
            index += 1
            offset = end
        }
        // Chunks of an earlier, longer generation. The manifest says how many; after a crash that
        // took the manifest, the slot is probed until its first missing chunk.
        let known = previous?.chunks.count ?? 0
        var stale = index
        while stale < TunnelConfiguration.maxModuleTransferBytes / TunnelConfiguration.moduleChunkBytes + 1 {
            if stale >= known, store.read(slot.chunk(stale), maxBytes: TunnelConfiguration.moduleChunkBytes) == .missing {
                break
            }
            store.delete(slot.chunk(stale))
            stale += 1
        }
        // An empty blob gets a manifest too: a missing manifest only ever means a write in progress.
        let manifest = ModuleTransferManifest(gen: gen, seq: seq, size: blob.count, total: hex(SHA256.hash(data: blob)),
                                              chunks: digests)
        guard let data = try? JSONEncoder().encode(manifest), store.write(data, to: slot.manifest) else {
            return false
        }
        guard let data = try? JSONEncoder().encode(ModuleTransferHead(gen: gen, slot: slot)),
              store.write(data, to: TunnelConfiguration.moduleHeadAccount) else { return false }
        // The v1 item is only for a reader without a head.
        store.delete(TunnelConfiguration.moduleAccount)
        return true
    }

    // MARK: Reader (extension)

    /// Streams the generation `head` names into `sink`. See `ReadOutcome`.
    static func read(from store: ModuleAccountStore, into sink: ModuleImportSink) -> ReadOutcome {
        for _ in 0..<maxAttempts {
            switch store.read(TunnelConfiguration.moduleHeadAccount, maxBytes: ModuleTransferHead.maxBytes) {
            case .locked:
                return .locked
            case .missing:
                return readLegacy(store)
            case .unreadable:
                continue
            case .data(let data):
                guard let head = try? JSONDecoder().decode(ModuleTransferHead.self, from: data), head.v == 1 else {
                    continue
                }
                switch readSlot(head, store, sink) {
                case .some(let outcome): return outcome
                case .none: continue
                }
            }
        }
        return .failed
    }

    /// One attempt at the slot `head` names; nil when it should start again from `head`.
    private static func readSlot(_ head: ModuleTransferHead, _ store: ModuleAccountStore,
                                 _ sink: ModuleImportSink) -> ReadOutcome? {
        let manifestData: Data
        switch store.read(head.slot.manifest, maxBytes: ModuleTransferManifest.maxBytes) {
        case .data(let data): manifestData = data
        case .locked: return .locked
        // The writer is replacing this slot after `head` was read: start again.
        case .missing, .unreadable: return nil
        }
        guard let manifest = try? JSONDecoder().decode(ModuleTransferManifest.self, from: manifestData),
              manifest.gen == head.gen, manifest.isWellFormed else { return nil }
        sink.begin(size: manifest.size)
        var total = SHA256()
        for (index, digest) in manifest.chunks.enumerated() {
            let length = manifest.length(of: index)
            let read = store.read(head.slot.chunk(index), maxBytes: length)
            if read == .locked {
                sink.abort()
                return .locked
            }
            guard case .data(let chunk) = read, chunk.count == length, hex(SHA256.hash(data: chunk)) == digest else {
                sink.abort()
                return nil
            }
            total.update(data: chunk)
            sink.chunk(chunk)
        }
        guard hex(total.finalize()) == manifest.total else {
            sink.abort()
            return nil
        }
        sink.commit()
        return .transferred(manifest.size)
    }

    private static func readLegacy(_ store: ModuleAccountStore) -> ReadOutcome {
        switch store.read(TunnelConfiguration.moduleAccount, maxBytes: TunnelConfiguration.maxLegacyModuleBlobBytes) {
        case .data(let data): return .legacy(data)
        case .missing, .unreadable: return .legacy(nil)
        case .locked: return .locked
        }
    }

    /// The slot and generation of a write after an unusable head: the slot without the newest
    /// manifest, one generation above every manifest seen.
    private static func recover(_ store: ModuleAccountStore) -> (ModuleSlot, Int64)? {
        let a = readManifest(.a, store)?.gen ?? -1
        let b = readManifest(.b, store)?.gen ?? -1
        let newest = max(a, b)
        guard newest < Int64.max - 1 else { return nil }
        return (a >= b && a >= 0 ? .b : .a, max(0, newest) + 1)
    }

    private static func readManifest(_ slot: ModuleSlot, _ store: ModuleAccountStore) -> ModuleTransferManifest? {
        guard case .data(let data) = store.read(slot.manifest, maxBytes: ModuleTransferManifest.maxBytes) else {
            return nil
        }
        return try? JSONDecoder().decode(ModuleTransferManifest.self, from: data)
    }

    // MARK: Hashes

    static func hex<D: Sequence>(_ digest: D) -> String where D.Element == UInt8 {
        digest.map { String(format: "%02x", $0) }.joined()
    }

    static func isDigest(_ text: String) -> Bool {
        text.utf8.count == 64 && text.utf8.allSatisfy { (48...57).contains($0) || (97...102).contains($0) }
    }
}

/// The interim sink: collects the chunks and hands the whole blob to `deliver` at commit. Its peak
/// is the blob once in Swift and once in the core, transient, before the engine starts.
final class CollectingImportSink: ModuleImportSink {
    private var buffer = Data()
    private let deliver: (Data) -> Void

    init(deliver: @escaping (Data) -> Void) {
        self.deliver = deliver
    }

    func begin(size: Int) {
        buffer = Data()
        buffer.reserveCapacity(size)
    }

    func chunk(_ data: Data) {
        buffer.append(data)
    }

    func commit() {
        let blob = buffer
        buffer = Data()
        deliver(blob)
    }

    func abort() {
        buffer = Data()
    }
}
