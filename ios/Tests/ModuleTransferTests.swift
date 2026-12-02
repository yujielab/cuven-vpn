import XCTest
@testable import Cuven

/// KTX (DESIGN13 §3.12, ROADMAP16 decision 28): the chunked A/B keychain transfer. The E2
/// enumeration interrupts the writer after every keychain call (a write counts as its update and its
/// add) and checks that a fresh reader then gets exactly the old blob or exactly the new one; a
/// reader racing a whole write gets one of the two as well.
final class ModuleTransferTests: XCTestCase {
    /// An in-memory module service. After `crashAfter` calls the process is gone: every later call
    /// does nothing and fails. `beforeCall` runs before each call (the racing writer).
    final class FakeAccounts: ModuleAccountStore {
        var items: [String: Data] = [:]
        var calls = 0
        var crashAfter: Int?
        var locked = false
        var beforeCall: ((Int) -> Void)?

        private func enter() -> Bool {
            beforeCall?(calls)
            calls += 1
            if let crashAfter, calls > crashAfter { return false }
            return true
        }

        func read(_ account: String, maxBytes: Int) -> ModuleAccountRead {
            guard enter() else { return .unreadable }
            if locked { return .locked }
            guard let data = items[account] else { return .missing }
            return data.count <= maxBytes ? .data(data) : .unreadable
        }

        func write(_ data: Data, to account: String) -> Bool {
            // An update; for a new item, the add is a second call.
            guard enter() else { return false }
            if items[account] != nil {
                items[account] = data
                return true
            }
            guard enter() else { return false }
            items[account] = data
            return true
        }

        func delete(_ account: String) {
            guard enter() else { return }
            items[account] = nil
        }
    }

    final class Sink: ModuleImportSink {
        var committed: [Data] = []
        var buffer = Data()
        var begins: [Int] = []
        var aborts = 0

        func begin(size: Int) {
            begins.append(size)
            buffer = Data()
        }

        func chunk(_ data: Data) { buffer.append(data) }

        func commit() { committed.append(buffer) }

        func abort() {
            aborts += 1
            buffer = Data()
        }
    }

    private static func blob(_ size: Int, seed: UInt8) -> Data {
        Data((0..<size).map { UInt8(truncatingIfNeeded: $0 &* 31 &+ Int(seed)) })
    }

    private static let chunk = TunnelConfiguration.moduleChunkBytes

    /// The blob a fresh reader gets, or nil for built-ins.
    private func readBack(_ store: FakeAccounts) -> (ModuleTransfer.ReadOutcome, Data?) {
        store.crashAfter = nil
        store.beforeCall = nil
        let sink = Sink()
        let outcome = ModuleTransfer.read(from: store, into: sink)
        switch outcome {
        case .transferred: return (outcome, sink.committed.last)
        case .legacy(let data): return (outcome, data)
        case .locked, .failed: return (outcome, nil)
        }
    }

    // MARK: Round trips

    func testRoundTripsAcrossChunkBoundaries() {
        for size in [0, 1, Self.chunk - 1, Self.chunk, Self.chunk + 1, 3 * Self.chunk + 17] {
            let store = FakeAccounts()
            let blob = Self.blob(size, seed: 1)
            XCTAssertTrue(ModuleTransfer.write(blob, to: store))
            let (outcome, data) = readBack(store)
            XCTAssertEqual(outcome, .transferred(size), "size \(size)")
            XCTAssertEqual(data, blob, "size \(size)")
        }
    }

    func testGenerationsAlternateSlotsAndLeaveNoStaleChunks() throws {
        let store = FakeAccounts()
        let big = Self.blob(5 * Self.chunk, seed: 2)
        let small = Self.blob(Self.chunk + 3, seed: 3)
        XCTAssertTrue(ModuleTransfer.write(big, to: store)) // A
        XCTAssertTrue(ModuleTransfer.write(small, to: store)) // B
        XCTAssertTrue(ModuleTransfer.write(small, to: store)) // A, shrinking from 5 chunks to 2
        XCTAssertEqual(readBack(store).1, small)
        let head = try JSONDecoder().decode(ModuleTransferHead.self, from: XCTUnwrap(store.items["head"]))
        XCTAssertEqual(head, ModuleTransferHead(gen: 3, slot: .a))
        XCTAssertEqual(Set(store.items.keys), ["head", "A.m", "A.0", "A.1", "B.m", "B.0", "B.1"])
    }

    func testWriteReplacesTheV1Item() {
        let store = FakeAccounts()
        store.items[TunnelConfiguration.moduleAccount] = Data("v1".utf8)
        XCTAssertEqual(readBack(store).0, .legacy(Data("v1".utf8)), "without a head the v1 item is read")
        XCTAssertTrue(ModuleTransfer.write(Self.blob(10, seed: 4), to: store))
        XCTAssertNil(store.items[TunnelConfiguration.moduleAccount])
        XCTAssertEqual(readBack(store).1, Self.blob(10, seed: 4))
    }

    func testNothingStoredMeansBuiltIns() {
        XCTAssertEqual(readBack(FakeAccounts()).0, .legacy(nil))
    }

    func testEmptyExportIsAGeneration() {
        let store = FakeAccounts()
        XCTAssertTrue(ModuleTransfer.write(Self.blob(3 * Self.chunk, seed: 5), to: store))
        XCTAssertTrue(ModuleTransfer.write(Data(), to: store))
        XCTAssertEqual(readBack(store).0, .transferred(0), "a rollback to built-ins reaches the extension")
        XCTAssertEqual(readBack(store).1, Data())
    }

    func testOversizedBlobIsRefusedBeforeAnyWrite() {
        let store = FakeAccounts()
        XCTAssertFalse(ModuleTransfer.write(Data(count: TunnelConfiguration.maxModuleTransferBytes + 1), to: store))
        XCTAssertEqual(store.calls, 0)
    }

    // MARK: E2: a crash after every keychain call

    func testCrashAfterEveryCallLeavesOldOrNew() {
        // From each starting state: nothing (v1 item only), one generation, two generations.
        let old = Self.blob(4 * Self.chunk + 5, seed: 6)
        let new = Self.blob(2 * Self.chunk + 9, seed: 7)
        for history in 0...2 {
            func prepared() -> (FakeAccounts, Data?) {
                let store = FakeAccounts()
                store.items[TunnelConfiguration.moduleAccount] = Data("v1".utf8)
                var current: Data? = Data("v1".utf8)
                for g in 0..<history {
                    let blob = g == history - 1 ? old : Self.blob(6 * Self.chunk, seed: 8)
                    XCTAssertTrue(ModuleTransfer.write(blob, to: store))
                    current = blob
                }
                return (store, current)
            }
            // How many calls a complete write takes from this state.
            let (counter, _) = prepared()
            let before = counter.calls
            XCTAssertTrue(ModuleTransfer.write(new, to: counter))
            let total = counter.calls - before
            XCTAssertGreaterThan(total, 5)

            for crash in 0...total {
                let (store, previous) = prepared()
                store.crashAfter = store.calls + crash
                let finished = ModuleTransfer.write(new, to: store)
                let (outcome, data) = readBack(store)
                XCTAssertNotEqual(outcome, .failed, "history \(history), crash after \(crash) of \(total)")
                XCTAssertTrue(data == previous || data == new,
                              "history \(history), crash after \(crash): got \(data?.count ?? -1) bytes")
                if finished { XCTAssertEqual(data, new) }
                // The next write recovers.
                XCTAssertTrue(ModuleTransfer.write(new, to: store))
                XCTAssertEqual(readBack(store).1, new)
            }
        }
    }

    // MARK: A reader racing a writer

    func testReaderRacingAWholeWriteGetsOldOrNew() {
        let old = Self.blob(3 * Self.chunk + 1, seed: 9)
        let new = Self.blob(3 * Self.chunk + 2, seed: 10)
        for first in [old, Self.blob(5, seed: 11)] {
            var step = 0
            while true {
                let store = FakeAccounts()
                XCTAssertTrue(ModuleTransfer.write(Self.blob(Self.chunk * 2, seed: 12), to: store))
                XCTAssertTrue(ModuleTransfer.write(first, to: store))
                let racing = step
                var wrote = false
                // Count from the reader's first call.
                let base = store.calls
                store.beforeCall = { call in
                    guard !wrote, call == base + racing else { return }
                    wrote = true
                    let saved = store.beforeCall
                    store.beforeCall = nil
                    XCTAssertTrue(ModuleTransfer.write(new, to: store))
                    store.beforeCall = saved
                }
                let sink = Sink()
                let outcome = ModuleTransfer.read(from: store, into: sink)
                guard case .transferred = outcome else {
                    XCTFail("step \(racing): \(outcome)")
                    break
                }
                let data = sink.committed.last
                XCTAssertTrue(data == first || data == new, "step \(racing)")
                if !wrote { break } // the reader finished before the racing call
                step += 1
            }
        }
    }

    // MARK: Refusals

    func testTamperedChunkFallsBackAfterRetries() {
        let store = FakeAccounts()
        XCTAssertTrue(ModuleTransfer.write(Self.blob(2 * Self.chunk, seed: 13), to: store))
        store.items["A.1"]![0] ^= 0xff
        let sink = Sink()
        XCTAssertEqual(ModuleTransfer.read(from: store, into: sink), .failed)
        XCTAssertEqual(sink.committed, [])
        XCTAssertEqual(sink.aborts, ModuleTransfer.maxAttempts)
    }

    func testManifestIsCheckedBeforeAnyAllocation() throws {
        let store = FakeAccounts()
        XCTAssertTrue(ModuleTransfer.write(Self.blob(100, seed: 14), to: store))
        var manifest = try JSONDecoder().decode(ModuleTransferManifest.self, from: XCTUnwrap(store.items["A.m"]))
        for change in [
            { (m: inout ModuleTransferManifest) in m.size = TunnelConfiguration.maxModuleTransferBytes + 1 },
            { (m: inout ModuleTransferManifest) in m.gen += 1 },
            { (m: inout ModuleTransferManifest) in m.chunks.append(m.total) },
            { (m: inout ModuleTransferManifest) in m.total = "XYZ" },
            { (m: inout ModuleTransferManifest) in m.v = 2 },
        ] {
            var changed = manifest
            change(&changed)
            store.items["A.m"] = try JSONEncoder().encode(changed)
            let sink = Sink()
            XCTAssertEqual(ModuleTransfer.read(from: store, into: sink), .failed)
            XCTAssertEqual(sink.begins, [], "nothing is allocated for a manifest that fails")
        }
        manifest.size = 99 // shorter than the chunk: the chunk read is bounded by the manifest
        store.items["A.m"] = try JSONEncoder().encode(manifest)
        XCTAssertEqual(ModuleTransfer.read(from: store, into: Sink()), .failed)
    }

    func testGarbageHeadFallsBack() {
        let store = FakeAccounts()
        store.items["head"] = Data("{".utf8)
        XCTAssertEqual(ModuleTransfer.read(from: store, into: Sink()), .failed)
        store.items["head"] = Data(count: ModuleTransferHead.maxBytes + 1)
        XCTAssertEqual(ModuleTransfer.read(from: store, into: Sink()), .failed)
    }

    func testLockedKeychainMeansBuiltIns() {
        let store = FakeAccounts()
        XCTAssertTrue(ModuleTransfer.write(Self.blob(10, seed: 15), to: store))
        store.locked = true
        XCTAssertEqual(ModuleTransfer.read(from: store, into: Sink()), .locked)
    }

    func testCollectingSinkDeliversOnlyCommittedBlobs() {
        var delivered: [Data] = []
        let sink = CollectingImportSink { delivered.append($0) }
        sink.begin(size: 4)
        sink.chunk(Data([1, 2]))
        sink.abort()
        sink.begin(size: 4)
        sink.chunk(Data([3]))
        sink.chunk(Data([4]))
        sink.commit()
        XCTAssertEqual(delivered, [Data([3, 4])])
    }

    // MARK: Review findings (writer safety, retries)

    /// Passes calls through to a fake store, after `hook` sees the account; can fail one head read.
    final class Probe: ModuleAccountStore {
        let inner: FakeAccounts
        var unreadableHeadOnce = false
        var hook: ((String) -> Void)?
        init(_ inner: FakeAccounts) { self.inner = inner }
        func read(_ account: String, maxBytes: Int) -> ModuleAccountRead {
            hook?(account)
            if account == "head" && unreadableHeadOnce {
                unreadableHeadOnce = false
                return .unreadable
            }
            return inner.read(account, maxBytes: maxBytes)
        }
        func write(_ data: Data, to account: String) -> Bool { inner.write(data, to: account) }
        func delete(_ account: String) { inner.delete(account) }
    }

    func testTwoWritesDuringOneReadStillGiveOneGeneration() {
        for trigger in ["A.m", "A.0", "A.1", "A.2"] {
            let fake = FakeAccounts()
            XCTAssertTrue(ModuleTransfer.write(Self.blob(3 * Self.chunk, seed: 1), to: fake))
            let store = Probe(fake)
            var fired = false
            let n1 = Self.blob(3 * Self.chunk, seed: 2), n2 = Self.blob(3 * Self.chunk, seed: 3)
            store.hook = { account in
                guard !fired, account == trigger else { return }
                fired = true
                XCTAssertTrue(ModuleTransfer.write(n1, to: fake))
                XCTAssertTrue(ModuleTransfer.write(n2, to: fake))
            }
            let sink = Sink()
            XCTAssertEqual(ModuleTransfer.read(from: store, into: sink), .transferred(3 * Self.chunk), trigger)
            XCTAssertTrue(sink.committed.last == n1 || sink.committed.last == n2, trigger)
        }
    }

    func testAManifestMissingMidWriteIsRetriedNotBuiltIns() {
        let fake = FakeAccounts()
        XCTAssertTrue(ModuleTransfer.write(Data(repeating: 1, count: Self.chunk), to: fake))
        let store = Probe(fake)
        var fired = false
        store.hook = { account in
            guard !fired, account == "A.m" else { return }
            fired = true
            XCTAssertTrue(ModuleTransfer.write(Data(repeating: 2, count: Self.chunk), to: fake))
            fake.items["A.m"] = nil // the next write of A is under way
        }
        let sink = Sink()
        XCTAssertEqual(ModuleTransfer.read(from: store, into: sink), .transferred(Self.chunk))
        XCTAssertEqual(sink.committed.last, Data(repeating: 2, count: Self.chunk))
    }

    func testRetriesAreBounded() {
        // Every attempt finds a missing manifest: exactly maxAttempts head reads, then 「transfer」.
        let fake = FakeAccounts()
        XCTAssertTrue(ModuleTransfer.write(Self.blob(10, seed: 1), to: fake))
        fake.items["A.m"] = nil
        let store = Probe(fake)
        var heads = 0
        store.hook = { if $0 == "head" { heads += 1 } }
        XCTAssertEqual(ModuleTransfer.read(from: store, into: Sink()), .failed)
        XCTAssertEqual(heads, ModuleTransfer.maxAttempts)
    }

    func testWriterNeverGuessesTheLiveSlot() throws {
        let fake = FakeAccounts()
        let live = Self.blob(2 * Self.chunk, seed: 7)
        XCTAssertTrue(ModuleTransfer.write(live, to: fake))
        let store = Probe(fake)
        store.unreadableHeadOnce = true
        XCTAssertFalse(ModuleTransfer.write(Self.blob(2 * Self.chunk, seed: 9), to: store))
        XCTAssertEqual(readBack(fake).1, live)
        fake.locked = true
        fake.items["head"] = nil
        XCTAssertFalse(ModuleTransfer.write(Data([1]), to: fake))
    }

    func testNoStaleChunksSurviveACrash() {
        let fake = FakeAccounts()
        XCTAssertTrue(ModuleTransfer.write(Data(repeating: 1, count: 6 * Self.chunk), to: fake)) // A
        XCTAssertTrue(ModuleTransfer.write(Data(repeating: 2, count: Self.chunk), to: fake)) // B
        fake.crashAfter = fake.calls + 4 // head, A.m read, A.m delete, one chunk
        _ = ModuleTransfer.write(Data(repeating: 3, count: Self.chunk), to: fake)
        fake.crashAfter = nil
        XCTAssertTrue(ModuleTransfer.write(Data(repeating: 3, count: Self.chunk), to: fake)) // B
        XCTAssertTrue(ModuleTransfer.write(Data(repeating: 4, count: Self.chunk), to: fake)) // A
        XCTAssertEqual(Set(fake.items.keys), ["head", "A.m", "A.0", "B.m", "B.0"])
    }

    func testLockedDuringChunksIsLocked() {
        let fake = FakeAccounts()
        XCTAssertTrue(ModuleTransfer.write(Self.blob(2 * Self.chunk, seed: 3), to: fake))
        let store = Probe(fake)
        store.hook = { if $0 == "A.1" { fake.locked = true } }
        XCTAssertEqual(ModuleTransfer.read(from: store, into: Sink()), .locked)
    }

    func testManifestCarriesSeq() throws {
        let fake = FakeAccounts()
        XCTAssertTrue(ModuleTransfer.write(Self.blob(5, seed: 1), seq: 42, to: fake))
        let manifest = try JSONDecoder().decode(ModuleTransferManifest.self, from: XCTUnwrap(fake.items["A.m"]))
        XCTAssertEqual(manifest.seq, 42)
    }

    func testAnUnusableHeadIsRecoveredWithoutTouchingTheNewestSlot() throws {
        for head in [#"{"v":1,"gen":9223372036854775807,"slot":"A"}"#, #"{"v":2,"gen":1,"slot":"A"}"#,
                     #"{"v":1,"gen":-1,"slot":"A"}"#, "{"] {
            let fake = FakeAccounts()
            let older = Self.blob(Self.chunk + 1, seed: 1), newest = Self.blob(2 * Self.chunk, seed: 2)
            XCTAssertTrue(ModuleTransfer.write(older, to: fake)) // A gen 1
            XCTAssertTrue(ModuleTransfer.write(newest, to: fake)) // B gen 2
            let slotB = fake.items.filter { $0.key.hasPrefix("B.") }
            fake.items["head"] = Data(head.utf8)
            let next = Self.blob(10, seed: 3)
            XCTAssertTrue(ModuleTransfer.write(next, to: fake), head)
            XCTAssertEqual(fake.items.filter { $0.key.hasPrefix("B.") }, slotB, "the newest slot is untouched: \(head)")
            XCTAssertEqual(try JSONDecoder().decode(ModuleTransferHead.self, from: XCTUnwrap(fake.items["head"])),
                           ModuleTransferHead(gen: 3, slot: .a))
            XCTAssertEqual(readBack(fake).1, next)
        }
    }
}
