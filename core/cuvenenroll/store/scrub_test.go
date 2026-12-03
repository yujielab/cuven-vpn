package store

import (
	"bytes"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// TestPeerScrubResidue is PRIV-2's residue cell on the helper's side: at T+5 min after a peer's last handshake its
// handshake time and transfer counter are gone from the kernel, its key is the configured one again, and peers that
// may be live (recent handshake, fresh rotation) or never connected are left exactly as they were.
func TestPeerScrubResidue(t *testing.T) {
	f := newPQFixture(t)
	ekm := bytes.Repeat([]byte{9}, 32)
	a, b, c := f.pub("a"), f.pub("b"), f.pub("c")
	t0 := f.now
	f.wg.handshakes[a], f.wg.transfer[a] = t0, 123456
	f.wg.handshakes[b], f.wg.transfer[b] = t0, 777
	delete(f.wg.handshakes, c)
	// a rotated long ago; b's session is live at T+5 min.
	if _, refused := f.rotate("a", ekm); refused != "" {
		t.Fatal(refused)
	}
	f.now = t0.Add(scrubAfter + time.Second)
	f.wg.handshakes[b] = f.now.Add(-time.Minute)
	n, err := f.s.PeerScrub(t.Context())
	if err != nil || n != 1 {
		t.Fatalf("scrubbed %d, %v; want a only", n, err)
	}
	if !f.wg.handshakes[a].IsZero() || f.wg.transfer[a] != 0 {
		t.Fatalf("a keeps handshake %v and %d bytes", f.wg.handshakes[a], f.wg.transfer[a])
	}
	if !bytes.Equal(f.wg.psks[a], f.static["a"]) {
		t.Fatal("a is not back on its configured key")
	}
	if f.wg.transfer[b] != 777 || f.wg.handshakes[b].IsZero() {
		t.Fatal("the live peer b was scrubbed")
	}
	if _, present := f.wg.psks[c]; !present {
		t.Fatal("c, never connected, lost its place in the interface")
	}
	// Nothing older than scrubAfter is left.
	for peer, last := range f.wg.handshakes {
		if !last.IsZero() && f.now.Sub(last) > scrubAfter {
			t.Fatalf("peer %s keeps a handshake %v old", peer, f.now.Sub(last))
		}
	}
	// A second scrub finds nothing.
	if n, err := f.s.PeerScrub(t.Context()); err != nil || n != 0 {
		t.Fatalf("second scrub: %d, %v", n, err)
	}
}

// TestPeerScrubKeepsFreshRotation: a peer that rotated within pqStaleAfter keeps its rotated key, even with an
// old handshake, as revertStale keeps it.
func TestPeerScrubKeepsFreshRotation(t *testing.T) {
	f := newPQFixture(t)
	ekm := bytes.Repeat([]byte{9}, 32)
	a := f.pub("a")
	f.wg.handshakes[a] = f.now.Add(-time.Hour)
	psk, refused := f.rotate("a", ekm)
	if refused != "" {
		t.Fatal(refused)
	}
	if n, err := f.s.PeerScrub(t.Context()); err != nil || n != 0 {
		t.Fatalf("scrubbed %d, %v", n, err)
	}
	if !bytes.Equal(f.wg.psks[a], psk) {
		t.Fatal("a fresh rotation was scrubbed")
	}
}

// TestPeerScrubRacesRotations runs scrubs and rotations from many goroutines through the helper's lock, as the
// socket-activated helper instances do: every rotation that answered leaves the kernel on the key its client
// derived, and the race detector sees no unsynchronised access.
func TestPeerScrubRacesRotations(t *testing.T) {
	f := newPQFixture(t)
	ekm := bytes.Repeat([]byte{9}, 32)
	b := f.pub("b")
	f.wg.handshakes[f.pub("a")] = f.now.Add(-time.Hour)
	var mu sync.Mutex // the fixture's clock and fake WireGuard are not safe for concurrent use; the lock is the helper's
	var last []byte
	var wg sync.WaitGroup
	for i := range 12 {
		wg.Go(func() {
			unlock, err := f.s.Lock(t.Context(), 5*time.Second)
			if err != nil {
				t.Error(err)
				return
			}
			defer unlock()
			mu.Lock()
			defer mu.Unlock()
			if i%3 == 0 {
				f.now = f.now.Add(25 * time.Second) // keeps b within its rotation burst
				psk, refused := f.rotate("b", ekm)
				if refused == "" {
					last = psk
				}
				return
			}
			if _, err := f.s.PeerScrub(t.Context()); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if last == nil || !bytes.Equal(f.wg.psks[b], last) {
		t.Fatal("a scrub undid a rotation that answered")
	}
}

// TestPeerScrubHealsFailedSync (R1, R4): a scrub whose sync fails after removing a peer leaves it out of the
// interface; the next scrub puts it back although nothing is stale any more, and returns the sync error until then.
func TestPeerScrubHealsFailedSync(t *testing.T) {
	f := newPQFixture(t)
	a := f.pub("a")
	f.wg.handshakes[a] = f.now
	f.now = f.now.Add(scrubAfter + time.Second)
	f.wg.failSync = true
	if n, err := f.s.PeerScrub(t.Context()); err == nil || n < 1 {
		t.Fatalf("scrub with a failing sync: %d, %v", n, err)
	}
	if _, present := f.wg.psks[a]; present {
		t.Fatal("the fake did not remove a")
	}
	// Still failing: the error is reported, not swallowed.
	if _, err := f.s.PeerScrub(t.Context()); err == nil {
		t.Fatal("a scrub that could not restore a missing peer reported no error")
	}
	f.wg.failSync = false
	if _, err := f.s.PeerScrub(t.Context()); err != nil {
		t.Fatal(err)
	}
	handshakes, _ := f.wg.LatestHandshakes(t.Context())
	if _, present := handshakes[a]; !present || !bytes.Equal(f.wg.psks[a], f.static["a"]) {
		t.Fatal("a is still missing from the interface after a working scrub")
	}
}

// TestPeerScrubRacesEverything (R4): scrubs interleaved through the helper's lock with rotations, enrollments,
// device revocations, revert-all and scrubs whose sync fails. Afterwards one working scrub leaves every configured
// peer on the interface, and b's kernel key is what the last operation that touched it left (its answered rotation,
// or its static key after a revert-all).
func TestPeerScrubRacesEverything(t *testing.T) {
	f := newPQFixture(t)
	ekm := bytes.Repeat([]byte{9}, 32)
	b := f.pub("b")
	f.wg.handshakes[f.pub("a")] = f.now.Add(-time.Hour)
	var mu sync.Mutex // the fixture's clock and fake WireGuard are not safe for concurrent use; the lock is the helper's
	want := f.static["b"]
	var enrolled []string
	enrolls, revokes := 0, 0
	var wg sync.WaitGroup
	for i := range 30 {
		d := newDevice(t)
		req, _ := f.request(d, "family")
		wg.Go(func() {
			unlock, err := f.s.Lock(t.Context(), 10*time.Second)
			if err != nil {
				t.Error(err)
				return
			}
			defer unlock()
			mu.Lock()
			defer mu.Unlock()
			switch i % 6 {
			case 0:
				f.now = f.now.Add(10 * time.Second) // keeps b within its rotation burst
				if psk, refused := f.rotate("b", ekm); refused == "" {
					want = psk
				}
			case 1:
				if resp, info := f.s.EnrollWithInfo(t.Context(), req); resp.OK && resp.New {
					enrolled = append(enrolled, info.Device)
					enrolls++
				}
			case 2:
				if len(enrolled) > 0 {
					name := enrolled[0]
					if _, err := f.s.DeviceRevoke(t.Context(), name, true, false); err == nil {
						enrolled = enrolled[1:]
						revokes++
					}
				}
			case 3:
				if _, refused := f.s.PQRevertAll(t.Context()); refused == "" {
					want = f.static["b"]
				}
			case 4:
				f.wg.failSync = true
				_, _ = f.s.PeerScrub(t.Context())
				f.wg.failSync = false
			default:
				if _, err := f.s.PeerScrub(t.Context()); err != nil {
					t.Error(err)
				}
			}
		})
	}
	wg.Wait()
	if enrolls == 0 || revokes == 0 {
		t.Fatalf("%d enrollments, %d revocations: the race did not exercise them", enrolls, revokes)
	}
	if _, err := f.s.PeerScrub(t.Context()); err != nil {
		t.Fatal(err)
	}
	conf, err := parseConf([]byte(f.read(relConf)))
	if err != nil {
		t.Fatal(err)
	}
	handshakes, _ := f.wg.LatestHandshakes(t.Context())
	for _, peer := range conf.peers {
		if _, present := handshakes[peer.publicKey]; !present {
			t.Fatalf("configured peer %s is missing from the interface", peer.publicKey)
		}
	}
	if len(handshakes) != len(conf.peers) {
		t.Fatalf("%d peers on the interface, %d configured", len(handshakes), len(conf.peers))
	}
	if !bytes.Equal(f.wg.psks[b], want) {
		t.Fatal("b's kernel key is not what the last operation on it left")
	}
}

// TestPeerScrubPrunesRotationLog (R1): the scrub drops rotation times past the stale window from the tmpfs log, and
// removes the log once none is left.
func TestPeerScrubPrunesRotationLog(t *testing.T) {
	f := newPQFixture(t)
	if _, refused := f.rotate("a", bytes.Repeat([]byte{9}, 32)); refused != "" {
		t.Fatal(refused)
	}
	log := filepath.Join(f.root, relPQRate)
	if _, err := os.Stat(log); err != nil {
		t.Fatalf("no rotation log: %v", err)
	}
	if _, err := f.s.PeerScrub(t.Context()); err != nil {
		t.Fatal(err)
	}
	if data, err := os.ReadFile(log); err != nil || len(bytes.Split(bytes.TrimSpace(data), []byte("\n"))) != 1 {
		t.Fatalf("a fresh rotation was pruned: %q, %v", data, err)
	}
	f.now = f.now.Add(pqStaleAfter + time.Second)
	if _, err := f.s.PeerScrub(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(log); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("the log of expired rotations is still there: %v", err)
	}
}

// TestPeerScrubRecoversFirst (R1): an interrupted transaction (manifest written, relConf changed, not committed) is
// rolled back before the scrub syncs, so the uncommitted configuration never reaches the kernel.
func TestPeerScrubRecoversFirst(t *testing.T) {
	f := newPQFixture(t)
	a, b := f.pub("a"), f.pub("b")
	committed := f.read(relConf)
	tx, err := f.s.begin(t.Context(), relConf, relClients)
	if err != nil {
		t.Fatal(err)
	}
	// The uncommitted change drops every peer.
	if err := tx.write(relConf, []byte(committed[:strings.Index(committed, "\n[Peer]")+1])); err != nil {
		t.Fatal(err)
	}
	// b is stale, so the scrub syncs.
	f.now = f.now.Add(scrubAfter + time.Second)
	f.wg.handshakes[a] = f.now
	if _, err := f.s.PeerScrub(t.Context()); err != nil {
		t.Fatal(err)
	}
	if f.read(relConf) != committed {
		t.Fatal("the interrupted change was not rolled back")
	}
	handshakes, _ := f.wg.LatestHandshakes(t.Context())
	for _, peer := range []string{a, b} {
		if _, present := handshakes[peer]; !present {
			t.Fatalf("peer %s left the interface: the uncommitted configuration was synced", peer)
		}
	}
}

// TestPeerScrubPruneErrorDoesNotBlockHeal (R1): a rotation log that cannot be rewritten (here a non-empty directory
// in its place) still lets the scrub put a missing peer back, and its error is reported.
func TestPeerScrubPruneErrorDoesNotBlockHeal(t *testing.T) {
	f := newPQFixture(t)
	a := f.pub("a")
	if err := f.wg.RemovePeer(t.Context(), a); err != nil {
		t.Fatal(err)
	}
	log := filepath.Join(f.root, relPQRate)
	if err := os.MkdirAll(filepath.Join(log, "x"), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := f.s.PeerScrub(t.Context()); err == nil {
		t.Fatal("the prune error was swallowed")
	}
	handshakes, _ := f.wg.LatestHandshakes(t.Context())
	if _, present := handshakes[a]; !present {
		t.Fatal("a prune error kept a missing peer out of the interface")
	}
}
