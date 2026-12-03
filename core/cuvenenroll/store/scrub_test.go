package store

import (
	"bytes"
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
