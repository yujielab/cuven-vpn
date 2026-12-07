package cuventransport

import (
	"crypto/tls"
	"encoding/binary"
	"testing"
	"time"
)

// A long -early-window admits a nonce only near the relay's clock, and once.
func TestEarlyWindowStampedNonces(t *testing.T) {
	e := newEarlyDataWindow(DefaultEarlyWindow)
	stamp := func(at time.Time, b byte) (n [EarlyNonceSize]byte) {
		binary.BigEndian.PutUint64(n[:8], uint64(at.UnixMilli()))
		n[15] = b
		return n
	}
	now := time.Now()
	if !e.admitNonce(stamp(now, 1)) {
		t.Fatal("a fresh stamped nonce refused")
	}
	if e.admitNonce(stamp(now, 1)) {
		t.Fatal("a nonce admitted twice")
	}
	if e.admitNonce(stamp(now.Add(-3*time.Minute), 2)) || e.admitNonce(stamp(now.Add(3*time.Minute), 3)) {
		t.Fatal("a nonce outside the clock skew admitted")
	}
	var random [EarlyNonceSize]byte
	random[0] = 0xff
	if e.admitNonce(random) {
		t.Fatal("an unstamped nonce admitted")
	}
	if e.window != DefaultEarlyWindow || newEarlyData().stamped {
		t.Fatal("windows")
	}
}

// With a 24 h window, ticket keys decrypt for the whole window (plus a rotation), not only two hours.
func TestEarlyWindowKeyRetention(t *testing.T) {
	e := newEarlyDataWindow(DefaultEarlyWindow)
	mono := e.start
	e.now = func() time.Time { return mono }
	cfg := &tls.Config{}
	if err := e.rotate(cfg); err != nil {
		t.Fatal(err)
	}
	first := e.keys[0]
	for range 24 {
		mono = mono.Add(ticketKeyRotation + time.Second)
		_ = e.rotate(cfg)
	}
	if e.keys[len(e.keys)-1] != first {
		t.Fatal("a key younger than the window plus a rotation was dropped")
	}
	mono = mono.Add(2 * ticketKeyRotation)
	_ = e.rotate(cfg)
	for _, k := range e.keys {
		if k == first {
			t.Fatal("a key older than the window plus a rotation was kept")
		}
	}
}
