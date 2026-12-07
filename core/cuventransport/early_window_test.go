package cuventransport

import (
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
