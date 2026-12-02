package mirage

import (
	"sync/atomic"
	"time"
)

// MaxKeys bounds the keys a Verifier checks: the relay keyring's 256 entries plus open enrollment codes.
const MaxKeys = 512

// Verifier checks ClientHellos against a set of keys that can be replaced at any time (key reloads).
type Verifier struct {
	keys atomic.Pointer[[]*Key]
}

// SetKeys replaces the keys; nil entries are skipped. At most MaxKeys are kept.
func (v *Verifier) SetKeys(keys []*Key) {
	kept := make([]*Key, 0, min(len(keys), MaxKeys))
	for _, k := range keys {
		if k != nil && len(kept) < MaxKeys {
			kept = append(kept, k)
		}
	}
	v.keys.Store(&kept)
}

// Verdict is a Verifier's answer for one ClientHello.
type Verdict struct {
	// Valid is set when a key's token is valid within the skew window.
	Valid bool
	// Key is the index of that key in the last SetKeys, or -1.
	Key int
}

// Verify checks handshake (one ClientHello message) at time now: one AES block per key as a prefilter, then the
// HMACs of the keys that pass. Any parse error is simply not valid: the caller routes it to the decoy.
func (v *Verifier) Verify(handshake []byte, now time.Time) Verdict {
	random, digest, err := Digest(handshake)
	if err != nil {
		return Verdict{Key: -1}
	}
	keys := v.keys.Load()
	if keys == nil {
		return Verdict{Key: -1}
	}
	scratch := make([]byte, 32)
	for i, k := range *keys {
		if k.passes(random, scratch) && k.Valid(random, digest, now) {
			return Verdict{Valid: true, Key: i}
		}
	}
	return Verdict{Key: -1}
}
