package wg

import (
	"crypto/rand"
	"sync/atomic"
	"time"

	"github.com/yujielab/cuven-vpn/core/mirage"
)

// mirageToken puts DESIGN14 P3's Mirage token (the relay key's mark in client_random) into the ClientHello of the
// TCP carrier and of the HTTPS/3 carrier when the QUIC persona or stage B runs its handshake (DESIGN19 PROBE-1: a
// relay in Mirage strict splices hellos without it to a real website). Without the relay key the 32 bytes are
// uniformly random, so a relay without Mirage sees nothing new. On by default; it takes effect on the next carrier.
var mirageToken atomic.Bool

func init() { mirageToken.Store(true) }

// SetMirageToken turns the Mirage token on or off for carriers dialled afterwards.
func SetMirageToken(on bool) { mirageToken.Store(on) }

// MirageToken reports whether carriers send the Mirage token.
func MirageToken() bool { return mirageToken.Load() }

// mirageClientRandom returns the ClientRandom hook for relayKey, or nil when the token is off or the key unusable.
func mirageClientRandom(relayKey []byte) func(transcript []byte) ([]byte, error) {
	if !MirageToken() || len(relayKey) == 0 {
		return nil
	}
	key, err := mirage.NewKey(relayKey)
	if err != nil {
		return nil
	}
	return func(transcript []byte) ([]byte, error) {
		_, digest, err := mirage.Digest(transcript)
		if err != nil {
			return nil, err
		}
		random, err := key.Random(digest, time.Now(), rand.Reader)
		if err != nil {
			return nil, err
		}
		return random[:], nil
	}
}
