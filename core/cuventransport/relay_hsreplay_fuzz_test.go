package cuventransport

import (
	"bytes"
	"encoding/binary"
	"testing"
	"time"
)

// FuzzHandshakeReplay feeds a session's handshake memory an arbitrary series of client and server messages (security
// review 2026-12-09): it never panics, holds at most one initiation and one response, and only ever answers from
// memory with a response whose receiver index is the held initiation's sender index, for a byte-identical initiation.
func FuzzHandshakeReplay(f *testing.F) {
	init := make([]byte, wgInitiationSize)
	binary.LittleEndian.PutUint32(init, wgMessageInitiation)
	copy(init[4:8], []byte{1, 2, 3, 4})
	resp := make([]byte, wgResponseSize)
	binary.LittleEndian.PutUint32(resp, wgMessageResponse)
	copy(resp[8:12], []byte{1, 2, 3, 4})
	f.Add(append(append([]byte{0, wgInitiationSize}, init...), append([]byte{1, wgResponseSize}, resp...)...), true)
	f.Add([]byte{0, 3, 1, 0, 0}, false)
	f.Fuzz(func(t *testing.T, script []byte, replay bool) {
		now := time.Unix(0, 0)
		r := &handshakeReplay{now: func() time.Time { return now }, replay: replay}
		for len(script) >= 2 {
			op, n := script[0], int(script[1])
			script = script[2:]
			if op&4 != 0 {
				n += wgInitiationSize - 255 // reach the 148-byte initiation size from one length byte
			}
			if n < 0 || n > len(script) {
				n = len(script)
			}
			msg := append([]byte(nil), script[:n]...)
			script = script[n:]
			now = now.Add(time.Duration(op>>3) * 100 * time.Millisecond)
			if op&1 == 0 {
				response, drop := r.upstream(msg)
				if response != nil {
					if drop || !isWGInitiation(msg) || !bytes.Equal(msg, r.initiation[:]) || !isWGResponse(response) ||
						!bytes.Equal(response[8:12], msg[4:8]) || !replay {
						t.Fatalf("answered %x from memory for %x (drop %v, replay %v)", response, msg, drop, replay)
					}
				}
				if drop && (!isWGInitiation(msg) || r.response != nil) {
					t.Fatalf("dropped %x", msg)
				}
			} else {
				r.downstream(msg)
			}
			if len(r.response) > wgResponseSize {
				t.Fatalf("held response of %d bytes", len(r.response))
			}
		}
	})
}
