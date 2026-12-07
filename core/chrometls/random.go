package chrometls

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"

	utls "github.com/refraction-networking/utls"
)

// ClientRandomFunc returns the 32-byte client_random of a ClientHello
// (DESIGN14 P3's Mirage token, built by X4). It is given the whole ClientHello
// handshake message as built, with its random zeroed; the PSK binders in it
// (if any) are recomputed afterwards, so the token must bind everything but
// the random and the binders (hello′: mirage.Digest takes this message as it
// is). The key shares are bound too. After a HelloRetryRequest the
// second ClientHello keeps the random but not the rest, so a token verifies
// against the first ClientHello only.
type ClientRandomFunc func(transcript []byte) ([]byte, error)

var errClientRandom = errors.New("chrometls: client_random hook failed")

// applyClientRandom sets client_random from hook on a built hello. It
// re-marshals the hello and recomputes the PSK binders, and fails closed if
// the final hello differs from what the hook saw in anything but the random
// and the binders.
func applyClientRandom(c *utls.UConn, hook ClientRandomFunc) error {
	if err := c.BuildHandshakeState(); err != nil {
		return err
	}
	raw := c.HandshakeState.Hello.Raw
	prefix, err := truncateBeforeBinders(raw)
	if err != nil {
		return errClientRandom
	}
	transcript := bytes.Clone(prefix)
	clear(transcript[6:38])
	whole := bytes.Clone(raw)
	clear(whole[6:38])
	random, err := hook(whole)
	if err != nil || len(random) != 32 {
		return errClientRandom
	}
	// Write the random into the built message itself and recompute the
	// binders over it; uTLS sends the built message as it is.
	copy(raw[6:38], random)
	if err := c.SetClientRandom(random); err != nil {
		return errClientRandom
	}
	for _, e := range c.Extensions {
		if psk, ok := e.(*utls.UtlsPreSharedKeyExtension); ok && psk.Len() > 0 {
			// uTLS reports success as io.EOF.
			if err := psk.PatchBuiltHello(c.HandshakeState.Hello); err != nil && !errors.Is(err, io.EOF) {
				return errClientRandom
			}
		}
	}
	final, err := truncateBeforeBinders(c.HandshakeState.Hello.Raw)
	if err != nil || len(final) != len(transcript) || !bytes.Equal(final[6:38], random) {
		return errClientRandom
	}
	check := bytes.Clone(final)
	clear(check[6:38])
	if !bytes.Equal(check, transcript) {
		return errClientRandom
	}
	return nil
}

// truncateBeforeBinders returns a ClientHello handshake message up to its PSK
// binders, or the whole message when it has no pre_shared_key extension
// (which must be the last extension).
func truncateBeforeBinders(m []byte) ([]byte, error) {
	bad := errors.New("chrometls: malformed ClientHello")
	if len(m) < 4+2+32+1 || m[0] != 1 || int(m[1])<<16|int(m[2])<<8|int(m[3]) != len(m)-4 {
		return nil, bad
	}
	b := m[4+2+32:]
	skip := func(n int) bool {
		if n > len(b) {
			return false
		}
		b = b[n:]
		return true
	}
	u16 := func() int {
		if len(b) < 2 {
			return -1
		}
		return int(binary.BigEndian.Uint16(b))
	}
	if !skip(1+int(b[0])) || u16() < 0 || !skip(2+u16()) || len(b) < 1 || !skip(1+int(b[0])) {
		return nil, bad
	}
	n := u16()
	if n < 0 || !skip(2) || n != len(b) {
		return nil, bad
	}
	for len(b) > 0 {
		if len(b) < 4 {
			return nil, bad
		}
		kind, length := binary.BigEndian.Uint16(b), int(binary.BigEndian.Uint16(b[2:]))
		if !skip(4) || length > len(b) {
			return nil, bad
		}
		body := b[:length]
		b = b[length:]
		if kind != 41 { // pre_shared_key
			continue
		}
		if len(b) != 0 || len(body) < 2 {
			return nil, bad
		}
		ids := int(binary.BigEndian.Uint16(body))
		if 2+ids+2 > len(body) {
			return nil, bad
		}
		binders := len(body) - (2 + ids)
		return m[:len(m)-binders], nil
	}
	return m, nil
}

// ErrClientRandom is the error a handshake fails with when the ClientRandom
// hook could not be applied (the caller may retry without it).
var ErrClientRandom = errClientRandom
