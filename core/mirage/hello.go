package mirage

import (
	"crypto/sha256"
	"errors"
	"io"
)

var errHello = errors.New("mirage: not a well-formed ClientHello")

// MaxHello bounds the ClientHello a relay reads before deciding (DESIGN14 P3: a bounded peek of at most 16 KiB).
const MaxHello = 16 << 10

const (
	randomOffset    = 6 // handshake type (1), length (3), legacy_version (2)
	extPreSharedKey = 41
)

// Digest locates client_random in a ClientHello handshake message (type, length and body, exactly) and returns it
// with SHA-256 of hello′: the message with client_random zeroed, truncated before the PSK binders.
func Digest(handshake []byte) (random []byte, digest [sha256.Size]byte, err error) {
	end, err := truncation(handshake)
	if err != nil {
		return nil, digest, err
	}
	var zero [RandomSize]byte
	h := sha256.New()
	h.Write(handshake[:randomOffset])
	h.Write(zero[:])
	h.Write(handshake[randomOffset+RandomSize : end])
	h.Sum(digest[:0])
	return handshake[randomOffset : randomOffset+RandomSize], digest, nil
}

// truncation validates the message's structure and returns where hello′ ends: before the PSK binders list, or the
// message's end without a pre_shared_key extension.
func truncation(hs []byte) (int, error) {
	if len(hs) < 4 || hs[0] != 1 {
		return 0, errHello
	}
	length := int(hs[1])<<16 | int(hs[2])<<8 | int(hs[3])
	if len(hs) != 4+length {
		return 0, errHello
	}
	p := 4
	need := func(n int) bool { return n >= 0 && p+n <= len(hs) }
	u8 := func() int {
		if !need(1) {
			return -1
		}
		p++
		return int(hs[p-1])
	}
	u16 := func() int {
		if !need(2) {
			return -1
		}
		p += 2
		return int(hs[p-2])<<8 | int(hs[p-1])
	}
	if !need(2 + RandomSize) {
		return 0, errHello
	}
	p += 2 + RandomSize
	if n := u8(); n < 0 || n > 32 || !need(n) {
		return 0, errHello
	} else {
		p += n
	}
	if n := u16(); n < 2 || n%2 != 0 || !need(n) {
		return 0, errHello
	} else {
		p += n
	}
	if n := u8(); n < 1 || !need(n) {
		return 0, errHello
	} else {
		p += n
	}
	extensions := u16()
	if extensions < 0 || p+extensions != len(hs) {
		return 0, errHello
	}
	for p < len(hs) {
		kind, size := u16(), u16()
		if kind < 0 || size < 0 || !need(size) {
			return 0, errHello
		}
		if kind == extPreSharedKey {
			if p+size != len(hs) { // pre_shared_key must be the last extension
				return 0, errHello
			}
			identities := u16()
			if identities < 7 || !need(identities) { // at least one identity: 2-byte length, 1 byte, 4-byte age
				return 0, errHello
			}
			p += identities
			binders := u16()
			if binders < 33 || p+binders != len(hs) {
				return 0, errHello
			}
			return p - 2, nil // before the binders list's length field
		}
		p += size
	}
	return len(hs), nil
}

// ReadClientHello reads the TLS records that carry the first handshake message from r, which must start a TLS
// connection, and returns every byte read (to replay to the TLS server that is chosen) and the handshake message.
// It reads exactly the records it needs and never more than MaxHello bytes of handshake data.
func ReadClientHello(r io.Reader) (raw, handshake []byte, err error) {
	var header [5]byte
	for {
		// Every byte read goes into raw, also on an error, so the server it is replayed to sees the stream unchanged.
		n, err := io.ReadFull(r, header[:])
		raw = append(raw, header[:n]...)
		if err != nil {
			return raw, nil, err
		}
		length := int(header[3])<<8 | int(header[4])
		if header[0] != 22 || header[1] != 3 || header[2] > 4 || length == 0 || length > 1<<14 ||
			len(handshake)+length > MaxHello+4 {
			return raw, nil, errHello
		}
		start := len(raw)
		raw = append(raw, make([]byte, length)...)
		if n, err := io.ReadFull(r, raw[start:]); err != nil {
			return raw[:start+n], nil, err
		}
		handshake = append(handshake, raw[start:]...)
		if len(handshake) >= 4 {
			total := 4 + (int(handshake[1])<<16 | int(handshake[2])<<8 | int(handshake[3]))
			if handshake[0] != 1 || total > MaxHello+4 {
				return raw, nil, errHello
			}
			if len(handshake) >= total {
				if len(handshake) != total { // another message after the ClientHello: not a client's first flight
					return raw, nil, errHello
				}
				return raw, handshake, nil
			}
		}
	}
}
