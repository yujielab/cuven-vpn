//go:build advlab

package fingerprint

import "encoding/binary"

// The ClientHello reader of the fingerprint suite. core/internal/tlshello belongs to the shield track, whose
// tlshello.ParseClientHello (a zero-copy field view, branch claude/r16-shield 2d73400) is what this suite builds on
// once it lands; until then parseView below is a local stand-in with the same contract, and Hello is the suite's own
// decoded form of that view. Switching is replacing parseView with tlshello.ParseClientHello.

// maxHello bounds the ClientHello size the suite reads (tlshello.MaxHello).
const maxHello = 16 << 10

// helloView is tlshello.Hello's shape: fields as slices of the caller's bytes.
type helloView struct {
	LegacyVersion uint16
	Random        []byte
	SessionID     []byte
	CipherSuites  []byte // 2 bytes each, without the length prefix
	Compression   []byte
	Extensions    []byte // the extension block, without its length prefix
}

// parseView reads one complete ClientHello handshake message, as tlshello.ParseClientHello does.
func parseView(handshake []byte) (h helloView, ok bool) {
	if len(handshake) < 4 || handshake[0] != 1 {
		return h, false
	}
	size := int(handshake[1])<<16 | int(handshake[2])<<8 | int(handshake[3])
	if size > maxHello || len(handshake) < 4+size {
		return h, false
	}
	r := byteReader(handshake[4 : 4+size])
	h.LegacyVersion = r.u16()
	h.Random = r.take(32)
	h.SessionID = r.take(int(r.u8()))
	h.CipherSuites = r.take(int(r.u16()))
	h.Compression = r.take(int(r.u8()))
	if r.bad || len(h.CipherSuites)%2 != 0 {
		return helloView{}, false
	}
	if len(r.b) > 0 {
		h.Extensions = r.take(int(r.u16()))
		if r.bad || len(r.b) > 0 {
			return helloView{}, false
		}
	}
	ext := byteReader(h.Extensions)
	for len(ext.b) > 0 && !ext.bad {
		ext.u16()
		ext.take(int(ext.u16()))
	}
	if ext.bad {
		return helloView{}, false
	}
	return h, true
}

// Hello is a ClientHello decoded for features: suites as values, extensions in wire order.
type Hello struct {
	Version      uint16
	SessionID    []byte
	CipherSuites []uint16
	Extensions   []Extension
}

// Extension is one extension: its type and body.
type Extension struct {
	Type uint16
	Data []byte
}

// Extension returns the first extension of type t, or nil.
func (h *Hello) Extension(t uint16) *Extension {
	for i := range h.Extensions {
		if h.Extensions[i].Type == t {
			return &h.Extensions[i]
		}
	}
	return nil
}

// helloState says how far a CRYPTO stream holds a ClientHello.
type helloState uint8

const (
	helloMore helloState = iota
	helloDone
	helloInvalid
)

// parseHello reads the ClientHello at the start of stream and returns it with its length once it is whole.
func parseHello(stream []byte) (helloState, *Hello, int) {
	if len(stream) < 4 {
		return helloMore, nil, 0
	}
	if stream[0] != 1 {
		return helloInvalid, nil, 0
	}
	size := 4 + (int(stream[1])<<16 | int(stream[2])<<8 | int(stream[3]))
	if size > 4+maxHello {
		return helloInvalid, nil, 0
	}
	if len(stream) < size {
		return helloMore, nil, 0
	}
	v, ok := parseView(stream[:size])
	if !ok {
		return helloInvalid, nil, 0
	}
	h := &Hello{Version: v.LegacyVersion, SessionID: v.SessionID}
	for i := 0; i+1 < len(v.CipherSuites); i += 2 {
		h.CipherSuites = append(h.CipherSuites, binary.BigEndian.Uint16(v.CipherSuites[i:]))
	}
	ext := byteReader(v.Extensions)
	for len(ext.b) > 0 {
		e := Extension{Type: ext.u16()}
		e.Data = ext.take(int(ext.u16()))
		h.Extensions = append(h.Extensions, e)
	}
	return helloDone, h, size
}

// u16List reads a body that is a 16-bit length followed by 16-bit values (supported_groups, signature_algorithms).
func u16List(data []byte) (list []uint16, ok bool) {
	r := byteReader(data)
	body := byteReader(r.take(int(r.u16())))
	if r.bad || len(r.b) > 0 || len(body.b)%2 != 0 {
		return nil, false
	}
	for len(body.b) > 0 {
		list = append(list, body.u16())
	}
	return list, true
}

// keyShareGroups returns the groups of a ClientHello key_share body, in order.
func keyShareGroups(data []byte) (groups []uint16, ok bool) {
	r := byteReader(data)
	body := byteReader(r.take(int(r.u16())))
	if r.bad || len(r.b) > 0 {
		return nil, false
	}
	for len(body.b) > 0 {
		groups = append(groups, body.u16())
		body.take(int(body.u16()))
		if body.bad {
			return nil, false
		}
	}
	return groups, true
}

type reader struct {
	b   []byte
	bad bool
}

func byteReader(b []byte) *reader { return &reader{b: b} }

func (r *reader) take(n int) []byte {
	if r.bad || n < 0 || n > len(r.b) {
		r.bad = true
		return nil
	}
	out := r.b[:n]
	r.b = r.b[n:]
	return out
}

func (r *reader) u8() uint8 {
	if b := r.take(1); b != nil {
		return b[0]
	}
	return 0
}

func (r *reader) u16() uint16 {
	if b := r.take(2); b != nil {
		return binary.BigEndian.Uint16(b)
	}
	return 0
}
