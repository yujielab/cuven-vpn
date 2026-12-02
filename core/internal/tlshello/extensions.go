package tlshello

// DESIGN14 X0: the raw extension spans of a ClientHello, for the Adversary Lab's fingerprint suite and the persona
// compiler. Like the rest of the package it only reads bytes.

// Hello is a complete ClientHello's fields, each a sub-slice of the parsed message (no copies).
type Hello struct {
	Version      uint16 // legacy_version
	Random       []byte
	SessionID    []byte
	CipherSuites []uint16
	Compression  []byte
	Extensions   []Extension // in wire order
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

// ParseHello reads one complete ClientHello handshake message (type 1, a 24-bit length, then the body), as
// ParseHandshake does, and returns its fields. Result is More while the message is incomplete and Invalid when it
// is not a well-formed ClientHello; bytes after the message are ignored.
func ParseHello(handshake []byte) (Result, *Hello) {
	if len(handshake) < 4 {
		return More, nil
	}
	if handshake[0] != 1 {
		return Invalid, nil
	}
	size := messageSize(handshake)
	if size > MaxHello {
		return Invalid, nil
	}
	if len(handshake) < 4+size {
		return More, nil
	}
	r := reader{b: handshake[4 : 4+size]}
	h := &Hello{Version: r.u16(), Random: r.bytes(32)}
	h.SessionID = r.bytes(int(r.u8()))
	suites := reader{b: r.bytes(int(r.u16()))}
	if len(suites.b)%2 != 0 {
		return Invalid, nil
	}
	for !suites.empty() {
		h.CipherSuites = append(h.CipherSuites, suites.u16())
	}
	h.Compression = r.bytes(int(r.u8()))
	if r.bad {
		return Invalid, nil
	}
	if r.empty() {
		return Done, h
	}
	extensions := reader{b: r.bytes(int(r.u16()))}
	if r.bad || !r.empty() {
		return Invalid, nil
	}
	for !extensions.empty() {
		e := Extension{Type: extensions.u16()}
		e.Data = extensions.bytes(int(extensions.u16()))
		if extensions.bad {
			return Invalid, nil
		}
		h.Extensions = append(h.Extensions, e)
	}
	return Done, h
}

// U16List reads a body that is a 16-bit length followed by that many bytes of 16-bit values (supported_groups,
// signature_algorithms); ok is false when it is malformed.
func U16List(data []byte) (list []uint16, ok bool) {
	r := reader{b: data}
	body := reader{b: r.bytes(int(r.u16()))}
	if r.bad || !r.empty() || len(body.b)%2 != 0 {
		return nil, false
	}
	for !body.empty() {
		list = append(list, body.u16())
	}
	return list, true
}

// KeyShareGroups returns the groups of a ClientHello key_share body, in order.
func KeyShareGroups(data []byte) (groups []uint16, ok bool) {
	r := reader{b: data}
	body := reader{b: r.bytes(int(r.u16()))}
	if r.bad || !r.empty() {
		return nil, false
	}
	for !body.empty() {
		groups = append(groups, body.u16())
		body.skip(int(body.u16()))
		if body.bad {
			return nil, false
		}
	}
	return groups, true
}
