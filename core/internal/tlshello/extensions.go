package tlshello

import "encoding/binary"

// Hello is a ClientHello's fields as slices of the caller's bytes, for the fingerprint lab (DESIGN14 X0) and any
// reader that needs more than the name. Nothing is copied.
type Hello struct {
	// LegacyVersion is the legacy_version field (0x0303 for TLS 1.2 and 1.3 hellos).
	LegacyVersion uint16
	Random        []byte
	SessionID     []byte
	// CipherSuites and Compression are the raw lists without their length prefixes (CipherSuites: 2 bytes each).
	CipherSuites []byte
	Compression  []byte
	// Extensions is the raw extension block without its length prefix; Each walks it.
	Extensions []byte
}

// ParseClientHello reads a complete ClientHello handshake message (type 1, 24-bit length, body), as
// ParseHandshake takes it. ok is false for anything else, a truncated message or a malformed extension block.
func ParseClientHello(handshake []byte) (h Hello, ok bool) {
	if len(handshake) < 4 || handshake[0] != 1 {
		return h, false
	}
	size := messageSize(handshake)
	if size > MaxHello || len(handshake) < 4+size {
		return h, false
	}
	r := reader{b: handshake[4 : 4+size]}
	h.LegacyVersion = r.u16()
	h.Random = r.bytes(32)
	h.SessionID = r.bytes(int(r.u8()))
	h.CipherSuites = r.bytes(int(r.u16()))
	h.Compression = r.bytes(int(r.u8()))
	if r.bad || len(h.CipherSuites)%2 != 0 {
		return Hello{}, false
	}
	if !r.empty() {
		h.Extensions = r.bytes(int(r.u16()))
		if r.bad || !r.empty() {
			return Hello{}, false
		}
	}
	ext := reader{b: h.Extensions}
	for !ext.empty() && !ext.bad {
		ext.u16()
		ext.bytes(int(ext.u16()))
	}
	if ext.bad {
		return Hello{}, false
	}
	return h, true
}

// Each yields every extension's type and data in wire order; it stops at a malformed entry (ParseClientHello
// already refused those).
func (h Hello) Each(yield func(typ uint16, data []byte) bool) {
	ext := reader{b: h.Extensions}
	for !ext.empty() {
		typ := ext.u16()
		data := ext.bytes(int(ext.u16()))
		if ext.bad || !yield(typ, data) {
			return
		}
	}
}

// Extension returns the data of the first extension of type typ.
func (h Hello) Extension(typ uint16) ([]byte, bool) {
	for t, data := range h.Each {
		if t == typ {
			return data, true
		}
	}
	return nil, false
}

// U16s yields the 16-bit values of a list (CipherSuites, or an extension list body such as supported_groups after its
// length prefix); a trailing odd byte is ignored.
func U16s(list []byte) func(func(uint16) bool) {
	return func(yield func(uint16) bool) {
		for i := 0; i+1 < len(list); i += 2 {
			if !yield(binary.BigEndian.Uint16(list[i:])) {
				return
			}
		}
	}
}

// Extension code points the readers name.
const (
	ExtServerName          = 0x0000
	ExtSupportedGroups     = 0x000a
	ExtSignatureAlgorithms = 0x000d
	ExtALPN                = 0x0010
	ExtKeyShare            = 0x0033
	ExtSupportedVersions   = 0x002b
	ExtPreSharedKey        = 0x0029
	ExtEarlyData           = 0x002a
	ExtECH                 = extECH
	ExtPadding             = 0x0015
)
