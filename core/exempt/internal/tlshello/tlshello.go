// Package tlshello reads the server name (SNI) from the first bytes a TLS client sends. The exemption guard and
// capture share it.
package tlshello

import "encoding/binary"

// Result says how far parsing got.
type Result uint8

const (
	// More means the bytes so far are a valid prefix of a ClientHello.
	More Result = iota
	// Done means a complete ClientHello was read; Parse also returns its SNI ("" when it has none).
	Done
	// Invalid means the bytes are not a TLS handshake that starts with a ClientHello.
	Invalid
)

// MaxHello bounds the ClientHello size Parse accepts.
const MaxHello = 16 << 10

// Parse reassembles the first handshake message across TLS records and returns its SNI once complete.
func Parse(data []byte) (Result, string) {
	var handshake []byte
	for len(data) > 0 {
		if len(data) < 5 {
			break
		}
		if data[0] != 0x16 || data[1] != 3 {
			return Invalid, ""
		}
		length := int(binary.BigEndian.Uint16(data[3:5]))
		if length == 0 || length > 1<<14+256 {
			return Invalid, ""
		}
		if len(data) < 5+length {
			handshake = append(handshake, data[5:]...)
			break
		}
		handshake = append(handshake, data[5:5+length]...)
		data = data[5+length:]
		if len(handshake) >= 4 && len(handshake) >= 4+messageSize(handshake) {
			break
		}
	}
	if len(handshake) < 4 {
		return More, ""
	}
	if handshake[0] != 1 {
		return Invalid, ""
	}
	size := messageSize(handshake)
	if size > MaxHello {
		return Invalid, ""
	}
	if len(handshake) < 4+size {
		return More, ""
	}
	sni, ok := serverName(handshake[4 : 4+size])
	if !ok {
		return Invalid, ""
	}
	return Done, sni
}

func messageSize(handshake []byte) int {
	return int(handshake[1])<<16 | int(handshake[2])<<8 | int(handshake[3])
}

// serverName returns the host_name of the server_name extension of a ClientHello body.
func serverName(body []byte) (string, bool) {
	r := reader{b: body}
	r.skip(2 + 32) // legacy_version, random
	r.skip(int(r.u8()))
	r.skip(int(r.u16()))
	r.skip(int(r.u8()))
	if r.bad {
		return "", false
	}
	if r.empty() {
		return "", true
	}
	extensions := reader{b: r.bytes(int(r.u16()))}
	if r.bad {
		return "", false
	}
	for !extensions.empty() {
		kind := extensions.u16()
		data := extensions.bytes(int(extensions.u16()))
		if extensions.bad {
			return "", false
		}
		if kind != 0 {
			continue
		}
		list := reader{b: data}
		entries := reader{b: list.bytes(int(list.u16()))}
		for !entries.empty() {
			nameType := entries.u8()
			host := entries.bytes(int(entries.u16()))
			if entries.bad {
				return "", false
			}
			if nameType == 0 {
				return string(host), true
			}
		}
		return "", !list.bad
	}
	return "", true
}

type reader struct {
	b   []byte
	bad bool
}

func (r *reader) empty() bool { return len(r.b) == 0 }

func (r *reader) bytes(n int) []byte {
	if r.bad || n < 0 || n > len(r.b) {
		r.bad = true
		return nil
	}
	out := r.b[:n]
	r.b = r.b[n:]
	return out
}

func (r *reader) skip(n int) { r.bytes(n) }

func (r *reader) u8() uint8 {
	b := r.bytes(1)
	if b == nil {
		return 0
	}
	return b[0]
}

func (r *reader) u16() uint16 {
	b := r.bytes(2)
	if b == nil {
		return 0
	}
	return binary.BigEndian.Uint16(b)
}
