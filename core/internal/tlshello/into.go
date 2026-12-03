package tlshello

// MaxName is the longest server name ParseInto copies: a DNS name is at most 253 bytes in text form, 255 on the wire.
const MaxName = 255

// Info is what ParseInto and ParseHandshakeInto read besides the name.
type Info struct {
	// NameLen is the length of the name copied into the caller's slot; 0 when the hello has no server_name.
	NameLen int
	// ECH is set when the hello carries an encrypted_client_hello extension (real or GREASE): the name is then the
	// outer (public) name.
	ECH bool
	// Size is the size of the ClientHello handshake message, header included (the first flight's size).
	Size int
}

// Extension code points the package reads.
const (
	extServerName = 0x0000
	extECH        = 0xfe0d // draft-ietf-tls-esni, encrypted_client_hello
)

// ParseHandshakeInto is ParseHandshake for the shield's name hygiene (DESIGN13 §3.11): it copies the SNI into the
// caller's fixed slot instead of making a string, and allocates nothing. A name longer than MaxName is Invalid.
func ParseHandshakeInto(handshake []byte, name *[MaxName]byte) (Result, Info) {
	if len(handshake) < 4 {
		return More, Info{}
	}
	if handshake[0] != 1 {
		return Invalid, Info{}
	}
	size := messageSize(handshake)
	if size > MaxHello {
		return Invalid, Info{}
	}
	if len(handshake) < 4+size {
		return More, Info{}
	}
	host, ech, ok := scanHello(handshake[4 : 4+size])
	if !ok || len(host) > MaxName {
		return Invalid, Info{}
	}
	return Done, Info{NameLen: copy(name[:], host), ECH: ech, Size: 4 + size}
}

// ParseInto reads a ClientHello from TLS records, as the first bytes of a TCP stream carry them, without allocating.
// When the first record holds the whole handshake message, it is read in place. When the message spans records, their
// payloads are gathered into scratch (the gate's own buffer); with a scratch too small for the message the result is
// Invalid. data itself is never modified.
func ParseInto(data []byte, name *[MaxName]byte, scratch []byte) (Result, Info) {
	if len(data) < 5 {
		if len(data) > 0 && data[0] != 0x16 || len(data) > 1 && data[1] != 3 {
			return Invalid, Info{}
		}
		return More, Info{}
	}
	if data[0] != 0x16 || data[1] != 3 {
		return Invalid, Info{}
	}
	length := int(data[3])<<8 | int(data[4])
	if length == 0 || length > 1<<14+256 {
		return Invalid, Info{}
	}
	first := data[5:min(len(data), 5+length)]
	if len(first) >= 4 && len(first) >= 4+messageSize(first) {
		return ParseHandshakeInto(first, name)
	}
	if len(first) < length { // the first record is not complete yet
		if len(first) >= 4 && (first[0] != 1 || messageSize(first) > MaxHello) {
			return Invalid, Info{}
		}
		return More, Info{}
	}
	// The message spans records. The first record holds the handshake header: refuse a non-ClientHello or an
	// over-size length before gathering anything.
	if len(first) >= 4 && (first[0] != 1 || messageSize(first) > MaxHello) || len(first) > 0 && first[0] != 1 {
		return Invalid, Info{}
	}
	return gather(data, name, scratch)
}

// gather collects the payloads of the handshake records in data into scratch and parses the message there. The
// scratch is zeroed on every exit: it holds the name.
func gather(data []byte, name *[MaxName]byte, scratch []byte) (Result, Info) {
	n := 0
	defer func() { clear(scratch[:n]) }()
	for len(data) > 0 {
		if len(data) < 5 {
			return More, Info{}
		}
		if data[0] != 0x16 || data[1] != 3 {
			return Invalid, Info{}
		}
		length := int(data[3])<<8 | int(data[4])
		if length == 0 || length > 1<<14+256 {
			return Invalid, Info{}
		}
		part := data[5:min(len(data), 5+length)]
		if n+len(part) > len(scratch) {
			return Invalid, Info{}
		}
		n += copy(scratch[n:], part)
		if n >= 4 && n >= 4+messageSize(scratch[:n]) {
			break
		}
		if len(part) < length {
			break
		}
		data = data[5+length:]
	}
	return ParseHandshakeInto(scratch[:n], name)
}

// scanHello returns the host_name of the server_name extension of a ClientHello body (nil when it has none) and
// whether the hello carries an encrypted_client_hello extension.
func scanHello(body []byte) (host []byte, ech bool, ok bool) {
	r := reader{b: body}
	r.skip(2 + 32) // legacy_version, random
	r.skip(int(r.u8()))
	r.skip(int(r.u16()))
	r.skip(int(r.u8()))
	if r.bad {
		return nil, false, false
	}
	if r.empty() {
		return nil, false, true
	}
	extensions := reader{b: r.bytes(int(r.u16()))}
	if r.bad {
		return nil, false, false
	}
	sniSeen := false
	for !extensions.empty() {
		kind := extensions.u16()
		data := extensions.bytes(int(extensions.u16()))
		if extensions.bad {
			return nil, false, false
		}
		switch kind {
		case extECH:
			ech = true
		case extServerName:
			if sniSeen { // a duplicate extension is a malformed hello (RFC 8446 §4.2)
				return nil, false, false
			}
			sniSeen = true
			list := reader{b: data}
			entries := reader{b: list.bytes(int(list.u16()))}
			if list.bad {
				return nil, false, false
			}
			for !entries.empty() {
				nameType := entries.u8()
				value := entries.bytes(int(entries.u16()))
				if entries.bad {
					return nil, false, false
				}
				if nameType == 0 && host == nil {
					host = value
				}
			}
		}
	}
	return host, ech, true
}
