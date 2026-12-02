package quicinitial

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"encoding/binary"
)

// Result says how far opening got.
type Result uint8

const (
	// NotInitial: the datagram holds no long-header Initial packet of a supported version (a short-header packet, a
	// Handshake or 0-RTT packet only, an unknown version, Version Negotiation). The assembly is unchanged.
	NotInitial Result = iota
	// More: the CRYPTO data so far is a valid prefix; the ClientHello is not complete yet.
	More
	// Done: the ClientHello is complete; Assembly.Hello returns it.
	Done
	// Invalid: an Initial was malformed, failed authentication, carried a forbidden frame, or the CRYPTO data broke
	// a bound (MaxCrypto, MaxDatagrams, the number of ranges). The assembly stays invalid until Reset.
	Invalid
)

// Bounds.
const (
	// MaxPacket bounds the size of one Initial packet the opener copies to open it.
	MaxPacket = 4096
	// MaxCrypto bounds the CRYPTO stream offset the assembly accepts: a ClientHello with a hybrid post-quantum key
	// share and GREASE ECH is about 2 KiB; 6 KiB covers it four times over.
	MaxCrypto = 6 << 10
	// MaxDatagrams bounds the datagrams one ClientHello may span (DESIGN13 C3).
	MaxDatagrams = 4
	// maxRanges bounds the disjoint CRYPTO ranges an assembly tracks (chaos layouts split a hello into a handful).
	maxRanges = 16
)

// Header is the invariant part of a long-header packet.
type Header struct {
	Version uint32
	// Type is the long packet type with the version's encoding undone: 0 Initial, 1 0-RTT, 2 Handshake, 3 Retry, as
	// in QUIC version 1.
	Type       uint8
	DCID, SCID []byte
	// Token is an Initial's token (empty for other types).
	Token []byte
	// PNOffset is where the protected packet number starts; End is where the packet ends in the datagram (0 for
	// Retry and unknown versions, whose length is not known).
	PNOffset, End int
}

// Long packet types, as version 1 encodes them.
const (
	TypeInitial   = 0
	TypeZeroRTT   = 1
	TypeHandshake = 2
	TypeRetry     = 3
)

// ParseLongHeader parses the long header at the start of b. Slices point into b.
func ParseLongHeader(b []byte) (h Header, ok bool) {
	if len(b) < 7 || b[0]&0x80 == 0 {
		return h, false
	}
	h.Version = binary.BigEndian.Uint32(b[1:5])
	h.Type = (b[0] >> 4) & 3
	if h.Version == Version2 {
		// RFC 9369 §3.2: Initial 0b01, 0-RTT 0b10, Handshake 0b11, Retry 0b00.
		h.Type = (h.Type + 3) & 3
	}
	i := 5
	n := int(b[i])
	i++
	if n > MaxConnIDLen && Supported(h.Version) || i+n > len(b) {
		return h, false
	}
	h.DCID = b[i : i+n]
	i += n
	if i >= len(b) {
		return h, false
	}
	n = int(b[i])
	i++
	if n > MaxConnIDLen && Supported(h.Version) || i+n > len(b) {
		return h, false
	}
	h.SCID = b[i : i+n]
	i += n
	if !Supported(h.Version) || h.Type == TypeRetry {
		return h, true
	}
	if h.Type == TypeInitial {
		size, w := varint(b[i:])
		if w == 0 || size > uint64(len(b)-i-w) {
			return h, false
		}
		i += w
		h.Token = b[i : i+int(size)]
		i += int(size)
	}
	length, w := varint(b[i:])
	if w == 0 || length > uint64(len(b)-i-w) {
		return h, false
	}
	i += w
	h.PNOffset = i
	h.End = i + int(length)
	return h, true
}

// varint reads a QUIC variable-length integer; w is 0 when b is too short.
func varint(b []byte) (v uint64, w int) {
	if len(b) == 0 {
		return 0, 0
	}
	w = 1 << (b[0] >> 6)
	if len(b) < w {
		return 0, 0
	}
	v = uint64(b[0] & 0x3f)
	for _, c := range b[1:w] {
		v = v<<8 | uint64(c)
	}
	return v, w
}

// cipherKey caches the ciphers of one (version, DCID): a connection's Initials share them.
type cipherKey struct {
	version uint32
	dcidLen uint8
	dcid    [MaxConnIDLen]byte
	iv      [12]byte
	hp      cipher.Block
	aead    cipher.AEAD
}

func (c *cipherKey) matches(version uint32, dcid []byte) bool {
	return c.aead != nil && c.version == version && bytes.Equal(c.dcid[:c.dcidLen], dcid)
}

// Opener opens client Initial packets. It holds fixed buffers and a two-entry cipher cache; deriving keys for a new
// connection allocates the AES and GCM states (a few allocations), a connection's later Initials allocate nothing. An
// Opener is not safe for concurrent use.
type Opener struct {
	d       *deriver
	keys    Keys
	cache   [2]cipherKey
	next    int
	mask    [16]byte
	nonce   [12]byte
	scratch [MaxPacket]byte
}

// NewOpener returns an Opener.
func NewOpener() *Opener { return &Opener{d: newDeriver()} }

func (o *Opener) ciphers(version uint32, dcid []byte) (*cipherKey, bool) {
	for i := range o.cache {
		if o.cache[i].matches(version, dcid) {
			return &o.cache[i], true
		}
	}
	c := &o.cache[o.next]
	o.next = (o.next + 1) % len(o.cache)
	o.d.derive(version, dcid, false, &o.keys)
	block, err := aes.NewCipher(o.keys.Key[:])
	if err != nil {
		return nil, false
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, false
	}
	hp, err := aes.NewCipher(o.keys.HP[:])
	if err != nil {
		return nil, false
	}
	*c = cipherKey{version: version, dcidLen: uint8(len(dcid)), iv: o.keys.IV, hp: hp, aead: aead}
	copy(c.dcid[:], dcid)
	clear(o.keys.Key[:])
	clear(o.keys.HP[:])
	return c, true
}

// Open opens the Initial packets of one client datagram (coalesced packets included) and adds their CRYPTO data to a.
// The datagram is never modified. Packets of other types are skipped; a datagram whose Initials name a different
// Destination Connection ID or version than the assembly's (after a Retry or a Version Negotiation) restarts it.
func (o *Opener) Open(datagram []byte, a *Assembly) Result {
	if a.invalid {
		return Invalid
	}
	seen := false
	for len(datagram) > 0 {
		if datagram[0] == 0 { // padding after the last packet
			break
		}
		h, ok := ParseLongHeader(datagram)
		if !ok {
			if seen {
				return a.fail()
			}
			return NotInitial
		}
		if !Supported(h.Version) || h.Type == TypeRetry {
			break
		}
		if h.Type != TypeInitial {
			datagram = datagram[h.End:]
			continue
		}
		if !seen {
			if a.used && !a.sameConnection(h.Version, h.DCID) {
				a.Reset()
			}
			if !a.used {
				a.start(h.Version, h.DCID)
			}
			a.datagrams++
			if a.datagrams > MaxDatagrams {
				return a.fail()
			}
			seen = true
		} else if !a.sameConnection(h.Version, h.DCID) {
			return a.fail()
		}
		if !o.openPacket(datagram[:h.End], &h, a) {
			return a.fail()
		}
		datagram = datagram[h.End:]
	}
	if !seen {
		return NotInitial
	}
	return a.state()
}

// openPacket removes header protection and decrypts one Initial in the scratch buffer, then reads its frames.
func (o *Opener) openPacket(packet []byte, h *Header, a *Assembly) bool {
	if len(packet) > MaxPacket || h.PNOffset+4+16 > len(packet) {
		return false
	}
	c, ok := o.ciphers(h.Version, h.DCID)
	if !ok {
		return false
	}
	buf := o.scratch[:len(packet)]
	copy(buf, packet)
	defer clear(buf)
	c.hp.Encrypt(o.mask[:], buf[h.PNOffset+4:h.PNOffset+20])
	buf[0] ^= o.mask[0] & 0x0f
	pnLen := int(buf[0]&3) + 1
	var pn uint64
	for i := range pnLen {
		buf[h.PNOffset+i] ^= o.mask[1+i]
		pn = pn<<8 | uint64(buf[h.PNOffset+i])
	}
	if buf[0]&0x0c != 0 { // reserved bits must be zero once unprotected
		return false
	}
	headerEnd := h.PNOffset + pnLen
	o.nonce = c.iv
	for i := range 8 {
		o.nonce[11-i] ^= byte(pn >> (8 * i))
	}
	plain, err := c.aead.Open(buf[headerEnd:headerEnd], o.nonce[:], buf[headerEnd:], buf[:headerEnd])
	if err != nil {
		return false
	}
	return a.frames(plain)
}

// frames reads the frames of an Initial payload: only PADDING, PING, ACK, CRYPTO and CONNECTION_CLOSE are allowed
// there (RFC 9000 §17.2.2).
func (a *Assembly) frames(p []byte) bool {
	if len(p) == 0 {
		return false
	}
	for len(p) > 0 {
		switch p[0] {
		case 0x00: // PADDING
			p = p[1:]
		case 0x01: // PING
			p = p[1:]
		case 0x02, 0x03: // ACK, ACK with ECN counts
			ecn := p[0] == 0x03
			p = p[1:]
			var count uint64
			for i := range 4 {
				v, w := varint(p)
				if w == 0 {
					return false
				}
				p = p[w:]
				if i == 2 {
					count = v
				}
			}
			if count > uint64(len(p)) {
				return false
			}
			fields := 2 * int(count)
			if ecn {
				fields += 3
			}
			for range fields {
				_, w := varint(p)
				if w == 0 {
					return false
				}
				p = p[w:]
			}
		case 0x06: // CRYPTO
			offset, w := varint(p[1:])
			if w == 0 {
				return false
			}
			p = p[1+w:]
			length, w := varint(p)
			if w == 0 || length > uint64(len(p)-w) {
				return false
			}
			p = p[w:]
			if !a.add(offset, p[:length]) {
				return false
			}
			p = p[length:]
		case 0x1c: // CONNECTION_CLOSE (transport)
			p = p[1:]
			for range 2 {
				_, w := varint(p)
				if w == 0 {
					return false
				}
				p = p[w:]
			}
			size, w := varint(p)
			if w == 0 || size > uint64(len(p)-w) {
				return false
			}
			p = p[w+int(size):]
		default:
			return false
		}
	}
	return true
}

// Assembly reassembles one connection's client CRYPTO stream at the Initial level, out of order, across at most
// MaxDatagrams datagrams. Its buffer is fixed; Reset zeroes what was written (the ClientHello holds the name).
type Assembly struct {
	version   uint32
	dcidLen   uint8
	dcid      [MaxConnIDLen]byte
	used      bool
	invalid   bool
	datagrams int
	high      int
	nranges   int
	ranges    [maxRanges][2]int
	buf       [MaxCrypto]byte
}

// Reset zeroes the assembly for reuse.
func (a *Assembly) Reset() {
	clear(a.buf[:a.high])
	a.version, a.dcidLen, a.dcid = 0, 0, [MaxConnIDLen]byte{}
	a.used, a.invalid = false, false
	a.datagrams, a.high, a.nranges = 0, 0, 0
}

// Datagrams returns how many datagrams with Initials the assembly has taken.
func (a *Assembly) Datagrams() int { return a.datagrams }

// Version returns the QUIC version of the assembled connection, 0 before the first Initial.
func (a *Assembly) Version() uint32 { return a.version }

func (a *Assembly) start(version uint32, dcid []byte) {
	a.used, a.version, a.dcidLen = true, version, uint8(len(dcid))
	copy(a.dcid[:], dcid)
}

func (a *Assembly) sameConnection(version uint32, dcid []byte) bool {
	return a.version == version && bytes.Equal(a.dcid[:a.dcidLen], dcid)
}

func (a *Assembly) fail() Result {
	a.invalid = true
	return Invalid
}

// add places CRYPTO data at offset and merges its range.
func (a *Assembly) add(offset uint64, data []byte) bool {
	if offset > MaxCrypto || uint64(len(data)) > MaxCrypto-offset {
		return false
	}
	start, end := int(offset), int(offset)+len(data)
	if start == end {
		return true
	}
	copy(a.buf[start:end], data)
	a.high = max(a.high, end)
	// Insert [start, end) into the sorted, disjoint ranges, merging touching ones.
	merged := [2]int{start, end}
	out := 0
	var keep [maxRanges + 1][2]int
	placed := false
	for _, r := range a.ranges[:a.nranges] {
		switch {
		case r[1] < merged[0]:
			keep[out] = r
			out++
		case merged[1] < r[0]:
			if !placed {
				keep[out] = merged
				out++
				placed = true
			}
			keep[out] = r
			out++
		default:
			merged[0], merged[1] = min(merged[0], r[0]), max(merged[1], r[1])
		}
	}
	if !placed {
		keep[out] = merged
		out++
	}
	if out > maxRanges {
		return false
	}
	copy(a.ranges[:], keep[:out])
	a.nranges = out
	return true
}

// prefix is the length of the CRYPTO data contiguous from offset 0.
func (a *Assembly) prefix() int {
	if a.nranges == 0 || a.ranges[0][0] != 0 {
		return 0
	}
	return a.ranges[0][1]
}

func (a *Assembly) state() Result {
	if a.invalid {
		return Invalid
	}
	p := a.prefix()
	if p >= 1 && a.buf[0] != 1 { // the first handshake message must be a ClientHello
		return a.fail()
	}
	if p < 4 {
		return More
	}
	size := int(a.buf[1])<<16 | int(a.buf[2])<<8 | int(a.buf[3])
	if 4+size > MaxCrypto {
		return a.fail()
	}
	if p < 4+size {
		return More
	}
	return Done
}

// Hello returns the complete ClientHello handshake message (type, length and body, as tlshello.ParseHandshake reads
// it), or nil before Open returned Done. It points into the assembly and is valid until the next Open or Reset.
func (a *Assembly) Hello() []byte {
	if a.state() != Done {
		return nil
	}
	size := int(a.buf[1])<<16 | int(a.buf[2])<<8 | int(a.buf[3])
	return a.buf[:4+size]
}
