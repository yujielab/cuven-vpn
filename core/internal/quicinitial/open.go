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
	// Invalid: an authenticated Initial was malformed or carried a forbidden frame, or the CRYPTO data broke a bound
	// (MaxCrypto, MaxDatagrams, the number of ranges). The assembly stays invalid until Reset.
	Invalid
	// OtherConnection: the datagram's first authenticated Initial belongs to another connection (another
	// Destination Connection ID or version) than the assembly's; the assembly is unchanged.
	OtherConnection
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
// An assembly belongs to one connection: the version and Destination Connection ID of the first authenticated
// Initial it took. The datagram is never modified. It reads the datagram as a server would (RFC 9000 §12.2, §17.2.2):
//
//   - packets of other types are skipped by their length; parsing stops at a packet it cannot parse, a Retry or an
//     unknown version, and at an Initial for another connection ID than the datagram's first;
//   - an Initial that fails authentication is ignored, as a server drops it; it neither counts nor invalidates;
//   - CRYPTO data already received is kept: a later copy fills only gaps (RFC 9000 §2.2: data at an offset must not
//     change, and a server keeps the first copy);
//   - an authenticated Initial for another connection (a second connection on the same socket pair, or the
//     connection a Retry or a Version Negotiation starts) returns OtherConnection and leaves the assembly untouched:
//     the caller keeps one assembly per connection;
//   - only datagrams that add new CRYPTO bytes count toward MaxDatagrams.
//
// Once Open returned Done for a connection it returns Done for that connection's later datagrams without reading
// them; Hello stays valid until Reset.
func (o *Opener) Open(datagram []byte, a *Assembly) Result {
	opened, grew := false, false
	for len(datagram) > 0 && datagram[0] != 0 { // zero bytes after the last packet are padding
		h, ok := ParseLongHeader(datagram)
		if !ok || !Supported(h.Version) || h.Type == TypeRetry {
			break
		}
		packet := datagram[:h.End]
		datagram = datagram[h.End:]
		if h.Type != TypeInitial {
			continue
		}
		same := a.used && a.sameConnection(h.Version, h.DCID)
		if opened && !same {
			break
		}
		if same && (a.invalid || a.state() == Done) {
			return a.state()
		}
		largest := int64(-1)
		if same {
			largest = a.largest
		}
		plain, pn, ok := o.openPacket(packet, &h, largest)
		if !ok {
			continue
		}
		if a.used && !same {
			clear(plain)
			return OtherConnection
		}
		if !a.used {
			a.start(h.Version, h.DCID)
		}
		opened = true
		a.largest = max(a.largest, int64(pn))
		added, ok := a.frames(plain)
		clear(plain)
		if !ok {
			return a.fail()
		}
		grew = grew || added
	}
	if !opened {
		if a.used {
			return a.state()
		}
		return NotInitial
	}
	if grew {
		a.datagrams++
	}
	state := a.state()
	if state == More && a.datagrams >= MaxDatagrams {
		return a.fail()
	}
	return state
}

// DCID returns the Destination Connection ID of the first Initial in a client datagram whose version the package
// opens, unauthenticated, for routing a datagram to its connection's assembly. ok is false when there is none.
func DCID(datagram []byte) (version uint32, dcid []byte, ok bool) {
	for len(datagram) > 0 && datagram[0] != 0 {
		h, ok := ParseLongHeader(datagram)
		if !ok || !Supported(h.Version) || h.Type == TypeRetry {
			return 0, nil, false
		}
		if h.Type == TypeInitial {
			return h.Version, h.DCID, true
		}
		datagram = datagram[h.End:]
	}
	return 0, nil, false
}

// openPacket removes header protection and decrypts one Initial in the scratch buffer; largest is the connection's
// largest packet number so far (-1 for none), from which the full packet number is decoded (RFC 9000 Appendix A.3).
// The plaintext lies in the scratch buffer; the caller clears it.
func (o *Opener) openPacket(packet []byte, h *Header, largest int64) (plain []byte, pn uint64, ok bool) {
	if len(packet) > MaxPacket || h.PNOffset+4+16 > len(packet) {
		return nil, 0, false
	}
	c, ok := o.ciphers(h.Version, h.DCID)
	if !ok {
		return nil, 0, false
	}
	buf := o.scratch[:len(packet)]
	copy(buf, packet)
	c.hp.Encrypt(o.mask[:], buf[h.PNOffset+4:h.PNOffset+20])
	buf[0] ^= o.mask[0] & 0x0f
	pnLen := int(buf[0]&3) + 1
	var truncated uint64
	for i := range pnLen {
		buf[h.PNOffset+i] ^= o.mask[1+i]
		truncated = truncated<<8 | uint64(buf[h.PNOffset+i])
	}
	if buf[0]&0x0c != 0 { // reserved bits must be zero once unprotected
		clear(buf)
		return nil, 0, false
	}
	pn = decodePacketNumber(largest, truncated, pnLen*8)
	headerEnd := h.PNOffset + pnLen
	o.nonce = c.iv
	for i := range 8 {
		o.nonce[11-i] ^= byte(pn >> (8 * i))
	}
	plain, err := c.aead.Open(buf[headerEnd:headerEnd], o.nonce[:], buf[headerEnd:], buf[:headerEnd])
	if err != nil {
		clear(buf)
		return nil, 0, false
	}
	clear(buf[:headerEnd])
	clear(buf[headerEnd+len(plain):])
	return plain, pn, true
}

// decodePacketNumber is RFC 9000 Appendix A.3.
func decodePacketNumber(largest int64, truncated uint64, bits int) uint64 {
	expected := uint64(largest + 1)
	win := uint64(1) << bits
	hwin, mask := win/2, win-1
	candidate := expected&^mask | truncated
	switch {
	case candidate+hwin <= expected && candidate < 1<<62-win:
		return candidate + win
	case candidate > expected+hwin && candidate >= win:
		return candidate - win
	}
	return candidate
}

// frames reads the frames of an Initial payload: only PADDING, PING, ACK, CRYPTO and CONNECTION_CLOSE are allowed
// there (RFC 9000 §17.2.2).
func (a *Assembly) frames(p []byte) (added bool, ok bool) {
	if len(p) == 0 {
		return false, false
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
					return false, false
				}
				p = p[w:]
				if i == 2 {
					count = v
				}
			}
			if count > uint64(len(p)) {
				return false, false
			}
			fields := 2 * int(count)
			if ecn {
				fields += 3
			}
			for range fields {
				_, w := varint(p)
				if w == 0 {
					return false, false
				}
				p = p[w:]
			}
		case 0x06: // CRYPTO
			offset, w := varint(p[1:])
			if w == 0 {
				return false, false
			}
			p = p[1+w:]
			length, w := varint(p)
			if w == 0 || length > uint64(len(p)-w) {
				return false, false
			}
			p = p[w:]
			grew, ok := a.add(offset, p[:length])
			if !ok {
				return false, false
			}
			added = added || grew
			p = p[length:]
		case 0x1c: // CONNECTION_CLOSE (transport)
			p = p[1:]
			for range 2 {
				_, w := varint(p)
				if w == 0 {
					return false, false
				}
				p = p[w:]
			}
			size, w := varint(p)
			if w == 0 || size > uint64(len(p)-w) {
				return false, false
			}
			p = p[w+int(size):]
		default:
			return false, false
		}
	}
	return added, true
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
	largest   int64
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
	a.largest = -1
}

// Datagrams returns how many datagrams with Initials the assembly has taken.
func (a *Assembly) Datagrams() int { return a.datagrams }

// Version returns the QUIC version of the assembled connection, 0 before the first Initial.
func (a *Assembly) Version() uint32 { return a.version }

func (a *Assembly) start(version uint32, dcid []byte) {
	a.used, a.version, a.dcidLen, a.largest = true, version, uint8(len(dcid)), -1
	copy(a.dcid[:], dcid)
}

func (a *Assembly) sameConnection(version uint32, dcid []byte) bool {
	return a.version == version && bytes.Equal(a.dcid[:a.dcidLen], dcid)
}

func (a *Assembly) fail() Result {
	a.invalid = true
	return Invalid
}

// add places CRYPTO data at offset into the gaps of what was received (the first copy wins, as at a server) and
// merges its range. added reports whether any new byte was placed.
func (a *Assembly) add(offset uint64, data []byte) (added bool, ok bool) {
	if offset > MaxCrypto || uint64(len(data)) > MaxCrypto-offset {
		return false, false
	}
	start, end := int(offset), int(offset)+len(data)
	if start == end {
		return false, true
	}
	pos := start
	place := func(from, to int) {
		if from < to {
			copy(a.buf[from:to], data[from-start:to-start])
			a.high = max(a.high, to)
			added = true
		}
	}
	for _, r := range a.ranges[:a.nranges] {
		if r[1] <= pos || r[0] >= end {
			continue
		}
		place(pos, min(r[0], end))
		pos = max(pos, r[1])
	}
	place(pos, end)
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
		return added, false
	}
	copy(a.ranges[:], keep[:out])
	a.nranges = out
	return added, true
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

// Prefix returns the CRYPTO data received so far that is contiguous from offset 0: what a reader of the datagrams
// opened so far has, in offset order, before any gap. It points into the assembly and is valid until the next Open or
// Reset.
func (a *Assembly) Prefix() []byte { return a.buf[:a.prefix()] }

// Hello returns the complete ClientHello handshake message (type, length and body, as tlshello.ParseHandshake reads
// it), or nil before Open returned Done. It points into the assembly and is valid until the next Open or Reset.
func (a *Assembly) Hello() []byte {
	if a.state() != Done {
		return nil
	}
	size := int(a.buf[1])<<16 | int(a.buf[2])<<8 | int(a.buf[3])
	return a.buf[:4+size]
}
