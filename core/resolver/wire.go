package resolver

import (
	"encoding/binary"
	"errors"
	"net/netip"
)

// DNS read in place (DESIGN13 §3.11): names are decoded only into fixed [255]byte slots, never into Go strings;
// everything else is offsets into the message.

const (
	dnsHeaderLen = 12
	maxNameLen   = 255
	maxPointers  = 8 // compression hops followed while reading a name

	typeA     = 1
	typeNS    = 2
	typeCNAME = 5
	typeSOA   = 6
	typePTR   = 12
	typeTXT   = 16
	typeAAAA  = 28
	typeOPT   = 41
	typeSVCB  = 64
	typeHTTPS = 65
	classINET = 1

	rcodeNoError  = 0
	rcodeFormErr  = 1
	rcodeServFail = 2
	rcodeNXDomain = 3

	optionCookie  = 10
	optionECS     = 8
	optionPadding = 12
)

var errMalformed = errors.New("resolver: malformed DNS message")

// nameSlot holds one name, lowercase, dot-separated, without the trailing dot ("" is the root).
type nameSlot struct {
	b [maxNameLen]byte
	n uint8
}

func (s *nameSlot) bytes() []byte { return s.b[:s.n] }

// wipe zeroes the slot (I8: a name exists only until its verdict).
func (s *nameSlot) wipe() { *s = nameSlot{} }

// readName decodes the name at off into slot (lowercased) and returns the offset just past the name in place. It
// follows at most maxPointers compression pointers, each strictly backwards.
func readName(msg []byte, off int, slot *nameSlot) (int, error) {
	slot.n = 0
	end := -1
	hops := 0
	limit := off
	for {
		if off >= len(msg) {
			return 0, errMalformed
		}
		c := int(msg[off])
		switch c & 0xc0 {
		case 0x00:
			if c == 0 {
				if end < 0 {
					end = off + 1
				}
				return end, nil
			}
			if off+1+c > len(msg) {
				return 0, errMalformed
			}
			need := c
			if slot.n > 0 {
				need++
			}
			if int(slot.n)+need > maxNameLen-1 {
				return 0, errMalformed
			}
			if slot.n > 0 {
				slot.b[slot.n] = '.'
				slot.n++
			}
			for _, ch := range msg[off+1 : off+1+c] {
				if 'A' <= ch && ch <= 'Z' {
					ch += 'a' - 'A'
				}
				slot.b[slot.n] = ch
				slot.n++
			}
			off += 1 + c
		case 0xc0:
			if off+2 > len(msg) {
				return 0, errMalformed
			}
			ptr := int(binary.BigEndian.Uint16(msg[off:]) & 0x3fff)
			if end < 0 {
				end = off + 2
			}
			hops++
			if hops > maxPointers || ptr >= limit || ptr < dnsHeaderLen {
				return 0, errMalformed
			}
			off, limit = ptr, ptr
		default:
			return 0, errMalformed
		}
	}
}

// skipName returns the offset just past the name at off, without decoding it.
func skipName(msg []byte, off int) (int, error) {
	for {
		if off >= len(msg) {
			return 0, errMalformed
		}
		c := int(msg[off])
		switch c & 0xc0 {
		case 0x00:
			if c == 0 {
				return off + 1, nil
			}
			off += 1 + c
		case 0xc0:
			if off+2 > len(msg) {
				return 0, errMalformed
			}
			return off + 2, nil
		default:
			return 0, errMalformed
		}
	}
}

// header is a DNS header.
type header struct {
	id                            uint16
	flags                         uint16
	qd, an, ns, ar                uint16
	response, truncated           bool
	opcode, rcode                 uint8
	recursionDesired, checkingOff bool
	authenticData, recursionAvail bool
}

func readHeader(msg []byte) (header, error) {
	if len(msg) < dnsHeaderLen {
		return header{}, errMalformed
	}
	h := header{
		id: binary.BigEndian.Uint16(msg), flags: binary.BigEndian.Uint16(msg[2:]),
		qd: binary.BigEndian.Uint16(msg[4:]), an: binary.BigEndian.Uint16(msg[6:]),
		ns: binary.BigEndian.Uint16(msg[8:]), ar: binary.BigEndian.Uint16(msg[10:]),
	}
	h.response = h.flags&0x8000 != 0
	h.opcode = uint8(h.flags>>11) & 0xf
	h.truncated = h.flags&0x0200 != 0
	h.recursionDesired = h.flags&0x0100 != 0
	h.recursionAvail = h.flags&0x0080 != 0
	h.authenticData = h.flags&0x0020 != 0
	h.checkingOff = h.flags&0x0010 != 0
	h.rcode = uint8(h.flags & 0xf)
	return h, nil
}

// question is a message's single question.
type question struct {
	name       nameSlot
	qtype      uint16
	qclass     uint16
	start, end int // the question's bytes in the message
}

// opt is the client's or the server's EDNS(0) record.
type opt struct {
	present    bool
	udpSize    uint16
	extRCode   uint8
	version    uint8
	flags      uint16 // DO is 0x8000
	start, end int    // the whole record in the message
	rdata      int    // offset of RDATA
	padding    bool   // an RFC 7830 padding option is present
	ecs        bool   // an EDNS Client Subnet option is present
	other      bool   // options other than padding, ECS and cookies
}

// message is a parsed DNS message: offsets of its sections and its OPT record.
type message struct {
	h           header
	q           question
	sections    int // offset where the answer section starts
	addStart    int // offset where the additional section starts
	opt         opt
	optLast     bool // the OPT record is the message's last record
	answerTypes uint32
}

// parse reads a message with exactly one question. Records are walked, not decoded; the OPT record of the
// additional section is located. answerTypes gets a bit per type seen in the answer section (bit typeBit).
func parse(msg []byte, m *message) error {
	h, err := readHeader(msg)
	if err != nil {
		return err
	}
	if h.qd != 1 {
		return errMalformed
	}
	m.h = h
	off := dnsHeaderLen
	m.q.start = off
	if off, err = readName(msg, off, &m.q.name); err != nil {
		return err
	}
	// A question is copied by its bytes; one that points elsewhere (never seen from a stub) is not taken.
	if msg[off-1] != 0 || off-m.q.start != int(m.q.name.n)+2-boolInt(m.q.name.n == 0) {
		return errMalformed
	}
	if off+4 > len(msg) {
		return errMalformed
	}
	m.q.qtype = binary.BigEndian.Uint16(msg[off:])
	m.q.qclass = binary.BigEndian.Uint16(msg[off+2:])
	off += 4
	m.q.end = off
	m.sections = off
	m.answerTypes = 0
	m.opt = opt{}
	m.optLast = false
	total := int(h.an) + int(h.ns) + int(h.ar)
	for i := range total {
		if i == int(h.an)+int(h.ns) {
			m.addStart = off
		}
		start := off
		if off, err = skipName(msg, off); err != nil {
			return err
		}
		if off+10 > len(msg) {
			return errMalformed
		}
		rtype := binary.BigEndian.Uint16(msg[off:])
		rdlen := int(binary.BigEndian.Uint16(msg[off+8:]))
		rdata := off + 10
		end := rdata + rdlen
		if end > len(msg) {
			return errMalformed
		}
		if i < int(h.an) {
			m.answerTypes |= typeBit(rtype)
		}
		if rtype == typeOPT && i >= int(h.an)+int(h.ns) {
			if m.opt.present || msg[start] != 0 {
				return errMalformed // two OPT records, or one not owned by the root
			}
			m.opt = opt{
				present: true, udpSize: binary.BigEndian.Uint16(msg[off+2:]),
				extRCode: msg[off+4], version: msg[off+5], flags: binary.BigEndian.Uint16(msg[off+6:]),
				start: start, end: end, rdata: rdata,
			}
			if err := scanOptions(msg[rdata:end], &m.opt); err != nil {
				return err
			}
			m.optLast = i == total-1
		}
		off = end
	}
	if total == int(h.an)+int(h.ns) {
		m.addStart = off
	}
	if off != len(msg) {
		return errMalformed // trailing bytes
	}
	return nil
}

func scanOptions(b []byte, o *opt) error {
	for len(b) > 0 {
		if len(b) < 4 {
			return errMalformed
		}
		code, n := binary.BigEndian.Uint16(b), int(binary.BigEndian.Uint16(b[2:]))
		if 4+n > len(b) {
			return errMalformed
		}
		switch code {
		case optionPadding:
			o.padding = true
		case optionECS:
			o.ecs = true
		case optionCookie:
		default:
			o.other = true
		}
		b = b[4+n:]
	}
	return nil
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

// typeBit is the presence bit of a record type in a 32-bit set: the common types each have their own bit, every
// other type shares bit 31.
func typeBit(t uint16) uint32 {
	switch t {
	case typeA:
		return 1 << 0
	case typeAAAA:
		return 1 << 1
	case typeCNAME:
		return 1 << 2
	case typeHTTPS:
		return 1 << 3
	case typeSVCB:
		return 1 << 4
	case typeTXT:
		return 1 << 5
	case typePTR:
		return 1 << 6
	case typeNS:
		return 1 << 7
	case typeSOA:
		return 1 << 8
	case 15: // MX
		return 1 << 9
	case 33: // SRV
		return 1 << 10
	}
	return 1 << 31
}

// ipPacket is a parsed IPv4 or IPv6 packet carrying UDP or TCP, without IPv4 fragments or IPv6 extension headers.
type ipPacket struct {
	src, dst         netip.Addr
	proto            uint8
	srcPort, dstPort uint16
	payload          []byte // the transport payload (UDP data, or TCP segment data)
	transport        []byte // the transport header and payload
}

const (
	protoTCP = 6
	protoUDP = 17
)

// parseIP reads packet; ok is false for anything else. UDP lengths are checked; TCP's header is left to the
// terminator.
func parseIP(packet []byte, p *ipPacket) bool {
	var transport []byte
	switch {
	case len(packet) >= 20 && packet[0]>>4 == 4:
		ihl := int(packet[0]&0x0f) * 4
		total := int(binary.BigEndian.Uint16(packet[2:]))
		if ihl < 20 || total < ihl || total > len(packet) {
			return false
		}
		if binary.BigEndian.Uint16(packet[6:])&0x3fff != 0 {
			return false // a fragment
		}
		p.proto = packet[9]
		p.src, p.dst = netip.AddrFrom4([4]byte(packet[12:16])), netip.AddrFrom4([4]byte(packet[16:20]))
		transport = packet[ihl:total]
	case len(packet) >= 40 && packet[0]>>4 == 6:
		plen := int(binary.BigEndian.Uint16(packet[4:]))
		if 40+plen > len(packet) {
			return false
		}
		p.proto = packet[6]
		p.src, p.dst = netip.AddrFrom16([16]byte(packet[8:24])), netip.AddrFrom16([16]byte(packet[24:40]))
		transport = packet[40 : 40+plen]
	default:
		return false
	}
	p.transport = transport
	switch p.proto {
	case protoUDP:
		if len(transport) < 8 {
			return false
		}
		ulen := int(binary.BigEndian.Uint16(transport[4:]))
		if ulen < 8 || ulen > len(transport) {
			return false
		}
		p.payload = transport[8:ulen]
	case protoTCP:
		if len(transport) < 20 {
			return false
		}
		off := int(transport[12]>>4) * 4
		if off < 20 || off > len(transport) {
			return false
		}
		p.payload = transport[off:]
	default:
		return false
	}
	p.srcPort = binary.BigEndian.Uint16(transport)
	p.dstPort = binary.BigEndian.Uint16(transport[2:])
	return true
}

// checksum folds a one's-complement sum.
func checksum(sum uint32, b []byte) uint32 {
	for len(b) >= 2 {
		sum += uint32(b[0])<<8 | uint32(b[1])
		b = b[2:]
	}
	if len(b) == 1 {
		sum += uint32(b[0]) << 8
	}
	return sum
}

func fold(sum uint32) uint16 {
	for sum>>16 != 0 {
		sum = sum&0xffff + sum>>16
	}
	return ^uint16(sum)
}

func pseudoSum(src, dst netip.Addr, proto uint8, length int) uint32 {
	var sum uint32
	if src.Is4() {
		s, d := src.As4(), dst.As4()
		sum = checksum(sum, s[:])
		sum = checksum(sum, d[:])
	} else {
		s, d := src.As16(), dst.As16()
		sum = checksum(sum, s[:])
		sum = checksum(sum, d[:])
	}
	return sum + uint32(proto) + uint32(length)
}

// appendIPHeader appends an IPv4 or IPv6 header for a transport segment of length bytes.
func appendIPHeader(b []byte, src, dst netip.Addr, proto uint8, length int) []byte {
	if src.Is4() {
		start := len(b)
		b = append(b, 0x45, 0, byte((20+length)>>8), byte(20+length), 0, 0, 0x40, 0, 64, proto, 0, 0)
		s, d := src.As4(), dst.As4()
		b = append(b, s[:]...)
		b = append(b, d[:]...)
		binary.BigEndian.PutUint16(b[start+10:], fold(checksum(0, b[start:start+20])))
		return b
	}
	b = append(b, 0x60, 0, 0, 0, byte(length>>8), byte(length), proto, 64)
	s, d := src.As16(), dst.As16()
	b = append(b, s[:]...)
	return append(b, d[:]...)
}

// maxIPPayload is the largest UDP payload whose packet's length fields cannot wrap, in either family.
const maxIPPayload = 65535 - 48

// appendUDP appends a complete UDP packet from src to dst carrying payload.
func appendUDP(b []byte, src, dst netip.AddrPort, payload []byte) []byte {
	if len(payload) > maxIPPayload {
		return nil // no IP packet can carry it: the caller drops the answer
	}
	length := 8 + len(payload)
	b = appendIPHeader(b, src.Addr(), dst.Addr(), protoUDP, length)
	start := len(b)
	b = append(b, byte(src.Port()>>8), byte(src.Port()), byte(dst.Port()>>8), byte(dst.Port()), byte(length>>8), byte(length), 0, 0)
	b = append(b, payload...)
	sum := fold(checksum(pseudoSum(src.Addr(), dst.Addr(), protoUDP, length), b[start:]))
	if sum == 0 {
		sum = 0xffff
	}
	binary.BigEndian.PutUint16(b[start+6:], sum)
	return b
}
