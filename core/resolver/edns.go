package resolver

import (
	"encoding/binary"
	"errors"
)

// Fidelity (DESIGN13 §3.4): the upstream sees ID 0, our EDNS record with RFC 8467 padding and no client subnet; the
// client sees its own ID, its own EDNS state (no padding of ours or the server's; no OPT record if it sent none) and
// the server's answer otherwise unchanged, truncated with TC=1 only when it exceeds the client's UDP limit. There is no
// cache.

const (
	// upstreamUDPSize is the payload size our OPT record advertises upstream (DNS flag day 2020's value).
	upstreamUDPSize = 1232
	// queryBlock is the RFC 8467 block size for queries.
	queryBlock = 128
	// plainLimit is a client's UDP limit without EDNS (RFC 1035).
	plainLimit = 512
	// syntheticTTL is the TTL of local answers' SOA records, as the exemption resolver's.
	syntheticTTL = 30
)

var errMismatch = errors.New("resolver: answer does not match the question")

// appendOPT appends an OPT record: root owner, type 41, the payload size, the extended RCODE, version and flags, and
// the options in options (already encoded).
func appendOPT(b []byte, udpSize uint16, extRCode, version uint8, flags uint16, options []byte) []byte {
	b = append(b, 0, 0, typeOPT, byte(udpSize>>8), byte(udpSize), extRCode, version, byte(flags>>8), byte(flags))
	b = binary.BigEndian.AppendUint16(b, uint16(len(options)))
	return append(b, options...)
}

// prepareQuery appends to b the query sent upstream for the client's query msg (parsed in m): ID 0, the client's
// flags and question bytes, and one OPT record of ours carrying the client's DO bit and padding to a multiple of
// queryBlock. The client's other records and options (cookies, client subnet) are not sent.
func prepareQuery(b []byte, msg []byte, m *message) []byte {
	start := len(b)
	flags := m.h.flags & 0x0130 // RD, AD, CD; QR, opcode, AA, TC and RCODE are clear in a query
	b = append(b, 0, 0, byte(flags>>8), byte(flags), 0, 1, 0, 0, 0, 0, 0, 1)
	b = append(b, msg[m.q.start:m.q.end]...)
	do := uint16(0)
	if m.opt.present {
		do = m.opt.flags & 0x8000
	}
	// The OPT record is 11 bytes, its padding option 4 + pad.
	unpadded := len(b) - start + 11 + 4
	pad := (queryBlock - unpadded%queryBlock) % queryBlock
	b = append(b, 0, 0, typeOPT, byte(upstreamUDPSize>>8), byte(upstreamUDPSize&0xff), 0, 0, byte(do>>8), 0)
	b = binary.BigEndian.AppendUint16(b, uint16(4+pad))
	b = append(b, 0, optionPadding, byte(pad>>8), byte(pad))
	for range pad {
		b = append(b, 0)
	}
	return b
}

// sameQuestion reports whether the answer's question is the client's: the same bytes ignoring ASCII case (our query
// carried the client's question bytes, and parse took only uncompressed questions). The client's name slot is zeroed
// by then; the bytes compared are the messages'.
func sameQuestion(client []byte, cm *message, answer []byte, am *message) bool {
	a, b := client[cm.q.start:cm.q.end], answer[am.q.start:am.q.end]
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		x, y := a[i], b[i]
		if 'A' <= x && x <= 'Z' {
			x += 'a' - 'A'
		}
		if 'A' <= y && y <= 'Z' {
			y += 'a' - 'A'
		}
		if x != y {
			return false
		}
	}
	return true
}

// restoreAnswer appends to b the answer the client receives for its query msg (parsed in cm), from the upstream
// answer (parsed in am). limit is the client's size limit (its UDP limit, or 65535 over TCP). truncated reports a
// TC=1 answer built because the answer exceeded limit; padded reports an OPT record that could not be rebuilt in
// place (not the last record) and was passed as the server sent it.
func restoreAnswer(b []byte, msg []byte, cm *message, answer []byte, am *message, limit int) (out []byte, truncated, passed bool, err error) {
	if !am.h.response || am.h.opcode != 0 || !sameQuestion(msg, cm, answer, am) {
		return b, false, false, errMismatch
	}
	start := len(b)
	rcode := am.h.rcode
	switch {
	case !am.opt.present:
		b = append(b, answer...)
	case am.optLast || trailingRecordsMovable(answer, am):
		// Everything but the OPT record, then the OPT record the client should see (last).
		b = append(b, answer[:am.opt.start]...)
		b = append(b, answer[am.opt.end:]...)
		ar := binary.BigEndian.Uint16(answer[10:]) - 1
		if cm.opt.present {
			b = appendOPT(b, am.opt.udpSize, am.opt.extRCode, am.opt.version, am.opt.flags, nil)
			b = appendOptionsWithout(b, answer[am.opt.rdata:am.opt.end], optionPadding)
			ar++
		} else if am.opt.extRCode != 0 {
			// The full RCODE needs EDNS, which the client did not use.
			rcode = rcodeServFail
		}
		binary.BigEndian.PutUint16(b[start+10:], ar)
	default:
		b = append(b, answer...)
		passed = true
	}
	binary.BigEndian.PutUint16(b[start:], cm.h.id)
	// The client's own question bytes, case included (a client using 0x20 randomization checks them); same length,
	// same offset, so compression pointers into the name stay valid.
	copy(b[start+cm.q.start:], msg[cm.q.start:cm.q.end])
	flags := binary.BigEndian.Uint16(b[start+2:])
	flags = flags&^0x0f | uint16(rcode)
	binary.BigEndian.PutUint16(b[start+2:], flags)
	if len(b)-start <= limit {
		return b, false, passed, nil
	}
	// Too large for the client: the header with TC=1 and the question, and the client's EDNS state.
	b = b[:start]
	b = appendHeader(b, cm.h.id, flags|0x0200, 0, 0, boolCount(cm.opt.present))
	b = append(b, msg[cm.q.start:cm.q.end]...)
	if cm.opt.present {
		size := am.opt.udpSize
		if !am.opt.present {
			size = upstreamUDPSize // the server spoke no EDNS
		}
		b = appendOPT(b, size, am.opt.extRCode, 0, cm.opt.flags&0x8000, nil)
	}
	return b, true, passed, nil
}

// trailingRecordsMovable reports whether the records after a non-final OPT record can move up by the OPT record's
// length: each is an A or AAAA record (no name in its data) whose owner name points, if at all, only before the OPT
// record. Then removing the OPT record breaks no compression pointer.
func trailingRecordsMovable(msg []byte, m *message) bool {
	for off := m.opt.end; off < len(msg); {
		for p := off; ; {
			if p >= len(msg) {
				return false
			}
			c := int(msg[p])
			if c&0xc0 == 0xc0 {
				if p+2 > len(msg) || int(binary.BigEndian.Uint16(msg[p:])&0x3fff) >= m.opt.start {
					return false
				}
				off = p + 2
				break
			}
			if c&0xc0 != 0 {
				return false
			}
			if c == 0 {
				off = p + 1
				break
			}
			p += 1 + c
		}
		if off+10 > len(msg) {
			return false
		}
		if t := binary.BigEndian.Uint16(msg[off:]); t != typeA && t != typeAAAA {
			return false
		}
		off += 10 + int(binary.BigEndian.Uint16(msg[off+8:]))
	}
	return true
}

// appendOptionsWithout appends the RDATA options to the OPT record that ends b, leaving out the options of code
// drop, and fixes the record's RDLENGTH.
func appendOptionsWithout(b []byte, options []byte, drop uint16) []byte {
	rdlen := len(b) - 2
	n := 0
	for len(options) >= 4 {
		code, size := binary.BigEndian.Uint16(options), int(binary.BigEndian.Uint16(options[2:]))
		if 4+size > len(options) {
			break
		}
		if code != drop {
			b = append(b, options[:4+size]...)
			n += 4 + size
		}
		options = options[4+size:]
	}
	binary.BigEndian.PutUint16(b[rdlen:], uint16(n))
	return b
}

func boolCount(b bool) uint16 {
	if b {
		return 1
	}
	return 0
}

// appendHeader appends a header with one question.
func appendHeader(b []byte, id, flags, an, ns, ar uint16) []byte {
	b = binary.BigEndian.AppendUint16(b, id)
	b = binary.BigEndian.AppendUint16(b, flags)
	b = append(b, 0, 1)
	b = binary.BigEndian.AppendUint16(b, an)
	b = binary.BigEndian.AppendUint16(b, ns)
	return binary.BigEndian.AppendUint16(b, ar)
}

// clientLimit is the largest answer the client gets over UDP: its own limit, at most 1232 bytes (the DNS flag day
// 2020 value, which also fits the tunnel's MTU without fragments). A larger answer gets TC=1 and the client asks again
// over TCP, where the terminator carries it whole. Without the cap a client advertising 65535 could get a UDP answer
// larger than an IP packet can describe.
func clientLimit(m *message) int {
	if !m.opt.present {
		return plainLimit
	}
	return min(max(plainLimit, int(m.opt.udpSize)), maxUDPAnswer)
}

// maxUDPAnswer caps answers over UDP.
const maxUDPAnswer = 1232

// appendLocal appends a local answer to the client's query: rcode, an optional single A or AAAA record (addr of 4 or
// 16 bytes), and for an empty answer the synthetic SOA, so the absence is cached briefly. NOERROR with no records is
// the blocked answer (DESIGN13 §2.3: never NXDOMAIN, REFUSED, 0.0.0.0 or silence for a blocked name).
func appendLocal(b []byte, msg []byte, m *message, rcode uint8, addr []byte) []byte {
	flags := uint16(0x8000|0x0080) | m.h.flags&0x0110 | uint16(rcode) // QR, RA; the client's RD and CD
	var an, ns uint16
	if addr != nil {
		an = 1
	} else if rcode == rcodeNoError || rcode == rcodeNXDomain {
		ns = 1
	}
	b = appendHeader(b, m.h.id, flags, an, ns, boolCount(m.opt.present))
	b = append(b, msg[m.q.start:m.q.end]...)
	switch {
	case an == 1:
		rtype := uint16(typeA)
		if len(addr) == 16 {
			rtype = typeAAAA
		}
		b = append(b, 0xc0, dnsHeaderLen) // the question's name
		b = binary.BigEndian.AppendUint16(b, rtype)
		b = append(b, 0, classINET, 0, 0, 0, syntheticTTL)
		b = binary.BigEndian.AppendUint16(b, uint16(len(addr)))
		b = append(b, addr...)
	case ns == 1:
		b = append(b, 0xc0, dnsHeaderLen, 0, typeSOA, 0, classINET, 0, 0, 0, syntheticTTL)
		rdlen := len(b)
		b = append(b, 0, 0)
		b = appendLabels(b, "ns", "invalid")
		b = appendLabels(b, "hostmaster", "invalid")
		for _, v := range [...]uint32{1, 3600, 600, 86400, syntheticTTL} {
			b = binary.BigEndian.AppendUint32(b, v)
		}
		binary.BigEndian.PutUint16(b[rdlen:], uint16(len(b)-rdlen-2))
	}
	if m.opt.present {
		b = appendOPT(b, upstreamUDPSize, 0, 0, m.opt.flags&0x8000, nil)
	}
	return b
}

func appendLabels(b []byte, labels ...string) []byte {
	for _, l := range labels {
		b = append(b, byte(len(l)))
		b = append(b, l...)
	}
	return append(b, 0)
}

// appendError appends a header-only error answer (FORMERR for an unreadable question, NOTIMP for another opcode),
// echoing the question when there is one.
func appendError(b []byte, msg []byte, h header, rcode uint8, m *message) []byte {
	flags := uint16(0x8000|0x0080) | h.flags&0x7910 | uint16(rcode) // the opcode, RD and CD
	if m == nil {
		b = binary.BigEndian.AppendUint16(b, h.id)
		b = binary.BigEndian.AppendUint16(b, flags)
		return append(b, 0, 0, 0, 0, 0, 0, 0, 0)
	}
	b = appendHeader(b, h.id, flags, 0, 0, 0)
	return append(b, msg[m.q.start:m.q.end]...)
}
