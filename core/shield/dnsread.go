package shield

import "encoding/binary"

// The shield's in-house zero-copy DNS reader (DESIGN13 §3.11): it reads the question and alias targets of a message in
// place, writing names only into the caller's fixed slot, and allocates nothing.

// DNS limits.
const (
	maxDNSMessage   = 4 << 10 // larger answers pass (C5: "> 4 KiB: pass")
	maxPointerHops  = 8
	maxAliasLinks   = 8
	dnsTypeCNAME    = 5
	dnsTypeSVCB     = 64
	dnsTypeHTTPS    = 65
	dnsTypeOPT      = 41
	dnsClassINET    = 1
	dnsHeaderLength = 12
)

// readName reads the name at off in msg into out as dotted text and returns the offset after the name in place, the
// text length and ok. Compression pointers are followed (≤ 8 hops, only backwards). A label holding a dot or a byte
// the catalogue never uses still reads; normalize refuses it later. The root name reads as length 0.
func readName(msg []byte, off int, out *[MaxName]byte) (next, n int, ok bool) {
	next = -1
	hops := 0
	for {
		if off >= len(msg) {
			return 0, 0, false
		}
		c := int(msg[off])
		switch c & 0xc0 {
		case 0x00:
			if c == 0 {
				if next < 0 {
					next = off + 1
				}
				return next, n, true
			}
			if off+1+c > len(msg) {
				return 0, 0, false
			}
			if n > 0 {
				if n >= MaxName {
					return 0, 0, false
				}
				out[n] = '.'
				n++
			}
			if n+c > MaxName {
				return 0, 0, false
			}
			n += copy(out[n:], msg[off+1:off+1+c])
			off += 1 + c
		case 0xc0:
			if off+2 > len(msg) || hops >= maxPointerHops {
				return 0, 0, false
			}
			target := int(binary.BigEndian.Uint16(msg[off:]) & 0x3fff)
			if next < 0 {
				next = off + 2
			}
			if target >= off {
				return 0, 0, false
			}
			off = target
			hops++
		default:
			return 0, 0, false
		}
	}
}

// dnsMessage is a parsed header and question.
type dnsMessage struct {
	id              uint16
	flags           uint16
	qd, an, ns, ar  int
	questionEnd     int // offset after the question
	qtype           uint16
	compressedQname bool
}

func (m *dnsMessage) response() bool { return m.flags&0x8000 != 0 }
func (m *dnsMessage) opcode() int    { return int(m.flags>>11) & 0xf }
func (m *dnsMessage) rcode() int     { return int(m.flags & 0xf) }

// readQuestion reads the header and the single IN question of msg; the name goes into out.
func readQuestion(msg []byte, m *dnsMessage, out *[MaxName]byte) (n int, ok bool) {
	if len(msg) < dnsHeaderLength || len(msg) > maxDNSMessage {
		return 0, false
	}
	m.id = binary.BigEndian.Uint16(msg[0:2])
	m.flags = binary.BigEndian.Uint16(msg[2:4])
	m.qd = int(binary.BigEndian.Uint16(msg[4:6]))
	m.an = int(binary.BigEndian.Uint16(msg[6:8]))
	m.ns = int(binary.BigEndian.Uint16(msg[8:10]))
	m.ar = int(binary.BigEndian.Uint16(msg[10:12]))
	if m.qd != 1 || m.opcode() != 0 {
		return 0, false
	}
	next, n, ok := readName(msg, dnsHeaderLength, out)
	if !ok || next+4 > len(msg) {
		return 0, false
	}
	for i := dnsHeaderLength; i < next; {
		c := int(msg[i])
		if c&0xc0 != 0 {
			m.compressedQname = true
			break
		}
		if c == 0 {
			break
		}
		i += 1 + c
	}
	m.qtype = binary.BigEndian.Uint16(msg[next:])
	if binary.BigEndian.Uint16(msg[next+2:]) != dnsClassINET {
		return 0, false
	}
	m.questionEnd = next + 4
	return n, true
}

// hasOPT reports whether the additional section of a query holds an OPT record (the client speaks EDNS).
func hasOPT(msg []byte, m *dnsMessage) bool {
	off := m.questionEnd
	for range m.an + m.ns {
		next, ok := skipRecord(msg, off)
		if !ok {
			return false
		}
		off = next
	}
	for range m.ar {
		if off+11 > len(msg) {
			return false
		}
		if msg[off] == 0 && binary.BigEndian.Uint16(msg[off+1:]) == dnsTypeOPT {
			return true
		}
		next, ok := skipRecord(msg, off)
		if !ok {
			return false
		}
		off = next
	}
	return false
}

// skipName returns the offset after the name at off, without reading it anywhere (no name in a stack buffer: a
// goroutine's old stack is freed unzeroed when it grows).
func skipName(msg []byte, off int) (int, bool) {
	for off < len(msg) {
		c := int(msg[off])
		switch c & 0xc0 {
		case 0x00:
			if c == 0 {
				return off + 1, true
			}
			off += 1 + c
		case 0xc0:
			if off+2 > len(msg) {
				return 0, false
			}
			return off + 2, true
		default:
			return 0, false
		}
	}
	return 0, false
}

// skipRecord returns the offset after the resource record at off.
func skipRecord(msg []byte, off int) (int, bool) {
	next, ok := skipName(msg, off)
	if !ok || next+10 > len(msg) {
		return 0, false
	}
	end := next + 10 + int(binary.BigEndian.Uint16(msg[next+8:]))
	if end > len(msg) {
		return 0, false
	}
	return end, true
}

// nodata builds the blocked answer of DESIGN13 §2.3: NOERROR, no records, a synthetic SOA, for the query question
// q (raw bytes, header excluded) with the query's id and RD bit; an OPT record when the client sent one.
func nodata(id uint16, rd bool, question []byte, edns bool) []byte {
	soaRData := []byte{
		2, 'n', 's', 7, 'i', 'n', 'v', 'a', 'l', 'i', 'd', 0,
		10, 'h', 'o', 's', 't', 'm', 'a', 's', 't', 'e', 'r', 0xc0, 0, // hostmaster.invalid. (pointer patched below)
		0, 0, 0, 1, 0, 0, 0x0e, 0x10, 0, 0, 0x02, 0x58, 0, 1, 0x51, 0x80, 0, 0, 0, 60,
	}
	size := dnsHeaderLength + len(question) + 2 + 10 + len(soaRData)
	if edns {
		size += 11
	}
	b := make([]byte, 0, size)
	flags := uint16(0x8000 | 0x0080) // QR, RA
	if rd {
		flags |= 0x0100
	}
	b = binary.BigEndian.AppendUint16(b, id)
	b = binary.BigEndian.AppendUint16(b, flags)
	b = binary.BigEndian.AppendUint16(b, 1)
	b = binary.BigEndian.AppendUint16(b, 0)
	b = binary.BigEndian.AppendUint16(b, 1)
	arcount := uint16(0)
	if edns {
		arcount = 1
	}
	b = binary.BigEndian.AppendUint16(b, arcount)
	b = append(b, question...)
	b = append(b, 0xc0, dnsHeaderLength) // owner: the question name
	b = binary.BigEndian.AppendUint16(b, 6)
	b = binary.BigEndian.AppendUint16(b, dnsClassINET)
	b = binary.BigEndian.AppendUint32(b, 60)
	b = binary.BigEndian.AppendUint16(b, uint16(len(soaRData)))
	rdata := len(b)
	b = append(b, soaRData...)
	// hostmaster.invalid. ends with a pointer to ".invalid." inside ns.invalid.
	binary.BigEndian.PutUint16(b[rdata+23:], uint16(0xc000|(rdata+3)))
	if edns {
		b = append(b, 0, 0, dnsTypeOPT, 0x04, 0xd0, 0, 0, 0, 0, 0, 0) // UDP size 1232
	}
	return b
}
