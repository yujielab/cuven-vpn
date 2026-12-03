package shield

import "encoding/binary"

// IP protocol numbers the shield reads.
const (
	protoTCP    = 6
	protoUDP    = 17
	protoICMP   = 1
	protoICMPv6 = 58
)

// TCP flags.
const (
	tcpFIN = 0x01
	tcpSYN = 0x02
	tcpRST = 0x04
	tcpPSH = 0x08
	tcpACK = 0x10
)

// pkt is a parsed IP packet: offsets into the caller's buffer, never a copy.
type pkt struct {
	b      []byte
	v6     bool
	proto  uint8
	ipLen  int // IP header length, extension headers included
	l4     int // offset of the TCP or UDP header
	data   int // offset of the payload
	end    int // end of the packet per the IP length field
	sport  uint16
	dport  uint16
	flags  uint8  // TCP
	seq    uint32 // TCP
	ack    uint32 // TCP
	window uint16 // TCP
}

func (p *pkt) payload() []byte { return p.b[p.data:p.end] }

func (p *pkt) src() []byte {
	if p.v6 {
		return p.b[8:24]
	}
	return p.b[12:16]
}

func (p *pkt) dst() []byte {
	if p.v6 {
		return p.b[24:40]
	}
	return p.b[16:20]
}

// parse reads an IPv4 or IPv6 packet carrying TCP or UDP. ok is false for anything else: other protocols,
// fragments, truncated or inconsistent headers. Such packets are not the shield's (they pass).
func parse(b []byte, p *pkt) bool {
	*p = pkt{b: b}
	if len(b) < 20 {
		return false
	}
	switch b[0] >> 4 {
	case 4:
		ihl := int(b[0]&0x0f) * 4
		total := int(binary.BigEndian.Uint16(b[2:4]))
		if ihl < 20 || total < ihl || total > len(b) {
			return false
		}
		if binary.BigEndian.Uint16(b[6:8])&0x3fff != 0 { // MF or a fragment offset
			return false
		}
		p.proto, p.ipLen, p.end = b[9], ihl, total
	case 6:
		if len(b) < 40 {
			return false
		}
		total := 40 + int(binary.BigEndian.Uint16(b[4:6]))
		if total > len(b) {
			return false
		}
		p.v6, p.end = true, total
		next, off := b[6], 40
		for {
			switch next {
			case 0, 43, 60: // hop-by-hop, routing, destination options
				if off+8 > total {
					return false
				}
				next, off = b[off], off+(int(b[off+1])+1)*8
				continue
			case 51: // authentication header
				if off+8 > total {
					return false
				}
				next, off = b[off], off+(int(b[off+1])+2)*4
				continue
			}
			break
		}
		if off > total {
			return false
		}
		p.proto, p.ipLen = next, off
	default:
		return false
	}
	p.l4 = p.ipLen
	switch p.proto {
	case protoTCP:
		if p.l4+20 > p.end {
			return false
		}
		h := b[p.l4:]
		off := int(h[12]>>4) * 4
		if off < 20 || p.l4+off > p.end {
			return false
		}
		p.sport, p.dport = binary.BigEndian.Uint16(h[0:2]), binary.BigEndian.Uint16(h[2:4])
		p.seq, p.ack = binary.BigEndian.Uint32(h[4:8]), binary.BigEndian.Uint32(h[8:12])
		p.flags, p.window = h[13], binary.BigEndian.Uint16(h[14:16])
		p.data = p.l4 + off
	case protoUDP:
		if p.l4+8 > p.end {
			return false
		}
		h := b[p.l4:]
		p.sport, p.dport = binary.BigEndian.Uint16(h[0:2]), binary.BigEndian.Uint16(h[2:4])
		length := int(binary.BigEndian.Uint16(h[4:6]))
		if length < 8 || p.l4+length > p.end {
			return false
		}
		p.end = p.l4 + length
		p.data = p.l4 + 8
	default:
		return false
	}
	return true
}

// checksum folds the one's-complement sum of b into initial.
func checksum(b []byte, initial uint32) uint32 {
	sum := initial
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

// pseudo returns the pseudo-header sum of an IPv4 or IPv6 packet whose upper layer is proto with length bytes.
func pseudo(v6 bool, src, dst []byte, proto uint8, length int) uint32 {
	sum := checksum(src, 0)
	sum = checksum(dst, sum)
	if v6 {
		return sum + uint32(length>>16) + uint32(length&0xffff) + uint32(proto)
	}
	return sum + uint32(proto) + uint32(length)
}

// setTransportChecksum recomputes the TCP, UDP or ICMPv6 checksum of the packet in b (ICMPv4 has no pseudo-header).
func setTransportChecksum(b []byte, v6 bool, ipLen int, proto uint8) {
	l4 := b[ipLen:]
	var at int
	switch proto {
	case protoTCP:
		at = 16
	case protoUDP:
		at = 6
	case protoICMPv6:
		at = 2
	case protoICMP:
		binary.BigEndian.PutUint16(l4[2:4], 0)
		binary.BigEndian.PutUint16(l4[2:4], fold(checksum(l4, 0)))
		return
	}
	src, dst := b[12:16], b[16:20]
	if v6 {
		src, dst = b[8:24], b[24:40]
	}
	binary.BigEndian.PutUint16(l4[at:at+2], 0)
	sum := fold(checksum(l4, pseudo(v6, src, dst, proto, len(l4))))
	if proto == protoUDP && sum == 0 {
		sum = 0xffff
	}
	binary.BigEndian.PutUint16(l4[at:at+2], sum)
}

func setIPv4Checksum(b []byte) {
	binary.BigEndian.PutUint16(b[10:12], 0)
	binary.BigEndian.PutUint16(b[10:12], fold(checksum(b[:int(b[0]&0x0f)*4], 0)))
}

// newIP writes a fresh IP header for a packet from src to dst (the families of the original) carrying proto, with
// payloadLen bytes after the header; it returns the buffer and the header length.
func newIP(v6 bool, src, dst []byte, proto uint8, payloadLen int) ([]byte, int) {
	if v6 {
		b := make([]byte, 40+payloadLen)
		b[0] = 0x60
		binary.BigEndian.PutUint16(b[4:6], uint16(payloadLen))
		b[6], b[7] = proto, 64
		copy(b[8:24], src)
		copy(b[24:40], dst)
		return b, 40
	}
	b := make([]byte, 20+payloadLen)
	b[0] = 0x45
	binary.BigEndian.PutUint16(b[2:4], uint16(20+payloadLen))
	binary.BigEndian.PutUint16(b[6:8], 0x4000) // DF
	b[8], b[9] = 64, proto
	copy(b[12:16], src)
	copy(b[16:20], dst)
	setIPv4Checksum(b)
	return b, 20
}

// resetToDevice builds the reset the device's TCP accepts for the flow of the outbound segment p: from the server,
// in sequence (seq = the segment's acknowledgement number), acknowledging the segment.
func resetToDevice(p *pkt) []byte {
	b, ip := newIP(p.v6, p.dst(), p.src(), protoTCP, 20)
	t := b[ip:]
	binary.BigEndian.PutUint16(t[0:2], p.dport)
	binary.BigEndian.PutUint16(t[2:4], p.sport)
	binary.BigEndian.PutUint32(t[4:8], p.ack)
	ack := p.seq + uint32(p.end-p.data)
	if p.flags&tcpSYN != 0 {
		ack++
	}
	if p.flags&tcpFIN != 0 {
		ack++
	}
	binary.BigEndian.PutUint32(t[8:12], ack)
	t[12] = 5 << 4
	t[13] = tcpRST | tcpACK
	setTransportChecksum(b, p.v6, ip, protoTCP)
	return b
}

// rewriteAsReset turns the outbound segment p, in place, into a reset toward the server at the segment's own sequence
// number: the length stays (no buffer the engine holds changes size), the payload becomes zeros, the flags RST|ACK.
// The server aborts the connection and never reads the bytes the segment carried (DESIGN13 C3: it never holds a
// complete ClientHello).
func rewriteAsReset(p *pkt) {
	clear(p.b[p.data:p.end])
	p.b[p.l4+13] = tcpRST | tcpACK
	setTransportChecksumRange(p)
}

// setTransportChecksumRange recomputes the checksum of a TCP or UDP packet over its IP length (trailing bytes past
// the IP length are not part of it).
func setTransportChecksumRange(p *pkt) {
	setTransportChecksum(p.b[:p.end], p.v6, p.ipLen, p.proto)
}

// unreachableToDevice builds the ICMP or ICMPv6 port-unreachable message the device's stack reports to a QUIC socket
// for the outbound datagram p. It quotes only the IP and UDP headers, never the Initial (which names the server).
func unreachableToDevice(p *pkt) []byte {
	quote := p.b[:p.l4+8]
	if p.v6 {
		b, ip := newIP(true, p.dst(), p.src(), protoICMPv6, 8+len(quote))
		b[ip], b[ip+1] = 1, 4 // destination unreachable, port unreachable
		copy(b[ip+8:], quote)
		binary.BigEndian.PutUint16(b[ip+8+4:ip+8+6], uint16(len(quote)-40)) // the quoted payload length
		setTransportChecksum(b, true, ip, protoICMPv6)
		return b
	}
	b, ip := newIP(false, p.dst(), p.src(), protoICMP, 8+len(quote))
	b[ip], b[ip+1] = 3, 3 // destination unreachable, port unreachable
	copy(b[ip+8:], quote)
	setTransportChecksum(b, false, ip, protoICMP)
	return b
}

// udpToDevice builds a UDP datagram answering the outbound datagram p (addresses and ports swapped) with payload.
func udpToDevice(p *pkt, payload []byte) []byte {
	b, ip := newIP(p.v6, p.dst(), p.src(), protoUDP, 8+len(payload))
	u := b[ip:]
	binary.BigEndian.PutUint16(u[0:2], p.dport)
	binary.BigEndian.PutUint16(u[2:4], p.sport)
	binary.BigEndian.PutUint16(u[4:6], uint16(8+len(payload)))
	copy(u[8:], payload)
	setTransportChecksum(b, p.v6, ip, protoUDP)
	return b
}

// udpAlong builds a UDP datagram in the direction of p (same addresses and ports) carrying payload: the replacement
// for an inbound answer.
func udpAlong(p *pkt, payload []byte) []byte {
	b, ip := newIP(p.v6, p.src(), p.dst(), protoUDP, 8+len(payload))
	u := b[ip:]
	binary.BigEndian.PutUint16(u[0:2], p.sport)
	binary.BigEndian.PutUint16(u[2:4], p.dport)
	binary.BigEndian.PutUint16(u[4:6], uint16(8+len(payload)))
	copy(u[8:], payload)
	setTransportChecksum(b, p.v6, ip, protoUDP)
	return b
}
