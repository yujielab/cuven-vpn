package exempt

import (
	"encoding/binary"
	"net/netip"
)

// IPv4 packet helpers for the resolver and the address translation of forwarded DNS. The resolver and the pool
// are IPv4-only, so nothing here handles IPv6.

const (
	protoICMP = 1
	protoTCP  = 6
	protoUDP  = 17
)

// ipv4Packet is a parsed IPv4 packet whose transport header is complete.
type ipv4Packet struct {
	raw      []byte
	header   int // IPv4 header length
	proto    uint8
	src, dst netip.Addr
	srcPort  uint16
	dstPort  uint16
	payload  []byte // transport payload (after the UDP or TCP header)
}

// parseIPv4 reads an unfragmented IPv4 packet with a complete UDP or TCP header. ok is false for anything else,
// including IPv6, fragments and truncated packets; ICMP is returned with zero ports.
func parseIPv4(packet []byte) (ipv4Packet, bool) {
	if len(packet) < 20 || packet[0]>>4 != 4 {
		return ipv4Packet{}, false
	}
	header := int(packet[0]&0x0f) * 4
	total := int(binary.BigEndian.Uint16(packet[2:4]))
	fragment := binary.BigEndian.Uint16(packet[6:8])
	if header < 20 || total != len(packet) || header > total || fragment&^0x4000 != 0 {
		return ipv4Packet{}, false
	}
	p := ipv4Packet{
		raw:    packet,
		header: header,
		proto:  packet[9],
		src:    netip.AddrFrom4([4]byte(packet[12:16])),
		dst:    netip.AddrFrom4([4]byte(packet[16:20])),
	}
	transport := packet[header:]
	switch p.proto {
	case protoUDP:
		if len(transport) < 8 || int(binary.BigEndian.Uint16(transport[4:6])) != len(transport) {
			return ipv4Packet{}, false
		}
		p.srcPort = binary.BigEndian.Uint16(transport[0:2])
		p.dstPort = binary.BigEndian.Uint16(transport[2:4])
		p.payload = transport[8:]
	case protoTCP:
		if len(transport) < 20 {
			return ipv4Packet{}, false
		}
		offset := int(transport[12]>>4) * 4
		if offset < 20 || offset > len(transport) {
			return ipv4Packet{}, false
		}
		p.srcPort = binary.BigEndian.Uint16(transport[0:2])
		p.dstPort = binary.BigEndian.Uint16(transport[2:4])
		p.payload = transport[offset:]
	}
	return p, true
}

// tcpFlags returns the flags byte of a TCP packet.
func (p ipv4Packet) tcpFlags() uint8 {
	if p.proto != protoTCP {
		return 0
	}
	return p.raw[p.header+13]
}

const (
	tcpFIN = 0x01
	tcpRST = 0x04
)

func checksumAdd(sum uint32, data []byte) uint32 {
	for len(data) >= 2 {
		sum += uint32(binary.BigEndian.Uint16(data))
		data = data[2:]
	}
	if len(data) == 1 {
		sum += uint32(data[0]) << 8
	}
	return sum
}

func checksumFold(sum uint32) uint16 {
	for sum>>16 != 0 {
		sum = sum&0xffff + sum>>16
	}
	return ^uint16(sum)
}

// fixChecksums recomputes the IPv4 header checksum and the UDP or TCP checksum of a whole packet. A UDP packet
// sent without a checksum (zero) keeps it off.
func fixChecksums(packet []byte) {
	header := int(packet[0]&0x0f) * 4
	packet[10], packet[11] = 0, 0
	binary.BigEndian.PutUint16(packet[10:12], checksumFold(checksumAdd(0, packet[:header])))
	proto := packet[9]
	transport := packet[header:]
	var field int
	switch proto {
	case protoUDP:
		field = 6
		if transport[6] == 0 && transport[7] == 0 {
			return
		}
	case protoTCP:
		field = 16
	default:
		return
	}
	transport[field], transport[field+1] = 0, 0
	sum := checksumAdd(0, packet[12:20])
	sum += uint32(proto) + uint32(len(transport))
	sum = checksumAdd(sum, transport)
	value := checksumFold(sum)
	if proto == protoUDP && value == 0 {
		value = 0xffff
	}
	binary.BigEndian.PutUint16(transport[field:field+2], value)
}

// rewriteAddresses replaces the source and/or destination address of an IPv4 packet in place and fixes checksums.
func rewriteAddresses(packet []byte, src, dst netip.Addr) {
	if src.IsValid() {
		a := src.As4()
		copy(packet[12:16], a[:])
	}
	if dst.IsValid() {
		a := dst.As4()
		copy(packet[16:20], a[:])
	}
	fixChecksums(packet)
}

// buildUDP returns an IPv4/UDP packet from src to dst.
func buildUDP(src, dst netip.AddrPort, payload []byte) []byte {
	total := 20 + 8 + len(payload)
	packet := make([]byte, total)
	packet[0] = 0x45
	binary.BigEndian.PutUint16(packet[2:4], uint16(total))
	binary.BigEndian.PutUint16(packet[6:8], 0x4000) // don't fragment
	packet[8] = 64
	packet[9] = protoUDP
	s, d := src.Addr().As4(), dst.Addr().As4()
	copy(packet[12:16], s[:])
	copy(packet[16:20], d[:])
	binary.BigEndian.PutUint16(packet[20:22], src.Port())
	binary.BigEndian.PutUint16(packet[22:24], dst.Port())
	binary.BigEndian.PutUint16(packet[24:26], uint16(8+len(payload)))
	packet[26], packet[27] = 0xff, 0xff // non-zero so fixChecksums computes it
	copy(packet[28:], payload)
	fixChecksums(packet)
	return packet
}

// buildPortUnreachable returns the ICMP "port unreachable" a host sends for original, from the address original
// was sent to. Browsers then fall back from QUIC to TCP at once.
func buildPortUnreachable(original ipv4Packet) []byte {
	quoted := original.raw
	if limit := original.header + 8; len(quoted) > limit {
		quoted = quoted[:limit]
	}
	total := 20 + 8 + len(quoted)
	packet := make([]byte, total)
	packet[0] = 0x45
	binary.BigEndian.PutUint16(packet[2:4], uint16(total))
	packet[8] = 64
	packet[9] = protoICMP
	s, d := original.dst.As4(), original.src.As4()
	copy(packet[12:16], s[:])
	copy(packet[16:20], d[:])
	icmp := packet[20:]
	icmp[0], icmp[1] = 3, 3 // destination unreachable, port unreachable
	copy(icmp[8:], quoted)
	binary.BigEndian.PutUint16(icmp[2:4], checksumFold(checksumAdd(0, icmp)))
	binary.BigEndian.PutUint16(packet[10:12], checksumFold(checksumAdd(0, packet[:20])))
	return packet
}

// isSTUN reports whether a UDP payload is a STUN message (RFC 5389 magic cookie).
func isSTUN(payload []byte) bool {
	return len(payload) >= 20 && payload[0]&0xc0 == 0 && binary.BigEndian.Uint32(payload[4:8]) == 0x2112a442
}
