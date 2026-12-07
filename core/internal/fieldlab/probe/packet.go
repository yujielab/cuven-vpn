//go:build fieldlab && advlab

package probe

import (
	"encoding/binary"
	"net/netip"
)

// Transport protocol numbers.
const (
	protoTCP = 6
	protoUDP = 17
)

// TCP flags.
const (
	tcpFIN = 0x01
	tcpSYN = 0x02
	tcpRST = 0x04
	tcpACK = 0x10
)

// segment is one parsed TCP or UDP packet: what the censor reads of it.
type segment struct {
	proto      uint8
	src, dst   netip.AddrPort
	flags      uint8  // TCP only
	seq        uint32 // TCP only
	payload    []byte // aliases the packet
	ipHeader   int    // length of the IP header
	transport  int    // offset of the TCP or UDP header
	fragmented bool
}

// parse reads an IPv4 or IPv6 packet carrying TCP or UDP. ok is false for anything else (other protocols, IPv6
// extension headers, truncated or malformed packets), which the censor passes untouched. A fragment (other than an
// unfragmented packet) is reported with fragmented set and no payload: the censor does not reassemble IP fragments.
func parse(pkt []byte) (s segment, ok bool) {
	if len(pkt) < 1 {
		return s, false
	}
	var rest []byte
	switch pkt[0] >> 4 {
	case 4:
		if len(pkt) < 20 {
			return s, false
		}
		ihl := int(pkt[0]&0x0f) * 4
		total := int(binary.BigEndian.Uint16(pkt[2:4]))
		if ihl < 20 || total < ihl || total > len(pkt) {
			return s, false
		}
		s.proto = pkt[9]
		src, _ := netip.AddrFromSlice(pkt[12:16])
		dst, _ := netip.AddrFromSlice(pkt[16:20])
		s.src, s.dst = netip.AddrPortFrom(src, 0), netip.AddrPortFrom(dst, 0)
		s.ipHeader = ihl
		if binary.BigEndian.Uint16(pkt[6:8])&0x3fff != 0 {
			s.fragmented = true
			return s, s.proto == protoTCP || s.proto == protoUDP
		}
		rest = pkt[ihl:total]
	case 6:
		if len(pkt) < 40 {
			return s, false
		}
		end := 40 + int(binary.BigEndian.Uint16(pkt[4:6]))
		if end > len(pkt) {
			return s, false
		}
		s.proto = pkt[6]
		src, _ := netip.AddrFromSlice(pkt[8:24])
		dst, _ := netip.AddrFromSlice(pkt[24:40])
		s.src, s.dst = netip.AddrPortFrom(src, 0), netip.AddrPortFrom(dst, 0)
		s.ipHeader = 40
		rest = pkt[40:end]
	default:
		return s, false
	}
	s.transport = s.ipHeader
	switch s.proto {
	case protoTCP:
		if len(rest) < 20 {
			return s, false
		}
		offset := int(rest[12]>>4) * 4
		if offset < 20 || offset > len(rest) {
			return s, false
		}
		s.flags = rest[13]
		s.seq = binary.BigEndian.Uint32(rest[4:8])
		s.payload = rest[offset:]
	case protoUDP:
		if len(rest) < 8 {
			return s, false
		}
		length := int(binary.BigEndian.Uint16(rest[4:6]))
		if length < 8 || length > len(rest) {
			return s, false
		}
		s.payload = rest[8:length]
	default:
		return s, false
	}
	s.src = netip.AddrPortFrom(s.src.Addr(), binary.BigEndian.Uint16(rest[0:2]))
	s.dst = netip.AddrPortFrom(s.dst.Addr(), binary.BigEndian.Uint16(rest[2:4]))
	return s, true
}

// flowKey names a flow by its client and server ends (the client is the end that sent the first packet the censor
// saw, oriented by the bridge's direction).
type flowKey struct {
	proto          uint8
	client, server netip.AddrPort
}

// key returns the flow key of s; up says s travels client → server.
func (s segment) key(up bool) flowKey {
	if up {
		return flowKey{s.proto, s.src, s.dst}
	}
	return flowKey{s.proto, s.dst, s.src}
}
