// Package synedit fits new inner TCP connections to the carrier (DESIGN17 D17-A5, 实验性, 标准 only): when the
// HTTPS/3 carrier cannot carry a full-size inner packet as one DATAGRAM, every full-size inner packet takes the
// capsule fallback and inner TCP rides a reliable stream with head-of-line blocking. Lowering the MSS of new
// connections keeps their segments within one DATAGRAM.
//
// The rewrite has exactly two outcomes per address family: the MSS stays, or it becomes MSSLow4 (IPv4) or MSSLow6
// (IPv6), constants pinned in core/REGISTRY.md. Nothing is learned or kept. A site that sees the SYN may still learn
// more than a path fact: an MSS of exactly these values says "a Cuven client with this feature on", a client
// fingerprint, besides "this path is below about 1,400 bytes". The clamp covers paths of at least 1280 B: when
// quic-go falls back to 1200-byte packets no full envelope fits and the clamp cannot help.
//
//   - A device SYN (SYN without ACK, device → tunnel): its MSS governs what the other end sends, so the downstream
//     limit decides.
//   - An inbound SYN-ACK (tunnel → device): its MSS governs what the device sends, so the upstream limit decides.
//
// The rewrite engages only on the HTTPS/3 carrier, only once the carrier has been connected for Settle (PMTUD has
// had its time), and only while the limit in that direction cannot carry a full envelope (FullEnvelope). It never
// raises an MSS, never touches a packet that is not a SYN of those two kinds, keeps every other option and updates
// the TCP checksum incrementally (RFC 1624). A malformed packet, an IP fragment, an IPv6 extension header or a SYN
// without an MSS option is left as it is; so is everything when the limits are unknown.
package synedit

import (
	"encoding/binary"
	"sync/atomic"
	"time"
)

const (
	// MSSLow4 and MSSLow6 are the clamped MSS values (REGISTRY), the largest whose full-size segment fits one
	// DATAGRAM on a 1280-byte QUIC path: the fork's SendDatagram bound at 1280 (estimateMaxPayloadSize: 1280 − 1
	// type − 20 connection ID − 16 tag = 1243) less the DATAGRAM frame's type and 2-byte length (3) and the HTTP/3
	// quarter stream ID and context ID (2) leaves 1238 for the envelope; the envelope is the inner packet padded to
	// a multiple of 16 by WireGuard (at most the 1280 inner MTU), + 32 (WireGuard transport) + 47 (envelope v3).
	// With 1112 + 40 = 1152 (a multiple of 16) the envelope is 1231; 1113 would pad to 1168 and need 1247.
	// TestConstantsFit derives both from the codec constants, so an overhead change fails CI.
	MSSLow4 = 1112
	MSSLow6 = 1092
	// FullEnvelope is the envelope of a full-size inner packet: 1280 (the inner MTU) + 32 (WireGuard) + 47 (envelope
	// v3). A limit below it sends full-size inner packets to the capsule fallback.
	FullEnvelope = 1280 + 32 + 47
	// Settle is how long after the carrier connected the rewrite waits: flows opened while PMTUD still runs on a
	// normal path are not shrunk for their lifetime.
	Settle = 10 * time.Second
)

// Limits is the carrier's current state, read per SYN only (decide's accessor in wg/carriers.go over quic-go patch
// 20's Conn.MaxDatagramPayload, hs).
type Limits interface {
	// CarrierLimits reports whether the current carrier is HTTPS/3, how long it has been connected, and the largest
	// envelope it can send now upstream and expect downstream (0: unknown). Until the relay reports its downstream
	// limit, the client's own value stands in for it (a stated assumption: paths are often symmetric).
	CarrierLimits() (https3 bool, age time.Duration, up, down int)
}

// Editor is the engine's synedit slot. A nil *Editor edits nothing.
type Editor struct {
	limits            Limits
	examined, clamped atomic.Uint64
}

// New returns an Editor reading limits.
func New(limits Limits) *Editor { return &Editor{limits: limits} }

// Counts returns the SYNs examined (those of the two kinds) and how many were clamped.
func (e *Editor) Counts() (examined, clamped uint64) {
	if e == nil {
		return 0, 0
	}
	return e.examined.Load(), e.clamped.Load()
}

// Outbound edits a packet from the device to the tunnel in place: a device SYN's MSS, by the downstream limit. It
// reports whether the packet changed.
func (e *Editor) Outbound(packet []byte) bool { return e.edit(packet, false) }

// Inbound edits a packet from the tunnel to the device in place: a SYN-ACK's MSS, by the upstream limit. It reports
// whether the packet changed.
func (e *Editor) Inbound(packet []byte) bool { return e.edit(packet, true) }

func (e *Editor) edit(packet []byte, synACK bool) bool {
	if e == nil || e.limits == nil {
		return false
	}
	tcp, low, ok := synSegment(packet, synACK)
	if !ok {
		return false
	}
	e.examined.Add(1)
	https3, age, up, down := e.limits.CarrierLimits()
	limit := down
	if synACK {
		limit = up
	}
	if !https3 || age < Settle || limit <= 0 || limit >= FullEnvelope {
		return false
	}
	if !clampMSS(tcp, low) {
		return false
	}
	e.clamped.Add(1)
	return true
}

const (
	tcpProtocol = 6
	flagSYN     = 0x02
	flagACK     = 0x10
	flagsMask   = 0x3f // FIN SYN RST PSH ACK URG
)

// synSegment returns the TCP segment of packet when it is an unfragmented IPv4 or IPv6 (no extension header) TCP
// packet whose flags are SYN alone (synACK false) or SYN and ACK (synACK true), with its family's clamp value.
func synSegment(packet []byte, synACK bool) (tcp []byte, low uint16, ok bool) {
	if len(packet) < 1 {
		return nil, 0, false
	}
	switch packet[0] >> 4 {
	case 4:
		if len(packet) < 20 {
			return nil, 0, false
		}
		ihl := int(packet[0]&0x0f) * 4
		total := int(binary.BigEndian.Uint16(packet[2:4]))
		// Not a fragment: MF clear and offset zero.
		if ihl < 20 || total < ihl || total > len(packet) || packet[9] != tcpProtocol ||
			binary.BigEndian.Uint16(packet[6:8])&0x3fff != 0 {
			return nil, 0, false
		}
		tcp, low = packet[ihl:total], MSSLow4
	case 6:
		if len(packet) < 40 {
			return nil, 0, false
		}
		end := 40 + int(binary.BigEndian.Uint16(packet[4:6]))
		if packet[6] != tcpProtocol || end > len(packet) {
			return nil, 0, false
		}
		tcp, low = packet[40:end], MSSLow6
	default:
		return nil, 0, false
	}
	if len(tcp) < 20 {
		return nil, 0, false
	}
	want := byte(flagSYN)
	if synACK {
		want |= flagACK
	}
	if tcp[13]&flagsMask != want {
		return nil, 0, false
	}
	return tcp, low, true
}

// clampMSS lowers every MSS option of the segment above low to low (a SYN with two MSS options: the stacks that
// take the last and those that take the first both see low), updating the checksum incrementally, and reports
// whether it changed anything. Options are walked as RFC 9293 defines them; any malformed option, including an MSS
// option whose length is not 4, leaves the whole segment as it is.
func clampMSS(tcp []byte, low uint16) bool {
	header := int(tcp[12]>>4) * 4
	if header < 20 || header > len(tcp) {
		return false
	}
	var at [20]int // MSS value offsets; 40 option bytes hold at most 10 MSS options
	n := 0
walk:
	for i := 20; i < header; {
		switch tcp[i] {
		case 0: // end of options
			break walk
		case 1: // no-op
			i++
			continue
		}
		if i+1 >= header {
			return false
		}
		size := int(tcp[i+1])
		if size < 2 || i+size > header {
			return false
		}
		if tcp[i] == 2 { // MSS
			if size != 4 {
				return false
			}
			if binary.BigEndian.Uint16(tcp[i+2:i+4]) > low {
				at[n] = i + 2
				n++
			}
		}
		i += size
	}
	for _, offset := range at[:n] {
		setWord(tcp, offset, low)
	}
	return n > 0
}

// setWord writes value at tcp[at:at+2] and updates the TCP checksum (tcp[16:18]) incrementally: RFC 1624 eqn. 3,
// HC' = ~(~HC + ~m + m'), over the 16-bit words of the segment that the two bytes touch (one when at is even, two
// when it is odd).
func setWord(tcp []byte, at int, value uint16) {
	first := at &^ 1
	last := (at + 1) &^ 1
	sum := uint32(^binary.BigEndian.Uint16(tcp[16:18]))
	for w := first; w <= last; w += 2 {
		sum += uint32(^word(tcp, w))
	}
	binary.BigEndian.PutUint16(tcp[at:at+2], value)
	for w := first; w <= last; w += 2 {
		sum += uint32(word(tcp, w))
	}
	for sum>>16 != 0 {
		sum = sum&0xffff + sum>>16
	}
	binary.BigEndian.PutUint16(tcp[16:18], ^uint16(sum))
}

// word is the 16-bit word at w; a segment of odd length is padded with a zero byte, as the checksum does.
func word(tcp []byte, w int) uint16 {
	if w+1 < len(tcp) {
		return binary.BigEndian.Uint16(tcp[w : w+2])
	}
	return uint16(tcp[w]) << 8
}
