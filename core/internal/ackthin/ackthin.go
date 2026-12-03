// Package ackthin thins the device's pure TCP acknowledgments before they are encrypted (DESIGN14 P7, X8).
//
// Every inner ACK costs a whole tunnel envelope (≥ 192 B on the wire) although the next ACK of the same flow, often
// in the same write batch, says everything it said and more. Thin drops a pure ACK only when a later pure ACK of the
// same flow in the same batch supersedes it, so nothing is delayed and nothing is reordered: the later ACK leaves at
// the moment it would have left anyway, carrying the higher acknowledgment number.
//
// The rule is deliberately narrow. A packet is a candidate only if it is an unfragmented IPv4 packet without options
// or an IPv6 packet whose next header is TCP, not marked ECN-CE, with no TCP payload, exactly the ACK flag, and no TCP
// option other than NOP, EOL and timestamps (so never a SACK block). A candidate is dropped only when the nearest later
// kept candidate of the same flow (addresses and ports) in the batch (a later candidate that is itself dropped is
// skipped, so 300, 200, 400 keeps only 400), with no other TCP packet of that flow in between, has
// the same sequence number, the same window, the same IP traffic class, the same option layout (timestamp values may
// differ) and a strictly higher acknowledgment number in serial arithmetic (RFC 1982). Any TCP packet of the flow
// that is not a candidate (data, flags, SACK, CE, IP options) is a barrier no drop crosses, and a packet that may be
// TCP but whose flow cannot be read (a non-first IPv4 fragment, an IPv6 extension header) is a barrier for every flow.
// A duplicate ACK, one whose acknowledgment number equals that of the flow's previous candidate in the batch, is never
// dropped, so a run of duplicates reaches the sender whole; window updates are never dropped either. Duplicates that
// continue a run from an earlier batch are not known (no state is kept between batches); a sender with SACK, every
// current stack, sends its duplicates with SACK blocks, which are never candidates. Non-TCP packets pass untouched.
//
// The idea is learned from CAKE's ack-filter (Høiland-Jørgensen et al., 2018); this is an in-house implementation that
// shares no code with it. It keeps no state between batches, stores nothing, and allocates nothing.
package ackthin

import (
	"encoding/binary"
	"sync/atomic"
)

// window is the number of packets examined together; longer batches are thinned in consecutive windows of this many
// packets. It matches the engine's batch limit (mobile.maxBatchPackets).
const window = 64

// Thinner thins batches of outbound IP packets. The zero value is ready; it is safe for concurrent use and holds only
// counters.
type Thinner struct {
	examined atomic.Uint64
	dropped  atomic.Uint64
}

// Counts reports the packets examined and dropped since the Thinner was created. They are in memory only.
func (t *Thinner) Counts() (examined, dropped uint64) {
	return t.examined.Load(), t.dropped.Load()
}

// ack is a parsed candidate: a pure TCP acknowledgment.
type ack struct {
	packet []byte
	l4     int // offset of the TCP header
	seq    uint32
	ack    uint32
}

// Thin returns the packets to send: a subsequence of packets, in the same order, sharing its backing array. It never
// allocates.
func (t *Thinner) Thin(packets [][]byte) [][]byte {
	if len(packets) < 2 {
		if len(packets) == 1 {
			t.examined.Add(1)
		}
		return packets
	}
	kept := 0
	var dropped uint64
	for start := 0; start < len(packets); start += window {
		end := min(start+window, len(packets))
		mask := thinWindow(packets[start:end])
		if mask == 0 && kept == start {
			kept = end
			continue
		}
		for i := start; i < end; i++ {
			if mask&(1<<(i-start)) != 0 {
				dropped++
				continue
			}
			packets[kept] = packets[i]
			kept++
		}
	}
	t.examined.Add(uint64(len(packets)))
	if dropped != 0 {
		t.dropped.Add(dropped)
		// Do not keep references to dropped packets alive in the tail of the caller's array.
		clear(packets[kept:])
	}
	return packets[:kept]
}

// Packet classes for thinWindow.
const (
	classOther   = iota // not TCP: ignored
	classAck            // a candidate pure ACK
	classFlow           // another TCP packet of a readable flow: a barrier for that flow
	classBarrier        // possibly TCP, flow unreadable: a barrier for every flow
)

// classify returns a packet's class and, for classAck and classFlow, the offset of its TCP header.
func classify(packet []byte) (int, int) {
	if l4, ok := tcpOffset(packet); ok {
		if _, pure := pureAck(packet, l4); pure {
			return classAck, l4
		}
		return classFlow, l4
	}
	if len(packet) == 0 {
		return classOther, 0
	}
	switch packet[0] >> 4 {
	case 4:
		if len(packet) < 20 || packet[9] != 6 {
			return classOther, 0
		}
		header := int(packet[0]&0x0f) * 4
		if binary.BigEndian.Uint16(packet[6:8])&0x1fff != 0 || header < 20 || len(packet) < header+4 {
			return classBarrier, 0
		}
		return classFlow, header
	case 6:
		if len(packet) < 40 {
			return classBarrier, 0
		}
		switch packet[6] {
		case 6:
			if len(packet) < 44 {
				return classBarrier, 0
			}
			return classFlow, 40
		case 0, 43, 44, 50, 51, 60, 135, 139, 140, 253, 254: // extension headers (RFC 8200 §4, IANA)
			return classBarrier, 0
		}
		return classOther, 0
	}
	return classOther, 0
}

// flowTable holds, per flow, one packet of that flow (with its TCP offset).
type flowTable struct {
	entries [window]ack
	n       int
}

func (f *flowTable) find(packet []byte, l4 int) int {
	for j := 0; j < f.n; j++ {
		if sameFlow(f.entries[j].packet, f.entries[j].l4, packet, l4) {
			return j
		}
	}
	return -1
}

func (f *flowTable) remove(slot int) {
	f.n--
	f.entries[slot] = f.entries[f.n]
	f.entries[f.n] = ack{}
}

func (f *flowTable) set(slot int, a ack) {
	if slot < 0 {
		slot = f.n
		f.n++
	}
	f.entries[slot] = a
}

func (f *flowTable) reset() {
	clear(f.entries[:f.n])
	f.n = 0
}

// thinWindow returns a bit mask of the packets (at most 64) to drop.
func thinWindow(packets [][]byte) uint64 {
	var classes [window]uint8
	var offsets [window]uint8
	// Forward: the duplicates, which are never dropped.
	var duplicate uint64
	var table flowTable
	for i, packet := range packets {
		class, l4 := classify(packet)
		classes[i], offsets[i] = uint8(class), uint8(l4)
		switch class {
		case classBarrier:
			table.reset()
		case classFlow:
			if slot := table.find(packet, l4); slot >= 0 {
				table.remove(slot)
			}
		case classAck:
			current, _ := pureAck(packet, l4)
			slot := table.find(packet, l4)
			if slot >= 0 && table.entries[slot].ack == current.ack {
				duplicate |= 1 << i
			}
			table.set(slot, current)
		}
	}
	// Backward: table holds, per flow, the nearest later candidate that was kept; a barrier empties it.
	table.reset()
	var mask uint64
	for i := len(packets) - 1; i >= 0; i-- {
		packet, l4 := packets[i], int(offsets[i])
		switch classes[i] {
		case classBarrier:
			table.reset()
		case classFlow:
			if slot := table.find(packet, l4); slot >= 0 {
				table.remove(slot)
			}
		case classAck:
			current, _ := pureAck(packet, l4)
			slot := table.find(packet, l4)
			if slot >= 0 && duplicate&(1<<i) == 0 && supersedes(&table.entries[slot], &current) {
				mask |= 1 << i
				continue
			}
			table.set(slot, current)
		}
	}
	return mask
}

// tcpOffset returns the offset of the TCP header when packet is a well-formed TCP packet eligible for thinning: IPv4
// without options and unfragmented, or IPv6 with TCP as the first next header; total length exact; not ECN-CE.
func tcpOffset(packet []byte) (int, bool) {
	if len(packet) < 20 {
		return 0, false
	}
	switch packet[0] >> 4 {
	case 4:
		if packet[0]&0x0f != 5 || packet[9] != 6 || packet[1]&0x03 == 0x03 {
			return 0, false
		}
		if int(binary.BigEndian.Uint16(packet[2:4])) != len(packet) {
			return 0, false
		}
		// More-fragments flag or a fragment offset: a fragment.
		if binary.BigEndian.Uint16(packet[6:8])&0x3fff != 0 {
			return 0, false
		}
		return 20, len(packet) >= 40
	case 6:
		if len(packet) < 60 || packet[6] != 6 {
			return 0, false
		}
		if int(binary.BigEndian.Uint16(packet[4:6]))+40 != len(packet) {
			return 0, false
		}
		trafficClass := packet[0]<<4 | packet[1]>>4
		if trafficClass&0x03 == 0x03 {
			return 0, false
		}
		return 40, true
	default:
		return 0, false
	}
}

// pureAck parses the TCP header at l4 and reports whether it is a pure acknowledgment.
func pureAck(packet []byte, l4 int) (ack, bool) {
	tcp := packet[l4:]
	offset := int(tcp[12]>>4) * 4
	// Reserved bits and NS zero, flags exactly ACK, no payload.
	if offset < 20 || offset != len(tcp) || tcp[12]&0x0f != 0 || tcp[13] != 0x10 {
		return ack{}, false
	}
	for options := tcp[20:offset]; len(options) > 0; {
		switch options[0] {
		case 0: // end of option list
			options = nil
		case 1: // no-operation
			options = options[1:]
		case 8: // timestamps
			if len(options) < 10 || options[1] != 10 {
				return ack{}, false
			}
			options = options[10:]
		default:
			return ack{}, false
		}
	}
	return ack{
		packet: packet,
		l4:     l4,
		seq:    binary.BigEndian.Uint32(tcp[4:8]),
		ack:    binary.BigEndian.Uint32(tcp[8:12]),
	}, true
}

// sameFlow reports whether two TCP packets, with their TCP headers at al4 and bl4, share IP version, addresses and
// ports.
func sameFlow(a []byte, al4 int, b []byte, bl4 int) bool {
	if a[0]>>4 != b[0]>>4 {
		return false
	}
	addresses, end := 12, 20 // IPv4 source and destination
	if a[0]>>4 == 6 {
		addresses, end = 8, 40
	}
	return string(a[addresses:end]) == string(b[addresses:end]) && string(a[al4:al4+4]) == string(b[bl4:bl4+4])
}

// supersedes reports whether later, a kept pure ACK of the same flow, makes earlier redundant.
func supersedes(later, earlier *ack) bool {
	if later.seq != earlier.seq || int32(later.ack-earlier.ack) <= 0 {
		return false
	}
	a, b := later.packet, earlier.packet
	// Same IP traffic class (DSCP and ECN).
	if later.l4 == 20 {
		if a[1] != b[1] {
			return false
		}
	} else if a[0]&0x0f != b[0]&0x0f || a[1]&0xf0 != b[1]&0xf0 {
		return false
	}
	ta, tb := a[later.l4:], b[earlier.l4:]
	// Same window and the same header length (option layout).
	if len(ta) != len(tb) || ta[14] != tb[14] || ta[15] != tb[15] {
		return false
	}
	// Same options, except the timestamp values. Both option lists parsed, so a timestamp in one at an offset is a
	// timestamp in the other only if the kinds match there; compare kind by kind.
	for i := 20; i < len(ta); {
		if ta[i] != tb[i] {
			return false
		}
		switch ta[i] {
		case 0:
			return string(ta[i:]) == string(tb[i:])
		case 1:
			i++
		case 8:
			if ta[i+1] != tb[i+1] {
				return false
			}
			i += 10
		default:
			return false
		}
	}
	return true
}
