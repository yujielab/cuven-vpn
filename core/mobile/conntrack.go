package mobile

import (
	"encoding/binary"
	"sync"
	"time"
)

// The inbound filter admits WireGuard packets only for flows the device
// opened. WireGuard routes 0.0.0.0/0 and ::/0 from its peer, so without it
// any host that can reach the tunnel address through the server could send
// unsolicited packets to the device.
const (
	maxTrackedFlows = 8192
	tcpFlowIdle     = 5 * time.Minute
	udpFlowIdle     = 2 * time.Minute
	echoFlowIdle    = 30 * time.Second
)

const (
	protocolICMP   = 1
	protocolTCP    = 6
	protocolUDP    = 17
	protocolICMPv6 = 58

	ipv4HeaderSize = 20
	ipv6HeaderSize = 40
	tcpHeaderSize  = 20
	udpHeaderSize  = 8
	icmpHeaderSize = 8
	// quotedPortsSize is the part of a quoted transport header that holds
	// the ports or the ICMP echo identifier. ICMP errors quote at least the
	// first 8 bytes of the original transport header.
	quotedPortsSize  = 4
	quotedEchoSize   = 6
	maxIPv6Extension = 8
)

type flowClass uint8

const (
	classTCP flowClass = iota
	classUDP
	classEcho
	flowClasses
)

var flowIdle = [flowClasses]time.Duration{tcpFlowIdle, udpFlowIdle, echoFlowIdle}

// flowKey identifies a flow from the device's side. For ICMP echo the
// identifier is stored in localPort and remotePort is zero. IPv4 addresses
// occupy the first four bytes of each address.
type flowKey struct {
	local, remote         [16]byte
	localPort, remotePort uint16
	protocol              uint8
	ipv6                  bool
}

const noEntry int32 = -1

type flowEntry struct {
	key        flowKey
	seen       time.Duration // latest outbound packet, since the filter's epoch
	prev, next int32
	class      flowClass
}

// flowList orders the entries of one class from the most recently active
// (head) to the least recently active (tail). Every entry of a class has the
// same idle timeout, so expired entries are always at the tail.
type flowList struct{ head, tail int32 }

// inboundFilter is a bounded connection tracker for the WireGuard strict
// mode. Outbound TCP, UDP and ICMP echo requests create or refresh a flow;
// inbound packets never refresh one, so a remote host cannot hold a flow open
// after the device stops sending. Inbound packets pass only when they are
// replies on a live flow, echo replies to a sent echo request, or ICMP errors
// whose quoted packet is a live outbound flow. Fragments, other protocols and
// malformed packets are dropped: fragments cannot be attributed to a flow
// without reassembly, and the strict DNS policy that accompanies the filter
// already drops them on the way out.
//
// The table holds at most limit flows. Expired flows are removed first; when
// none has expired, the least recently active flow is evicted, and its
// replies are dropped until the device sends on it again.
type inboundFilter struct {
	mu      sync.Mutex
	clock   func() time.Duration
	limit   int
	index   map[flowKey]int32
	entries []flowEntry
	free    []int32
	lists   [flowClasses]flowList
}

func newInboundFilter(limit int) *inboundFilter {
	epoch := time.Now()
	f := &inboundFilter{
		clock: func() time.Duration { return time.Since(epoch) },
		limit: max(limit, 1),
		index: make(map[flowKey]int32),
	}
	for class := range f.lists {
		f.lists[class] = flowList{head: noEntry, tail: noEntry}
	}
	return f
}

// recordOutbound tracks the flows of packets the device is about to send.
func (f *inboundFilter) recordOutbound(packets [][]byte) {
	f.mu.Lock()
	defer f.mu.Unlock()
	now := f.clock()
	for _, packet := range packets {
		header, ok := parseIP(packet, false)
		if !ok || header.fragment {
			continue
		}
		if key, class, ok := outboundFlow(header, false); ok {
			f.record(key, class, now)
		}
	}
}

// admit reports whether an inbound packet belongs to a live outbound flow.
func (f *inboundFilter) admit(packet []byte) bool {
	header, ok := parseIP(packet, false)
	if !ok || header.fragment {
		return false
	}
	var key flowKey
	switch {
	case header.protocol == protocolTCP || header.protocol == protocolUDP:
		if len(header.transport) < transportHeaderSize(header.protocol) {
			return false
		}
		key = flowKey{
			local: header.dst, remote: header.src,
			localPort:  binary.BigEndian.Uint16(header.transport[2:4]),
			remotePort: binary.BigEndian.Uint16(header.transport[0:2]),
			protocol:   header.protocol, ipv6: header.ipv6,
		}
	case header.protocol == icmpProtocol(header.ipv6):
		if len(header.transport) < icmpHeaderSize {
			return false
		}
		switch kind := header.transport[0]; {
		case isEchoReply(header.ipv6, kind):
			key = flowKey{
				local: header.dst, remote: header.src,
				localPort: binary.BigEndian.Uint16(header.transport[4:6]),
				protocol:  header.protocol, ipv6: header.ipv6,
			}
		case isICMPError(header.ipv6, kind):
			// The quoted packet is one the device sent, so its source is
			// the device. Any router on the path may report the error.
			quoted, ok := parseIP(header.transport[icmpHeaderSize:], true)
			if !ok || quoted.fragment || quoted.ipv6 != header.ipv6 || quoted.src != header.dst {
				return false
			}
			if key, _, ok = outboundFlow(quoted, true); !ok {
				return false
			}
		default:
			// Echo requests, redirects, router and neighbor discovery and
			// every other informational message are unsolicited.
			return false
		}
	default:
		return false
	}

	f.mu.Lock()
	defer f.mu.Unlock()
	return f.live(key, f.clock())
}

// outboundFlow returns the flow an outbound packet opens or refreshes. A
// quoted packet from an ICMP error may be truncated to the ports or the echo
// identifier.
func outboundFlow(header ipHeader, quoted bool) (flowKey, flowClass, bool) {
	transport := header.transport
	key := flowKey{local: header.src, remote: header.dst, protocol: header.protocol, ipv6: header.ipv6}
	switch {
	case header.protocol == protocolTCP || header.protocol == protocolUDP:
		need := transportHeaderSize(header.protocol)
		if quoted {
			need = quotedPortsSize
		}
		if len(transport) < need {
			return flowKey{}, 0, false
		}
		key.localPort = binary.BigEndian.Uint16(transport[0:2])
		key.remotePort = binary.BigEndian.Uint16(transport[2:4])
		if header.protocol == protocolTCP {
			return key, classTCP, true
		}
		return key, classUDP, true
	case header.protocol == icmpProtocol(header.ipv6):
		need := icmpHeaderSize
		if quoted {
			need = quotedEchoSize
		}
		if len(transport) < need || !isEchoRequest(header.ipv6, transport[0]) {
			return flowKey{}, 0, false
		}
		key.localPort = binary.BigEndian.Uint16(transport[4:6])
		return key, classEcho, true
	default:
		return flowKey{}, 0, false
	}
}

func transportHeaderSize(protocol uint8) int {
	if protocol == protocolTCP {
		return tcpHeaderSize
	}
	return udpHeaderSize
}

func icmpProtocol(ipv6 bool) uint8 {
	if ipv6 {
		return protocolICMPv6
	}
	return protocolICMP
}

func isEchoRequest(ipv6 bool, kind byte) bool {
	if ipv6 {
		return kind == 128
	}
	return kind == 8
}

func isEchoReply(ipv6 bool, kind byte) bool {
	if ipv6 {
		return kind == 129
	}
	return kind == 0
}

// isICMPError reports the error messages that quote the packet they report
// on: destination unreachable, time exceeded and parameter problem, plus
// packet too big for ICMPv6. Source quench and redirects are not accepted.
func isICMPError(ipv6 bool, kind byte) bool {
	if ipv6 {
		return kind >= 1 && kind <= 4
	}
	return kind == 3 || kind == 11 || kind == 12
}

// live reports whether key names an unexpired flow. f.mu must be held.
func (f *inboundFilter) live(key flowKey, now time.Duration) bool {
	index, ok := f.index[key]
	if !ok {
		return false
	}
	entry := &f.entries[index]
	return now-entry.seen <= flowIdle[entry.class]
}

// record creates or refreshes a flow. f.mu must be held.
func (f *inboundFilter) record(key flowKey, class flowClass, now time.Duration) {
	if index, ok := f.index[key]; ok {
		f.entries[index].seen = now
		f.unlink(index)
		f.pushFront(index)
		return
	}
	f.expire(now)
	index := f.allocate()
	f.entries[index] = flowEntry{key: key, seen: now, class: class, prev: noEntry, next: noEntry}
	f.index[key] = index
	f.pushFront(index)
}

// expire removes every expired flow. f.mu must be held.
func (f *inboundFilter) expire(now time.Duration) {
	for class := range f.lists {
		for tail := f.lists[class].tail; tail != noEntry && now-f.entries[tail].seen > flowIdle[class]; tail = f.lists[class].tail {
			f.remove(tail)
		}
	}
}

// allocate returns an unused entry, evicting the least recently active flow
// when the table is full. f.mu must be held.
func (f *inboundFilter) allocate() int32 {
	if len(f.free) == 0 && len(f.entries) < f.limit {
		f.entries = append(f.entries, flowEntry{})
		return int32(len(f.entries) - 1)
	}
	if len(f.free) == 0 {
		oldest := noEntry
		for _, list := range f.lists {
			if list.tail != noEntry && (oldest == noEntry || f.entries[list.tail].seen < f.entries[oldest].seen) {
				oldest = list.tail
			}
		}
		f.remove(oldest)
	}
	index := f.free[len(f.free)-1]
	f.free = f.free[:len(f.free)-1]
	return index
}

func (f *inboundFilter) remove(index int32) {
	f.unlink(index)
	delete(f.index, f.entries[index].key)
	f.entries[index] = flowEntry{}
	f.free = append(f.free, index)
}

func (f *inboundFilter) unlink(index int32) {
	entry := &f.entries[index]
	list := &f.lists[entry.class]
	if entry.prev == noEntry {
		list.head = entry.next
	} else {
		f.entries[entry.prev].next = entry.next
	}
	if entry.next == noEntry {
		list.tail = entry.prev
	} else {
		f.entries[entry.next].prev = entry.prev
	}
	entry.prev, entry.next = noEntry, noEntry
}

func (f *inboundFilter) pushFront(index int32) {
	entry := &f.entries[index]
	list := &f.lists[entry.class]
	entry.prev, entry.next = noEntry, list.head
	if list.head != noEntry {
		f.entries[list.head].prev = index
	}
	list.head = index
	if list.tail == noEntry {
		list.tail = index
	}
}

// ipHeader is the part of an IP packet the filter needs. transport is nil
// for a fragment.
type ipHeader struct {
	ipv6      bool
	src, dst  [16]byte
	protocol  uint8
	fragment  bool
	transport []byte
}

// parseIP reads an IPv4 or IPv6 header. A packet's length field must match
// its size exactly, unless the packet is quoted in an ICMP error, where it
// may be truncated. IPv6 extension headers are skipped, except that a
// Fragment header marks the packet as a fragment and ends parsing.
func parseIP(packet []byte, quoted bool) (ipHeader, bool) {
	var header ipHeader
	if len(packet) == 0 {
		return header, false
	}
	switch packet[0] >> 4 {
	case 4:
		if len(packet) < ipv4HeaderSize {
			return header, false
		}
		size := int(packet[0]&0x0f) * 4
		total, ok := packetLength(int(binary.BigEndian.Uint16(packet[2:4])), len(packet), quoted)
		if !ok || size < ipv4HeaderSize || size > total {
			return header, false
		}
		copy(header.src[:4], packet[12:16])
		copy(header.dst[:4], packet[16:20])
		header.protocol = packet[9]
		// More Fragments or a nonzero fragment offset.
		if binary.BigEndian.Uint16(packet[6:8])&0x3fff != 0 {
			header.fragment = true
			return header, true
		}
		header.transport = packet[size:total]
		return header, true
	case 6:
		if len(packet) < ipv6HeaderSize {
			return header, false
		}
		total, ok := packetLength(ipv6HeaderSize+int(binary.BigEndian.Uint16(packet[4:6])), len(packet), quoted)
		if !ok {
			return header, false
		}
		header.ipv6 = true
		copy(header.src[:], packet[8:24])
		copy(header.dst[:], packet[24:40])
		next, payload := packet[6], packet[ipv6HeaderSize:total]
		for count := 0; ; count++ {
			var size int
			switch next {
			case 0, 43, 60: // Hop-by-Hop Options, Routing, Destination Options.
				if count == maxIPv6Extension || len(payload) < 8 || (next == 0 && count != 0) {
					return header, false
				}
				size = (int(payload[1]) + 1) * 8
			case 51: // Authentication Header (RFC 4302).
				if count == maxIPv6Extension || len(payload) < 12 {
					return header, false
				}
				size = (int(payload[1]) + 2) * 4
				if size%8 != 0 {
					return header, false
				}
			case 44: // Fragment.
				header.fragment = true
				return header, true
			default:
				header.protocol = next
				header.transport = payload
				return header, true
			}
			if size > len(payload) {
				return header, false
			}
			next, payload = payload[0], payload[size:]
		}
	default:
		return header, false
	}
}

// packetLength checks a length field against the bytes present. A quoted
// packet keeps only the bytes that are present.
func packetLength(field, present int, quoted bool) (int, bool) {
	switch {
	case field == present:
		return field, true
	case quoted:
		return min(field, present), true
	default:
		return 0, false
	}
}
