package mobile

import (
	"encoding/binary"
	"hash/maphash"
	"sync"
	"time"

	"github.com/yujielab/cuven-vpn/core/cover"
)

// flowObserver receives the start of inner flows; *wg.Tunnel implements it.
type flowObserver interface {
	FlowStarted(innerRTT time.Duration)
}

const (
	// flowRing is the number of recent flow starts remembered.
	flowRing = 64
	// flowSuppress is how long a flow start suppresses repeats of it: SYN
	// retransmissions and the several Initial packets of one connection.
	flowSuppress = 3 * time.Second
	// quicInitialMin is the smallest client Initial datagram (RFC 9000
	// pads them to at least 1200 bytes).
	quicInitialMin = 1200
	// IP protocol numbers.
	flowTCP = 6
	flowUDP = 17
)

// flowStart is one remembered flow start: a keyed hash of its 5-tuple and
// when it was seen. No address or port is kept.
type flowStart struct {
	hash     uint64
	at       time.Time
	pending  bool // A SYN waiting for its SYN-ACK (measureRTT only).
	occupied bool
}

// flowDetector finds new inner TCP connections and QUIC Initials in the
// packets the engine already handles, for burst blunting. It keeps hashes,
// never addresses. All methods accept a nil receiver.
type flowDetector struct {
	_ [0]func()

	measureRTT bool
	observer   flowObserver
	seed       maphash.Seed
	now        func() time.Time
	// trace, set only by the engine slot tests, sees every packet the slot is given.
	trace func(slot string, packet []byte)

	mu   sync.Mutex
	ring [flowRing]flowStart
	next int
}

// newFlowDetector returns nil when level is cover.Off or observer is nil.
// measureRTT times SYN to SYN-ACK; the engine sets it for Cuven WG only.
func newFlowDetector(level cover.Level, measureRTT bool, observer flowObserver) *flowDetector {
	if level == cover.Off || !level.Valid() || observer == nil {
		return nil
	}
	return &flowDetector{measureRTT: measureRTT, observer: observer, seed: maphash.MakeSeed(), now: time.Now}
}

// outbound inspects packets the policy allowed, before they enter the tunnel.
func (d *flowDetector) outbound(packets [][]byte) {
	if d == nil {
		return
	}
	if d.trace != nil {
		for _, packet := range packets {
			d.trace("flows-out", packet)
		}
	}
	for _, packet := range packets {
		header, ok := parseIP(packet, false)
		if !ok || header.fragment {
			continue
		}
		t := header.transport
		switch header.protocol {
		case flowTCP:
			// SYN without ACK: a new connection.
			if len(t) < 20 || t[13]&0x12 != 0x02 {
				continue
			}
		case flowUDP:
			// A QUIC client Initial to port 443: long header, padded.
			if len(t) < 8+quicInitialMin || binary.BigEndian.Uint16(t[2:4]) != 443 || t[8]&0xc0 != 0xc0 {
				continue
			}
		default:
			continue
		}
		d.started(header, header.protocol == flowTCP && d.measureRTT)
	}
}

// inbound inspects one packet admitted for delivery to the device.
func (d *flowDetector) inbound(packet []byte) {
	if d != nil && d.trace != nil {
		d.trace("flows-in", packet)
	}
	if d == nil || !d.measureRTT {
		return
	}
	header, ok := parseIP(packet, false)
	if !ok || header.fragment || header.protocol != flowTCP {
		return
	}
	t := header.transport
	if len(t) < 20 || t[13]&0x12 != 0x12 {
		return
	}
	// The SYN-ACK of a remembered SYN: hash the reversed 5-tuple.
	hash := d.hash(header.ipv6, header.protocol, header.dst, header.src, t[2:4], t[0:2])
	now := d.now()
	d.mu.Lock()
	var rtt time.Duration
	for i := range d.ring {
		e := &d.ring[i]
		if e.occupied && e.pending && e.hash == hash {
			e.pending = false
			rtt = max(now.Sub(e.at), 1)
			break
		}
	}
	d.mu.Unlock()
	if rtt > 0 {
		d.observer.FlowStarted(rtt)
	}
}

// started records the start of the flow in header unless it repeats one seen
// within flowSuppress. With wait it reports the flow when its SYN-ACK
// arrives; otherwise now, with an unknown inner RTT.
func (d *flowDetector) started(header ipHeader, wait bool) {
	t := header.transport
	hash := d.hash(header.ipv6, header.protocol, header.src, header.dst, t[0:2], t[2:4])
	now := d.now()
	d.mu.Lock()
	for i := range d.ring {
		if e := &d.ring[i]; e.occupied && e.hash == hash && now.Sub(e.at) < flowSuppress {
			d.mu.Unlock()
			return
		}
	}
	d.ring[d.next] = flowStart{hash: hash, at: now, pending: wait, occupied: true}
	d.next = (d.next + 1) % flowRing
	d.mu.Unlock()
	if !wait {
		d.observer.FlowStarted(0)
	}
}

// hash returns the keyed hash of a 5-tuple, local side first.
func (d *flowDetector) hash(ipv6 bool, protocol uint8, local, remote [16]byte, localPort, remotePort []byte) uint64 {
	var h maphash.Hash
	h.SetSeed(d.seed)
	size := 4
	if ipv6 {
		size = 16
	}
	_ = h.WriteByte(protocol)
	_, _ = h.Write(local[:size])
	_, _ = h.Write(remote[:size])
	_, _ = h.Write(localPort)
	_, _ = h.Write(remotePort)
	return h.Sum64()
}
