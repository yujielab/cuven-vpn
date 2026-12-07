package wg

import (
	"encoding/binary"
	"sync"
	"sync/atomic"
	"time"
)

// ACK thinning (DESIGN19 §2.3, 2026-12 Solomon push; on by default): during a download the device's TCP sends a pure
// ACK for every one or two segments, and each crosses the carrier upstream as an ack-eliciting datagram of ~160 bytes,
// a rate and size no browser's QUIC upload shows (its ACK-only packets are fewer and ~50 bytes). Every other
// non-duplicate pure ACK of a connection is held for at most ackThinHold and replaced by the next one (cumulative
// ACKs supersede), halving those datagrams. Duplicate ACKs, ACKs with SACK blocks, window updates that change only the
// window, and anything carrying data or SYN/FIN/RST pass at once, so loss recovery is unchanged.

const ackThinHold = 5 * time.Millisecond

var ackThinOn atomic.Bool

func init() { ackThinOn.Store(true) }

// SetACKThinning turns ACK thinning on or off.
func SetACKThinning(on bool) { ackThinOn.Store(on) }

type thinFlow struct {
	count   uint32
	lastAck uint32
	window  uint16
	pending []byte
	timer   *time.Timer
}

type ackThin struct {
	mu    sync.Mutex
	flows map[flowKey]*thinFlow
}

// filter returns the packets to inject now for packet (none when it is held); inject sends a held packet later.
func (a *ackThin) filter(packet []byte, inject func([]byte) error) [][]byte {
	if !ackThinOn.Load() {
		return [][]byte{packet}
	}
	key, l4, ok := tcpSegment(packet)
	if !ok {
		return [][]byte{packet}
	}
	flags := l4[13]
	hdr := int(l4[12]>>4) * 4
	ack := binary.BigEndian.Uint32(l4[8:12])
	window := binary.BigEndian.Uint16(l4[14:16])
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.flows == nil {
		a.flows = make(map[flowKey]*thinFlow)
	}
	f := a.flows[key]
	const finSynRst = 0x07
	pureACK := flags&^0x08 == 0x10 && len(l4) == hdr // ACK (PSH tolerated), no payload
	if flags&finSynRst != 0 || !pureACK {
		if f != nil {
			f.drop()
			if flags&0x05 != 0 { // FIN or RST: forget the flow
				delete(a.flows, key)
			}
		}
		return [][]byte{packet}
	}
	if f == nil {
		if len(a.flows) >= flowStartMax {
			for _, g := range a.flows {
				g.drop()
			}
			clear(a.flows)
		}
		f = &thinFlow{lastAck: ack - 1}
		a.flows[key] = f
	}
	// hdr > 32: options beyond timestamps, i.e. SACK blocks. A repeated ack number is a duplicate ACK (or a window
	// update): both pass at once.
	dup := ack == f.lastAck
	f.lastAck, f.window = ack, window
	if hdr > 32 || dup {
		f.drop()
		return [][]byte{packet}
	}
	f.count++
	if f.count%2 == 0 {
		f.drop() // this ACK supersedes the held one
		return [][]byte{packet}
	}
	f.pending = append(f.pending[:0], packet...)
	if f.timer == nil {
		f.timer = time.AfterFunc(ackThinHold, func() {
			a.mu.Lock()
			p := f.pending
			f.pending = nil
			if p != nil {
				f.count = 0
			}
			a.mu.Unlock()
			if p != nil {
				_ = inject(p)
			}
		})
	} else {
		f.timer.Reset(ackThinHold)
	}
	return nil
}

// drop discards a held ACK (a later packet's ACK field supersedes it).
func (f *thinFlow) drop() {
	if f.pending != nil {
		f.pending = nil
		f.count = 0
	}
}

// tcpSegment returns an IPv4/IPv6 TCP packet's flow key and TCP segment (header and payload).
func tcpSegment(p []byte) (flowKey, []byte, bool) {
	var key flowKey
	var l4 []byte
	switch p[0] >> 4 {
	case 4:
		if len(p) < 20 || p[9] != 6 {
			return key, nil, false
		}
		ihl, total := int(p[0]&0x0f)*4, int(binary.BigEndian.Uint16(p[2:4]))
		if ihl < 20 || total > len(p) || total < ihl+20 {
			return key, nil, false
		}
		copy(key.addrs[:], p[12:20])
		l4 = p[ihl:total]
	case 6:
		if len(p) < 40 || p[6] != 6 {
			return key, nil, false
		}
		total := 40 + int(binary.BigEndian.Uint16(p[4:6]))
		if total > len(p) || total < 60 {
			return key, nil, false
		}
		copy(key.addrs[:], p[8:40])
		key.v6 = true
		l4 = p[40:total]
	default:
		return key, nil, false
	}
	if off := int(l4[12]>>4) * 4; off < 20 || off > len(l4) {
		return key, nil, false
	}
	key.ports = binary.BigEndian.Uint32(l4[0:4])
	return key, l4, true
}
