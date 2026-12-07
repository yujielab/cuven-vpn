package wg

import (
	"encoding/binary"
	"sync"
	"sync/atomic"
	"time"

	"golang.zx2c4.com/wireguard/device"
)

// DESIGN19 REL-4 part 1: flow-start packets are exempt from the client send queue's drop law (CoDel) and overflow
// drop. A lost SYN, DNS query or QUIC Initial costs its flow a retransmission timeout of about a second, where a lost
// mid-flow segment costs a fast retransmit, so under a standing queue or a throttled carrier the first page waits on
// exactly these packets. WireGuard encrypts the inner packet before the carrier sees it, so the memory TUN notes the
// WireGuard message length each flow-start packet will become, and the carrier matches envelopes against it. A
// false match only spares a same-sized packet; KeepReserve bounds what the exemption can add to the queue.

// flowStartKeep is the switch (default on; the final measurement sets it).
var flowStartKeep atomic.Bool

func init() { flowStartKeep.Store(true) }

// SetFlowStartProtection sets REL-4 part 1's switch: flow-start packets bypass the send queue's drops.
func SetFlowStartProtection(on bool) { flowStartKeep.Store(on) }

// flowStartWindow is how long a noted flow-start packet waits for its WireGuard message.
const flowStartWindow = 200 * time.Millisecond

const flowStartSlots = 32

// flowStartTracker holds the WireGuard message lengths of flow-start packets the TUN handed to wireguard-go.
type flowStartTracker struct {
	mtu     int
	pending atomic.Int32
	mu      sync.Mutex
	slots   [flowStartSlots]struct {
		n  int
		at int64
	}
	next int
	// kept counts envelopes sent with the exemption.
	kept atomic.Uint64
}

func newFlowStartTracker(mtu int) *flowStartTracker { return &flowStartTracker{mtu: mtu} }

// wireLen is the WireGuard transport message length of an n-byte inner packet: wireguard-go pads the plaintext to a
// multiple of 16 within the MTU, then adds the 16-byte header and the 16-byte tag.
func (f *flowStartTracker) wireLen(n int) int {
	padded := (n + 15) &^ 15
	if f.mtu > 0 && padded > f.mtu {
		padded = max(n, f.mtu)
	}
	return device.MessageTransportHeaderSize + padded + 16
}

// note records packet if it starts a flow.
func (f *flowStartTracker) note(packet []byte) {
	if f == nil || !flowStartKeep.Load() || !isFlowStart(packet) {
		return
	}
	now := time.Now().UnixNano()
	f.mu.Lock()
	f.slots[f.next].n, f.slots[f.next].at = f.wireLen(len(packet)), now
	f.next = (f.next + 1) % flowStartSlots
	f.mu.Unlock()
	f.pending.Add(1)
}

// match reports whether a WireGuard message of length n is a noted flow-start packet, and consumes the note.
func (f *flowStartTracker) match(n int) bool {
	if f == nil || f.pending.Load() <= 0 {
		return false
	}
	oldest := time.Now().Add(-flowStartWindow).UnixNano()
	f.mu.Lock()
	defer f.mu.Unlock()
	for i := range f.slots {
		s := &f.slots[i]
		if s.n == 0 {
			continue
		}
		if s.at < oldest {
			s.n = 0
			f.pending.Add(-1)
			continue
		}
		if s.n == n {
			s.n = 0
			f.pending.Add(-1)
			return true
		}
	}
	return false
}

// keepEnvelope decides whether a Data envelope carrying the WireGuard message payload is exempt from drops.
func (m *carrierManager) keepEnvelope(payload []byte) bool {
	if !flowStartKeep.Load() || len(payload) < 4 {
		return false
	}
	switch binary.LittleEndian.Uint32(payload) {
	case device.MessageInitiationType, device.MessageResponseType, device.MessageCookieReplyType:
		return true
	case device.MessageTransportType:
		if m.starts.match(len(payload)) {
			m.starts.kept.Add(1)
			return true
		}
	}
	return false
}

// keepWriter is a carrier whose send queue honours the flow-start exemption.
type keepWriter interface {
	// writeKeep is writePacket for a flow-start envelope; eligible as in writeBypassEligible.
	writeKeep(envelope []byte, eligible bool) error
}

// isFlowStart reports an inner IP packet that opens a flow: a TCP SYN, a UDP datagram to port 53, or a QUIC long
// header packet (Initial or Handshake) to UDP 443.
func isFlowStart(packet []byte) bool {
	if len(packet) < 20 {
		return false
	}
	var proto byte
	var l4 []byte
	switch packet[0] >> 4 {
	case 4:
		ihl := int(packet[0]&0x0f) * 4
		if ihl < 20 || len(packet) < ihl || binary.BigEndian.Uint16(packet[6:8])&0x1fff != 0 {
			return false // a later fragment carries no header
		}
		proto, l4 = packet[9], packet[ihl:]
	case 6:
		if len(packet) < 40 {
			return false
		}
		proto, l4 = packet[6], packet[40:] // extension headers are not followed
	default:
		return false
	}
	switch proto {
	case 6: // TCP
		return len(l4) >= 14 && l4[13]&0x02 != 0
	case 17: // UDP
		if len(l4) < 9 {
			return false
		}
		dst := binary.BigEndian.Uint16(l4[2:4])
		if dst == 53 {
			return true
		}
		return dst == 443 && l4[8]&0xc0 == 0xc0
	}
	return false
}
