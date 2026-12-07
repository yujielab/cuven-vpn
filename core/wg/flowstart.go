package wg

import (
	"encoding/binary"
	"sync"
	"sync/atomic"
)

// Flow-start padding (DESIGN19 §2.3 FP-A, 2026-12 Solomon push; on by default): an encapsulated TLS handshake shows
// on the carrier as the inner flow's first few datagrams (SYN, then a ClientHello of a size typical of its library).
// The device's first flowStartPackets data-carrying packets of each new TCP connection are padded, before WireGuard
// encrypts them, to the tunnel MTU: trailing bytes after the IP total length, which the receiving WireGuard trims
// (wireguard-go's receive path cuts every packet to its IP header's length), so the inner TCP never sees them. The
// cost is a few full-size packets per new connection, upload only.

// flowStartPackets is how many data-carrying packets of a new TCP connection are padded.
const flowStartPackets = 3

// flowStartMax bounds the connections tracked at once; beyond it, the table is cleared (padding is best effort).
const flowStartMax = 4096

var flowStartOn atomic.Bool

func init() { flowStartOn.Store(true) }

// SetFlowStartPadding turns flow-start padding on or off (tunnels opened afterwards and the running one).
func SetFlowStartPadding(on bool) { flowStartOn.Store(on) }

type flowKey struct {
	addrs [32]byte
	ports uint32
	v6    bool
}

type flowStart struct {
	mu    sync.Mutex
	flows map[flowKey]uint8
}

// pad returns packet, or a padded copy of it up to mtu bytes when it is one of the first data-carrying packets of a
// TCP connection the device opened.
func (f *flowStart) pad(packet []byte, mtu int) []byte {
	if !flowStartOn.Load() || len(packet) >= mtu {
		return packet
	}
	key, flags, payload, ok := flowStartTCP(packet)
	if !ok {
		return packet
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.flows == nil {
		f.flows = make(map[flowKey]uint8)
	}
	const syn, ack, fin, rst = 0x02, 0x10, 0x01, 0x04
	switch {
	case flags&syn != 0 && flags&ack == 0:
		if len(f.flows) >= flowStartMax {
			clear(f.flows)
		}
		f.flows[key] = flowStartPackets
		return packet
	case flags&(fin|rst) != 0:
		delete(f.flows, key)
		return packet
	case payload == 0:
		return packet
	}
	left, tracked := f.flows[key]
	if !tracked {
		return packet
	}
	if left <= 1 {
		delete(f.flows, key)
	} else {
		f.flows[key] = left - 1
	}
	out := make([]byte, mtu)
	copy(out, packet)
	return out
}

// flowStartTCP parses an IPv4 or IPv6 TCP packet (no IPv6 extension headers): its flow key, TCP flags and payload length.
func flowStartTCP(p []byte) (key flowKey, flags byte, payload int, ok bool) {
	var l4 []byte
	switch p[0] >> 4 {
	case 4:
		if len(p) < 20 || p[9] != 6 {
			return key, 0, 0, false
		}
		ihl := int(p[0]&0x0f) * 4
		total := int(binary.BigEndian.Uint16(p[2:4]))
		if ihl < 20 || total > len(p) || total < ihl+20 {
			return key, 0, 0, false
		}
		copy(key.addrs[:], p[12:20])
		l4 = p[ihl:total]
	case 6:
		if len(p) < 40 || p[6] != 6 {
			return key, 0, 0, false
		}
		total := 40 + int(binary.BigEndian.Uint16(p[4:6]))
		if total > len(p) || total < 60 {
			return key, 0, 0, false
		}
		copy(key.addrs[:], p[8:40])
		key.v6 = true
		l4 = p[40:total]
	default:
		return key, 0, 0, false
	}
	off := int(l4[12]>>4) * 4
	if off < 20 || off > len(l4) {
		return key, 0, 0, false
	}
	key.ports = binary.BigEndian.Uint32(l4[0:4])
	return key, l4[13], len(l4) - off, true
}
