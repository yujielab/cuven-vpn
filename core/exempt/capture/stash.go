package capture

import (
	"encoding/binary"
	"time"

	"github.com/yujielab/cuven-vpn/core/exempt/internal/tlshello"
)

// A ClientHello with post-quantum key shares is larger than one segment (MSS 1240), and Chrome shuffles its
// extensions, so the SNI may sit in the second segment. Stashes reassemble the first client bytes of a few TCP flows
// while a capture runs (DESIGN6-capture §2.4): at most 16 flows, 8 KiB and 2 s each, in-order segments only.

const (
	maxStashes   = 16
	maxStashSize = 8 << 10
	stashTimeout = 2 * time.Second
)

type flowKey struct {
	src, dst         [16]byte
	srcPort, dstPort uint16
}

type stash struct {
	data    []byte
	nextSeq uint32
	started time.Time
}

type stashes struct {
	flows map[flowKey]*stash
}

// feed adds a tunnel-bound TCP segment. It returns the SNI and done=true once a flow's ClientHello is complete (the
// flow is then forgotten), and done=false while more bytes are needed or the flow is not TLS.
func (s *stashes) feed(key flowKey, packet, payload []byte, now time.Time) (string, bool) {
	seq, ok := tcpSequence(packet)
	if !ok {
		return "", false
	}
	if s.flows == nil {
		s.flows = make(map[flowKey]*stash)
	}
	current, tracked := s.flows[key]
	if !tracked {
		// Only a flow whose first data looks like a TLS handshake record is stashed.
		if len(payload) < 3 || payload[0] != 0x16 || payload[1] != 3 {
			return "", false
		}
		if result, sni := tlshello.Parse(payload); result != tlshello.More {
			return sni, result == tlshello.Done
		}
		s.prune(now)
		if len(s.flows) >= maxStashes {
			return "", false
		}
		s.flows[key] = &stash{data: append([]byte(nil), payload...), nextSeq: seq + uint32(len(payload)), started: now}
		return "", false
	}
	if now.Sub(current.started) > stashTimeout || seq != current.nextSeq {
		if seq != current.nextSeq && seqBefore(seq, current.nextSeq) {
			return "", false // a retransmission
		}
		delete(s.flows, key)
		return "", false
	}
	current.data = append(current.data, payload...)
	current.nextSeq += uint32(len(payload))
	result, sni := tlshello.Parse(current.data)
	switch {
	case result == tlshello.Done:
		delete(s.flows, key)
		return sni, true
	case result == tlshello.Invalid || len(current.data) > maxStashSize:
		delete(s.flows, key)
	}
	return "", false
}

func (s *stashes) prune(now time.Time) {
	for key, st := range s.flows {
		if now.Sub(st.started) > stashTimeout {
			delete(s.flows, key)
		}
	}
}

func seqBefore(a, b uint32) bool { return int32(a-b) < 0 }

// tcpSequence reads the sequence number of an IPv4 or IPv6 TCP packet.
func tcpSequence(packet []byte) (uint32, bool) {
	var transport []byte
	switch packet[0] >> 4 {
	case 4:
		header := int(packet[0]&0x0f) * 4
		if len(packet) < header+20 {
			return 0, false
		}
		transport = packet[header:]
	case 6:
		if len(packet) < 60 {
			return 0, false
		}
		transport = packet[40:]
	default:
		return 0, false
	}
	return binary.BigEndian.Uint32(transport[4:8]), true
}
