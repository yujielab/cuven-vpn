// Package pmtufit keeps an inner QUIC connection's packet size within a tunnel carrier's datagram room (rome-mtu;
// shared by both protocols).
//
// A carrier that tunnels UDP payloads has a room: the largest payload one of its
// datagrams carries whole. A payload over the room still arrives (Rome sends it in a capsule on a stream, Solomon's
// UDP-TERM splits it), but less efficiently, and an inner QUIC connection's path MTU search (DPLPMTUD, RFC 8899)
// cannot tell: its probe arrives, so it adopts a size the carrier only carries the slow way.
//
// Fit lets a carrier drop the probes that would cross the room, as a real path with that MTU drops them, so the
// inner connection settles on the largest size that travels in one datagram. It never drops a size the flow already
// uses: a DPLPMTUD sender adopts a size only after a probe of it is acknowledged, so dropping a probe costs the
// sender one probe, never data. Every other payload passes:
//
//   - flows that did not begin with a QUIC v1 or v2 long header (not QUIC: their sizes are the application's);
//   - long-header packets (the handshake's sizes are fixed before any probe);
//   - a payload no larger than the largest one passed on the flow so far (when the room shrinks, the sizes in use
//     still pass and take the carrier's slow way: never a black hole);
//   - every payload after fitDropBudget drops in fitDropWindow, so a QUIC sender that skips DPLPMTUD and sends
//     large packets straight away loses at most that many.
//
// It adds nothing to the wire: a dropped probe is a datagram not sent.
package pmtufit

import (
	"encoding/binary"
	"time"
)

// Fit is one flow's state in one direction (see the package comment).
type Fit struct {
	started, quic bool
	max           int
	drops         int
	window        time.Time
}

const (
	// fitDropBudget matches DPLPMTUD's MAX_PROBES (RFC 8899 §5.1.2; quic-go's maxLostMTUProbes).
	fitDropBudget = 3
	fitDropWindow = 10 * time.Second
)

// now is the clock (tests replace it).
var now = time.Now

// Drop reports whether payload, about to leave on a carrier whose room is now room bytes of payload, is a probe
// to drop. It records the payload otherwise. A Fit belongs to one flow and one direction; it is not safe for
// concurrent use.
func (f *Fit) Drop(payload []byte, room int) bool {
	n := len(payload)
	if !f.started {
		f.started = true
		f.quic = isQUICLongHeader(payload)
	}
	if n <= f.max {
		return false
	}
	if f.quic && room > 0 && n > room && payload[0]&0xc0 == 0x40 {
		if t := now(); t.Sub(f.window) >= fitDropWindow {
			f.window, f.drops = t, 0
		}
		if f.drops < fitDropBudget {
			f.drops++
			return true
		}
	}
	f.max = n
	return false
}

// isQUICLongHeader reports a QUIC v1 (RFC 9000) or v2 (RFC 9369) long header packet.
func isQUICLongHeader(b []byte) bool {
	if len(b) < 7 || b[0]&0xc0 != 0xc0 {
		return false
	}
	v := binary.BigEndian.Uint32(b[1:5])
	return v == 0x00000001 || v == 0x6b3343cf
}
