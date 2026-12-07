package cuventransport

import (
	"errors"
	"sync/atomic"

	"github.com/quic-go/quic-go"
)

// DESIGN17 E4, the relay's hook: a session granted a downlink controller (NEG tcc: 断路器; bb3: BBRv3) gets it on its
// QUIC connection right after authorization, through quic-go patch 19's Conn.SetCongestionControl. The grant is
// sent only if the switch succeeded: a failed switch leaves the connection's controller as it was (the relay-wide
// -quic-cc, NewReno by default) and withdraws the bit from Relay-X, so the client never believes in a controller
// the relay is not running. Sessions that asked for nothing are not touched. Only HTTPS/3 sessions are granted a
// downlink controller at all (negotiateCarrier).

// DownlinkSwitch applies controller (NegTCC or NegBB3) to an authorized session's connection. Contract: it is all or
// nothing. When it returns an error or panics, the connection must still run the controller it had before the call
// (patch 19's Conn.SetCongestionControl promises the same; third_party/quic-go/CUVEN.md row 19), because the relay
// then withdraws the grant and the session goes on with that controller. cuven-wg-relay sets it
// once patch 19 is in the fork (with agile's -tunnel-cc-allow deciding the offer); while it is nil every downlink
// grant is withdrawn, since no controller can be switched. Set it before the relay starts.
var DownlinkSwitch func(conn *quic.Conn, controller NegBit) error

// applyDownlinkCC switches conn to the downlink controller granted, if any, and returns the grant and headers to
// send: unchanged when the switch succeeded or nothing was granted, without the downlink bits otherwise.
func (h *relayHub) applyDownlinkCC(conn *quic.Conn, granted grant, headers relayHeaders) (grant, relayHeaders) {
	want := granted.bits & downlinkCC
	if want == 0 {
		return granted, headers
	}
	controller := NegTCC
	if want.Has(NegBB3) {
		controller = NegBB3
	}
	if DownlinkSwitch != nil && switchDownlink(conn, controller) == nil {
		if controller == NegBB3 {
			h.counters.add(func(c *RelayCounters) *atomic.Uint64 { return &c.CarrierDownlinkBBR3 })
		} else {
			h.counters.add(func(c *RelayCounters) *atomic.Uint64 { return &c.CarrierDownlinkBreaker })
		}
		return granted, headers
	}
	h.counters.add(func(c *RelayCounters) *atomic.Uint64 { return &c.CarrierDownlinkWithdrawn })
	granted.bits &^= downlinkCC
	headers.x = relayExtrasHeader(h.negotiation, granted.bits)
	return granted, headers
}

var errDownlinkSwitch = errors.New("downlink controller switch panicked")

// switchDownlink calls DownlinkSwitch with a panic counted as a failed switch: the session was already authorized
// (and exempted from eviction), so a panic left to the HTTP/3 handler's recovery would skip every close and leave the
// connection open until the client idles out.
func switchDownlink(conn *quic.Conn, controller NegBit) (err error) {
	defer func() {
		if recover() != nil {
			err = errDownlinkSwitch
		}
	}()
	return DownlinkSwitch(conn, controller)
}
