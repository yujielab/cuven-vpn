package cuventransport

import "github.com/quic-go/quic-go"

// DESIGN17 E4, the relay's hook: a session granted a downlink controller (NEG tcc: 断路器; bb3: BBRv3) gets it on its
// QUIC connection right after authorization, through quic-go patch 19's Conn.SetCongestionControl. The grant is
// sent only if the switch succeeded: a failed switch leaves the connection's controller as it was (the relay-wide
// -quic-cc, NewReno by default) and withdraws the bit from Relay-X, so the client never believes in a controller
// the relay is not running. Sessions that asked for nothing are not touched. Only HTTPS/3 sessions are granted a
// downlink controller at all (negotiateCarrier).

// DownlinkSwitch applies controller (NegTCC or NegBB3) to an authorized session's connection. cuven-wg-relay sets it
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
	if DownlinkSwitch != nil && DownlinkSwitch(conn, controller) == nil {
		return granted, headers
	}
	granted.bits &^= downlinkCC
	headers.x = relayExtrasHeader(h.negotiation, granted.bits)
	return granted, headers
}
