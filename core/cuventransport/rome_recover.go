package cuventransport

import (
	"strconv"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"

	"github.com/yujielab/cuven-vpn/core/rome/exp"
)

// probe-heard (built in, R21; the client's side has the same name): the QUIC connection of an admitted Rome session
// answers the first 1-RTT packet heard from the client while this side's probe timeouts run with one probe at once
// (quic-go patch 58), as Cuven Solomon's sessions do (solomonProbeOnHeard, outage_recover.go, where the residual
// tell is described: an observer who drops only relay to client sees one probe per packet heard instead of the
// timer's). The timer is quic-go's: a silent client is probed at quic-go's times and in its number. Every other
// connection of the listener (visitors, the decoy, probers) stays as upstream. It replaces recover-probe-relay, a
// probe every 200 ms into an outage, which was held for that fixed series and is removed.
const romeProbeHeardExp = "probe-heard"

// romeArmProbe is how romeProbeOnHeard arms a connection; tests replace it to see which connections are armed.
var romeArmProbe = func(conn *quic.Conn) { conn.SetProbeOnHeard(true) }

// romeProbeOnHeard arms the reactive probe on the connection of an admitted Rome session.
func romeProbeOnHeard(conn *quic.Conn) {
	if conn != nil && exp.On(romeProbeHeardExp) {
		romeArmProbe(conn)
	}
}

// recover-swift-relay (R18 research prototype, off unless -rome-exp names it): when a session moves to a new
// connection while the old one is still open, the old one is closed romeSwiftWait after its ROME_GOAWAY was handed
// to it, not romeGoAwayWait (1 s). On carrier T a write to a connection whose path stopped blocks; a flow's pump
// holds the flow's write lock inside such a write until the connection closes, and the client's resume of that flow
// on the new connection waits behind it: a second of every carrier T recovery. A healthy old connection takes the
// GOAWAY at once either way; one that cannot take it within romeSwiftWait loses only the courtesy (the client then
// learns of the replacement from the connection's close).
const (
	romeSwiftExp  = "recover-swift-relay"
	romeSwiftWait = 50 * time.Millisecond
)

// coalesce-relay: each carrier Q flow's DATA frame header waits for its payload (quic-go patch 43,
// http3.Stream.SetDeferFrameHeaders), so a write of the destination's bytes does not first send its 2-3 byte header
// in a packet of its own. Without it a paced download sends about one such tiny packet per destination read (about
// 160 a second at 20 Mbit/s), each a sendmsg on the relay, a packet for the client to take and acknowledge. The
// stream's bytes are unchanged; only how they are packed into packets.
const romeCoalesceExp = "coalesce-relay"

// ack-every-relay=KiB (64 to 16384) is romeAckEvery's value: an upload sends one ROME_FLOW_ACK (an ack-eliciting
// packet for the client to take and acknowledge) per that much uplink, besides the acknowledger's 250 ms tick. A
// larger value costs both sides less CPU per GB and lets the client keep more unacknowledged uplink. The client's
// side is ack-every.
const romeAckExp = "ack-every-relay"

// readahead-relay (rome-cpu): a carrier Q flow's upload is read through quic-go patch 44 (http3.Stream.SetReadAhead):
// DATA frame headers are parsed from a read-ahead buffer, and one Read returns every DATA frame that has arrived, so
// the destination gets one write per batch. The product client writes about one TCP segment per DATA frame, so
// without it the relay parses a frame and writes to the destination once per received packet: about twice HY2's
// write syscalls on a 20 Mbit/s upload. The bytes are unchanged; only how many reads and writes carry them.
const romeReadAheadExp = "readahead-relay"

// romeReadAhead applies readahead-relay to a flow's stream before its body is read.
func romeReadAhead(str *http3.Stream) {
	if exp.On(romeReadAheadExp) {
		str.SetReadAhead()
	}
}

// romeAckThreshold is romeAckEvery or the experiment's value.
func romeAckThreshold() uint64 {
	v, ok := exp.Value(romeAckExp)
	if !ok {
		return romeAckEvery
	}
	if n, err := strconv.Atoi(v); err == nil && n >= 64 && n <= 16384 {
		return uint64(n) << 10
	}
	return romeAckEvery
}

// romeReplacedWait is how long a replaced connection has to take its ROME_GOAWAY.
func romeReplacedWait() time.Duration {
	if exp.On(romeSwiftExp) {
		return romeSwiftWait
	}
	return romeGoAwayWait
}
