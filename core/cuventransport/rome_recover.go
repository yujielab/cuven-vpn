package cuventransport

import (
	"strconv"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"

	"github.com/yujielab/cuven-vpn/core/rome/exp"
)

// recover-probe-relay[=ms] (R18 research prototype, off unless -rome-exp names it; the client's side is
// romeclient's recover-probe): the relay's QUIC connections that carry a Rome session keep probing a silent client
// every ms (200) for at most romeProbeWindow after the first unanswered probe, instead of quic-go's doubling
// interval, and answer the first packet heard from the client with a probe at once (quic-go patch 37). A download
// then goes on within a probe interval of the path's return, not at the next doubled probe. Every other connection
// of the listener (Cuven Solomon, visitors) keeps quic-go's backoff: the ceiling is configured for the listener and
// armed per connection, when the session request is authorized.
const (
	romeProbeExp     = "recover-probe-relay"
	romeProbeDefault = 200 * time.Millisecond
	romeProbeWindow  = 10 * time.Second
)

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

// romeProbeCeiling is the experiment's interval and whether it is on.
func romeProbeCeiling() (time.Duration, bool) {
	v, ok := exp.Value(romeProbeExp)
	if !ok {
		return 0, false
	}
	if n, err := strconv.Atoi(v); err == nil && n >= 50 && n <= 5000 {
		return time.Duration(n) * time.Millisecond, true
	}
	return romeProbeDefault, true
}

// romeProbeDemand arms or disarms the ceiling on one connection; nothing without the experiment.
func romeProbeDemand(conn *quic.Conn, on bool) {
	if conn != nil && exp.On(romeProbeExp) {
		conn.SetProbeDemand(on)
	}
}
