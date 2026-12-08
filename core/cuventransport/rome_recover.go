package cuventransport

import (
	"strconv"
	"time"

	"github.com/quic-go/quic-go"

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
