package cuventransport

import (
	"time"

	"github.com/quic-go/quic-go"
)

// 断网快速恢复 on the relay (Solomon reconnect track; cuven-wg-relay -quic-probe-ceiling=ms, HTTPS3Options.ProbeCeiling,
// off by default): a QUIC connection that carries an authorized Cuven Solomon CONNECT-UDP session probes a silent
// client every ceiling, for at most solomonProbeWindow from the first unanswered probe, instead of quic-go's doubling
// interval, and answers the first packet heard from the client with a probe at once (quic-go patch 37). The client's
// side is core/wg's SetQUICProbeCeiling.
//
// Why the relay needs it: during an outage the relay keeps sending (downstream cover, a download's data) until its
// congestion window is full of lost packets; once the path is back it can send nothing more until a probe is
// acknowledged, and quic-go's next probe after 10 s of silence is seconds away. Every other connection of the
// listener (visitors, the decoy, probers, a Rome session without recover-probe-relay) keeps quic-go's backoff: the
// ceiling is configured for the listener and armed per connection once the session is authorized. With Rome's
// recover-probe-relay on as well, the listener's ceiling is this one.
const solomonProbeWindow = 15 * time.Second

// solomonProbeDemand arms (on) or disarms one connection's ceiling; nothing unless the listener has one.
func solomonProbeDemand(conn *quic.Conn, enabled, on bool) {
	if conn != nil && enabled {
		conn.SetProbeDemand(on)
	}
}
