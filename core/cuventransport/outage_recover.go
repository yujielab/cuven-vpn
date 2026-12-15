package cuventransport

import (
	"sync/atomic"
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
// listener (visitors, the decoy, probers, Rome sessions) keeps quic-go's backoff: the ceiling is configured for the
// listener and armed per connection once the session is authorized. (Rome's own ceiling, recover-probe-relay, was
// removed in R21; a Rome session's connection is armed for the reactive probe only, rome_recover.go.)
const solomonProbeWindow = 15 * time.Second

// solomonProbeDemand arms (on) or disarms one connection's ceiling; nothing unless the listener has one.
func solomonProbeDemand(conn *quic.Conn, enabled, on bool) {
	if conn != nil && enabled {
		conn.SetProbeDemand(on)
	}
}

// cover-pause-silent (Solomon reconnect track; cuven-wg-relay -cover-pause-silent, HTTPS3Options.CoverPauseSilent, off
// by default): a session's downstream cover is skipped while the client is silent: everything this connection sent
// since the client was last heard comes to half the congestion window, or nothing was heard for
// max(3·SRTT, coverSilenceFloor). Cover is ack-eliciting, so on a live path the client's ACKs keep arriving and the
// count starts over. Without it cover goes on into an outage (in process, about 20 full-size packets in its first
// 300 ms) until the congestion window is full of lost packets, and once the path is back nothing more can be sent
// until a probe is acknowledged: the matrix reconnect cell's second. Cover resumes with the first packet heard from
// the client.
const coverSilenceFloor = 500 * time.Millisecond

// coverSilence remembers the client's packet count and this side's bytes sent when the count last moved.
type coverSilence struct {
	packets atomic.Uint64
	sent    atomic.Uint64
	at      atomic.Int64 // Unix nanoseconds of the last change
}

func (h *https3Relay) coverSilence() *coverSilence {
	if !h.coverPauseSilent {
		return nil
	}
	c := &coverSilence{}
	c.at.Store(time.Now().UnixNano())
	return c
}

// silent reports whether the client is silent; a nil receiver never is.
func (c *coverSilence) silent(stats quic.ConnectionStats, now time.Time) bool {
	if c == nil {
		return false
	}
	if c.packets.Swap(stats.PacketsReceived) != stats.PacketsReceived {
		c.sent.Store(stats.BytesSent)
		c.at.Store(now.UnixNano())
		return false
	}
	return 2*(stats.BytesSent-c.sent.Load()) >= stats.CongestionWindow ||
		now.Sub(time.Unix(0, c.at.Load())) > max(3*stats.SmoothedRTT, coverSilenceFloor)
}

// solomonProbeOnHeard arms the reactive probe (quic-go patch 58; cuven-wg-relay -quic-probe-heard, on by default) on
// the connection of an authorized Cuven Solomon session: the first 1-RTT packet heard from the client while this
// side's PTOs run is answered with one probe at once, instead of at the backed-off timer. Unlike the probe ceiling
// it leaves the timer alone: a client that is silent (a flow blackholed both ways) is probed at quic-go's times and
// in quic-go's number. It is not invisible: an active observer who drops only relay → client while the client keeps
// sending sees this relay answer with one probe per PTO interval at once, where stock quic-go waits for its timer
// (README 仍可被观察的信息). Every other connection of the listener (visitors, the decoy, probers) stays as
// upstream: the listener's Config.ProbeOnHeard is false and only this call, and Rome's for an admitted Rome
// session (romeProbeOnHeard, rome_recover.go), arm a connection.
func solomonProbeOnHeard(conn *quic.Conn, enabled bool) {
	if conn != nil && enabled {
		conn.SetProbeOnHeard(true)
	}
}
