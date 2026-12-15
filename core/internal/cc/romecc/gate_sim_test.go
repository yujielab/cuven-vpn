package romecc

import (
	"testing"
	"time"

	"github.com/quic-go/quic-go/congestion"

	"github.com/yujielab/cuven-vpn/core/internal/cc/solcc"
	"github.com/yujielab/cuven-vpn/core/internal/gatemeter"
)

// Cuven Solomon's gated reliable carriage (NEG rcg, cuventransport/gated_carriage.go) in this package's simulation
// (SIMULATED: sim_test.go says what the model leaves out). The gate (internal/gatemeter) is driven by the real
// senders, as the carrier's writer drives it:
//
//   - an application in front of the sender offers bytes at a rate (in frames, or evenly), or always has more
//     (bulk);
//   - on the DATAGRAM lane the writer is busy when more waits than quic-go's 32-datagram queue takes (the send
//     queue behind it is then not empty); on the stream lane when the stream holds gateStreamBusy unsent bytes,
//     and what exceeds the stream's backlog bound is dropped;
//   - the gate's loss is the sender's own packet counters.
//
// What the model leaves out: the inner sender's reaction. Bulk here always has more to send; a real inner TCP that
// the path's loss has cut below the path's rate does not, and then reads as the application-limited rows do.
type simSource struct {
	rate  float64       // offered bytes per second; 0: bulk
	frame time.Duration // offered in frames this far apart; 0: evenly
	avail float64       // bytes waiting
	at    time.Duration
	meter *gatemeter.Meter
	gated bool
	// Statistics from statsFrom on: time on the stream, time in all, and lane changes.
	statsFrom       time.Duration
	seenAt          time.Duration
	onStream, total time.Duration
	flips           int
}

const (
	gateQUICQueue  = 32       // quic-go's datagram queue: the writer blocks behind it
	gateSendQueue  = 256      // envelopes the send queue holds behind that
	gateStreamBusy = 8 << 10  // cuventransport.GatedStreamBusy
	gateMinBacklog = 16 << 10 // cuventransport.ReliableBacklog's floor and its 5 ms of window
)

func (c *simSource) observe(s *sim, f *simFlow) {
	if c.rate > 0 {
		if c.frame > 0 {
			for ; s.now-c.at >= c.frame; c.at += c.frame {
				c.avail += c.rate * c.frame.Seconds()
			}
		} else {
			c.avail += c.rate * (s.now - c.at).Seconds()
			c.at = s.now
		}
	}
	limit := float64((gateQUICQueue + gateSendQueue) * f.mss)
	busy := c.avail >= float64((gateQUICQueue+1)*f.mss)
	if c.gated {
		limit = gateMinBacklog
		if srtt := f.rtt.SmoothedRTT(); srtt > 0 {
			limit = max(limit, float64(f.ctrl.Window())*(5*time.Millisecond).Seconds()/srtt.Seconds())
		}
		busy = c.avail >= gateStreamBusy
	}
	if c.rate == 0 {
		c.avail = limit // bulk: the inner sender keeps the lane's queue full
		busy = true
	}
	c.avail = min(c.avail, limit)
	now := s.at(s.now)
	c.meter.Busy(now, busy)
	was := c.gated
	c.gated = c.meter.Reliable(now, func() gatemeter.Stats {
		return gatemeter.Stats{Sent: uint64(f.sentPkts), Lost: uint64(f.lostPkts)}
	})
	if s.now >= c.statsFrom {
		if c.seenAt >= c.statsFrom {
			c.total += s.now - c.seenAt
			if was {
				c.onStream += s.now - c.seenAt
			}
			if was != c.gated {
				c.flips++
			}
		}
		c.seenAt = s.now
	}
}

// ready reports whether a packet's worth waits; if not, the sender is application-limited until it does.
func (c *simSource) ready(s *sim, f *simFlow) bool {
	if c.avail >= float64(f.mss) {
		return true
	}
	if al, ok := f.ctrl.(congestion.AppLimitedAware); ok {
		al.OnAppLimited(f.inflight)
	}
	wait := time.Duration((float64(f.mss) - c.avail) / c.rate * float64(time.Second))
	if c.frame > 0 {
		wait = c.at + c.frame - s.now
	}
	s.wake(f, s.now+max(wait, 100*time.Microsecond))
	return false
}

func (c *simSource) took(s *sim, f *simFlow) {
	c.avail -= float64(f.mss)
	c.observe(s, f)
}

// gateBuiltin is wg.SolccBuiltin, the setting both ends' BBRv1 senders run with (the relay's -solomon-cc default).
const gateBuiltin = "drain+drainmax=2+confirm+ltmax=40+ltpolice+ltfast"

// TestGateSimAppLimitedAndBulk: under Solomon's real senders at 3 % and 10 % loss, application-limited flows of
// 0.5, 2 and 4 Mbit/s, offered evenly or in 30 frames a second, are never on the stream after the first 3 s, and
// bulk is on it and stays. The senders are both ends' shipped BBRv1 (solcc.BBRv1 with the built-in setting: the
// relay's download and the client's lossy-path upload) and the loss-tolerant controller with it. Plain BBRv1 (no
// solcc setting; the lab's CUVEN_LAB_OFF=solcc) is here as a bound, not a zero: at 10 % loss it can hold a 2 Mbit/s
// flow below its offered rate for about two seconds once in 30 s, and a sender held back that long is backlogged
// by any measure of its own state; the session is then on the stream for those seconds. (The rule this replaced
// compared the offered rate with the window: a BBR window follows an application-limited flow's own rate, so every
// one of these flows read as backlogged all the time.)
func TestGateSimAppLimitedAndBulk(t *testing.T) {
	const dur, settle = 30 * time.Second, 3 * time.Second
	senders := []struct {
		solRow
		allow float64 // the share of the time an application-limited flow may be on the stream
	}{
		{solRow{"bbr1 built-in", solWith(gateBuiltin, solcc.BBRv1)}, 0},
		{solRow{"losstol built-in", solWith(gateBuiltin, solcc.LossTol)}, 0},
		{solRow{"bbr1 plain", solWith("", solcc.BBRv1)}, 0.10},
	}
	for _, r := range senders {
		for _, loss := range []float64{0.03, 0.10} {
			for _, flow := range []struct {
				name  string
				mbit  float64
				frame time.Duration
			}{
				{"0.5 Mbit/s even", 0.5, 0}, {"2 Mbit/s even", 2, 0}, {"4 Mbit/s even", 4, 0},
				{"0.5 Mbit/s frames", 0.5, 33 * time.Millisecond}, {"2 Mbit/s frames", 2, 33 * time.Millisecond},
				{"4 Mbit/s frames", 4, 33 * time.Millisecond},
				{"bulk", 0, 0},
			} {
				for seed := range uint64(3) {
					src := &simSource{rate: flow.mbit * 1e6 / 8, frame: flow.frame, meter: gatemeter.New(), statsFrom: settle}
					f := &simFlow{name: r.name, ctrl: r.make_(), src: src}
					runSim(simPath{rate: simRate, owd: simOWD, buffer: simBDP, loss: loss}, []*simFlow{f}, dur, seed+1)
					share := float64(src.onStream) / float64(max(src.total, 1))
					t.Logf("%-16s loss %2.0f %% %-18s seed %d: on the stream %5.1f %% of the time, %d changes, goodput %.1f Mbit/s",
						r.name, loss*100, flow.name, seed+1, share*100, src.flips, f.goodput(settle, dur, simRate)*simRate*8/1e6)
					if flow.mbit > 0 && share > r.allow {
						t.Errorf("%s, %.0f %% loss, %s, seed %d: on the stream %.1f %% of the time", r.name, loss*100, flow.name, seed+1, share*100)
					}
					if flow.mbit == 0 && (share < 0.999 || src.flips != 0) {
						t.Errorf("%s, %.0f %% loss, bulk, seed %d: on the stream %.1f %% of the time, %d changes", r.name, loss*100, seed+1, share*100, src.flips)
					}
				}
			}
		}
	}
}
