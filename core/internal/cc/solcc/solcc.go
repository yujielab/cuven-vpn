// Package solcc makes the congestion controllers of Cuven Solomon's HTTPS/3 carrier: the client's upload sender
// (core/wg) and the relay's downlink sender (core/cuventransport, core/cmd/cuven-wg-relay). Without a switch each
// constructor returns exactly what those callers made before: congestion.BBRv1 and losstol.NewQUIC.
//
// The switches are lab and experiment switches, off by default, read when a controller is made (a carrier
// connection made afterwards follows them). Each end reads its own process's switches: on the client they shape
// the upload, on the relay the download. CUVEN_R18_SOLCC is a list separated by "," or "+":
//
//	drain    Low-queue BBRv1: PROBE_BW's drain phase (gain 0.75) lasts until the bytes in flight are down to the
//	         estimated BDP (QUICHE's drain_to_target, quic-go patch 36), so the queue the 1.25 probe built is
//	         emptied once per gain cycle instead of standing. Applies to BBRv1 and to the BBRv1 inside the
//	         loss-tolerant controller; the latter then shows its inner BBRv1 the bytes in flight scaled by the loss
//	         compensation (losstol.Config.ScaleInFlight), so the drain's in-flight test still holds while the
//	         path's random loss is paid back. The throughput track's CUVEN_R18_BBR_LQ=drain=1 is read as this.
//	confirm  An RTT sample within max(1/32 of the minimum RTT, 1 ms) of the minimum renews it, so PROBE_RTT (and
//	         its dip in goodput) is skipped while the path's queue is seen empty anyway (patch 36's
//	         MinRTTConfirm). Meant with drain, which empties the queue every gain cycle.
//	drainmax=K  With drain: the low gain is held for at most K gain-cycle phases past the drain phase (quic-go
//	         patch 47; 1 to 7). Beside a queue-filling flow (CUBIC) the bytes in flight never come down to the BDP,
//	         and an unbounded drain spends 7 phases in 8 at gain 0.75: it then yields half the link on a shallow
//	         buffer. The bound keeps most of the drain's queue reduction where the sender is alone.
//	ltmax=P  The loss-tolerant controller pays back at most P per cent random loss instead of 25 (1 to 50).
//	ltpolice The loss-tolerant controller's policer guard (Cuven Rome's cc-lt-police: losstol.Config.ProbeTest and
//	         PoliceHold): the loss probe resets the floor only on significant evidence, and a reset holds the floor
//	         at the probe's loss for 10 s (doubling to 80 s while resets recur), so a token-bucket policer's drops of
//	         the compensation's excess are not learned and paid back again at once.
//	ltfast   The loss-tolerant controller's floor is the running mean of its first rounds and decays only in rounds
//	         with a standing queue (Rome's FastFloor and DecayOnQueue), so it is learned within a few round trips
//	         and not held under the path's loss.
//	ltbias=P Pace P per cent (at most 5) above the compensated rate (losstol.Config.PaceBias).
//
//	qcap     The queue cap (core/internal/cc/qcap) around the controller, BBRv1 or the loss-tolerant one: while the
//	         path shows a standing queue of the sender's own, the bytes in flight are cut to B × (m+T)/(m+q), T the
//	         target queue, a twelfth of the minimum RTT m (4 to 20 ms); without a queue, and against a queue that
//	         cutting does not drain, the controller is unchanged. With drain the two act on different parts of
//	         BBRv1's queue: drain empties what the 1.25 probe built once per gain cycle, the cap bounds what the
//	         bandwidth filter's overestimate rebuilds between drains. It gives up on every capped round whose queue
//	         stays above the target (qcap.Config.Futile), so ACK aggregation cannot walk it down to its floor.
//	qcap=N   The same with a target of m/N (4 to 32). Measured alone at N=8 on the upload (fieldlab, bloated, n=10):
//	         working latency p50 92.1 ms and p95 105.5 ms against BBRv1-in-losstol's 123.6 and 155.9, goodput equal.
//	         N=12 and the combination with drain are argued, not measured.
//
// The final lab row sets CUVEN_R18_SOLCC=drain+confirm+ltmax=40+ltpolice+ltfast ("+" keeps the value free of commas).
//
// The app's 实验性功能 row "cc-drain" (core/mobile) sets drain and confirm on the client with Set.
package solcc

import (
	"os"
	"strconv"
	"strings"
	"sync/atomic"

	"github.com/quic-go/quic-go/congestion"

	"github.com/yujielab/cuven-vpn/core/internal/cc/losstol"
	"github.com/yujielab/cuven-vpn/core/internal/cc/qcap"
)

// Options are the switches in force.
type Options struct {
	Drain, Confirm bool
	// DrainMax bounds the drain (0: unbounded).
	DrainMax int
	// LTPolice is the loss-tolerant controller's policer guard.
	LTPolice bool
	// LTFast learns the floor fast and decays it only in rounds with a queue (Rome's FastFloor, DecayOnQueue).
	LTFast bool
	// LTBias paces this share above the compensated rate (losstol.Config.PaceBias).
	LTBias float64
	// LTMax is the loss-tolerant controller's MaxLoss (0: its default, 0.25).
	LTMax float64
	// QCap, when above 0, puts the controller under the queue cap with a target queue of the minimum RTT divided
	// by it (qcap.Config.TargetDivisor).
	QCap int
}

// QCapDivisor is the queue cap's target divisor when the token names none.
const QCapDivisor = 12

// set is Set's override (nil: the environment decides).
var set atomic.Pointer[Options]

// Set makes o the switches for controllers made afterwards, whatever the environment says; nil hands them back to
// the environment.
func Set(o *Options) {
	if o == nil {
		set.Store(nil)
		return
	}
	c := *o
	set.Store(&c)
}

// Current returns the switches in force.
func Current() Options {
	if o := set.Load(); o != nil {
		return *o
	}
	return Parse(os.Getenv("CUVEN_R18_SOLCC"), os.Getenv("CUVEN_R18_BBR_LQ"))
}

// Parse reads CUVEN_R18_SOLCC (v) and the throughput track's CUVEN_R18_BBR_LQ (lq; only drain=1 is taken from it).
// Unknown or malformed items are ignored.
func Parse(v, lq string) Options {
	var o Options
	split := func(s string) []string {
		return strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == '+' })
	}
	for _, f := range split(v) {
		k, val, _ := strings.Cut(strings.TrimSpace(f), "=")
		switch k {
		case "drain":
			o.Drain = true
		case "drainmax":
			if n, err := strconv.Atoi(val); err == nil && n >= 1 && n <= 7 {
				o.DrainMax = n
			}
		case "ltpolice":
			o.LTPolice = true
		case "ltfast":
			o.LTFast = true
		case "ltbias":
			if p, err := strconv.ParseFloat(val, 64); err == nil && p > 0 && p <= 5 {
				o.LTBias = p / 100
			}
		case "confirm":
			o.Confirm = true
		case "qcap":
			if val == "" {
				o.QCap = QCapDivisor
			} else if n, err := strconv.Atoi(val); err == nil && n >= 4 && n <= 32 {
				o.QCap = n
			}
		case "ltmax":
			if p, err := strconv.ParseFloat(val, 64); err == nil && p >= 1 && p <= 50 {
				o.LTMax = p / 100
			}
		}
	}
	for _, f := range split(lq) {
		if strings.TrimSpace(f) == "drain=1" {
			o.Drain = true
		}
	}
	return o
}

func (o Options) bbr() congestion.BBROptions {
	return congestion.BBROptions{DrainToTarget: o.Drain, MinRTTConfirm: o.Confirm, DrainMaxRounds: o.DrainMax}
}

// capped returns c under the queue cap when o asks for it. qcap forwards what patch 19 asks of a wrapper, Inner
// and the loss-tolerant controller's ambient loss, so callers that look for those through a wrapper still find
// them.
func (o Options) capped(c congestion.Controller) congestion.Controller {
	if o.QCap <= 0 {
		return c
	}
	return qcap.Wrap(c, qcap.Config{TargetDivisor: o.QCap, Futile: true})
}

// BBRv1 is Solomon's BBRv1: congestion.BBRv1 without a switch.
func BBRv1() congestion.Controller {
	o := Current()
	if !o.Drain && !o.Confirm {
		return o.capped(congestion.BBRv1())
	}
	return o.capped(congestion.BBRv1With(o.bbr()))
}

// LossTol is Solomon's loss-tolerant controller: losstol.NewQUIC without a switch.
func LossTol() congestion.Controller {
	o := Current()
	return o.capped(lossTol(o))
}

// lossTol is the loss-tolerant controller o asks for, without the queue cap.
func lossTol(o Options) congestion.Controller {
	o.QCap = 0
	if (o == Options{}) || losstol.Default.OwnCore {
		return losstol.NewQUIC()
	}
	cfg := losstol.DefaultConfig() // with the loss book's switch (losstol.SetLossBook)
	if o.Drain || o.Confirm {
		b := o.bbr()
		cfg.Inner = func() congestion.Controller { return congestion.BBRv1With(b) }
	}
	if o.Drain {
		cfg.ScaleInFlight = true
	}
	if o.LTPolice {
		cfg.ProbeTest, cfg.PoliceHold = true, true
	}
	if o.LTFast {
		cfg.FastFloor, cfg.DecayOnQueue = true, true
	}
	if o.LTBias > 0 {
		cfg.PaceBias = o.LTBias
	}
	if o.LTMax > 0 {
		cfg.MaxLoss = o.LTMax
	}
	return losstol.NewBBR1(cfg)
}
