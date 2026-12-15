// Package romecc makes the congestion controllers of Cuven Rome's carrier Q connections: the relay's downlink sender
// (-rome-quic-cc) and, with an experiment switch, the client's uplink sender. bbrq, bbr1 and newreno are the fork's
// own senders; losstol is Rome's loss-tolerant flavour: BBRv1 that pays the path's random loss back (losstol.BBR1).
//
// Every choice beyond the sender's name is an experiment switch (core/rome/exp), off unless named, read when a
// controller is made:
//
//	cc-rttconfirm    BBRv1 (bbr1, bbrq, losstol): an RTT sample within max(1/32 of the minimum RTT, 1 ms) of the
//	                 minimum renews its timestamp, so PROBE_RTT is skipped while the path's queue is seen empty
//	                 anyway (quic-go patch 36). The minimum itself only ever falls.
//	cc-drain         BBRv1: PROBE_BW's drain phase lasts until the bytes in flight are down to the BDP (QUICHE's
//	                 drain_to_target), so a queue the sender built is emptied once per gain cycle.
//	cc-qcap          bbrq, bbr1 and losstol: the queue cap (core/internal/cc/qcap, Cuven Solomon's -downlink-queue-cap):
//	                 while the path shows a standing queue of the sender's own making, the bytes in flight are cut
//	                 to hold it at about an eighth of the minimum RTT; with no queue the sender is untouched.
//	cc-lt-plain      losstol is the controller Cuven Solomon's TCP-TERM has (losstol.NewQUIC: over plain BBRv1,
//	                 learning from every queue-free round, decaying every round), for an A/B against Rome's.
//	cc-lt-probe=N    losstol: the uncompensated loss probe runs one round in N instead of one in 16; 0: never.
//	cc-lt-ptest      losstol: the loss probe resets the floor only on significant evidence (a binomial test against
//	                 the floor, losstol.Config.ProbeTest) instead of whenever one probe's loss is under half the
//	                 floor, which at 3 % loss reset a true floor about one verdict in ten.
//	cc-lt-police     losstol, the policer guard (implies cc-lt-ptest): a loss probe that resets the floor also holds it
//	                 at the probe's loss for 10 s, doubling up to 80 s while resets recur, so the policer's drops of
//	                 the compensation's excess are not learned and paid back again at once.
//	cc-lt-bias=P     losstol: pace P per cent above the compensated rate (at most 5), which keeps a few
//	                 milliseconds queued against random shortfalls of arrivals; meant with cc-drain.
//	cc-lt-max=P      losstol: pay back at most P per cent loss instead of 25 (1 to 50).
package romecc

import (
	"strconv"

	"github.com/quic-go/quic-go/congestion"

	"github.com/yujielab/cuven-vpn/core/internal/cc/losstol"
	"github.com/yujielab/cuven-vpn/core/internal/cc/qcap"
	"github.com/yujielab/cuven-vpn/core/rome/exp"
)

// The senders' names, as -rome-quic-cc and the up-cc experiment take them.
const (
	BBRQ    = "bbrq"
	BBR1    = "bbr1"
	NewReno = "newreno"
	LossTol = "losstol"
)

// Names lists the senders for a flag's help and its error.
const Names = "bbrq, bbr1, newreno or losstol"

// Valid reports whether name is a sender.
func Valid(name string) bool {
	switch name {
	case BBRQ, BBR1, NewReno, LossTol:
		return true
	}
	return false
}

// New returns a new controller for the sender name with the experiment switches in force; an unknown name is bbrq,
// Rome's default.
func New(name string) congestion.Controller {
	c := newSender(name)
	if name != NewReno && exp.On("cc-qcap") {
		c = qcap.Wrap(c, qcap.Config{Futile: true})
	}
	return c
}

// Switched reports whether a switch in force changes BBRv1 itself, so that bbr1 is no longer the fork's BBRv1.
func Switched() bool { return exp.On("cc-rttconfirm") || exp.On("cc-drain") || exp.On("cc-qcap") }

func newSender(name string) congestion.Controller {
	switch name {
	case NewReno:
		return congestion.NewReno()
	case BBR1:
		return bbr(0)
	case LossTol:
		return lossTolerant()
	}
	return bbr(probeRTTGain)
}

// probeRTTGain is bbrq's: PROBE_RTT keeps 0.75 of the BDP in flight (quic-go patch 29).
const probeRTTGain = 0.75

// bbr is BBRv1 with PROBE_RTT at gain of the BDP (0: BBRv1's four packets). Without a switch it is exactly
// congestion.BBRv1 or congestion.BBRv1BDPProbe.
func bbr(gain float64) congestion.Controller { return bbrWith(gain, Options{}) }

// Options turn on switches of the experiment set for one controller, whatever the set says (solomon-goodput: a
// Solomon relay's TCP-TERM downlink, cuventransport/solomon_goodput.go, which runs without -rome-exp).
type Options struct {
	RTTConfirm bool // as cc-rttconfirm
	Drain      bool // as cc-drain
	// SolomonBook: the loss book's switch is Cuven Solomon's (losstol.SetLossBook: -solomon-lossbook, the
	// client's "lossbook"), not Rome's cc-lossbook. For Solomon's sessions that run this controller
	// (CUVEN_R18_TRMCC=rome): each protocol's opt-out reaches its own senders.
	SolomonBook bool
}

func bbrWith(gain float64, o Options) congestion.Controller {
	return congestion.BBRv1With(congestion.BBROptions{
		ProbeRTTGain:  gain,
		MinRTTConfirm: o.RTTConfirm || exp.On("cc-rttconfirm"),
		DrainToTarget: o.Drain || exp.On("cc-drain"),
	})
}

// NewLossTolerant is New(LossTol) with o's switches on as well.
func NewLossTolerant(o Options) congestion.Controller {
	c := lossTolerantWith(o)
	if exp.On("cc-qcap") {
		c = qcap.Wrap(c, qcap.Config{Futile: true})
	}
	return c
}

// lossTolerant is Rome's losstol: losstol.BBR1 over bbrq, which pays the random loss of queue-free rounds back by
// pacing at BBRv1's rate over 1 − floor, floor capped at 25 %. It differs from Cuven Solomon's (losstol.NewQUIC) in
// four ways, each from the simulation in this package (sim_test.go):
//   - the inner BBRv1 is bbrq, whose PROBE_RTT costs a quarter of the line for 200 ms instead of nearly all of it;
//   - the inner BBRv1 sees the bytes in flight scaled down by the compensation, so its own in-flight tests still
//     hold (with bbrq's PROBE_RTT window they would not: PROBE_RTT lasted until the next loss probe);
//   - the floor never learns from STARTUP, DRAIN, PROBE_RTT, PROBE_BW's probe or the round after each: over a buffer
//     shallower than a probe's overshoot the floor otherwise learns the sender's own loss (10 % paid back on a clean
//     path in the simulation's 20 kB buffer);
//   - the floor decays only in rounds with a standing queue, where it cannot be learned, not in every round, which
//     held it under the measured loss (by 11 % of it with the rule above) and the goodput under the line's.
func lossTolerant() congestion.Controller { return lossTolerantWith(Options{}) }

func lossTolerantWith(o Options) congestion.Controller {
	noBook := !exp.On("cc-lossbook") // built in; cc-lossbook=off is the learning before R21
	if o.SolomonBook {
		noBook = losstol.DefaultConfig().NoLossBook
	}
	if exp.On("cc-lt-plain") {
		// Solomon's controller for a Rome session: its configuration, but Rome's loss-book switch (NewQUIC would
		// read Solomon's).
		cfg := losstol.Default
		cfg.NoLossBook = noBook
		if cfg.OwnCore {
			return losstol.New(cfg)
		}
		return losstol.NewBBR1(cfg)
	}
	cfg := losstol.Config{
		Inner:         func() congestion.Controller { return bbrWith(probeRTTGain, o) },
		ScaleInFlight: true,
		PhaseAware:    true,
		DecayOnQueue:  true,
		FastFloor:     true,
		ProbeTest:     exp.On("cc-lt-ptest") || exp.On("cc-lt-police"),
		PoliceHold:    exp.On("cc-lt-police"),
		NoLossBook:    noBook,
	}
	if v, ok := exp.Value("cc-lt-probe"); ok {
		if n, err := strconv.Atoi(v); err == nil && n >= 2 && n <= 1<<20 {
			cfg.ProbeEvery = n
		} else if err == nil && n == 0 {
			cfg.ProbeEvery = -1
		}
	}
	if v, ok := exp.Value("cc-lt-bias"); ok {
		if p, err := strconv.ParseFloat(v, 64); err == nil && p > 0 && p <= 5 {
			cfg.PaceBias = p / 100
		}
	}
	if v, ok := exp.Value("cc-lt-max"); ok {
		if p, err := strconv.ParseFloat(v, 64); err == nil && p >= 1 && p <= 50 {
			cfg.MaxLoss = p / 100
		}
	}
	return losstol.NewBBR1(cfg)
}
