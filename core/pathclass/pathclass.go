// Package pathclass is the throttle path lab's runtime half (DESIGN12 U3, N3): the integer sketch of one closed
// assessment window, the rules that read it (R1, today's thresholds, and TR1, the re-tuned rule), the U3 classifier
// and the metrics the lab scores them with. It is a leaf: the standard library and core/tinynn (itself a
// standard-library leaf) only; no clock, socket, timer or storage. The Cuven Sim
// (core/internal/sim, tag sim) produces labelled windows; cmd/cuven-throttle-train tunes TR1 on them.
package pathclass

import "time"

// Window is the counters of one closed QUIC window, as the throttle controller reads them: deltas over the window
// (packets sent and declared lost by the client, packets received and seen missing by it, bytes both ways) and the
// RTT estimates at its end. Nothing in it names an address, a site or a payload.
type Window struct {
	Elapsed           time.Duration
	Sent, Lost        uint64
	Received, Missing uint64
	Bytes             uint64
	SRTT, MinRTT      time.Duration
}

// Verdict is how a rule reads one window. Loss marks a window suspect for its loss (a new source port may follow);
// Suspect also covers a shaped window (RTT inflation alone).
type Verdict struct {
	Suspect, Loss bool
}

// Rule is a window rule's parameters. The zero MinLost is today's rule R1.
type Rule struct {
	// SuspectLoss is the loss ratio, either direction, of a suspect window.
	SuspectLoss float64
	// MinPackets is how many packets a direction needs before its loss counts.
	MinPackets uint64
	// MinLost (TR1) is how many lost packets a direction needs besides MinPackets; 0 keeps R1.
	MinLost uint64
	// ShapedDelay: a window is shaped when SRTT ≥ max(2·MinRTT, MinRTT + ShapedDelay).
	ShapedDelay time.Duration
}

// R1 is today's rule (core/wg healthConfig.assess with the built-in throttle parameters).
var R1 = Rule{SuspectLoss: 0.02, MinPackets: 300, ShapedDelay: 100 * time.Millisecond}

// TR1 is the re-tuned rule: cmd/cuven-throttle-train on testdata/realtime-2026-12-02.jsonl, 81 windows of 10 s from
// the real-time harness (TestPerfThrottleWindows, nine cells, one run each); TestTR1Reproduces re-derives it. It
// marks every window of the four policers (1, 2, 5 and 10 Mbit/s; R1 misses all of the 10 Mbit/s one, whose loss
// is 1.2–1.3 %) and none of the clean or 0.3 %-loss windows. Its margin is thin: a line with 1 % random loss reads
// 0.9–1.1 %; TR1 marked none of those nine windows, but would mark such a line on a worse run. Like R1 it marks
// the 3 %-loss line (Score.LossyLoss). TR1 acts only through a throttle module
// that sets it; built in, it is the shadow candidate. The classifier (U3, W4) is what may act inside that band.
//
// Held out on the real stack in the Sim (287 windows, eleven cells, three seeds; cuven-throttle-train -eval): TR1
// misses none of 69 policed windows (R1 27), but marks 3 of 129 clean windows (R1 1), all on a saturated 2 Mbit/s
// line whose drop-tail queue loses 2–3 % with a rising RTT: above DESIGN12's 0.5 % gate, so TR1 does not act by
// default until the classifier separates queue drops from policers.
var TR1 = Rule{SuspectLoss: 0.011, MinPackets: 300, MinLost: 10, ShapedDelay: 100 * time.Millisecond}

// Assess applies r to w exactly as the controller's window assessment does, plus TR1's MinLost.
func (r Rule) Assess(w Window) Verdict {
	upLoss := w.Sent >= r.MinPackets && w.Lost >= r.MinLost && float64(w.Lost) >= r.SuspectLoss*float64(w.Sent)
	downLoss := w.Received >= r.MinPackets && w.Missing >= r.MinLost &&
		float64(w.Missing) >= r.SuspectLoss*float64(w.Received+w.Missing)
	shaped := w.Sent+w.Received >= r.MinPackets && w.MinRTT > 0 && w.SRTT >= max(2*w.MinRTT, w.MinRTT+r.ShapedDelay)
	loss := upLoss || downLoss
	return Verdict{Suspect: loss || shaped, Loss: loss}
}

// Class is a path class (DESIGN12 U3's five classes).
type Class string

// Classes.
const (
	Clean   Class = "clean"   // includes app-limited and jitter
	Queue   Class = "queue"   // a standing queue: a shaper or bloat
	Policed Class = "policed" // a policer (per flow, per IP, UDP only)
	Lossy   Class = "lossy"   // random loss, not a policer
	Held    Class = "held"    // a held or cut flow
)

// Throttled reports whether the class is one the controller should act on with a remedy for loss: a policer.
// Queue windows are suspect but never move to a new source port; lossy and held paths are not throttling.
func (c Class) Throttled() bool { return c == Policed }

// Labelled is a window with its ground truth.
type Labelled struct {
	Cell string
	// Run tells runs of one cell apart (the Sim's seed). Consecutive windows of one cell and run are one sequence;
	// records written before runs were recorded have Run 0, so their sequences split by cell alone.
	Run    uint64
	Class  Class
	Window Window
}

// SameRun reports whether l continues the run of prev (the next window of one sequence).
func (l Labelled) SameRun(prev Labelled) bool { return l.Cell == prev.Cell && l.Run == prev.Run }

// Score is a rule's result on labelled windows.
type Score struct {
	// Policed and Missed count policed windows and those the rule did not mark suspect for loss.
	Policed, Missed int
	// Benign and FalseSuspect count clean windows and those the rule marked suspect.
	Benign, FalseSuspect int
	// Queue and QueueLoss count queue windows and those marked suspect for loss (a pointless migration).
	Queue, QueueLoss int
	// Lossy and LossyLoss count random-loss windows and those marked suspect for loss: not throttling, so a new
	// source port or an A/B there is wasted (reported, not constrained: a policer and random loss of the same rate
	// look alike to a threshold rule).
	Lossy, LossyLoss int
}

// MissRate is the share of policed windows not marked suspect for loss.
func (s Score) MissRate() float64 { return ratio(s.Missed, s.Policed) }

// FalseSuspectRate is the share of clean windows marked suspect.
func (s Score) FalseSuspectRate() float64 { return ratio(s.FalseSuspect, s.Benign) }

func ratio(a, b int) float64 {
	if b == 0 {
		return 0
	}
	return float64(a) / float64(b)
}

// Evaluate scores r on windows.
func Evaluate(r Rule, windows []Labelled) Score {
	var s Score
	for _, l := range windows {
		v := r.Assess(l.Window)
		switch l.Class {
		case Policed:
			s.Policed++
			if !v.Loss {
				s.Missed++
			}
		case Clean:
			s.Benign++
			if v.Suspect {
				s.FalseSuspect++
			}
		case Queue:
			s.Queue++
			if v.Loss {
				s.QueueLoss++
			}
		case Lossy:
			s.Lossy++
			if v.Loss {
				s.LossyLoss++
			}
		}
	}
	return s
}
