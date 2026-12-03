package pathclass

import (
	"math"
	"time"
)

// Grid is the search space of TR1: every combination is a candidate. Its values must lie inside the throttle
// module's fixed ranges (suspect loss 1–10 %, minLost 5–50, min packets 100–5000), so the winner can ship as a
// module.
type Grid struct {
	SuspectLoss []float64
	MinLost     []uint64
	MinPackets  []uint64
}

// DefaultGrid is the grid of cmd/cuven-throttle-train.
func DefaultGrid() Grid {
	g := Grid{MinLost: []uint64{5, 8, 10, 15, 20, 30, 50}, MinPackets: []uint64{100, 200, 300, 500}}
	for l := 0.010; l <= 0.1+1e-9; l += 0.001 {
		g.SuspectLoss = append(g.SuspectLoss, math.Round(l*1000)/1000)
	}
	return g
}

// Constraint is what a candidate must not do worse than the baseline: TR1 may only replace R1 if it adds no false
// suspicion on clean paths beyond MaxFalseSuspect (or the baseline's, whichever is larger) and moves no queue window
// to a new source port.
type Constraint struct {
	MaxFalseSuspect float64
}

// Tuned is a tuning result.
type Tuned struct {
	Rule     Rule
	Score    Score
	Baseline Score
}

// Tune returns the candidate of g with the lowest miss rate on windows that meets c against R1, ties broken towards
// the larger SuspectLoss and MinLost (the more conservative rule). ShapedDelay stays R1's. If no candidate beats R1,
// R1 is returned: the rule ships only if it is better (DESIGN12 rule R).
func Tune(windows []Labelled, g Grid, c Constraint) Tuned {
	base := Evaluate(R1, windows)
	limit := max(c.MaxFalseSuspect, base.FalseSuspectRate())
	best := Tuned{Rule: R1, Score: base, Baseline: base}
	for _, loss := range g.SuspectLoss {
		for _, minLost := range g.MinLost {
			for _, minPackets := range g.MinPackets {
				r := Rule{SuspectLoss: loss, MinLost: minLost, MinPackets: minPackets, ShapedDelay: R1.ShapedDelay}
				s := Evaluate(r, windows)
				if s.Missed >= base.Missed || s.FalseSuspectRate() > limit || s.QueueLoss > base.QueueLoss {
					continue
				}
				if better(s, r, best.Score, best.Rule) {
					best.Rule, best.Score = r, s
				}
			}
		}
	}
	return best
}

// better orders candidates: fewer misses, then fewer false suspicions; among rules the windows cannot tell apart,
// the larger loss threshold (the conservative one), then MinLost and MinPackets closest to their design values
// (DESIGN12 U3: MinLost ≈ 10; R1's 300 packets), so that thin data does not push them to a grid edge.
func better(s Score, r Rule, bs Score, br Rule) bool {
	if s.Missed != bs.Missed {
		return s.Missed < bs.Missed
	}
	if s.FalseSuspect != bs.FalseSuspect {
		return s.FalseSuspect < bs.FalseSuspect
	}
	if r.SuspectLoss != br.SuspectLoss {
		return r.SuspectLoss > br.SuspectLoss
	}
	if d, bd := distance(r.MinLost, designMinLost), distance(br.MinLost, designMinLost); d != bd {
		return d < bd
	}
	return distance(r.MinPackets, R1.MinPackets) < distance(br.MinPackets, R1.MinPackets)
}

// designMinLost is DESIGN12 U3's MinLost.
const designMinLost = 10

func distance(a, b uint64) uint64 {
	if a > b {
		return a - b
	}
	return b - a
}

// Detection is when a cell's throttling is first acted on: the end of the first window after which the controller's
// suspicion (at least 2 suspect windows among the last 3) holds with a window suspect for loss. Zero means never.
func Detection(r Rule, cell []Labelled) time.Duration {
	var at time.Duration
	var last [3]Verdict
	for i, l := range cell {
		at += l.Window.Elapsed
		copy(last[1:], last[:2])
		last[0] = r.Assess(l.Window)
		suspect, loss := 0, false
		for _, v := range last[:min(i+1, 3)] {
			if v.Suspect {
				suspect++
			}
			loss = loss || v.Loss
		}
		if suspect >= 2 && loss {
			return at
		}
	}
	return 0
}
