package pathclass

import (
	"math"
	"slices"
)

// The baseline classifier of U3 (DESIGN12's "logistic baseline beside it"): one integer linear score over Sketch
// that says whether a window is suspect for loss. It is monotone by construction (weights on MonotoneFeatures are
// never negative) and acts one-sidedly like the classifier will: it may only add a loss suspicion to a window whose
// loss lies in [1 %, the rule's threshold) with at least MinLost lost packets in that direction; the rule's own
// verdicts stand. Training is offline (TrainLinear), in float64; the shipped form is integers.
//
// Result on the real-time windows (TestBaselineLeaveOneCellOut, 2026-12-02): with each cell held out in turn, the
// baseline adds nothing to R1 (9 of 36 policed windows missed either way, all of the 10 Mbit/s policer: the only
// cell whose loss lies in the band, so no training fold has an example of it) and no false suspicion; TR1 misses
// none. By rule R the rule (TR1) is what may ship; the classifier waits for more varied data (more policer rates,
// the Sim once calibrated) and for core/tinynn.

// Linear is a quantized linear classifier: suspect when Σ W[i]·f[i] + Bias > 0.
type Linear struct {
	W    [SketchSize]int32
	Bias int64
}

// Score is the integer score of a sketch.
func (l Linear) Score(f [SketchSize]int16) int64 {
	s := l.Bias
	for i, w := range l.W {
		s += int64(w) * int64(f[i])
	}
	return s
}

// Monotone reports whether every monotone feature has a non-negative weight.
func (l Linear) Monotone() bool {
	for _, i := range MonotoneFeatures {
		if l.W[i] < 0 {
			return false
		}
	}
	return true
}

// Guarded is the rule with the classifier's one-sided addition.
type Guarded struct {
	Rule  Rule
	Model Scorer
	// BandLow is the lowest loss ratio the model may act on (DESIGN12: 1 %).
	BandLow float64
}

// Assess reads the last of windows (oldest first) with the rule and, inside the band, the model.
func (g Guarded) Assess(windows []Window) Verdict {
	w := windows[len(windows)-1]
	v := g.Rule.Assess(w)
	if v.Loss {
		return v
	}
	inBand := func(lost, total uint64) bool {
		if total < g.Rule.MinPackets || lost < max(g.Rule.MinLost, 1) {
			return false
		}
		r := float64(lost) / float64(total)
		return r >= g.BandLow && r < g.Rule.SuspectLoss
	}
	if (inBand(w.Lost, w.Sent) || inBand(w.Missing, w.Received+w.Missing)) && g.Model.Suspect(Sketch(windows)) {
		v.Loss, v.Suspect = true, true
	}
	return v
}

// sequences groups labelled windows into runs: consecutive windows of one cell and run, in order.
func sequences(windows []Labelled) [][]Labelled {
	var out [][]Labelled
	for i, l := range windows {
		if i == 0 || !l.SameRun(windows[i-1]) {
			out = append(out, nil)
		}
		out[len(out)-1] = append(out[len(out)-1], l)
	}
	return out
}

// EvaluateGuarded scores g like Evaluate scores a rule, with each window read in the context of the windows before
// it in its run.
func EvaluateGuarded(g Guarded, windows []Labelled) Score {
	var s Score
	for _, run := range sequences(windows) {
		var ws []Window
		for _, l := range run {
			ws = append(ws, l.Window)
			v := g.Assess(ws)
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
	}
	return s
}

// TrainLinear fits the baseline on labelled windows: logistic regression of "policed" against everything else, by
// projected gradient descent (monotone weights clipped at zero), features scaled by 1/4096, then quantized to
// integers with a scale of 2^24. negativeWeight weights the non-policed windows (above 1 trades misses for false
// suspicions).
func TrainLinear(windows []Labelled, negativeWeight float64, epochs int) Linear {
	type sample struct {
		x [SketchSize]float64
		y float64
		w float64
	}
	var data []sample
	for _, run := range sequences(windows) {
		var ws []Window
		for _, l := range run {
			ws = append(ws, l.Window)
			f := Sketch(ws)
			var s sample
			for i, v := range f {
				s.x[i] = float64(v) / featureMax
			}
			s.y, s.w = 0, negativeWeight
			if l.Class == Policed {
				s.y, s.w = 1, 1
			}
			data = append(data, s)
		}
	}
	var w [SketchSize]float64
	var b float64
	const rate = 0.5
	for range epochs {
		var gw [SketchSize]float64
		var gb, total float64
		for _, s := range data {
			z := b
			for i := range w {
				z += w[i] * s.x[i]
			}
			p := 1 / (1 + math.Exp(-z))
			d := (p - s.y) * s.w
			for i := range w {
				gw[i] += d * s.x[i]
			}
			gb += d
			total += s.w
		}
		for i := range w {
			w[i] -= rate * (gw[i]/total + 1e-3*w[i])
			if slices.Contains(MonotoneFeatures, i) && w[i] < 0 {
				w[i] = 0
			}
		}
		b -= rate * gb / total
	}
	const scale = 1 << 24
	var l Linear
	for i := range w {
		l.W[i] = int32(math.Round(w[i] * scale / featureMax))
	}
	l.Bias = int64(math.Round(b * scale))
	return l
}
