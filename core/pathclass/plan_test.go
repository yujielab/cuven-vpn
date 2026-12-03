package pathclass

import (
	"math"
	"testing"
	"time"
)

func TestCostModel(t *testing.T) {
	tl := DefaultTimeline()
	persistent := Mechanism{Weight: 1, Class: Policed, Gain: GainHigh, TCPGain: 4}
	// Doing nothing against a persistent policer costs the whole hour at a fifth of the rate TCP would give.
	nothing := tl.Cost(persistent, Choice{})
	if nothing < 3600*0.7 || nothing > 3600*0.8 {
		t.Fatalf("nothing: %v", nothing)
	}
	// A TCP A/B first is much cheaper; a port change that cures is cheapest.
	tcp := tl.Cost(persistent, Choice{Order: []string{RemedyTCP}})
	if tcp >= nothing/4 {
		t.Fatalf("TCP: %v against %v", tcp, nothing)
	}
	cured := persistent
	cured.PortCures = true
	if port := tl.Cost(cured, Choice{Order: []string{RemedyPort, RemedyTCP}}); port >= tcp {
		t.Fatalf("a curing port change %v, TCP %v", port, tcp)
	}
	// A clean path costs nothing whatever the plan (nothing is detected).
	clean := Mechanism{Weight: 1, Class: Clean, Gain: GainLow, TCPGain: 1, Lasts: time.Nanosecond}
	if c := tl.Cost(clean, TodayChoice(Policed)); c > 1e-9 {
		t.Fatalf("clean: %v", c)
	}
	// A losing A/B on a bloated line costs about its trial and two switches.
	bloat := Mechanism{Weight: 1, Class: Queue, Gain: GainLow, TCPGain: 0.9}
	withAB, without := tl.Cost(bloat, TodayChoice(Queue)), tl.Cost(bloat, Choice{})
	if d := withAB - without; d < 3 || d > 30 {
		t.Fatalf("a losing A/B costs %v", d)
	}
}

func TestSolve(t *testing.T) {
	tl := DefaultTimeline()
	// Solved on one sample of the spread library, judged on another.
	cells := Solve(Spread(Library(), 200, 1), tl)
	for _, c := range cells {
		t.Logf("%-8s %-5s %v return %v: %.0f s/h (today %.0f)", c.Class, c.Gain, c.Choice.Order, c.Choice.Return, c.Cost, c.TodayCost)
		if c.Cost > c.TodayCost {
			t.Errorf("%s/%s worse than today", c.Class, c.Gain)
		}
		if c.Class == Clean && len(c.Choice.Order) > 0 {
			t.Errorf("a remedy on a clean cell")
		}
	}
	// Held-out scenarios the solver never saw: the plan must beat today's order.
	plan, today := EvaluatePlan(cells, Spread(Library(), 200, 7), tl)
	t.Logf("held out: plan %.1f s/h, today %.1f s/h", plan, today)
	if plan >= today {
		t.Fatalf("plan %.1f, today %.1f", plan, today)
	}
}

// The gain holds beyond its spread: on ten held-out samples, every one favours the plan, and the mean gain is more
// than two standard errors.
func TestPlanHeldOutInterval(t *testing.T) {
	tl := DefaultTimeline()
	cells := Solve(Spread(Library(), 200, 1), tl)
	var gains []float64
	for seed := uint64(100); seed < 110; seed++ {
		plan, today := EvaluatePlan(cells, Spread(Library(), 50, seed), tl)
		gains = append(gains, today-plan)
		if plan >= today {
			t.Errorf("seed %d: plan %.1f, today %.1f", seed, plan, today)
		}
	}
	var mean, sq float64
	for _, g := range gains {
		mean += g
	}
	mean /= float64(len(gains))
	for _, g := range gains {
		sq += (g - mean) * (g - mean)
	}
	se := math.Sqrt(sq/float64(len(gains)-1)) / math.Sqrt(float64(len(gains)))
	t.Logf("gain %.1f ± %.1f s/h (2 SE)", mean, 2*se)
	if mean <= 2*se {
		t.Fatalf("gain %.1f within 2 SE %.1f", mean, 2*se)
	}
}
