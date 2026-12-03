package pathclass

import (
	"math/rand/v2"
	"os"
	"sort"
	"testing"
)

func realtimeWindows(t *testing.T) []Labelled {
	t.Helper()
	f, err := os.Open("testdata/realtime-2026-12-02.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	records, err := ReadRecords(f)
	if err != nil {
		t.Fatal(err)
	}
	var out []Labelled
	for _, r := range records {
		out = append(out, r.Labelled())
	}
	return out
}

// Leave one cell out: the baseline is trained on the other cells and judged on the held-out one, as an addition to
// R1 inside the band [1 %, 2 %). It must stay monotone, never add a suspicion on a held-out clean, queue or
// 0.3 %-loss cell, and is reported against R1 and TR1.
func TestBaselineLeaveOneCellOut(t *testing.T) {
	all := realtimeWindows(t)
	cells := map[string]bool{}
	for _, l := range all {
		cells[l.Cell] = true
	}
	names := make([]string, 0, len(cells))
	for c := range cells {
		names = append(names, c)
	}
	sort.Strings(names)
	var guarded, r1, tr1 Score
	add := func(a *Score, b Score) {
		a.Policed += b.Policed
		a.Missed += b.Missed
		a.Benign += b.Benign
		a.FalseSuspect += b.FalseSuspect
		a.Queue += b.Queue
		a.QueueLoss += b.QueueLoss
		a.Lossy += b.Lossy
		a.LossyLoss += b.LossyLoss
	}
	for _, held := range names {
		var train, test []Labelled
		for _, l := range all {
			if l.Cell == held {
				test = append(test, l)
			} else {
				train = append(train, l)
			}
		}
		model := TrainLinear(train, 3, 3000)
		if !model.Monotone() {
			t.Fatalf("held out %s: a negative weight on a monotone feature: %+v", held, model)
		}
		g := Guarded{Rule: R1, Model: model, BandLow: 0.01}
		s := EvaluateGuarded(g, test)
		if s.FalseSuspect > 0 || s.QueueLoss > 0 {
			t.Errorf("held out %s: %+v", held, s)
		}
		add(&guarded, s)
		add(&r1, Evaluate(R1, test))
		add(&tr1, Evaluate(TR1, test))
	}
	t.Logf("held-out miss: R1 %d/%d, R1+baseline %d/%d, TR1 %d/%d; false suspect %d/%d %d/%d %d/%d; lossy marked %d %d %d",
		r1.Missed, r1.Policed, guarded.Missed, guarded.Policed, tr1.Missed, tr1.Policed,
		r1.FalseSuspect, r1.Benign, guarded.FalseSuspect, guarded.Benign, tr1.FalseSuspect, tr1.Benign,
		r1.LossyLoss, guarded.LossyLoss, tr1.LossyLoss)
}

func TestGuardedIsOneSided(t *testing.T) {
	// A model that says yes to everything still cannot act outside the band or below MinLost.
	yes := Linear{Bias: 1}
	g := Guarded{Rule: R1, Model: yes, BandLow: 0.01}
	clean := Window{Elapsed: 1e10, Sent: 1000, Received: 1000, Missing: 5}
	if g.Assess([]Window{clean}).Loss {
		t.Fatal("acted below the band")
	}
	band := clean
	band.Missing = 15
	if !g.Assess([]Window{band}).Loss {
		t.Fatal("did not act in the band")
	}
	few := Window{Elapsed: 1e10, Sent: 100, Received: 100, Missing: 1}
	if g.Assess([]Window{few}).Loss {
		t.Fatal("acted below MinPackets")
	}
	// A model that says no never removes the rule's suspicion.
	no := Guarded{Rule: R1, Model: Linear{Bias: -1}, BandLow: 0.01}
	heavy := clean
	heavy.Missing = 100
	if !no.Assess([]Window{heavy}).Loss {
		t.Fatal("the model cleared the rule's verdict")
	}
}

// The candidate classifier loads with every proof, and its score never falls when a throttling feature rises.
func TestClassifierMonotone(t *testing.T) {
	data, err := os.ReadFile("testdata/u3-candidate.cvnn")
	if err != nil {
		t.Fatal(err)
	}
	c, err := LoadClassifier(data)
	if err != nil {
		t.Fatal(err)
	}
	rng := rand.New(rand.NewPCG(5, 6))
	for range 20000 {
		var f [SketchSize]int16
		for i := range f {
			f[i] = int16(rng.IntN(featureMax + 1))
		}
		base := c.Score(f)
		i := MonotoneFeatures[rng.IntN(len(MonotoneFeatures))]
		g := f
		g[i] = int16(min(int(f[i])+1+rng.IntN(1000), featureMax))
		if c.Score(g) < base {
			t.Fatalf("raising feature %d lowered the score: %+v", i, f)
		}
	}
	// A damaged file is refused.
	bad := append([]byte(nil), data...)
	bad[len(bad)-40] ^= 1
	if _, err := LoadClassifier(bad); err == nil {
		t.Fatal("a damaged classifier loaded")
	}
}
