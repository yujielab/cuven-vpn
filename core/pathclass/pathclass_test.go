package pathclass_test

import (
	"math/rand/v2"
	"os"
	"testing"
	"time"

	"github.com/yujielab/cuven-vpn/core/pathclass"
	"github.com/yujielab/cuven-vpn/core/wg"
)

// R1 must read every window exactly as the throttle controller does (wg.AssessWindow with the built-in parameters).
func TestR1MatchesTheController(t *testing.T) {
	rng := rand.New(rand.NewPCG(1, 2))
	p := wg.DefaultThrottleParams()
	if pathclass.R1.SuspectLoss != p.SuspectLoss || pathclass.R1.MinPackets != p.MinPackets || pathclass.R1.ShapedDelay != p.ShapedDelay {
		t.Fatalf("R1 %+v, built-in %+v", pathclass.R1, p)
	}
	for range 200000 {
		w := pathclass.Window{
			Elapsed: 10 * time.Second, Sent: rng.Uint64N(2000), Received: rng.Uint64N(2000),
			SRTT: time.Duration(rng.Int64N(500)) * time.Millisecond, MinRTT: time.Duration(rng.Int64N(200)) * time.Millisecond,
		}
		w.Lost, w.Missing = rng.Uint64N(w.Sent/10+1), rng.Uint64N(w.Received/10+1)
		sample := wg.WindowSample{PacketsSent: w.Sent, PacketsLost: w.Lost, PacketsReceived: w.Received,
			PacketsMissing: w.Missing, SRTT: w.SRTT, MinRTT: w.MinRTT, Elapsed: w.Elapsed}
		got, want := pathclass.R1.Assess(w), wg.AssessWindow(p, sample)
		if got.Suspect != want.Suspect || got.Loss != want.Loss {
			t.Fatalf("%+v: R1 %+v, controller %+v", w, got, want)
		}
		// And TR1, with the controller given the same parameters.
		tr1 := pathclass.TR1
		q := p
		q.SuspectLoss, q.MinLost = tr1.SuspectLoss, tr1.MinLost
		if got, want := tr1.Assess(w), wg.AssessWindow(q, sample); got.Suspect != want.Suspect || got.Loss != want.Loss {
			t.Fatalf("%+v: TR1 %+v, controller %+v", w, got, want)
		}
	}
}

func TestMinLost(t *testing.T) {
	r := pathclass.R1
	w := pathclass.Window{Elapsed: 10 * time.Second, Sent: 300, Lost: 7, Received: 300}
	if !r.Assess(w).Loss {
		t.Fatal("R1: 7 of 300 is suspect")
	}
	r.MinLost = 10
	if r.Assess(w).Loss {
		t.Fatal("MinLost 10: 7 lost is not enough")
	}
}

func TestTune(t *testing.T) {
	win := func(class pathclass.Class, sent, lost uint64) pathclass.Labelled {
		return pathclass.Labelled{Class: class, Window: pathclass.Window{Elapsed: 10 * time.Second, Sent: 1000, Received: sent, Missing: lost, SRTT: 40 * time.Millisecond, MinRTT: 40 * time.Millisecond}}
	}
	windows := []pathclass.Labelled{
		win(pathclass.Policed, 3000, 45), win(pathclass.Policed, 3000, 42), // 1.5 %: R1 misses both
		win(pathclass.Clean, 3000, 9), win(pathclass.Clean, 50000, 400), // 0.3 % and 0.8 %
		win(pathclass.Queue, 3000, 0),
	}
	got := pathclass.Tune(windows, pathclass.DefaultGrid(), pathclass.Constraint{})
	if got.Baseline.Missed != 2 || got.Score.Missed != 0 || got.Score.FalseSuspect != 0 {
		t.Fatalf("tuned %+v", got)
	}
	if got.Rule.SuspectLoss < 0.009 || got.Rule.SuspectLoss > 0.014 {
		t.Fatalf("suspect loss %v", got.Rule.SuspectLoss)
	}
	// Nothing to gain: R1 stays.
	if got := pathclass.Tune(windows[2:], pathclass.DefaultGrid(), pathclass.Constraint{}); got.Rule != pathclass.R1 {
		t.Fatalf("tuned without a gain: %+v", got.Rule)
	}
}

func TestDetection(t *testing.T) {
	w := func(lostPct uint64) pathclass.Labelled {
		return pathclass.Labelled{Window: pathclass.Window{Elapsed: 10 * time.Second, Sent: 1000, Received: 1000, Missing: lostPct * 10}}
	}
	cell := []pathclass.Labelled{w(0), w(3), w(0), w(3), w(3)}
	if got := pathclass.Detection(pathclass.R1, cell); got != 40*time.Second {
		t.Fatalf("detected at %v", got)
	}
	if got := pathclass.Detection(pathclass.R1, cell[:3]); got != 0 {
		t.Fatalf("detected at %v", got)
	}
}

// TR1 is what the tuner finds on the committed real-time windows.
func TestTR1Reproduces(t *testing.T) {
	f, err := os.Open("testdata/realtime-2026-12-02.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	records, err := pathclass.ReadRecords(f)
	if err != nil {
		t.Fatal(err)
	}
	var windows []pathclass.Labelled
	for _, r := range records {
		windows = append(windows, r.Labelled())
	}
	got := pathclass.Tune(windows, pathclass.DefaultGrid(), pathclass.Constraint{MaxFalseSuspect: 0.005})
	if got.Rule != pathclass.TR1 {
		t.Fatalf("tuned %+v, TR1 is %+v", got.Rule, pathclass.TR1)
	}
	if got.Score.Missed != 0 || got.Score.FalseSuspect != 0 || got.Baseline.Missed == 0 || got.Score.QueueLoss != 0 {
		t.Fatalf("TR1 %+v, R1 %+v", got.Score, got.Baseline)
	}
	t.Logf("%d windows; R1 misses %d/%d policed; TR1 marks %d/%d lossy windows for loss (R1 %d)", len(windows),
		got.Baseline.Missed, got.Baseline.Policed, got.Score.LossyLoss, got.Score.Lossy, got.Baseline.LossyLoss)
}
