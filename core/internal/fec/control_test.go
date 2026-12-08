package fec

import (
	"testing"
	"time"
)

// Up at once only on evidence (the Wilson lower bound over the last 2048 judged seqs past the ceiling below the
// target), down only after the dwell and on evidence too (the upper bound over the sliding window under 70 % of the
// lower level's ceiling). On ConstrainedLevels (the 0.3 % off band) the table reads as the review's case: 7 % then
// 1.4 %, 0.9 %, 0.05 %. The totals start near the u32 wrap.
func TestControllerSteps(t *testing.T) {
	c := NewController(true, 0)
	const start = uint32(1<<32 - 3000)
	lost, judged := start, start
	var now time.Duration
	c.Report(lost, judged, now)
	for i, tc := range []struct {
		after time.Duration // since the previous report
		lost  uint32        // of 2048 more judged seqs
		level int
	}{
		{time.Second, 8, 0},      // 0.39 %: no evidence past 0.3 %, stays off
		{time.Second, 20, 1},     // 1 %: lower bound past 0.3 %
		{time.Second, 144, 3},    // 7 %: lower bound past 4 %: straight to level 3
		{time.Second, 28, 3},     // 1.4 %: no step down inside the dwell
		{2 * time.Second, 28, 2}, // 1.4 % over 4096 since: over 70 % of 1.5 %, so level 2
		{time.Second, 18, 2},     // 0.9 %: dwell again
		{2 * time.Second, 18, 2}, // the upper bound over 4096 (1.34 %) is not under 1.05 %
		{3 * time.Second, 6, 1},  // 42 of 6144: upper bound 1.01 %, under 70 % of 1.5 %
		{time.Second, 1, 1},      // inside the dwell
		{time.Second, 1, 1},
		{time.Second, 1, 0}, // 3 of 6144: upper bound 0.19 %, under 70 % of 0.3 %: off
	} {
		now += tc.after
		lost, judged = lost+tc.lost, judged+2048
		c.Report(lost, judged, now)
		if lv, _ := c.Level(); lv != tc.level {
			t.Fatalf("step %d (%d of 2048): level %d, want %d", i, tc.lost, lv, tc.level)
		}
	}
	// A repeated or older report is ignored; so is one claiming more lost than judged.
	if c.Report(lost, judged, now) || c.Report(lost-50, judged-100, now) {
		t.Fatal("an old report moved the level")
	}
	if c.Report(lost+5000, judged+10, now+time.Second) {
		t.Fatal("more lost than judged moved the level")
	}
	if c.Switches != 5 {
		t.Fatalf("%d switches", c.Switches)
	}
	if hi := WilsonUpper(42, 6144); hi < 0.0100 || hi > 0.0102 {
		t.Fatalf("WilsonUpper(42, 6144) = %v", hi)
	}
	if lo := WilsonLower(20, 2048); lo < 0.005 || lo > 0.006 {
		t.Fatalf("WilsonLower(20, 2048) = %v", lo)
	}
}

// The step-down window slides: after a long lossy spell the level leaves within about DownWindow clean seqs and the
// dwell. A Low Data Mode switch keeps the index and re-evaluates on the next report.
// A report claiming more lost than judged counts at most the judged seqs as lost, and the level stays a level.
func TestControllerLostClamp(t *testing.T) {
	c := NewController(false, 0)
	c.Report(5, 5, 0)
	c.Report(5+1000, 5+10, time.Second)
	if c.total.lost != 10 || c.total.judged != 10 {
		t.Fatalf("totals %+v, want 10 lost of 10", c.total)
	}
	if lv, l := c.Level(); lv < 0 || lv >= len(c.Levels()) || l.Step < 0 {
		t.Fatalf("level %d %+v", lv, l)
	}
}

func TestControllerSlidingAndConstrained(t *testing.T) {
	c := NewController(false, 0)
	var lost, judged uint32
	var now time.Duration
	for range 200 { // 3 % for 400k seqs
		now += 50 * time.Millisecond
		lost, judged = lost+60, judged+2000
		c.Report(lost, judged, now)
	}
	if lv, _ := c.Level(); lv != 2 {
		t.Fatalf("lossy: level %d", lv)
	}
	clean := uint32(0)
	for lv, _ := c.Level(); lv != 0; lv, _ = c.Level() {
		now += 50 * time.Millisecond
		judged += 100
		clean += 100
		c.Report(lost, judged, now)
		if clean > 2*DownWindow {
			t.Fatalf("still at level %d after %d clean seqs", lv, clean)
		}
	}
	// 0.2 %: on in the default table, off in Low Data Mode only when the evidence says so; the index is kept.
	c = NewController(false, 0)
	lost, judged, now = 0, 0, 0
	for range 40 {
		now += time.Second
		lost, judged = lost+20, judged+2048 // 1 %
		c.Report(lost, judged, now)
	}
	c.SetConstrained(true)
	if lv, l := c.Level(); lv != 1 || l != ConstrainedLevels[1] {
		t.Fatalf("Low Data Mode: level %d %+v", lv, l)
	}
}

// The loss judge: reordering inside the window is not loss, a retransmission never undoes one, a jump is bounded,
// and seqs wrap.
func TestLossJudge(t *testing.T) {
	ms := time.Millisecond
	j := NewLossJudge(10 * ms)
	base := uint32(1<<32 - 2)
	j.Arrive(base, true, 0)
	j.Arrive(base+2, true, 1*ms)  // base+1 missing
	j.Arrive(base+1, true, 5*ms)  // late, inside the window: not lost
	j.Arrive(base+5, true, 6*ms)  // base+3, base+4 missing
	j.Arrive(base+3, false, 7*ms) // a retransmission: does not undo the loss
	j.Judge(20 * ms)
	if lost, judged := j.Totals(); lost != 2 || judged != 6 {
		t.Fatalf("lost %d of %d", lost, judged)
	}
	j.Arrive(base+4, true, 30*ms) // already judged: ignored
	j.Arrive(base+5+MaxPendingGaps+100, true, 40*ms)
	j.Judge(time.Second)
	if lost, judged := j.Totals(); lost != 2+MaxPendingGaps+99 || judged != 6+MaxPendingGaps+100 {
		t.Fatalf("after a jump: lost %d of %d", lost, judged)
	}
	if len(j.pending) != 0 {
		t.Fatal("gaps left")
	}
}

// Drop takes a source out of later repairs: they no longer cover it, so the decoder cannot recover it.
func TestEncoderDrop(t *testing.T) {
	enc, _ := NewEncoder(Config{Window: 32, Step: 32, Repairs: 2})
	for seq := range uint32(4) {
		enc.Add(seq, []byte{byte(seq), 1})
	}
	if !enc.Drop(2) || enc.Drop(2) || enc.Drop(40) {
		t.Fatal("Drop")
	}
	h, _, err := parseHeader(enc.NextRepair(nil))
	if err != nil || h.mask != 0b1011 {
		t.Fatalf("mask %b, %v", h.mask, err)
	}
}

// SetTable (Cuven Rome's udpfec): a controller with its own table uses it and keeps the index within it; invalid
// tables are refused; other controllers keep the package's tables.
func TestControllerSetTable(t *testing.T) {
	c := NewController(false, 0)
	table := []Level{{MaxLoss: 0.001}, {MaxLoss: 0.04, Step: 16, Repairs: 2}, {MaxLoss: 1, Step: 8, Repairs: 2}}
	for _, bad := range [][]Level{nil, {{MaxLoss: 1, Step: 8, Repairs: 2}}, {{MaxLoss: 0.001}, {MaxLoss: 0.5, Step: 8, Repairs: 2}},
		{{MaxLoss: 0.001}, {MaxLoss: 0.001, Step: 8, Repairs: 2}, {MaxLoss: 1, Step: 8, Repairs: 2}}} {
		if c.SetTable(bad) {
			t.Fatalf("accepted %v", bad)
		}
	}
	c.level = 4
	if !c.SetTable(table) || c.level != 2 || len(c.Levels()) != 3 {
		t.Fatalf("level %d, table %v", c.level, c.Levels())
	}
	if _, l := c.Level(); l != table[2] {
		t.Fatalf("level %v", l)
	}
	if other := NewController(false, 0); len(other.Levels()) != len(DefaultLevels) {
		t.Fatal("another controller lost the default table")
	}
}
