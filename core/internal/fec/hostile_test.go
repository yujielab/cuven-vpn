package fec

import (
	"math/rand/v2"
	"slices"
	"testing"
	"time"
)

// hostileStream is R3's attack on the decoder: one source every slide seqs (so the window slides and evicts missing
// columns: elimination plus a rebuild), each followed by k full-window, full-size repairs covering the seqs before
// it, almost all missing (so every repair is kept and reduced against full rows).
func hostileStream(slide, k, steps int) (items []hostileItem) {
	cfg := Config{Window: 32, Step: 1, Repairs: 16, NoBudget: true}
	enc, _ := NewEncoder(cfg)
	pkt := make([]byte, MaxProtected)
	for i := range pkt {
		pkt[i] = byte(i*7 + 1)
	}
	seq := uint32(0)
	for range steps {
		for range slide - 1 {
			enc.Add(seq, pkt)
			seq++
		}
		enc.Add(seq, pkt)
		items = append(items, hostileItem{seq: seq, data: pkt})
		seq++
		for range k {
			items = append(items, hostileItem{repair: true, data: enc.NextRepair(nil)})
		}
	}
	return items
}

type hostileItem struct {
	repair bool
	seq    uint32
	data   []byte
}

// honestStream is the default schedule at 10 % uniform loss, full-size sources.
func honestStream(n int) (items []hostileItem) {
	enc, _ := NewEncoder(defaultCfg)
	pkt := make([]byte, MaxProtected)
	r := rand.New(rand.NewPCG(3, 4))
	for seq := range uint32(n) {
		due := enc.Add(seq, pkt)
		if r.Float64() >= 0.1 {
			items = append(items, hostileItem{seq: seq, data: pkt})
		}
		for range due {
			rp := enc.NextRepair(nil)
			if r.Float64() >= 0.1 {
				items = append(items, hostileItem{repair: true, data: rp})
			}
		}
	}
	return items
}

// perPacket feeds items to a fresh decoder (cfg) rounds times and returns the decoder's CPU per packet offered,
// refused ones included, with the decoder of the last round.
// workPerPacket is the decoder's elimination work (Decoder.work, bytes) per packet offered: the logical cost.
func workPerPacket(dec *Decoder, items []hostileItem) float64 {
	return float64(dec.work) / float64(len(items))
}

func perPacket(cfg Config, items []hostileItem, rounds int) (time.Duration, *Decoder) {
	var dec *Decoder
	start := time.Now()
	for range rounds {
		dec, _ = NewDecoder(cfg)
		for _, it := range items {
			if it.repair {
				_ = dec.Repair(it.data, nil)
			} else {
				dec.Source(it.seq, it.data, nil)
			}
		}
	}
	return time.Since(start) / time.Duration(rounds*len(items)), dec
}

// TestHostileBudget: under the work budget (on by default) a hostile peer's packets cost the decoder about what an
// honest stream's do (elimination work within 3×, measured up to 2.5×, against up to 7× without the budget), and the
// honest stream at 10 % loss is never refused. The patterns: R3's (a source every 1–16 seqs, 4 full repairs after each)
// and the first review's (a source every 2 or 4 seqs, 1–2 full repairs after each, all kept).
func TestHostileBudget(t *testing.T) {
	honestItems := honestStream(4096)
	honest, honestDec := perPacket(defaultCfg, honestItems, 3)
	if honestDec.Refused != 0 || honestDec.OverBudget != 0 || honestDec.Inconsistent != 0 {
		t.Fatalf("honest stream: refused %d, over budget %d, inconsistent %d", honestDec.Refused, honestDec.OverBudget, honestDec.Inconsistent)
	}
	hostileCfg := Config{Window: 32, Step: 8, Repairs: 3}
	for _, pat := range []struct{ slide, k int }{{1, 4}, {2, 4}, {4, 4}, {8, 4}, {16, 4}, {2, 1}, {2, 2}, {4, 1}} {
		slide := pat.slide
		items := hostileStream(slide, pat.k, 1024)
		with, dec := perPacket(hostileCfg, items, 1)
		noBudget := hostileCfg
		noBudget.NoBudget = true
		without, free := perPacket(noBudget, items, 1)
		w, wFree, wHonest := workPerPacket(dec, items), workPerPacket(free, items), workPerPacket(honestDec, honestItems)
		t.Logf("slide %2d, %d repairs per source: work per packet %.0f with the budget (%d of %d repairs over it), "+
			"%.0f without, honest %.0f; time %v with, %v without, honest %v",
			slide, pat.k, w, dec.OverBudget, 1024*pat.k, wFree, wHonest, with, without, honest)
		// Logical work, not wall-clock: the bound holds on a loaded or race-instrumented machine (wall-clock
		// failed 86 of 300 runs with four busy CPUs). The budget keeps a hostile peer within 3× an honest stream's
		// elimination work (measured up to 2.5×) and never above what the same pattern costs without it.
		if w > 3*wHonest {
			t.Errorf("slide %d, %d repairs: %.0f work per packet under the budget, honest %.0f", slide, pat.k, w, wHonest)
		}
		if w > wFree {
			t.Errorf("slide %d, %d repairs: the budget raised the work (%.0f against %.0f)", slide, pat.k, w, wFree)
		}
	}
}

// BenchmarkDecodeHostileBudget is the hostile pattern (slide 1, 4 repairs per source) under the default budget:
// the CPU per packet offered.
func BenchmarkDecodeHostileBudget(b *testing.B) {
	items := hostileStream(1, 4, 1024)
	cfg := Config{Window: 32, Step: 8, Repairs: 3}
	b.ResetTimer()
	for i := 0; i < b.N; {
		dec, _ := NewDecoder(cfg)
		for _, it := range items {
			if i >= b.N {
				break
			}
			if it.repair {
				_ = dec.Repair(it.data, nil)
			} else {
				dec.Source(it.seq, it.data, nil)
			}
			i++
		}
	}
}

// The budget's arithmetic: with no sources only the slack is spent; each source then earns its share; a repair
// covering nothing missing is dropped unread (Redundant) and needs no row credit.
func TestBudgetCredit(t *testing.T) {
	cfg := Config{Window: 32, Step: 8, Repairs: 2}
	wide := Config{Window: 32, Step: 1, Repairs: 16, NoBudget: true}
	enc, _ := NewEncoder(wide)
	dec, _ := NewDecoder(cfg)
	pkt := []byte("payload")
	var repairs [][]byte
	for seq := range uint32(32) {
		enc.Add(seq, pkt)
	}
	for range 200 {
		repairs = append(repairs, enc.NextRepair(nil))
	}
	// 32 kept repairs recover the 32 missing sources (row slack 32); the next 8 are redundant.
	for _, rp := range repairs[:40] {
		_ = dec.Repair(rp, nil)
	}
	if dec.Recovered != 32 || dec.OverBudget != 0 {
		t.Fatalf("recovered %d, over budget %d", dec.Recovered, dec.OverBudget)
	}
	// Every source is here: later repairs are redundant, dropped unread, spending only repair credit, until the 64
	// of slack are gone (40 spent above). Budget refusals are not Refused.
	for _, rp := range repairs[40:] {
		_ = dec.Repair(rp, nil)
	}
	if dec.Redundant != 8+24 || dec.OverBudget != 160-24 || dec.Refused != 0 {
		t.Fatalf("redundant %d, over budget %d, refused %d", dec.Redundant, dec.OverBudget, dec.Refused)
	}
	// A source earns 3 repairs and half a kept repair.
	dec.Source(100, pkt, nil)
	enc2, _ := NewEncoder(wide)
	enc2.Add(100, pkt)
	before := dec.OverBudget
	for range 4 {
		_ = dec.Repair(enc2.NextRepair(nil), nil)
	}
	if dec.OverBudget != before+1 || dec.Redundant != 35 {
		t.Fatalf("over budget %d, redundant %d after one source and four repairs", dec.OverBudget-before, dec.Redundant)
	}
	// Now no repair credit and half a kept repair; a source ahead adds 3 and another half. With 101–103 missing,
	// one repair is kept and the next two are refused, yet Missing still reports what only the last covered (104,
	// 105).
	dec.Source(120, pkt, nil)
	enc2.Add(101, pkt)
	enc2.Add(102, pkt)
	enc2.Add(103, pkt)
	before = dec.OverBudget
	_ = dec.Repair(enc2.NextRepair(nil), nil)
	_ = dec.Repair(enc2.NextRepair(nil), nil)
	enc2.Add(104, pkt)
	enc2.Add(105, pkt)
	_ = dec.Repair(enc2.NextRepair(nil), nil)
	if dec.OverBudget != before+2 || dec.Recovered != 32 {
		t.Fatalf("over budget %d, recovered %d", dec.OverBudget-before, dec.Recovered)
	}
	var missing []uint32
	dec.Missing(func(seq uint32) { missing = append(missing, seq) })
	if !slices.Equal(missing, []uint32{101, 102, 103, 104, 105}) {
		t.Fatalf("missing %v", missing)
	}
	// The caps: 100 sources earn far more than the slack, but only the slack is kept.
	for seq := uint32(200); seq < 300; seq++ {
		dec.Source(seq, pkt, nil)
	}
	enc3, _ := NewEncoder(wide)
	enc3.Add(299, pkt)
	before = dec.OverBudget
	for range 70 {
		_ = dec.Repair(enc3.NextRepair(nil), nil)
	}
	if dec.OverBudget != before+70-BudgetSlackRepairs {
		t.Fatalf("over budget %d of 70 after the cap", dec.OverBudget-before)
	}
	// The config's own schedule raises the share: Step 1, Repairs 16 earns 32 per source (in halves: 64); Step 3,
	// Repairs 4 (1.33, rounded up to 3 halves) earns 3 per source, the default.
	if d, _ := NewDecoder(Config{Window: 32, Step: 3, Repairs: 4}); d.earnRepairs != 6 || d.earnRows != 6 {
		t.Fatalf("earn %d %d", d.earnRepairs, d.earnRows)
	}
	if d, _ := NewDecoder(Config{Window: 32, Step: 1, Repairs: 16}); d.earnRepairs != 64 || d.earnRows != 64 {
		t.Fatalf("earn %d %d", d.earnRepairs, d.earnRows)
	}
}

// A recovered source that then arrives different is counted Inconsistent (once); the same bytes are not.
func TestRecoveredThenArrived(t *testing.T) {
	for _, same := range []bool{true, false} {
		enc, _ := NewEncoder(defaultCfg)
		dec, _ := NewDecoder(defaultCfg)
		for seq := range uint32(8) {
			enc.Add(seq, []byte{byte(seq), 1, 2})
			if seq != 3 {
				dec.Source(seq, []byte{byte(seq), 1, 2}, nil)
			}
		}
		_ = dec.Repair(enc.NextRepair(nil), nil)
		if dec.Recovered != 1 {
			t.Fatal("not recovered")
		}
		late := []byte{3, 1, 2}
		if !same {
			late = []byte{3, 1, 9}
		}
		dec.Source(3, late, nil)
		dec.Source(3, late, nil)
		if want := uint64(map[bool]int{true: 0, false: 1}[same]); dec.Inconsistent != want {
			t.Fatalf("same %v: inconsistent %d", same, dec.Inconsistent)
		}
	}
}

// Begin: a decoder created mid-stream refuses repairs covering seqs before it, rather than taking those sources as
// missing.
func TestBegin(t *testing.T) {
	enc, _ := NewEncoder(defaultCfg)
	for seq := range uint32(16) {
		enc.Add(seq, []byte{byte(seq)})
	}
	dec, _ := NewDecoder(defaultCfg)
	dec.Begin(16)
	_ = dec.Repair(enc.NextRepair(nil), func(uint32, []byte) { t.Fatal("delivered a seq before Begin") })
	if dec.Refused != 1 {
		t.Fatalf("refused %d", dec.Refused)
	}
	dec.Begin(0) // no effect once started
	enc.Add(16, []byte{16})
	enc.Add(17, []byte{17})
	dec.Source(17, []byte{17}, nil)
	for range 8 {
		_ = dec.Repair(enc.NextRepair(nil), nil)
	}
	got := false
	dec.Missing(func(seq uint32) { got = got || seq < 16 })
	if got {
		t.Fatal("a seq before Begin reported missing")
	}
}

// honestRun sends n sources through cfg's schedule plus a forced burst of force repairs after every source (the time
// bound at a low packet rate: the most repairs per source an honest sender sends), with loss and adjacent swaps,
// and returns the decoder and how many lost sources it never recovered.
func honestRun(cfg Config, n int, loss, swap float64, force int, budget bool) (*Decoder, int) {
	enc, _ := NewEncoder(cfg)
	if !budget {
		cfg.NoBudget = true
	}
	dec, _ := NewDecoder(cfg)
	r := rand.New(rand.NewPCG(7, 8))
	pkt := make([]byte, 200)
	var items []hostileItem
	lost := map[uint32]bool{}
	for seq := range uint32(n) {
		due := enc.Add(seq, pkt)
		if r.Float64() < loss {
			lost[seq] = true
		} else {
			items = append(items, hostileItem{seq: seq, data: pkt})
		}
		if force > 0 {
			due = enc.ForceBurst(force) // the total owed, Add's included
		}
		for range due {
			if rp := enc.NextRepair(nil); r.Float64() >= loss {
				items = append(items, hostileItem{repair: true, data: rp})
			}
		}
	}
	for i := 0; i+1 < len(items); i++ {
		if r.Float64() < swap {
			items[i], items[i+1] = items[i+1], items[i]
			i++
		}
	}
	got := map[uint32]bool{}
	for _, it := range items {
		if it.repair {
			_ = dec.Repair(it.data, func(seq uint32, _ []byte) { got[seq] = true })
		} else {
			dec.Source(it.seq, it.data, func(seq uint32, _ []byte) { got[seq] = true })
		}
	}
	unrecovered := 0
	for seq := range lost {
		if !got[seq] {
			unrecovered++
		}
	}
	return dec, unrecovered
}

// The budget leaves honest senders alone: the heaviest schedules, the forced burst after every source, loss up to
// 10 % and heavy reordering recover what they recover without it, and almost nothing is refused (the reviewer's
// cases, which the first budget of 2 repairs and half a kept one per source did refuse).
func TestBudgetHonest(t *testing.T) {
	for _, tc := range []struct {
		cfg         Config
		loss, swap  float64
		force       int
		maxRefusals uint64
	}{
		{Config{Window: 32, Step: 32, Repairs: 2}, 0.01, 0, 2, 0},
		{Config{Window: 32, Step: 32, Repairs: 2}, 0.05, 0, 2, 0},
		{Config{Window: 32, Step: 8, Repairs: 3}, 0.10, 0, 2, 0},
		{Config{Window: 32, Step: 4, Repairs: 16}, 0.10, 0, 0, 0},
		{Config{Window: 32, Step: 32, Repairs: 2}, 0, 0.3, 2, 0},
		{Config{Window: 32, Step: 1, Repairs: 16}, 0.10, 0, 0, 100}, // 800,000 repairs: a few dozen refused
		// Half of all packets swapped with the next: repairs ahead of their sources are kept for a moment, so some
		// are refused (about 2 % of 100,000 repairs), and none of the recovery is lost.
		{Config{Window: 32, Step: 8, Repairs: 3}, 0.05, 0.5, 2, 3000},
	} {
		n := 50000
		if raceEnabled {
			n = 5000 // the same checks, ten times fewer sources (-race is slow)
		}
		with, unrecovered := honestRun(tc.cfg, n, tc.loss, tc.swap, tc.force, true)
		_, without := honestRun(tc.cfg, n, tc.loss, tc.swap, tc.force, false)
		t.Logf("%+v loss %.2f swap %.1f: over budget %d, unrecovered %d (%d without the budget)",
			tc.cfg, tc.loss, tc.swap, with.OverBudget, unrecovered, without)
		if with.OverBudget > tc.maxRefusals || unrecovered > without || with.Refused != 0 || with.Inconsistent != 0 {
			t.Errorf("%+v loss %.2f swap %.1f: over budget %d, refused %d, unrecovered %d against %d",
				tc.cfg, tc.loss, tc.swap, with.OverBudget, with.Refused, unrecovered, without)
		}
	}
}

// covers sees past the window's end: with the window full, a repair for the newest seqs (whose columns still hold
// the oldest sources) is kept and recovers, never judged redundant against the aliased columns.
func TestCoversPastWindow(t *testing.T) {
	dec, _ := NewDecoder(defaultCfg)
	pkt := []byte("p")
	for seq := range uint32(100) {
		dec.Source(seq, pkt, nil)
	}
	enc, _ := NewEncoder(Config{Window: 32, Step: 1, Repairs: 16, NoBudget: true})
	enc.Add(100, []byte("lost"))
	var got []uint32
	_ = dec.Repair(enc.NextRepair(nil), func(seq uint32, b []byte) { got = append(got, seq) })
	if !slices.Equal(got, []uint32{100}) || dec.Redundant != 0 {
		t.Fatalf("recovered %v, redundant %d", got, dec.Redundant)
	}
}
