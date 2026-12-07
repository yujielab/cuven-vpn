package fec

import (
	"math/rand/v2"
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
// honest stream's do (here within 3×, against about 4–20× without the budget), and the honest stream at 10 % loss
// is never refused.
func TestHostileBudget(t *testing.T) {
	honestItems := honestStream(4096)
	honest, dec := perPacket(defaultCfg, honestItems, 3)
	if dec.Refused != 0 || dec.Inconsistent != 0 {
		t.Fatalf("honest stream: refused %d, inconsistent %d", dec.Refused, dec.Inconsistent)
	}
	hostileCfg := Config{Window: 32, Step: 8, Repairs: 3}
	for _, slide := range []int{1, 2, 4, 8, 16} {
		items := hostileStream(slide, 4, 1024)
		with, dec := perPacket(hostileCfg, items, 1)
		without := time.Duration(0)
		if !testing.Short() {
			noBudget := hostileCfg
			noBudget.NoBudget = true
			without, _ = perPacket(noBudget, items, 1)
		}
		t.Logf("slide %2d: %v per packet with the budget (refused %d of %d repairs), %v without; honest %v",
			slide, with, dec.Refused, len(items)*4/5, without, honest)
		if with > 3*honest+2*time.Microsecond || with > 50*time.Microsecond && !raceEnabled {
			t.Errorf("slide %d: %v per packet under the budget, honest %v", slide, with, honest)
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
	enc, _ := NewEncoder(Config{Window: 32, Step: 1, Repairs: 16, NoBudget: true})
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
	if dec.Recovered != 32 || dec.Refused != 0 {
		t.Fatalf("recovered %d, refused %d", dec.Recovered, dec.Refused)
	}
	// Every source is here: later repairs are redundant, dropped unread, spending only repair credit, until the 64
	// of slack are gone (40 spent above).
	for _, rp := range repairs[40:] {
		_ = dec.Repair(rp, nil)
	}
	if dec.Redundant != 8+24 || dec.Refused != 160-24 {
		t.Fatalf("redundant %d, refused %d", dec.Redundant, dec.Refused)
	}
	// A source earns 2 repairs (here redundant ones, covering only it) and half a kept one: a repair covering a
	// missing seq is still refused.
	dec.Source(100, pkt, nil)
	enc100, _ := NewEncoder(Config{Window: 32, Step: 1, Repairs: 16, NoBudget: true})
	enc100.Add(100, pkt)
	before := dec.Refused
	for range 3 {
		_ = dec.Repair(enc100.NextRepair(nil), nil)
	}
	if dec.Refused != before+1 || dec.Redundant != 34 {
		t.Fatalf("refused %d, redundant %d after one source and three repairs", dec.Refused-before, dec.Redundant)
	}
	enc100.Add(102, pkt) // 102 missing
	before = dec.Refused
	if _ = dec.Repair(enc100.NextRepair(nil), nil); dec.Refused != before+1 {
		t.Fatal("a kept repair without row credit was not refused")
	}
	dec.Source(103, pkt, nil) // a second half
	if _ = dec.Repair(enc100.NextRepair(nil), nil); dec.Refused != before+1 || dec.Recovered != 33 {
		t.Fatalf("refused %d, recovered %d", dec.Refused-before, dec.Recovered)
	}
	// The config's own schedule raises the share: Step 1, Repairs 16 earns 16 per source.
	if d, _ := NewDecoder(Config{Window: 32, Step: 1, Repairs: 16}); d.earnRepairs != 32 || d.earnRows != 32 {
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
