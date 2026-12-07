package fec

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"math/rand/v2"
	"slices"
	"testing"
)

func TestGF(t *testing.T) {
	slow := func(a, b byte) byte {
		var p byte
		for range 8 {
			if b&1 != 0 {
				p ^= a
			}
			hi := a & 0x80
			a <<= 1
			if hi != 0 {
				a ^= 0x1d
			}
			b >>= 1
		}
		return p
	}
	for a := range 256 {
		for b := range 256 {
			if got, want := gfMulByte(byte(a), byte(b)), slow(byte(a), byte(b)); got != want {
				t.Fatalf("%d·%d = %d, want %d", a, b, got, want)
			}
		}
		if a != 0 && gfMulByte(byte(a), gfInv(byte(a))) != 1 {
			t.Fatalf("1/%d", a)
		}
	}
	for s := range uint32(1000) {
		if coef(s, byte(s), s*7) == 0 {
			t.Fatal("zero coefficient")
		}
	}
}

// lossModel decides per packet whether the path drops it.
type lossModel interface{ drop(r *rand.Rand) bool }

type uniform float64

func (p uniform) drop(r *rand.Rand) bool { return r.Float64() < float64(p) }

// gilbertElliott is the two-state burst model: in the good state packets are lost with lossGood, in the bad state
// with lossBad; pGB and pBG are the per-packet transition probabilities.
type gilbertElliott struct {
	pGB, pBG, lossGood, lossBad float64
	bad                         bool
}

func (g *gilbertElliott) drop(r *rand.Rand) bool {
	if g.bad {
		if r.Float64() < g.pBG {
			g.bad = false
		}
	} else if r.Float64() < g.pGB {
		g.bad = true
	}
	if g.bad {
		return r.Float64() < g.lossBad
	}
	return r.Float64() < g.lossGood
}

// meanLoss returns the model's stationary loss rate.
func (g *gilbertElliott) meanLoss() float64 {
	pb := g.pGB / (g.pGB + g.pBG)
	return pb*g.lossBad + (1-pb)*g.lossGood
}

type channelResult struct {
	sent, lost, recovered, residual int
}

func (c channelResult) String() string {
	return fmt.Sprintf("sent %d, lost %d (%.2f %%), recovered %d, residual %d (%.4f %%)", c.sent, c.lost,
		100*float64(c.lost)/float64(c.sent), c.recovered, c.residual, 100*float64(c.residual)/float64(c.sent))
}

// runChannel sends n sources of random sizes through the codec over a channel that drops sources and repairs
// alike, and checks every recovered source byte for byte. A source still missing once the decoder's window has
// passed it is residual loss (what an ARQ would have to resend).
func runChannel(t testing.TB, cfg Config, model lossModel, n int, seed uint64) channelResult {
	r := rand.New(rand.NewPCG(seed, 1))
	enc, err := NewEncoder(cfg)
	if err != nil {
		t.Fatal(err)
	}
	dec, _ := NewDecoder(cfg)
	sent := map[uint32][]byte{}
	got := map[uint32]bool{}
	var res channelResult
	repair := make([]byte, 0, MaxRepair)
	deliver := func(seq uint32, pkt []byte) {
		want, ok := sent[seq]
		if !ok || !bytes.Equal(want, pkt) || got[seq] {
			t.Fatalf("seq %d recovered wrong (%d bytes, known %v, dup %v)", seq, len(pkt), ok, got[seq])
		}
		got[seq] = true
		res.recovered++
	}
	seq := uint32(0xfffffff0) // wraps during the run
	for range n {
		size := 40 + r.IntN(MaxProtected-40+1)
		if r.IntN(4) == 0 {
			size = 40 + r.IntN(60) // ACK-sized
		}
		pkt := make([]byte, size)
		binary.BigEndian.PutUint32(pkt, seq)
		for i := 4; i < len(pkt); i++ {
			pkt[i] = byte(r.Uint32())
		}
		sent[seq] = pkt
		due := enc.Add(seq, pkt)
		res.sent++
		if model.drop(r) {
			res.lost++
		} else {
			got[seq] = true
			dec.Source(seq, pkt, deliver)
		}
		for range due {
			repair = enc.NextRepair(repair[:0])
			if !model.drop(r) {
				if err := dec.Repair(repair, deliver); err != nil {
					t.Fatal(err)
				}
			}
		}
		seq++
	}
	if dec.Inconsistent != 0 {
		t.Fatalf("%d inconsistencies on an honest channel", dec.Inconsistent)
	}
	for s := range sent {
		if !got[s] {
			res.residual++
		}
	}
	return res
}

var defaultCfg = Config{Window: 32, Step: 8, Repairs: 2}

// Recovery against loss patterns. The thresholds are the measured rates with margin, at the default shape
// (Window 32, a burst of 2 repairs every 8 sources: 25 % overhead).
func TestRecoveryRates(t *testing.T) {
	ge := func(mean float64) *gilbertElliott {
		// Bursts of 4 packets on average (pBG 0.25), 50 % loss inside them, 0.1 % outside, scaled to the mean.
		g := &gilbertElliott{pBG: 0.25, lossGood: 0.001, lossBad: 0.5}
		pb := (mean - g.lossGood) / (g.lossBad - g.lossGood)
		g.pGB = pb * g.pBG / (1 - pb)
		return g
	}
	for _, tc := range []struct {
		name     string
		model    lossModel
		residual float64 // at most, as a share of sources
	}{
		{"random 1 %", uniform(0.01), 0.0001},
		{"random 3 %", uniform(0.03), 0.001},
		{"random 10 %", uniform(0.10), 0.05},
		{"Gilbert-Elliott 3 %", ge(0.03), 0.01},
	} {
		res := runChannel(t, defaultCfg, tc.model, 50_000, 7)
		t.Logf("%s: %v", tc.name, res)
		if rate := float64(res.residual) / float64(res.sent); rate > tc.residual {
			t.Errorf("%s: residual %.4f %% over %.4f %%", tc.name, 100*rate, 100*tc.residual)
		}
		if res.recovered == 0 {
			t.Errorf("%s: nothing recovered", tc.name)
		}
	}
}

// No loss: every repair is redundant and nothing is recovered or flagged.
func TestCleanChannel(t *testing.T) {
	res := runChannel(t, defaultCfg, uniform(0), 5000, 3)
	if res.recovered != 0 || res.residual != 0 {
		t.Fatalf("%v", res)
	}
}

// Seqs the sender skipped (never sent) are not waited for: repairs cover only what was added.
func TestSkippedSeqs(t *testing.T) {
	enc, _ := NewEncoder(defaultCfg)
	dec, _ := NewDecoder(defaultCfg)
	var got []uint32
	deliver := func(seq uint32, pkt []byte) { got = append(got, seq) }
	var repairs [][]byte
	for seq := uint32(0); seq < 40; seq++ { // odd seqs are sent unprotected
		if seq%2 == 1 {
			enc.Skip(seq)
			continue
		}
		due := enc.Add(seq, []byte{byte(seq), 1, 2, 3})
		if seq != 10 {
			dec.Source(seq, []byte{byte(seq), 1, 2, 3}, deliver)
		}
		for range due {
			repairs = append(repairs, enc.NextRepair(nil))
		}
	}
	var missing []uint32
	dec.Missing(func(s uint32) { missing = append(missing, s) }) // before any repair: nothing reported
	for _, m := range missing {
		if m%2 == 1 {
			t.Fatalf("Missing reports skipped seq %d (%v)", m, missing)
		}
	}
	if len(missing) != 0 {
		t.Fatalf("missing %v before any repair", missing)
	}
	for _, r := range repairs {
		dec.Repair(r, deliver)
	}
	if len(got) != 1 || got[0] != 10 || enc.Skipped != 20 || enc.Added != 20 {
		t.Fatalf("recovered %v, skipped %d, added %d", got, enc.Skipped, enc.Added)
	}
	missing = nil
	dec.Missing(func(s uint32) { missing = append(missing, s) })
	if len(missing) != 0 {
		t.Fatalf("missing %v after recovery", missing)
	}
}

// stream feeds sources first..last (except lost) to the decoder and returns the repairs the encoder made, in order.
func stream(t *testing.T, enc *Encoder, dec *Decoder, first, last uint32, lost map[uint32]bool, deliver func(uint32, []byte)) [][]byte {
	t.Helper()
	var repairs [][]byte
	for seq := first; int32(seq-last) <= 0; seq++ {
		due := enc.Add(seq, []byte{byte(seq), byte(seq >> 8), 7})
		if !lost[seq] {
			dec.Source(seq, []byte{byte(seq), byte(seq >> 8), 7}, deliver)
		}
		for range due {
			repairs = append(repairs, enc.NextRepair(nil))
		}
	}
	return repairs
}

// The decode deadline: Missing reports a seq once a repair covers it, Expire stops reporting it, and the data the
// window still holds keeps later repairs useful (the reviewer's case: an Expire must not refuse the repairs that
// would recover a newer loss).
func TestExpireDeadline(t *testing.T) {
	cfg := Config{Window: 32, Step: 8, Repairs: 1}
	enc, _ := NewEncoder(cfg)
	dec, _ := NewDecoder(cfg)
	var got []uint32
	deliver := func(seq uint32, pkt []byte) { got = append(got, seq) }
	repairs := stream(t, enc, dec, 100, 107, map[uint32]bool{103: true, 105: true}, deliver)
	if len(repairs) != 1 {
		t.Fatalf("%d repairs", len(repairs))
	}
	dec.Repair(repairs[0], deliver) // one equation, two unknowns
	var missing []uint32
	dec.Missing(func(s uint32) { missing = append(missing, s) })
	if len(got) != 0 || len(missing) != 2 || missing[0] != 103 || missing[1] != 105 {
		t.Fatalf("got %v, missing %v", got, missing)
	}
	dec.Expire(104)
	missing = nil
	dec.Missing(func(s uint32) { missing = append(missing, s) })
	if len(missing) != 1 || missing[0] != 105 || dec.Expired != 1 {
		t.Fatalf("missing %v after expiry (expired %d)", missing, dec.Expired)
	}
	// The next burst still solves both: the expiry dropped no data.
	more := stream(t, enc, dec, 108, 115, nil, deliver)
	for _, r := range more {
		dec.Repair(r, deliver)
	}
	if len(got) != 2 || dec.Inconsistent != 0 {
		t.Fatalf("recovered %v", got)
	}

	// The review's case: 5 and 20 lost, Expire(6) at seq 10; the later repairs still recover 20.
	cfg = Config{Window: 32, Step: 8, Repairs: 2}
	enc, _ = NewEncoder(cfg)
	dec, _ = NewDecoder(cfg)
	got = nil
	lost := map[uint32]bool{5: true, 20: true}
	var held [][]byte
	for seq := uint32(0); seq < 32; seq++ {
		if seq == 10 {
			dec.Expire(6)
		}
		due := enc.Add(seq, []byte{byte(seq)})
		if !lost[seq] {
			dec.Source(seq, []byte{byte(seq)}, deliver)
		}
		for range due {
			r := enc.NextRepair(nil)
			if seq < 8 {
				held = append(held, r) // the first burst is lost
				continue
			}
			dec.Repair(r, deliver)
		}
	}
	if !slices.Contains(got, 20) {
		t.Fatalf("20 not recovered after Expire(6): %v (refused %d)", got, dec.Refused)
	}
}

// A missing seq leaving the 64-seq span is eliminated, not allowed to take the other equations with it (the
// review's case: 63, 64, 65 lost, two repairs over all three, 63 evicted, then one more repair over 64..95).
func TestEvictionKeepsEquations(t *testing.T) {
	cfg := Config{Window: 32, Step: 32, Repairs: 2}
	enc, _ := NewEncoder(cfg)
	dec, _ := NewDecoder(cfg)
	var got []uint32
	deliver := func(seq uint32, pkt []byte) { got = append(got, seq) }
	lost := map[uint32]bool{63: true, 64: true, 65: true}
	for seq := uint32(0); seq <= 95; seq++ {
		enc.Add(seq, []byte{byte(seq), 1})
		if !lost[seq] {
			dec.Source(seq, []byte{byte(seq), 1}, deliver)
		}
		switch seq {
		case 65:
			// Two repairs over 34..65 (two equations, three unknowns).
			r1, r2 := enc.NextRepair(nil), enc.NextRepair(nil)
			dec.Repair(r1, deliver)
			dec.Repair(r2, deliver)
		}
	}
	// Sources up to 127 push 63 out of the span.
	for seq := uint32(96); seq <= 127; seq++ {
		enc.Add(seq, []byte{byte(seq), 1})
		dec.Source(seq, []byte{byte(seq), 1}, deliver)
	}
	if len(got) != 0 {
		t.Fatalf("recovered %v too early", got)
	}
	// One more repair over 64..95 (from an encoder holding just those): 64 and 65 are now determined.
	late, _ := NewEncoder(cfg)
	for seq := uint32(64); seq <= 95; seq++ {
		late.Add(seq, []byte{byte(seq), 1})
	}
	if err := dec.Repair(late.NextRepair(nil), deliver); err != nil {
		t.Fatal(err)
	}
	slices.Sort(got)
	if !slices.Equal(got, []uint32{64, 65}) || dec.Inconsistent != 0 {
		t.Fatalf("recovered %v, inconsistent %d", got, dec.Inconsistent)
	}
}

func TestConfigAndHeader(t *testing.T) {
	for _, c := range []Config{{}, {Window: 33, Step: 1, Repairs: 2}, {Window: 32, Step: 33, Repairs: 2}, {Window: 32, Step: 32, Repairs: 1}} {
		if _, err := NewEncoder(c); err == nil {
			t.Errorf("accepted %+v", c)
		}
	}
	if defaultCfg.Overhead() != 0.25 {
		t.Fatal("overhead")
	}
	enc, _ := NewEncoder(defaultCfg)
	enc.Add(1, make([]byte, MaxProtected))
	if r := enc.NextRepair(nil); len(r) != MaxRepair {
		t.Fatalf("a full-size repair is %d bytes", len(r))
	}
	enc.Add(2, make([]byte, MaxProtected+1))
	if enc.Skipped != 1 {
		t.Fatal("an oversized source was protected")
	}
	if enc.Add(2, nil); enc.Stale != 1 {
		t.Fatal("a repeated seq was taken")
	}
}

func TestNoAllocations(t *testing.T) {
	enc, _ := NewEncoder(defaultCfg)
	dec, _ := NewDecoder(defaultCfg)
	pkt := make([]byte, 1200)
	repair := make([]byte, 0, MaxRepair)
	seq := uint32(0)
	deliver := func(uint32, []byte) {}
	allocs := testing.AllocsPerRun(2000, func() {
		due := enc.Add(seq, pkt)
		if seq%5 != 0 {
			dec.Source(seq, pkt, deliver)
		}
		for range due {
			repair = enc.NextRepair(repair[:0])
			dec.Repair(repair, deliver)
		}
		seq++
	})
	if allocs != 0 {
		t.Fatalf("%v allocations per packet", allocs)
	}
}

// Hostile repairs never panic; the decoder's state stays bounded.
func FuzzDecoder(f *testing.F) {
	enc, _ := NewEncoder(defaultCfg)
	for seq := range uint32(9) {
		enc.Add(seq, []byte("hello world"))
	}
	f.Add(enc.NextRepair(nil), uint32(3), []byte("x"))
	f.Add([]byte{0, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0, 3, 1, 2, 3}, uint32(1), []byte{})
	f.Fuzz(func(t *testing.T, repair []byte, seq uint32, src []byte) {
		dec, _ := NewDecoder(defaultCfg)
		deliver := func(s uint32, pkt []byte) {
			if len(pkt) > MaxProtected {
				t.Fatalf("delivered %d bytes", len(pkt))
			}
		}
		dec.Source(seq, src, deliver)
		_ = dec.Repair(repair, deliver)
		dec.Source(seq+1, src, deliver)
		_ = dec.Repair(repair, deliver)
		if len(repair) > 4 {
			binary.BigEndian.PutUint32(repair, seq+2)
			_ = dec.Repair(repair, deliver)
		}
		dec.Expire(seq + 40)
		dec.Missing(func(uint32) {})
	})
}

func BenchmarkEncode(b *testing.B) {
	enc, _ := NewEncoder(defaultCfg)
	pkt := make([]byte, MaxProtected)
	repair := make([]byte, 0, MaxRepair)
	b.SetBytes(int64(len(pkt)))
	seq := uint32(0)
	for b.Loop() {
		for range enc.Add(seq, pkt) {
			repair = enc.NextRepair(repair[:0])
		}
		seq++
	}
}

// BenchmarkDecode at 3 % loss: the receiver's cost per source byte, repairs included.
func BenchmarkDecode(b *testing.B) {
	enc, _ := NewEncoder(defaultCfg)
	pkt := make([]byte, MaxProtected)
	const n = 4096
	type item struct {
		repair bool
		seq    uint32
		data   []byte
	}
	var items []item
	r := rand.New(rand.NewPCG(1, 2))
	for seq := range uint32(n) {
		due := enc.Add(seq, pkt)
		if r.Float64() >= 0.03 {
			items = append(items, item{seq: seq, data: pkt})
		}
		for range due {
			rp := enc.NextRepair(nil)
			if r.Float64() >= 0.03 {
				items = append(items, item{repair: true, data: rp})
			}
		}
	}
	b.SetBytes(int64(n * len(pkt)))
	deliver := func(uint32, []byte) {}
	for b.Loop() {
		dec, _ := NewDecoder(defaultCfg)
		for _, it := range items {
			if it.repair {
				dec.Repair(it.data, deliver)
			} else {
				dec.Source(it.seq, it.data, deliver)
			}
		}
	}
}

// BenchmarkDecodeHostile is the decoder's worst case per repair, the question for a relay under a hostile (but
// authenticated: repairs ride inside the session's sealed envelopes) peer: every source missing, every repair a
// full-window, full-size combination with a fresh id, so each one is reduced against up to 32 kept rows and then
// eliminated from all of them, and the window slides one seq per repair so evictions (elimination plus a rebuild of
// the reduced form) run throughout. The figure is the CPU per repair.
//
// The budget is off here (it refuses most of this pattern: TestHostileBudget, BenchmarkDecodeHostileBudget).
func BenchmarkDecodeHostile(b *testing.B) {
	enc, _ := NewEncoder(defaultCfg)
	pkt := make([]byte, MaxProtected)
	for i := range pkt {
		pkt[i] = byte(i*7 + 1)
	}
	const n = 4096
	repairs := make([][]byte, 0, n)
	for seq := range uint32(n) {
		enc.Add(seq, pkt)
		repairs = append(repairs, enc.NextRepair(nil))
	}
	b.SetBytes(int64(len(repairs[0])))
	b.ResetTimer()
	for i := 0; i < b.N; {
		cfg := defaultCfg
		cfg.NoBudget = true
		dec, _ := NewDecoder(cfg)
		for _, r := range repairs {
			if i >= b.N {
				break
			}
			_ = dec.Repair(r, nil)
			i++
		}
	}
}
