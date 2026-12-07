package fec

import (
	"bytes"
	"math/rand/v2"
	"testing"
)

// checkInvariants checks the decoder's internal state: the pivot map matches the rows, every kept row is in
// reduced row-echelon form (coefficient 1 at its pivot, 0 at every other row's pivot), and no row needs a present
// column or one outside the window.
func checkInvariants(t *testing.T, d *Decoder) {
	t.Helper()
	inWindow := func(c int) bool {
		s := d.colSeq(c)
		return int32(s-d.base) >= 0 && int32(s-d.top) < 0
	}
	for c, p := range d.pivot {
		if p >= 0 && (!d.rows[p].used || d.rows[p].pivot != c) {
			t.Fatalf("pivot map: column %d → row %d (%+v)", c, p, d.rows[p].pivot)
		}
	}
	for i := range d.rows {
		r := &d.rows[i]
		if !r.used {
			continue
		}
		if r.pivot < 0 || int(d.pivot[r.pivot]) != i || r.coef[r.pivot] != 1 {
			t.Fatalf("row %d: pivot %d", i, r.pivot)
		}
		for c, v := range r.coef {
			if v == 0 {
				continue
			}
			if d.present[c] || !inWindow(c) {
				t.Fatalf("row %d needs column %d (present %v, in window %v)", i, c, d.present[c], inWindow(c))
			}
			if p := d.pivot[c]; p >= 0 && int(p) != i {
				t.Fatalf("row %d has %d in row %d's pivot column %d", i, v, p, c)
			}
		}
	}
}

// rank returns the rank of the GF(2^8) matrix rows (each a coefficient map over columns cols).
func rank(rows [][]byte, skip int) int {
	m := make([][]byte, len(rows))
	for i, r := range rows {
		m[i] = append([]byte(nil), r...)
		if skip >= 0 {
			m[i][skip] = 0
		}
	}
	rk := 0
	for c := range len(m[0]) {
		p := -1
		for i := rk; i < len(m); i++ {
			if m[i][c] != 0 {
				p = i
				break
			}
		}
		if p < 0 {
			continue
		}
		m[rk], m[p] = m[p], m[rk]
		inv := gfInv(m[rk][c])
		for k := range m[rk] {
			m[rk][k] = gfMulByte(m[rk][k], inv)
		}
		for i := range m {
			if i != rk && m[i][c] != 0 {
				f := m[i][c]
				for k := range m[i] {
					m[i][k] ^= gfMulByte(f, m[rk][k])
				}
			}
		}
		rk++
	}
	return rk
}

// TestDifferential: on short streams (inside the span, so nothing is evicted) with random shapes, seqs across the
// 2^32 wrap, skipped seqs, loss, reordering and duplicates, the decoder recovers exactly the sources a naive
// Gaussian elimination over every repair it received can determine, byte for byte, with its invariants holding
// after every step.
func TestDifferential(t *testing.T) {
	r := rand.New(rand.NewPCG(11, 12))
	for trial := range 3000 {
		w := 1 + r.IntN(MaxWindow)
		step := 1 + r.IntN(w)
		reps := max(1, (2*step+w-1)/w) + r.IntN(2)
		cfg := Config{Window: w, Step: step, Repairs: reps}
		if cfg.valid() != nil {
			continue
		}
		enc, _ := NewEncoder(cfg)
		dec, _ := NewDecoder(cfg)
		first := uint32(0xffffffe0) + uint32(r.IntN(64))
		n := 8 + r.IntN(40)
		loss := r.Float64() * 0.4
		type item struct {
			seq    uint32
			pkt    []byte
			repair bool
		}
		sent := map[uint32][]byte{}
		var items []item
		for i := range n {
			seq := first + uint32(i)
			if r.IntN(8) == 0 {
				enc.Skip(seq)
				continue
			}
			pkt := make([]byte, 1+r.IntN(200))
			for k := range pkt {
				pkt[k] = byte(r.Uint32())
			}
			sent[seq] = pkt
			due := enc.Add(seq, pkt)
			if r.Float64() >= loss {
				items = append(items, item{seq: seq, pkt: pkt})
			}
			for range due {
				rp := enc.NextRepair(nil)
				if r.Float64() >= loss {
					items = append(items, item{pkt: rp, repair: true})
				}
			}
		}
		if r.IntN(2) == 0 { // reorder a little
			for i := range items {
				j := min(len(items)-1, i+r.IntN(4))
				items[i], items[j] = items[j], items[i]
			}
		}
		if len(items) > 0 && r.IntN(3) == 0 { // a duplicate
			items = append(items, items[r.IntN(len(items))])
		}
		got := map[uint32]bool{}
		arrived := map[uint32]bool{}
		deliver := func(seq uint32, pkt []byte) {
			if want := sent[seq]; !bytes.Equal(want, pkt) || got[seq] || arrived[seq] { // never a seq it was given
				t.Fatalf("trial %d: seq %d delivered wrong", trial, seq)
			}
			got[seq] = true
		}
		var repairs []repairHeader
		for _, it := range items {
			if it.repair {
				h, _, _ := parseHeader(it.pkt)
				repairs = append(repairs, h)
				if err := dec.Repair(it.pkt, deliver); err != nil {
					t.Fatal(err)
				}
			} else {
				arrived[it.seq] = true
				dec.Source(it.seq, it.pkt, deliver)
			}
			checkInvariants(t, dec)
		}
		if dec.Inconsistent != 0 || dec.Refused != 0 {
			t.Fatalf("trial %d: inconsistent %d, refused %d", trial, dec.Inconsistent, dec.Refused)
		}
		// The naive solver: unknowns are the sent sources that never arrived; a repair's row has the coefficients
		// of the unknowns it covers.
		var unknown []uint32
		index := map[uint32]int{}
		for seq := range sent {
			if !arrived[seq] {
				index[seq] = len(unknown)
				unknown = append(unknown, seq)
			}
		}
		// A source recovered and then arrived late is not an unknown at the end (the decoder had it either way).
		recoveredUnknown := 0
		for seq := range got {
			if !arrived[seq] {
				recoveredUnknown++
			}
		}
		if len(unknown) == 0 || len(repairs) == 0 {
			if recoveredUnknown != 0 {
				t.Fatalf("trial %d: recovered from nothing", trial)
			}
			continue
		}
		var rows [][]byte
		for _, h := range repairs {
			row := make([]byte, len(unknown))
			for i := range MaxWindow {
				if h.mask&(1<<i) != 0 {
					if k, ok := index[h.first+uint32(i)]; ok {
						row[k] = coef(h.first, h.id, h.first+uint32(i))
					}
				}
			}
			rows = append(rows, row)
		}
		full := rank(rows, -1)
		for k, seq := range unknown {
			determinable := rank(rows, k) == full-1
			if determinable != got[seq] {
				t.Fatalf("trial %d (%+v): seq %d determinable %v, recovered %v", trial, cfg, seq, determinable, got[seq])
			}
		}
	}
}

// Windows under 32 cover exactly their Window newest sources.
func TestSmallWindowCoverage(t *testing.T) {
	cfg := Config{Window: 4, Step: 2, Repairs: 1}
	enc, _ := NewEncoder(cfg)
	for seq := uint32(0); seq < 10; seq++ {
		enc.Add(seq, []byte{1})
	}
	h, _, err := parseHeader(enc.NextRepair(nil))
	if err != nil || h.first != 6 || h.mask != 0b1111 {
		t.Fatalf("%+v %v", h, err)
	}
	// A repair spanning more than its decoder's Window is refused.
	wide, _ := NewEncoder(Config{Window: 8, Step: 4, Repairs: 1})
	for seq := uint32(0); seq < 8; seq++ {
		wide.Add(seq, []byte{1})
	}
	dec, _ := NewDecoder(cfg)
	if err := dec.Repair(wide.NextRepair(nil), nil); err == nil || dec.Refused != 1 {
		t.Fatalf("a repair wider than the window: %v", err)
	}
}

// SetMaxRepair: sources over the new limit are skipped, and repairs cover only what fits.
func TestSetMaxRepair(t *testing.T) {
	enc, _ := NewEncoder(defaultCfg)
	enc.Add(1, make([]byte, 1000))
	if !enc.SetMaxRepair(600) || enc.SetMaxRepair(10) || enc.SetMaxRepair(MaxRepair+1) {
		t.Fatal("SetMaxRepair bounds")
	}
	enc.Add(2, make([]byte, 500))
	enc.Add(3, make([]byte, 700))
	rp := enc.NextRepair(nil)
	h, _, _ := parseHeader(rp)
	if len(rp) > 600 || h.first != 2 || h.mask != 1 || enc.Skipped != 1 {
		t.Fatalf("%d bytes, %+v, skipped %d", len(rp), h, enc.Skipped)
	}
	if _, err := NewEncoder(Config{Window: 32, Step: 8, Repairs: 2, MaxRepair: 2000}); err == nil {
		t.Fatal("MaxRepair 2000 accepted")
	}
}

// An oversized source arriving for a seq a repair claimed: the repair is dropped (it cannot be reduced), and the
// column's later reuse is clean.
func TestOversizedSourceAfterRepair(t *testing.T) {
	enc, _ := NewEncoder(defaultCfg)
	dec, _ := NewDecoder(defaultCfg)
	for seq := uint32(0); seq < 4; seq++ {
		enc.Add(seq, []byte{byte(seq)})
	}
	dec.Repair(enc.NextRepair(nil), nil) // four unknowns
	dec.Source(1, make([]byte, MaxProtected+1), nil)
	if dec.Inconsistent != 1 {
		t.Fatalf("inconsistent %d", dec.Inconsistent)
	}
	checkInvariants(t, dec)
}

// Hostile and honest traffic interleaved for many steps: never a panic, the invariants hold, and a delivered
// packet is within bounds.
func FuzzDecoderOps(f *testing.F) {
	f.Add([]byte{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15})
	f.Fuzz(func(t *testing.T, ops []byte) {
		cfg := Config{Window: 8, Step: 2, Repairs: 2}
		enc, _ := NewEncoder(cfg)
		dec, _ := NewDecoder(cfg)
		deliver := func(_ uint32, pkt []byte) {
			if len(pkt) > MaxProtected {
				t.Fatal("oversized delivery")
			}
		}
		seq := uint32(0)
		var last []byte
		for i := 0; i+1 < len(ops) && i < 400; i += 2 {
			op, arg := ops[i], ops[i+1]
			switch op % 6 {
			case 0: // an honest source, maybe lost
				due := enc.Add(seq, bytes.Repeat([]byte{arg}, int(arg)))
				if arg%3 != 0 {
					dec.Source(seq, bytes.Repeat([]byte{arg}, int(arg)), deliver)
				}
				for range due {
					last = enc.NextRepair(last[:0])
					if arg%5 != 0 {
						_ = dec.Repair(last, deliver)
					}
				}
				seq++
			case 1: // a tampered repair
				if len(last) > 0 {
					bad := append([]byte(nil), last...)
					bad[int(arg)%len(bad)] ^= arg | 1
					_ = dec.Repair(bad, deliver)
				}
			case 2: // a source far off
				dec.Source(seq+uint32(arg)*97, []byte{arg}, deliver)
			case 3:
				dec.Expire(seq - uint32(arg%16))
			case 4: // a forged source for a seq still missing
				dec.Source(seq-uint32(arg%8), bytes.Repeat([]byte{arg}, int(arg)*7), deliver)
			case 5: // a raw repair from the input
				_ = dec.Repair(ops[i:min(len(ops), i+int(arg))], deliver)
			}
			checkInvariants(t, dec)
			dec.Missing(func(uint32) {})
		}
	})
}

// SetSchedule: off owes nothing (a clean path costs no repair bytes) yet keeps the window, so the first burst after
// turning repairs back on covers the sources added while off.
func TestSetSchedule(t *testing.T) {
	enc, _ := NewEncoder(defaultCfg)
	if !enc.SetSchedule(0, 0) || !enc.Off() {
		t.Fatal("off")
	}
	for seq := uint32(0); seq < 40; seq++ {
		if due := enc.Add(seq, []byte{byte(seq)}); due != 0 {
			t.Fatalf("%d repairs owed while off", due)
		}
	}
	if enc.ForceBurst(2) != 0 {
		t.Fatal("ForceBurst while off")
	}
	if enc.SetSchedule(33, 2) || enc.SetSchedule(32, 1) || !enc.SetSchedule(16, 2) {
		t.Fatal("schedule bounds")
	}
	due := 0
	for seq := uint32(40); seq < 56; seq++ {
		due = enc.Add(seq, []byte{byte(seq)})
	}
	h, _, _ := parseHeader(enc.NextRepair(nil))
	if due != 2 || h.first != 24 || h.mask != 0xffffffff {
		t.Fatalf("due %d, %+v", due, h)
	}
}

// ForceBurst owes n repairs (clamped to the schedule's Repairs); turning repairs off drops the pending count, and
// SetSchedule(0, x) with x ≠ 0 is refused.
func TestForceBurstAndOff(t *testing.T) {
	enc, _ := NewEncoder(Config{Window: 32, Step: 16, Repairs: 2})
	enc.Add(0, []byte{1})
	if enc.ForceBurst(1) != 1 || enc.Pending() != 0 {
		t.Fatalf("ForceBurst(1): due %d", enc.Due())
	}
	enc.Add(1, []byte{1})
	if enc.ForceBurst(9) != 3 {
		t.Fatalf("ForceBurst(9) not clamped to 2: due %d", enc.Due())
	}
	enc.Add(2, []byte{1})
	if enc.Pending() != 1 || !enc.SetSchedule(0, 0) || enc.Pending() != 0 || enc.SetSchedule(0, 2) {
		t.Fatal("off")
	}
	enc.SetSchedule(16, 2)
	if enc.Pending() != 0 || enc.ForceBurst(2) != 3 {
		t.Fatalf("on again: pending %d, due %d", enc.Pending(), enc.Due())
	}
}

// The repair id is 8 bits: after 256 repairs over the same first seq the coefficients repeat. A repeated repair is
// redundant, never harmful: it reduces to an all-zero row (no wrong delivery, no inconsistency) and costs only its
// bytes. In use it cannot happen: a burst follows new sources (Step, or ForceBurst, which needs a pending source),
// at most 16 repairs per burst, and the first seq moves once the window is full.
func TestRepairIDWrap(t *testing.T) {
	enc, _ := NewEncoder(defaultCfg)
	dec, _ := NewDecoder(defaultCfg)
	for seq := uint32(0); seq < 8; seq++ {
		enc.Add(seq, []byte{byte(seq), 9})
		if seq%2 == 0 {
			dec.Source(seq, []byte{byte(seq), 9}, nil)
		}
	}
	var got []uint32
	for range 600 { // ids wrap twice over the same window
		dec.Repair(enc.NextRepair(nil), func(s uint32, _ []byte) { got = append(got, s) })
	}
	if len(got) != 4 || dec.Inconsistent != 0 {
		t.Fatalf("recovered %v, inconsistent %d", got, dec.Inconsistent)
	}
}
