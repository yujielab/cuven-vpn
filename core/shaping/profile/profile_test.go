package profile

import (
	"math/rand/v2"
	"testing"
)

func TestBuiltinParses(t *testing.T) {
	if p := Builtin(); p.Source == "" {
		t.Fatal("no source")
	}
}

func TestDrawBounds(t *testing.T) {
	s := newSampler(Builtin().Down.Sizes)
	r := rand.New(rand.NewPCG(1, 2))
	for range 100000 {
		min := 40 + r.IntN(1400)
		max := min + r.IntN(1452-min+1)
		got := s.draw(min, max, r.Float64(), r.Float64())
		if got < min || got > max {
			t.Fatalf("draw(%d, %d) = %d", min, max, got)
		}
	}
}

func TestWirePolicyBudgetAndAcks(t *testing.T) {
	w := NewWirePolicy(Builtin(), true, 0.03)
	if got := w.PacketSize(45, 1452, true); got != 45 {
		t.Fatalf("ack padded to %d", got)
	}
	for range 200000 {
		w.PacketSize(1452, 1452, false) // bulk: no padding
		w.PacketSize(90, 1452, false)
	}
	padded, total := w.Overhead()
	if share := float64(padded) / float64(total); share > 0.035 {
		t.Fatalf("padding share %.3f over budget", share)
	}
}
