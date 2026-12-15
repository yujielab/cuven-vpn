package cuventransport

import (
	"testing"
	"time"

	"github.com/yujielab/cuven-vpn/core/internal/cc/losstol"
	"github.com/yujielab/cuven-vpn/core/internal/cc/qcap"
	"github.com/yujielab/cuven-vpn/core/internal/cc/romecc"
	"github.com/yujielab/cuven-vpn/core/rome/exp"
)

// TestRomeTailRate holds the rate rule: min(2 × floor, 20 %); 0 on a clean path, for a sender that has learned
// nothing, and through a policer hold and romeFECHoldClear after it.
func TestRomeTailRate(t *testing.T) {
	now := time.Unix(5000, 0)
	for _, tc := range []struct {
		name string
		s    losstol.FloorSample
		want float64
	}{
		{"clean path", losstol.FloorSample{Floor: 0, Rounds: 50, Learned: 50}, 0},
		{"under 0.1 %", losstol.FloorSample{Floor: 0.0009, Rounds: 50, Learned: 50}, 0},
		{"nothing learned", losstol.FloorSample{Floor: 0.05, Rounds: 50}, 0},
		{"1 % loss", losstol.FloorSample{Floor: 0.01, Rounds: 50, Learned: 50}, 0.02},
		{"5 % loss", losstol.FloorSample{Floor: 0.05, Rounds: 50, Learned: 50}, 0.1},
		{"the cap", losstol.FloorSample{Floor: 0.3, Rounds: 50, Learned: 50}, 0.2},
		{"in a hold", losstol.FloorSample{Floor: 0.05, Rounds: 50, Learned: 50, HasHold: true, HoldAge: -20 * time.Second}, 0},
		{"a hold just over", losstol.FloorSample{Floor: 0.05, Rounds: 50, Learned: 50, HasHold: true, HoldAge: time.Second}, 0},
		{"a hold long over", losstol.FloorSample{Floor: 0.05, Rounds: 50, Learned: 50, HasHold: true, HoldAge: romeFECHoldClear + time.Second}, 0.1},
	} {
		if got := romeTailRate(tc.s, now); got != tc.want {
			t.Errorf("%s: rate %v, want %v", tc.name, got, tc.want)
		}
	}
}

// tailConn records SetTailDuplication.
type tailConn struct {
	rates  []float64
	bursts []int
}

func (c *tailConn) SetTailDuplication(rate float64, burst int) {
	c.rates, c.bursts = append(c.rates, rate), append(c.bursts, burst)
}
func (c *tailConn) last() float64 { return c.rates[len(c.rates)-1] }

// tailSender is a sender whose floor the test sets.
type tailSender struct{ fn func(losstol.FloorSample) }

func (s *tailSender) NotifyFloor(fn func(losstol.FloorSample)) { s.fn = fn }

// TestRomeTailBind holds the wiring: the sender's rounds set the connection's rate (0 through a hold and on a clean
// path, one packet of budget), a sender that is not loss-tolerant and the switch off leave it off, and a new
// sender starts from 0.
func TestRomeTailBind(t *testing.T) {
	now := time.Unix(5000, 0)
	clock := func() time.Time { return now }
	c, s := &tailConn{}, &tailSender{}
	before := RomeTailRepairs.Load()
	romeTailBind(c, s, true, clock)
	if len(c.rates) != 1 || c.last() != 0 || s.fn == nil {
		t.Fatalf("after the bind: rates %v, notified %v", c.rates, s.fn != nil)
	}
	round := func(floor float64, learned uint64, holdEnd time.Time) float64 {
		sample := losstol.FloorSample{Floor: floor, Rounds: 1, Learned: learned}
		if !holdEnd.IsZero() {
			sample.HasHold, sample.HoldAge = true, now.Sub(holdEnd)
		}
		s.fn(sample)
		return c.last()
	}
	if r := round(0, 10, time.Time{}); r != 0 || len(c.rates) != 1 {
		t.Fatalf("a clean path: rate %v, %d calls", r, len(c.rates))
	}
	if r := round(0.03, 10, time.Time{}); r != 0.06 || c.bursts[len(c.bursts)-1] != romeTailBurst {
		t.Fatalf("3 %% loss: rate %v burst %v", r, c.bursts)
	}
	if RomeTailRepairs.Load() != before+1 {
		t.Fatal("the counter did not count the turn-on")
	}
	n := len(c.rates)
	if round(0.03, 11, time.Time{}); len(c.rates) != n {
		t.Fatal("an unchanged rate was set again")
	}
	// A policer hold: 0 at once, through it and for romeFECHoldClear after.
	hold := now.Add(30 * time.Second)
	if r := round(0.03, 12, hold); r != 0 {
		t.Fatalf("in a hold: rate %v", r)
	}
	now = hold.Add(romeFECHoldClear - time.Second)
	if r := round(0.03, 13, hold); r != 0 {
		t.Fatalf("just after a hold: rate %v", r)
	}
	now = hold.Add(romeFECHoldClear + time.Second)
	if r := round(0.03, 14, hold); r != 0.06 {
		t.Fatalf("long after a hold: rate %v", r)
	}
	// The path turns clean: off.
	if r := round(0.0002, 15, hold); r != 0 {
		t.Fatalf("a clean path: rate %v", r)
	}

	// The switch off, and a sender without a floor: off and never notified.
	c2, s2 := &tailConn{}, &tailSender{}
	romeTailBind(c2, s2, false, clock)
	if len(c2.rates) != 1 || c2.last() != 0 || s2.fn != nil {
		t.Fatalf("switch off: rates %v, notified %v", c2.rates, s2.fn != nil)
	}
	c3 := &tailConn{}
	romeTailBind(c3, struct{}{}, true, clock)
	if len(c3.rates) != 1 || c3.last() != 0 {
		t.Fatalf("a sender without a floor: rates %v", c3.rates)
	}
}

// TestRomeTailRepairBuiltIn: the switch is built in (-rome-exp tail-repair=off opts out), and Rome's real senders
// can be bound: losstol directly and under the rate cap's wrapper.
func TestRomeTailRepairBuiltIn(t *testing.T) {
	t.Cleanup(func() { exp.Set("") })
	exp.Set("")
	if !exp.On(RomeTailRepair) || !exp.Builtin(RomeTailRepair) {
		t.Fatal("tail-repair is not built in")
	}
	exp.Set(RomeTailRepair + "=off")
	if exp.On(RomeTailRepair) {
		t.Fatal("tail-repair=off left it on")
	}
	exp.Set("")
	ctrl := romecc.New("losstol")
	if _, ok := ctrl.(losstol.FloorNotifier); !ok {
		if _, ok := ctrl.(interface {
			NotifyFloor(func(losstol.FloorSample)) bool
		}); !ok {
			t.Fatalf("romecc's losstol sender (%T) cannot notify its floor", ctrl)
		}
	}
	capped := qcap.Wrap(romecc.New("losstol"), qcap.Config{})
	if n, ok := any(capped).(interface {
		NotifyFloor(func(losstol.FloorSample)) bool
	}); !ok || !n.NotifyFloor(func(losstol.FloorSample) {}) {
		t.Fatalf("the rate cap's wrapper (%T) does not forward the floor notification", capped)
	}
}
