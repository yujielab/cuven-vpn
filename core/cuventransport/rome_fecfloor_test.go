package cuventransport

import (
	"testing"
	"time"

	"github.com/yujielab/cuven-vpn/core/internal/cc/losstol"
	"github.com/yujielab/cuven-vpn/core/internal/cc/qcap"
)

// fakeFloor is a floor source a test steps round by round.
type fakeFloor struct {
	s  losstol.FloorSample
	ok bool
}

func (f *fakeFloor) round(floor float64) { f.s.Floor = floor; f.s.Rounds++; f.s.Learned++ }

// idle is a round the sender could not learn from (app-limited in STARTUP, or a standing queue).
func (f *fakeFloor) idle() { f.s.Rounds++ }

func floorGate(f *fakeFloor) (*RomeFECGate, *uint64) {
	lost := new(uint64)
	g := NewRomeFECGate(func() (uint64, uint64) { return 100000, *lost })
	g.sampleInterval = 0
	g.Floor = func() (losstol.FloorSample, bool) { return f.s, f.ok }
	return g, lost
}

// TestRomeFECGateFloor (R21 loss-2a): with a loss-tolerant sender the gate follows its raw floor. On after two of
// the sender's rounds at 0.3 % or more, which at 1 % random loss on an 80 ms path is well within a second; not on
// one round, not under 0.3 %, and not on the packet rule's three losses; off after the quiet spell under 0.1 %.
func TestRomeFECGateFloor(t *testing.T) {
	f := &fakeFloor{ok: true}
	g, lost := floorGate(f)
	g.quiet = 60 * time.Millisecond // scales the floor rule's 10 s
	if g.On() {
		t.Fatal("on before any round")
	}
	*lost = 50 // the packet rule would turn on: congestion's losses are not the floor's
	f.round(0)
	if g.On() {
		t.Fatal("on at 50 lost packets with a floor of 0: the packet rule decided beside a loss-tolerant sender")
	}
	f.round(0.002)
	f.round(0.002)
	if g.On() {
		t.Fatal("on at a floor of 0.2 %")
	}
	start := time.Now()
	f.round(0.01) // 1 % random loss, the sender's first round at it
	if g.On() {
		t.Fatal("on after one round at 1 %")
	}
	if g.On() {
		t.Fatal("asked twice in one round: counted as two rounds")
	}
	var seed float64
	g.OnLoss = func(l float64) { seed = l }
	f.round(0.01)
	if !g.On() {
		t.Fatal("off after two rounds at 1 %")
	}
	if seed != 0.01 || g.Ons.Load() != 1 {
		t.Fatalf("seed %v, Ons %d", seed, g.Ons.Load())
	}
	if d := time.Since(start); d > time.Second {
		t.Fatalf("turned on after %v", d)
	}
	f.round(0.0005) // under 0.1 %: off only after the quiet spell
	if !g.On() {
		t.Fatal("off at once under 0.1 %")
	}
	time.Sleep(30 * time.Millisecond)
	f.round(0.002) // back over 0.1 %: the spell starts over
	if !g.On() {
		t.Fatal("off at 0.2 % while on")
	}
	f.round(0.0005)
	g.On()
	time.Sleep(80 * time.Millisecond)
	if g.On() {
		t.Fatal("still on after the quiet spell under 0.1 %")
	}
}

// TestRomeFECGatePoliceHold (R21 loss-2a): under a policer the floor is not zero (the hold keeps it at the probe's
// loss), and that loss is the sender's own excess, not the path's: the gate stays off through a hold and for 80 s
// after it, and turns on once the hold is that far behind.
func TestRomeFECGatePoliceHold(t *testing.T) {
	f := &fakeFloor{ok: true}
	g, _ := floorGate(f)
	f.s.HoldEnd = time.Now().Add(10 * time.Second) // a hold in force
	for range 20 {
		f.round(0.02)
		if g.On() {
			t.Fatal("on during a police hold")
		}
	}
	f.s.HoldEnd = time.Now().Add(-30 * time.Second) // ended 30 s ago
	f.round(0.02)
	if g.On() {
		t.Fatal("on 30 s after a police hold")
	}
	f.s.HoldEnd = time.Now().Add(-81 * time.Second)
	f.round(0.02)
	if !g.On() {
		t.Fatal("off 81 s after the hold, at a floor of 2 % for many rounds")
	}
}

// TestRomeFECGateOtherSender (R21 loss-2a): when the connection's sender is not loss-tolerant (turbo, BBRv1) the
// gate keeps its packet rule, and a sender change in either direction starts the rule in force afresh.
func TestRomeFECGateOtherSender(t *testing.T) {
	f := &fakeFloor{}
	g, lost := floorGate(f)
	g.On()
	*lost = 50
	if !g.On() {
		t.Fatal("the packet rule did not turn on without a loss-tolerant sender")
	}
	f.ok = true // the default sender is back: its floor decides from here
	f.round(0.01)
	f.round(0.01)
	if !g.On() {
		t.Fatal("off at a floor of 1 %")
	}
}

// The floor reaches the gate through the wrappers Rome puts around its sender, and a sender without one says so.
func TestSenderFloor(t *testing.T) {
	lt := losstol.NewBBR1(losstol.Config{})
	if _, ok := senderFloor(lt); !ok {
		t.Fatal("losstol.BBR1 has no floor")
	}
	if _, ok := senderFloor(qcap.Wrap(lt, qcap.Config{})); !ok {
		t.Fatal("qcap around losstol has no floor")
	}
	if _, ok := senderFloor(losstol.New(losstol.Config{})); !ok {
		t.Fatal("losstol.Controller has no floor")
	}
	if _, ok := senderFloor(&romeTurbo{}); ok {
		t.Fatal("turbo has a floor")
	}
	if _, ok := RomeSenderFloor(nil); ok {
		t.Fatal("a nil connection has a floor")
	}
}

// TestRomeFECGateSenderNotLearning (R21 loss-2a): a loss-tolerant sender that cannot learn has a floor of 0 at any
// loss, so its floor is not read: a low-rate real-time flow keeps it app-limited in STARTUP. The packet rule
// decides until the sender learns again.
func TestRomeFECGateSenderNotLearning(t *testing.T) {
	f := &fakeFloor{ok: true}
	g, lost := floorGate(f)
	for range 20 {
		f.idle()
		g.On()
	}
	*lost = 50
	if !g.On() {
		t.Fatal("off at 50 lost packets beside a sender that never learned: its floor of 0 was read as a clean path")
	}
	// The sender leaves STARTUP and learns: the floor decides again (and keeps FEC on at 1 %).
	f.round(0.01)
	f.round(0.01)
	if !g.On() {
		t.Fatal("off at a learned floor of 1 %")
	}
	// It stops learning (a standing queue) for longer than the stale bound: the packet rule again.
	for range romeFECFloorStale + 2 {
		f.idle()
	}
	*lost += 50
	if !g.On() {
		t.Fatal("off with the packet rule back in force and packets being lost")
	}
}
