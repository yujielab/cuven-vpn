package cuventransport

import (
	"slices"
	"testing"
	"time"

	"github.com/yujielab/cuven-vpn/core/internal/fec"
)

// exp:udpfec's gate: off on a clean connection and on one losing too little; on at romeFECGateMinLost losses that are
// also romeFECGateRate of the packets sent; off again after a quiet spell; always on without stats.
func TestRomeFECGate(t *testing.T) {
	var sent, lost uint64
	g := NewRomeFECGate(func() (uint64, uint64) { return sent, lost })
	g.sampleInterval, g.quiet = 0, 50*time.Millisecond
	step := func(s, l uint64) bool { sent += s; lost += l; return g.On() }
	if step(0, 0) || step(1000, 0) {
		t.Fatal("on without loss")
	}
	if step(3000, 2) {
		t.Fatal("on at 2 losses")
	}
	sent, lost = 10000, 2 // a new window: 2 lost of what follows is under the rate with plenty sent
	g.have = false
	g.On()
	if step(4000, 3) {
		t.Fatal("on at 3 losses in 4000 packets (0.075 %)")
	}
	if !step(10, 3) {
		t.Fatal("off at 3 losses in 10 packets")
	}
	if g.Ons.Load() != 1 {
		t.Fatalf("Ons %d", g.Ons.Load())
	}
	time.Sleep(20 * time.Millisecond)
	if !step(100, 1) {
		t.Fatal("off while losing")
	}
	time.Sleep(80 * time.Millisecond)
	if step(100, 0) {
		t.Fatal("still on after the quiet spell")
	}
	if !NewRomeFECGate(nil).On() {
		t.Fatal("a gate without stats must be on")
	}
	var nilGate *RomeFECGate
	if !nilGate.On() {
		t.Fatal("a nil gate must be on")
	}
}

// RomeFECLevels is Rome's only: a Rome FECSession uses it, Solomon's keep internal/fec's DefaultLevels.
func TestRomeFECLevelsRomeOnly(t *testing.T) {
	solomon := NewFECSession(&romeNullPort{}, nil, nil, false)
	defer solomon.Close()
	if !slices.Equal(solomon.ctl.Levels(), fec.DefaultLevels) {
		t.Fatal("Solomon's session lost the default table")
	}
	r := NewRomeFECSession(&romeNullPort{}, nil, nil)
	defer r.Close()
	if !slices.Equal(r.ctl.Levels(), RomeFECLevels) {
		t.Fatalf("Rome's session: %v", r.ctl.Levels())
	}
}

type romeNullPort struct{}

func (romeNullPort) SendFEC(Kind, []byte) error          { return nil }
func (romeNullPort) Room() int                           { return MaxDatagramSize }
func (romeNullPort) RTT() (time.Duration, time.Duration) { return 0, 0 }
func (romeNullPort) NoteFEC(int)                         {}

// A sender whose payloads are mostly split moves its session to RomeFECLevelsSplit, and back once they fit again.
func TestRomeFECSenderTable(t *testing.T) {
	s := NewRomeFECSession(&romeNullPort{}, nil, nil)
	defer s.Close()
	var tx RomeFECSender
	big, small := make([]byte, 1000), make([]byte, 100)
	for range 200 {
		tx.Send(s, big, 600)
	}
	if !slices.Equal(s.ctl.Levels(), RomeFECLevelsSplit) {
		t.Fatal("mostly split: not the split table")
	}
	for range 300 {
		tx.Send(s, small, 600)
	}
	if !slices.Equal(s.ctl.Levels(), RomeFECLevels) {
		t.Fatal("fitting again: not Rome's table")
	}
}
