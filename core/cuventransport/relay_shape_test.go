package cuventransport

import (
	"sync"
	"testing"
	"time"
	"unsafe"
)

type padToMax struct{}

func (padToMax) TargetSize(_ Direction, _ Kind, _, maxWire int) int { return maxWire }

type padShaper struct{}

func (padShaper) NewSession() SizePolicy { return padToMax{} }

func TestRelayShaperInstall(t *testing.T) {
	defer SetRelayShaper(nil, 0)
	if RelayShapeAvailable() || relaySessionPolicy(shpBit) != nil {
		t.Fatal("a shaper without -shape")
	}
	SetRelayShaper(padShaper{}, 0)
	if relaySessionPolicy(0) != nil || relaySessionPolicy(^shpBit) != nil {
		t.Fatal("a shaped session without the shp grant")
	}
	p := relaySessionPolicy(shpBit)
	if p == nil || p.TargetSize(ServerToClient, Data, 100, 1452) != 1452 {
		t.Fatal("installed shaper not used")
	}
}

// TestRateGate: below the cap the session's channel answers; once a window
// carries more than the cap, default padding answers until the rate falls.
func TestRateGate(t *testing.T) {
	defer SetRelayShaper(nil, 0)
	clock := time.Unix(100, 0)
	setRelayShaper(padShaper{}, 1, func() time.Time { return clock }) // 125,000 bytes per second
	p := relaySessionPolicy(shpBit)
	shaped := func() bool {
		return p.TargetSize(ServerToClient, Data, 1000, 1452) == 1452 && p.TargetSize(ServerToClient, Data, 1000, 1452) == 1452
	}
	n := 0
	for range 200 { // 200 x 1452 bytes in one second: over the cap partway
		clock = clock.Add(time.Millisecond)
		if p.TargetSize(ServerToClient, Data, 1000, 1452) == 1452 {
			n++
		}
	}
	if n < 80 || n > 90 {
		t.Fatalf("%d of 200 shaped before the cap (125000/1452 = 86)", n)
	}
	// The next window still sees the busy one before it.
	clock = clock.Add(time.Second)
	if p.TargetSize(ServerToClient, Data, 1000, 1452) == 1452 && p.TargetSize(ServerToClient, Data, 1000, 1452) == 1452 && p.TargetSize(ServerToClient, Data, 1000, 1452) == 1452 {
		t.Fatal("shaping resumed right after a window over the cap")
	}
	// After two quiet seconds the channel answers again.
	clock = clock.Add(3 * time.Second)
	if !shaped() {
		t.Fatal("shaping did not resume")
	}
}

func TestRateGateSize(t *testing.T) {
	if s := unsafe.Sizeof(rateGated{}); s > 64 {
		t.Fatalf("rateGated is %d bytes", s)
	}
}

// TestRateGateClockStepBack: a clock that goes backwards starts a new
// window instead of freezing the gate.
func TestRateGateClockStepBack(t *testing.T) {
	defer SetRelayShaper(nil, 0)
	clock := time.Unix(100, 0)
	setRelayShaper(padShaper{}, 1, func() time.Time { return clock })
	p := relaySessionPolicy(shpBit)
	for range 200 {
		p.TargetSize(ServerToClient, Data, 1000, 1452) // over the cap
	}
	clock = clock.Add(-time.Hour)
	if p.TargetSize(ServerToClient, Data, 1000, 1452) != 1452 {
		t.Fatal("a backward clock step froze the gate")
	}
}

// TestRateGateStaleReader is the review's race with real goroutines: sender
// A reads the clock just before a window boundary and stalls; sender B, at a
// later time, opens the next window. A's reading must not reset the gate, or
// the window after an over-cap window is shaped again. With the clock read
// under the lock, B waits for A and the readings stay ordered.
func TestRateGateStaleReader(t *testing.T) {
	defer SetRelayShaper(nil, 0)
	base := time.Unix(100, 0)
	var mu sync.Mutex
	current := base
	stall := make(chan struct{})
	inA := make(chan struct{})
	var stallNext bool
	clock := func() time.Time {
		mu.Lock()
		now, s := current, stallNext
		stallNext = false
		mu.Unlock()
		if s {
			close(inA)
			<-stall
		}
		return now
	}
	set := func(t time.Time, stallIt bool) {
		mu.Lock()
		current, stallNext = t, stallIt
		mu.Unlock()
	}
	setRelayShaper(padShaper{}, 1, clock) // 125,000 B/s
	p := relaySessionPolicy(shpBit)
	for range 200 { // over the cap in the window at 100 s
		p.TargetSize(ServerToClient, Data, 1000, 1452)
	}
	set(base.Add(time.Second-100*time.Microsecond), true)
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); p.TargetSize(ServerToClient, Data, 1000, 1452) }() // A
	<-inA
	set(base.Add(time.Second+100*time.Microsecond), false)
	go func() { defer wg.Done(); p.TargetSize(ServerToClient, Data, 1000, 1452) }() // B
	time.Sleep(10 * time.Millisecond)
	close(stall)
	wg.Wait()
	set(base.Add(time.Second+200*time.Microsecond), false)
	for i := range 3 {
		if p.TargetSize(ServerToClient, Data, 1000, 1452) == 1452 {
			t.Fatalf("envelope %d shaped in the window after an over-cap window", i)
		}
	}
}

// TestRateGateSmallStepBack: with readings ordered under the lock, any
// backward step, even under a second, restarts the window.
func TestRateGateSmallStepBack(t *testing.T) {
	defer SetRelayShaper(nil, 0)
	clock := time.Unix(100, 0)
	setRelayShaper(padShaper{}, 1, func() time.Time { return clock })
	p := relaySessionPolicy(shpBit)
	for range 200 {
		p.TargetSize(ServerToClient, Data, 1000, 1452)
	}
	clock = clock.Add(-500 * time.Millisecond)
	if p.TargetSize(ServerToClient, Data, 1000, 1452) != 1452 {
		t.Fatal("a backward step did not restart the window")
	}
}
