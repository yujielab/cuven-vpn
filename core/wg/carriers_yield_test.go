package wg

import (
	"context"
	"testing"
	"time"

	"github.com/yujielab/cuven-vpn/core/netpath"
)

// TestStallYieldBuiltIn holds the default: the yield is on once the built-ins are applied, and
// CUVEN_LAB_OFF=stall-yield turns it off.
func TestStallYieldBuiltIn(t *testing.T) {
	defer applyBuiltins("")
	applyBuiltins("")
	if !stallYield.Load() {
		t.Fatal("the stall yield is not built in")
	}
	applyBuiltins("stall-yield")
	if stallYield.Load() {
		t.Fatal("CUVEN_LAB_OFF=stall-yield left it on")
	}
}

// TestStallYieldsToNetworkChange holds the yield: a stall report just ahead of the OS's network change no longer
// makes the change wait behind the stall's confirmation (250 ms at least, on a path that is gone).
func TestStallYieldsToNetworkChange(t *testing.T) {
	EnableStallYield(true)
	defer applyBuiltins("")
	env := newTestEnv(t, true, 0)
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	wifi := netpath.Hint{Available: true, Name: "en0", Index: 4, Type: netpath.InterfaceWiFi, Flags: netpath.FlagIPv4}
	cell := netpath.Hint{Available: true, Name: "pdp_ip0", Index: 9, Type: netpath.InterfaceCellular, Flags: netpath.FlagIPv4 | netpath.FlagExpensive}
	cfg := env.cfg
	cfg.Hint = wifi
	client := failoverOpen(t, ctx, cfg)
	assertPacketRoundTrip(t, ctx, client, env.server.tun, "192.0.2.2", "198.51.100.8", 1280)
	m := client.mgr
	before := ReadStallYieldStats()

	// The stall first (a failed write kicks the watchdog), the OS's report a moment later.
	m.watchdog.Kick()
	time.Sleep(40 * time.Millisecond) // the supervisor is now waiting in confirmStall (250 ms at least)
	start := time.Now()
	client.NetworkChanged(cell)
	failoverWait(t, 5*time.Second, "the migration", func() bool { return client.Counters().PathMigrations == 1 })
	if took := time.Since(start); took > 200*time.Millisecond {
		t.Fatalf("the network change waited %v behind the stall", took)
	}
	after := ReadStallYieldStats()
	if after.Cut+after.First == before.Cut+before.First {
		t.Fatal("no yield was counted")
	}
	if c := m.current.Load(); !c.path.SameInterface(cell) {
		t.Fatalf("the carrier is on %+v, want %+v", c.path, cell)
	}
	eventuallyRoundTrip(t, ctx, client, env.server.tun, 1280)
}

// TestStallBeforeNetworkChangeOptOut holds what CUVEN_LAB_OFF=stall-yield gives back: the stall is confirmed
// first and the network change waits behind it.
func TestStallBeforeNetworkChangeOptOut(t *testing.T) {
	EnableStallYield(false)
	defer applyBuiltins("")
	env := newTestEnv(t, true, 0)
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	wifi := netpath.Hint{Available: true, Name: "en0", Index: 4, Type: netpath.InterfaceWiFi, Flags: netpath.FlagIPv4}
	cell := netpath.Hint{Available: true, Name: "pdp_ip0", Index: 9, Type: netpath.InterfaceCellular, Flags: netpath.FlagIPv4 | netpath.FlagExpensive}
	cfg := env.cfg
	cfg.Hint = wifi
	client := failoverOpen(t, ctx, cfg)
	assertPacketRoundTrip(t, ctx, client, env.server.tun, "192.0.2.2", "198.51.100.8", 1280)
	before := ReadStallYieldStats()
	client.mgr.watchdog.Kick()
	time.Sleep(40 * time.Millisecond)
	start := time.Now()
	client.NetworkChanged(cell)
	failoverWait(t, 5*time.Second, "the migration", func() bool { return client.Counters().PathMigrations == 1 })
	if took := time.Since(start); took < 150*time.Millisecond {
		t.Fatalf("the migration took %v: the opt-out no longer confirms the stall first", took)
	}
	if after := ReadStallYieldStats(); after != before {
		t.Fatalf("yields counted with the switch off: %+v, was %+v", after, before)
	}
}

// TestStallYieldBound holds the bound: after stallYieldBurst yields in a row the next stall may not yield (its
// scope is the caller's context, which a network change does not cancel), a stall handled to its end starts the
// count over, and so does the window passing.
func TestStallYieldBound(t *testing.T) {
	EnableStallYield(true)
	defer applyBuiltins("")
	m := &carrierManager{}
	s := &supervisor{}
	ctx := t.Context()
	cutOne := func() {
		t.Helper()
		ok := m.yieldOK(s)
		if !ok {
			t.Fatal("a yield within the bound was refused")
		}
		scope, end := m.stallScope(ctx, s, ok)
		if c := m.raceCancel.Load(); c == nil {
			t.Fatal("the scope is not registered for NetworkChanged to cancel")
		} else {
			(*c)()
		}
		if scope.Err() == nil || !end() {
			t.Fatal("a network change did not cut the stall")
		}
		if m.raceCancel.Load() != nil {
			t.Fatal("the scope stayed registered")
		}
	}
	before := ReadStallYieldStats()
	for range stallYieldBurst {
		cutOne()
	}
	// The bound: this stall is handled to its end.
	ok := m.yieldOK(s)
	if ok {
		t.Fatalf("yield %d in a row was allowed", stallYieldBurst+1)
	}
	if m.stallYields(ctx, s, ok) {
		t.Fatal("a bounded stall yielded to a pending network change")
	}
	scope, end := m.stallScope(ctx, s, ok)
	if scope != ctx || m.raceCancel.Load() != nil {
		t.Fatal("a bounded stall can still be cut")
	}
	if end() {
		t.Fatal("a bounded stall reported a cut")
	}
	after := ReadStallYieldStats()
	if after.Cut-before.Cut != stallYieldBurst || after.Bounded-before.Bounded != 1 {
		t.Fatalf("counters %+v, were %+v", after, before)
	}
	// Handled to its end: the count starts over.
	cutOne()

	// A stall that is confirmed without a cut also ends the run.
	s.yields = yieldRun{n: stallYieldBurst - 1, since: time.Now()}
	_, end = m.stallScope(ctx, s, m.yieldOK(s))
	if end() || s.yields.n != 0 {
		t.Fatalf("an uncut stall left the run at %d", s.yields.n)
	}

	// The window: old yields do not count.
	s.yields = yieldRun{n: stallYieldBurst, since: time.Now().Add(-stallYieldWindow - time.Second)}
	if !m.yieldOK(s) {
		t.Fatal("yields older than the window still bound the stall")
	}

	// The caller's own cancellation is not a cut.
	cctx, cancel := context.WithCancel(ctx)
	s.yields = yieldRun{}
	_, end = m.stallScope(cctx, s, true)
	cancel()
	if end() {
		t.Fatal("the supervisor's own shutdown was counted as a yield")
	}

	// Off: nothing yields.
	EnableStallYield(false)
	if m.yieldOK(s) {
		t.Fatal("the switch off still yields")
	}
}
