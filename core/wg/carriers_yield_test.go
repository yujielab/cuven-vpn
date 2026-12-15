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

// TestStallResumesAfterSamePathChange (the R21 review's G0-1): a stall that yields to a network change which ends on
// the carrier's own path (Wi-Fi unavailable, then the same Wi-Fi back) is taken up again. Before, the network
// change was debounced (nothing to move) and the stall it had cut short was dropped: nothing looked at the
// carrier until the watchdog fired again.
func TestStallResumesAfterSamePathChange(t *testing.T) {
	EnableStallYield(true)
	defer applyBuiltins("")
	env := newTestEnv(t, true, 0)
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	wifi := netpath.Hint{Available: true, Name: "en0", Index: 4, Type: netpath.InterfaceWiFi, Flags: netpath.FlagIPv4}
	cfg := env.cfg
	cfg.Hint = wifi
	client := failoverOpen(t, ctx, cfg)
	assertPacketRoundTrip(t, ctx, client, env.server.tun, "192.0.2.2", "198.51.100.8", 1280)
	m := client.mgr
	before, debounced := ReadStallYieldStats(), m.pathDebounced.Load()

	m.watchdog.Kick()
	time.Sleep(40 * time.Millisecond) // the supervisor is waiting in confirmStall
	client.NetworkChanged(netpath.Hint{})
	client.NetworkChanged(wifi)
	failoverWait(t, 5*time.Second, "the stall to be taken up again", func() bool {
		return ReadStallYieldStats().Resumed == before.Resumed+1
	})
	after := ReadStallYieldStats()
	if after.Cut != before.Cut+1 {
		t.Fatalf("cuts %d, want %d: the network change did not cut the stall", after.Cut, before.Cut+1)
	}
	if m.pathDebounced.Load() == debounced {
		t.Fatal("the same-path change was not debounced")
	}
	// The stall that came back runs to its end (the carrier answers its probe here): nothing is owed, nothing
	// moved, and the tunnel works.
	failoverWait(t, 5*time.Second, "the resumed stall to end", func() bool { return len(m.stallCh) == 0 })
	time.Sleep(400 * time.Millisecond) // confirmStall's wait
	if got := ReadStallYieldStats().Resumed; got != before.Resumed+1 {
		t.Fatalf("the stall was resumed %d times, want once", got-before.Resumed)
	}
	if n := client.Counters().PathMigrations; n != 0 {
		t.Fatalf("%d migrations on an unchanged path", n)
	}
	eventuallyRoundTrip(t, ctx, client, env.server.tun, 1280)
}

// TestStallResumeUnit: stallResume posts the stall once when one is owed, and a network change that moves the
// carrier, or a stall handled to its end, owes nothing.
func TestStallResumeUnit(t *testing.T) {
	EnableStallYield(true)
	defer applyBuiltins("")
	m := &carrierManager{stallCh: make(chan struct{}, 1)}
	s := &supervisor{}
	before := ReadStallYieldStats().Resumed
	m.stallResume(s)
	if len(m.stallCh) != 0 {
		t.Fatal("a stall was posted with none owed")
	}
	// A cut owes the stall.
	_, end := m.stallScope(t.Context(), s, true)
	(*m.raceCancel.Load())()
	if !end() || !s.stallOwed {
		t.Fatal("a cut stall is not owed")
	}
	m.stallResume(s)
	m.stallResume(s)
	if len(m.stallCh) != 1 || s.stallOwed || ReadStallYieldStats().Resumed != before+1 {
		t.Fatalf("posted %d, owed %v, resumed %d", len(m.stallCh), s.stallOwed, ReadStallYieldStats().Resumed-before)
	}
	// A stall that runs to its end clears what an earlier cut left.
	s.stallOwed = true
	_, end = m.stallScope(t.Context(), s, true)
	if end() || s.stallOwed {
		t.Fatal("a stall handled to its end is still owed")
	}
}
