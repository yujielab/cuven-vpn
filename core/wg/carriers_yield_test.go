package wg

import (
	"context"
	"testing"
	"time"

	"github.com/yujielab/cuven-vpn/core/netpath"
)

// A network change that arrives while a stall is being confirmed cuts the confirmation short (EnableStallYield):
// the carrier moves at once instead of after the 250 ms wait.
func TestStallYieldsToNetworkChange(t *testing.T) {
	EnableStallYield(true)
	defer EnableStallYield(false)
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

// With the switch off (the default) the stall is confirmed first, as before: the same sequence takes the wait.
func TestStallBeforeNetworkChangeDefault(t *testing.T) {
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
		t.Fatalf("the migration took %v: the default no longer confirms the stall first", took)
	}
	if after := ReadStallYieldStats(); after != before {
		t.Fatalf("yields counted with the switch off: %+v, was %+v", after, before)
	}
}

// With a standby path set and WarmAlways, the carrier validates it ahead, and the OS's move onto it switches
// without a probe.
func TestWarmStandbyFastMigration(t *testing.T) {
	EnableWarmStandby(WarmAlways)
	defer EnableWarmStandby(WarmOff)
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
	carrier := m.current.Load()
	wc, ok := carrier.conn.(warmCarrier)
	if !ok {
		t.Fatalf("the %v carrier cannot prepare a standby path", carrier.conn.kind())
	}
	prepares := ReadWarmStats().Prepares
	client.SetStandbyPath(cell)
	failoverWait(t, 5*time.Second, "the standby path's validation", func() bool {
		_, ok := wc.prepared(cell)
		return ok
	})
	if ReadWarmStats().Prepares == prepares {
		t.Fatal("no validation was counted")
	}
	// Nothing moved: the carrier is where the OS says.
	if got := client.Counters().PathMigrations; got != 0 || !m.current.Load().path.SameInterface(wifi) {
		t.Fatalf("validating the standby path moved the carrier: %d migrations", got)
	}
	fast := ReadWarmStats().FastMigrations
	client.NetworkChanged(cell)
	failoverWait(t, 5*time.Second, "the migration", func() bool { return client.Counters().PathMigrations == 1 })
	if ReadWarmStats().FastMigrations != fast+1 {
		t.Fatal("the migration probed instead of switching to the validated path")
	}
	if c := m.current.Load(); c != carrier || !c.path.SameInterface(cell) {
		t.Fatalf("after the move: replaced %v, path %+v", c != carrier, c.path)
	}
	eventuallyRoundTrip(t, ctx, client, env.server.tun, 1280)

	// A Low Data Mode standby path is never used.
	low := wifi
	low.Flags |= netpath.FlagConstrained
	prepares = ReadWarmStats().Prepares
	client.SetStandbyPath(low)
	time.Sleep(500 * time.Millisecond)
	if _, ok := wc.prepared(low); ok || ReadWarmStats().Prepares != prepares {
		t.Fatal("a constrained standby path was validated")
	}
}

// With the mode off (the default) a standby path changes nothing.
func TestWarmStandbyOffByDefault(t *testing.T) {
	env := newTestEnv(t, true, 0)
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	wifi := netpath.Hint{Available: true, Name: "en0", Index: 4, Type: netpath.InterfaceWiFi, Flags: netpath.FlagIPv4}
	cell := netpath.Hint{Available: true, Name: "pdp_ip0", Index: 9, Type: netpath.InterfaceCellular, Flags: netpath.FlagIPv4 | netpath.FlagExpensive}
	cfg := env.cfg
	cfg.Hint = wifi
	client := failoverOpen(t, ctx, cfg)
	assertPacketRoundTrip(t, ctx, client, env.server.tun, "192.0.2.2", "198.51.100.8", 1280)
	wc := client.mgr.current.Load().conn.(warmCarrier)
	before := ReadWarmStats()
	client.SetStandbyPath(cell)
	time.Sleep(500 * time.Millisecond)
	if _, ok := wc.prepared(cell); ok || ReadWarmStats() != before {
		t.Fatalf("the default validated a standby path: %+v, was %+v", ReadWarmStats(), before)
	}
}
