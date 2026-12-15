package wg

import (
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/quic-go/quic-go"

	"github.com/yujielab/cuven-vpn/core/netpath"
)

// probeNow makes the failover tests' carrier a pathProber that counts the requests.
func (c *failoverCarrier) probeNow() { c.pathProbes.Add(1) }

// TestPathEventProbes (R20): an OS path event that says a network is available asks the current carrier for one
// probe (quic-go patch 58 decides whether one is due); an event without a network asks for none, and the lab's
// kill-switch turns the request off.
func TestPathEventProbes(t *testing.T) {
	old := probeOnHeard.Load()
	t.Cleanup(func() { probeOnHeard.Store(old) })
	probeOnHeard.Store(true)

	d := newFailoverDialers(t)
	m := failoverManager(t, d, failoverHealth())
	ac, err := m.connectAny(t.Context(), netpath.Hint{}, false)
	if err != nil {
		t.Fatal(err)
	}
	probing, ok := ac.conn.(*failoverCarrier)
	if !ok {
		t.Fatalf("carrier is %T", ac.conn)
	}
	m.install(ac, swapFirst)

	wifi := netpath.Hint{Available: true, Name: "en0", Index: 4, Type: netpath.InterfaceWiFi}
	m.networkChanged(wifi)
	if got := probing.pathProbes.Load(); got != 1 {
		t.Fatalf("%d probe requests after a path event with a network, want 1", got)
	}
	m.networkChanged(netpath.Hint{Available: false})
	if got := probing.pathProbes.Load(); got != 1 {
		t.Fatalf("%d probe requests after the network went away, want still 1", got)
	}
	m.networkChanged(wifi) // the same network is back: the outage's end
	if got := probing.pathProbes.Load(); got != 2 {
		t.Fatalf("%d probe requests after the network came back, want 2", got)
	}
	if m.pathProbes.Load() != 2 {
		t.Fatalf("pathProbes %d, want 2", m.pathProbes.Load())
	}

	probeOnHeard.Store(false) // CUVEN_LAB_OFF=probe-heard
	m.networkChanged(netpath.Hint{Available: false})
	m.networkChanged(wifi)
	if got := probing.pathProbes.Load(); got != 2 {
		t.Fatalf("%d probe requests with the switch off, want still 2", got)
	}
}

// TestProbeOnHeardBuiltIn (R20): the reactive probe is a built-in default of every HTTPS/3 carrier, the probe
// ceiling and split pairs stay off (their timing is a tell), and CUVEN_LAB_OFF=probe-heard turns it off.
func TestProbeOnHeardBuiltIn(t *testing.T) {
	old := probeOnHeard.Load()
	t.Cleanup(func() { applyBuiltins(""); probeOnHeard.Store(old) })
	applyBuiltins("")
	var c quic.Config
	applyProbeCeiling(&c)
	if !c.ProbeOnHeard {
		t.Fatal("the reactive probe is not on by default")
	}
	if c.ProbeCeiling != 0 || c.ProbeSplit {
		t.Fatalf("a periodic probe setting is on by default: ceiling %v, split %v", c.ProbeCeiling, c.ProbeSplit)
	}
	applyBuiltins("probe-heard")
	c = quic.Config{}
	applyProbeCeiling(&c)
	if c.ProbeOnHeard {
		t.Fatal("CUVEN_LAB_OFF=probe-heard left the reactive probe on")
	}
}

// TestReactiveProbeBlackout (R20, quic-go patch 58): a download through a 5 s blackout on an 80 ms path, the device
// reporting its network gone and back on the SAME interface (no migration, no redial: the carrier's own recovery is
// what is measured). With the reactive probe on both ends the download goes on within a few round trips of the
// path's return. The same run without it must NOT: it waits for whichever end's doubled timer fires first, and the
// test asserts that too, so it fails if the path event alone (a migration, a redial) ever recovers the transfer.
func TestReactiveProbeBlackout(t *testing.T) {
	if testing.Short() {
		t.Skip("two 5 s blackouts")
	}
	was, old := testHTTPS3Options, probeOnHeard.Load()
	t.Cleanup(func() { testHTTPS3Options, outageOnOpen, outageOnBack = was, nil, nil; probeOnHeard.Store(old) })
	const rtt, blackout = 80 * time.Millisecond, 5 * time.Second
	wifi := netpath.Hint{Available: true, Name: "en0", Index: 4, Type: netpath.InterfaceWiFi}
	var migrations, reconnects int64
	outageOnOpen = func(client *Tunnel) {
		client.NetworkChanged(wifi) // the carrier's path is now this network: its return is not a change
		time.Sleep(500 * time.Millisecond)
		migrations, reconnects = client.mgr.migrations.Load(), client.mgr.reconnects.Load()
	}
	var moved atomic.Int64
	outageOnBack = func(client *Tunnel) {
		client.NetworkChanged(netpath.Hint{Available: false})
		client.NetworkChanged(wifi)
		go func() { // what the path event itself did to the carrier, read once the measurement is over
			time.Sleep(3 * time.Second)
			moved.Store(client.mgr.migrations.Load() - migrations + client.mgr.reconnects.Load() - reconnects)
		}()
	}
	run := func(on bool) (float64, string) {
		probeOnHeard.Store(on)
		testHTTPS3Options.ProbeOnHeard = on
		moved.Store(0)
		stall, wire := outageBlackout(t, rtt, blackout)
		if n := moved.Load(); n != 0 {
			t.Fatalf("the path event moved the carrier (%d migrations or reconnects): the test must measure the probe alone", n)
		}
		if i := strings.Index(wire, ", relay"); i > 0 {
			wire = wire[:i] // the relay's part is one entry per download packet
		}
		return stall, wire
	}
	without, withoutWire := run(false)
	with, withWire := run(true)
	t.Logf("stall beyond the blackout: %.0f ms with the reactive probe, %.0f ms without (same path events)", with, without)
	t.Logf("the client's packets into the blackout, with: %s", withWire)
	t.Logf("the client's packets into the blackout, without: %s", withoutWire)
	if with > 500 {
		t.Errorf("stall beyond the blackout %.0f ms with the reactive probe, want at most 500", with)
	}
	if without <= 500 {
		t.Errorf("stall beyond the blackout %.0f ms WITHOUT the reactive probe: the test no longer shows what the patch does", without)
	}
}
