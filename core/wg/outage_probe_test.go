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

// TestPathEventProbes (R20, R21 stealth-2): an OS path event asks the current carrier for one probe (quic-go patch
// 58 decides whether one is due) only when a network is available and either the previous report had none or the
// interface or network changed. A cost-only update asks for none, and the lab's kill-switch turns the request off.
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

	wifi := netpath.Hint{Available: true, Name: "en0", Index: 4, Type: netpath.InterfaceWiFi, Network: "home"}
	step := func(what string, h netpath.Hint, want int64) {
		t.Helper()
		m.networkChanged(h)
		if got := probing.pathProbes.Load(); got != want {
			t.Fatalf("%s: %d probe requests so far, want %d", what, got, want)
		}
	}
	step("the first report (nothing to compare it with)", wifi, 0)
	step("the same report again", wifi, 0)
	// R21 stealth-2: an update that changes only cost or family flags says nothing about the path.
	costly := wifi
	costly.Flags |= netpath.FlagConstrained | netpath.FlagExpensive
	step("a cost-only change (Low Data Mode on)", costly, 0)
	step("a cost-only change back", wifi, 0)
	step("the network went away", netpath.Hint{Available: false}, 0)
	// The probe that matters most: the same Wi-Fi returns, so interface and network names are the old ones.
	step("the same Wi-Fi back after an outage", wifi, 1)
	other := wifi
	other.Network = "office"
	step("another network on the same interface", other, 2)
	cell := netpath.Hint{Available: true, Name: "pdp_ip0", Index: 7, Type: netpath.InterfaceCellular}
	step("another interface", cell, 3)
	if m.pathProbes.Load() != 3 {
		t.Fatalf("pathProbes %d, want 3", m.pathProbes.Load())
	}

	probeOnHeard.Store(false) // CUVEN_LAB_OFF=probe-heard
	step("switch off: the network went away", netpath.Hint{Available: false}, 3)
	step("switch off: the network came back", cell, 3)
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
