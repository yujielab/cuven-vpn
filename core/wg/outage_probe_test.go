package wg

import (
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/quic-go/quic-go"

	"github.com/yujielab/cuven-vpn/core/netpath"
)

// probingCarrier is a failover test carrier that counts probe requests.
type probingCarrier struct {
	*failoverCarrier
	probes atomic.Int64
}

func (p *probingCarrier) probeNow() { p.probes.Add(1) }

// TestPathEventProbes (R20): an OS path event that says a network is available asks the current carrier for one
// probe (quic-go patch 48 decides whether one is due); an event without a network asks for none, and the lab's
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
	inner, ok := ac.conn.(*failoverCarrier)
	if !ok {
		t.Fatalf("carrier is %T", ac.conn)
	}
	probing := &probingCarrier{failoverCarrier: inner}
	ac.conn = probing
	m.install(ac, swapFirst)

	wifi := netpath.Hint{Available: true, Name: "en0", Index: 4, Type: netpath.InterfaceWiFi}
	m.networkChanged(wifi)
	if got := probing.probes.Load(); got != 1 {
		t.Fatalf("%d probe requests after a path event with a network, want 1", got)
	}
	m.networkChanged(netpath.Hint{Available: false})
	if got := probing.probes.Load(); got != 1 {
		t.Fatalf("%d probe requests after the network went away, want still 1", got)
	}
	m.networkChanged(wifi) // the same network is back: the outage's end
	if got := probing.probes.Load(); got != 2 {
		t.Fatalf("%d probe requests after the network came back, want 2", got)
	}
	if m.pathProbes.Load() != 2 {
		t.Fatalf("pathProbes %d, want 2", m.pathProbes.Load())
	}

	probeOnHeard.Store(false) // CUVEN_LAB_OFF=probe-heard
	m.networkChanged(netpath.Hint{Available: false})
	m.networkChanged(wifi)
	if got := probing.probes.Load(); got != 2 {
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

// TestReactiveProbeBlackout (R20, quic-go patch 48): a download through a 6 s blackout on an 80 ms path. With the
// reactive probe on both ends and the client told that the network is back (an OS path event), the download goes on
// within a few round trips of the path's return; quic-go's backoff alone waits for whichever end's doubled timer
// fires first (logged for comparison, not asserted: it depends on where in the backoff the blackout ends).
func TestReactiveProbeBlackout(t *testing.T) {
	if testing.Short() {
		t.Skip("two 6 s blackouts")
	}
	was, old := testHTTPS3Options, probeOnHeard.Load()
	t.Cleanup(func() { testHTTPS3Options, outageOnBack = was, nil; probeOnHeard.Store(old) })
	const rtt, blackout = 80 * time.Millisecond, 6 * time.Second

	probeOnHeard.Store(false)
	testHTTPS3Options.ProbeOnHeard = false
	base, baseWire := outageBlackout(t, rtt, blackout)

	probeOnHeard.Store(true)
	testHTTPS3Options.ProbeOnHeard = true
	back := netpath.Hint{Available: true, Name: "en0", Index: 4, Type: netpath.InterfaceWiFi}
	outageOnBack = func(client *Tunnel) { client.NetworkChanged(back) }
	stall, wire := outageBlackout(t, rtt, blackout)

	t.Logf("stall beyond the blackout: %.0f ms with the reactive probe and the path event, %.0f ms with quic-go's backoff", stall, base)
	clientOnly := func(w string) string { // the relay's part is one line per download packet
		if i := strings.Index(w, ", relay"); i > 0 {
			return w[:i]
		}
		return w
	}
	t.Logf("the client's packets into the blackout, reactive: %s", clientOnly(wire))
	t.Logf("the client's packets into the blackout, upstream: %s", clientOnly(baseWire))
	if stall > 500 {
		t.Fatalf("stall beyond the blackout %.0f ms with the reactive probe, want at most 500", stall)
	}
}
