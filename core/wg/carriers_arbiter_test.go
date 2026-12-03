package wg

import (
	"github.com/yujielab/cuven-vpn/core/netpath"
	"slices"
	"testing"
	"time"
)

// TestArbiterPlanIsTodaysOrder enumerates every input and checks the built-in table against the decision order of
// stages 7–11 (carriers_throttle.go before the arbiter): blocked → nothing; relapse → TCP; verdict in force → TCP;
// else a new source port for loss, then the TCP A/B unless TCP was no better.
func TestArbiterPlanIsTodaysOrder(t *testing.T) {
	verdicts := []verdictKind{verdictNone, verdictTCPBetter, verdictTCPNoBetter}
	for bits := range 1 << 6 {
		for _, v := range verdicts {
			in := arbiterInput{blocked: bits&1 != 0, relapse: bits&2 != 0, tcp: bits&4 != 0, lossy: bits&8 != 0,
				mayMigrate: bits&16 != 0, verdict: v}
			var want []remedyKind
			switch {
			case in.blocked:
			case in.relapse && in.tcp:
				want = []remedyKind{remedyRelapseTCP}
			case in.tcp && v == verdictTCPBetter:
				want = []remedyKind{remedyVerdictTCP}
			default:
				if in.lossy && in.mayMigrate {
					want = append(want, remedySourcePort)
				}
				if in.tcp && v != verdictTCPNoBetter {
					want = append(want, remedyTrialTCP)
				}
			}
			if got := builtinRemedyTable.plan(in); !slices.Equal(got, want) {
				t.Fatalf("%+v: plan %v, want %v", in, got, want)
			}
		}
	}
	// A hop comes between the source port and the A/B, for loss only.
	in := arbiterInput{tcp: true, lossy: true, mayMigrate: true, hopPort: true, hopAddress: true}
	if got := builtinRemedyTable.plan(in); !slices.Equal(got, []remedyKind{remedySourcePort, remedyHopPort, remedyHopAddress, remedyTrialTCP}) {
		t.Fatalf("hop plan %v", got)
	}
	in.lossy = false
	if got := builtinRemedyTable.plan(in); !slices.Equal(got, []remedyKind{remedyTrialTCP}) {
		t.Fatalf("RTT-only plan %v", got)
	}
	// A table may reorder or omit remedies.
	table := remedyTable{remedyTrialTCP, remedyHopAddress}
	in.lossy = true
	if got := table.plan(in); !slices.Equal(got, []remedyKind{remedyTrialTCP, remedyHopAddress}) {
		t.Fatalf("reordered plan %v", got)
	}
}

func TestArbiterBudgets(t *testing.T) {
	a := newArbiter()
	t0 := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	// The takeover damper: three new carriers a minute, forced ones counted, for changes models, rotations and
	// hops ask for; the throttle windows' own changes keep stage 11's spacing and are never refused.
	a.record(t0, remedyReturn, causeForced, "n")
	a.record(t0.Add(time.Second), remedyTrialTCP, causeMeasured, "n")
	if !a.admit(t0.Add(2*time.Second), remedyRotate, causeRotation, "n") {
		t.Fatal("third takeover refused")
	}
	a.record(t0.Add(2*time.Second), remedyRotate, causeRotation, "n")
	if a.admit(t0.Add(3*time.Second), remedyRotate, causeRotation, "n") || a.admit(t0.Add(3*time.Second), remedyVerdictTCP, causeModel, "m") {
		t.Fatal("fourth takeover in a minute admitted")
	}
	if !a.admit(t0.Add(3*time.Second), remedyTrialTCP, causeMeasured, "n") {
		t.Fatal("a measured remedy was refused: decisions differ from stage 11")
	}
	if a.admit(t0.Add(3*time.Second), remedyHopPort, causeModel, "n") {
		t.Fatal("a hop within a minute of a rotation")
	}
	if !a.admit(t0.Add(3*time.Second), remedyReturn, causeForced, "n") {
		t.Fatal("a forced change was refused")
	}
	if !a.admit(t0.Add(61*time.Second), remedyRotate, causeRotation, "n") {
		t.Fatal("damper does not expire")
	}
	// A hop and a rotation never share a minute.
	b := newArbiter()
	b.record(t0, remedyHopPort, causeMeasured, "n")
	if b.admit(t0.Add(59*time.Second), remedyRotate, causeRotation, "n") || !b.admit(t0.Add(time.Minute), remedyRotate, causeRotation, "n") {
		t.Fatal("rotation within a minute of a hop")
	}
	b.record(t0.Add(time.Minute), remedyRotate, causeRotation, "n")
	if b.admit(t0.Add(90*time.Second), remedyHopPort, causeMeasured, "n") {
		t.Fatal("hop within a minute of a rotation")
	}
	// Models cause at most two changes per network per hour.
	c := newArbiter()
	c.record(t0, remedySourcePort, causeModel, "a")
	c.record(t0.Add(time.Minute), remedyHopAddress, causeModel, "a")
	if c.admit(t0.Add(59*time.Minute), remedySourcePort, causeModel, "a") {
		t.Fatal("third model change in an hour")
	}
	if !c.admit(t0.Add(59*time.Minute), remedySourcePort, causeModel, "b") || !c.admit(t0.Add(59*time.Minute), remedySourcePort, causeMeasured, "a") {
		t.Fatal("model cap leaks to another network or cause")
	}
	if !c.admit(t0.Add(61*time.Minute), remedySourcePort, causeModel, "a") {
		t.Fatal("model cap does not expire")
	}
	// A flood of other changes does not evict a model-caused one within its hour.
	d := newArbiter()
	d.record(t0, remedySourcePort, causeModel, "a")
	d.record(t0, remedySourcePort, causeModel, "a")
	for i := range 3 * arbiterHistory {
		d.record(t0.Add(time.Duration(i)*time.Second), remedyReturn, causeForced, "a")
	}
	if d.admit(t0.Add(30*time.Minute), remedySourcePort, causeModel, "a") {
		t.Fatal("model budget lost to other changes")
	}
	if d.next >= arbiterHistory || d.nextModel >= modelHistory {
		t.Fatal("ring overflow")
	}
}

// TestThrottleViewPublishesWindows: the read-only view (DESIGN17 E5) shows each closed window's loss per direction,
// lost counts and SRTT, and the controller's suspicion, without touching the supervisor's state.
func TestThrottleViewPublishesWindows(t *testing.T) {
	d := newFailoverDialers(t)
	m := failoverManager(t, d, throttleHealth())
	runSupervisor(t, m)
	quic := clean(10_000)
	quic.received, quic.missing = 97, 3
	drivePath(t, m, byKind(quic, clean(30_000)))
	var v ThrottleView
	waitFor(t, 15*time.Second, "a suspicion in the view", func() bool {
		if p := m.throttleView.Load(); p != nil {
			v = *p
		}
		return v.Suspicion
	})
	if len(v.Windows) < suspectWindows || v.Closed < uint64(len(v.Windows)) {
		t.Fatalf("view %+v", v)
	}
	w := v.Windows[0]
	if !w.Suspect || !w.Loss || w.DownLost == 0 || w.DownLoss < 0.02 || w.UpLoss != 0 {
		t.Fatalf("window %+v", w)
	}
	// The suspicion leads to a TCP A/B on this network, and TCP (three times faster) wins a verdict: the view
	// shows the trial while it runs, then the verdict.
	tun := &Tunnel{mgr: m}
	// While QUIC carries, Tunnel.ThrottleView shows the windows, as a copy.
	if got := tun.ThrottleView(); m.current.Load().conn.kind() == CarrierHTTPS3 && len(got.Windows) > 0 {
		got.Windows[0].UpLost = 1 << 60
		if again := tun.ThrottleView(); len(again.Windows) > 0 && again.Windows[0].UpLost == 1<<60 {
			t.Fatal("ThrottleView aliases the published windows")
		}
	}
	// Closed only grows, so a poller knows how many windows are new.
	if got := tun.ThrottleView().Closed; got < v.Closed {
		t.Fatalf("Closed went from %d to %d", v.Closed, got)
	}
	waitFor(t, 15*time.Second, "the A/B in the view", func() bool { return tun.ThrottleView().Trial })
	// TCP carries the A/B. QUIC windows left in the view (as after a fallback from a QUIC carrier that died idle,
	// which resets nothing) are not shown for it.
	if kind := m.current.Load().conn.kind(); kind != CarrierTCP {
		t.Fatalf("the A/B runs on %v", kind)
	}
	if p := m.throttleView.Load(); p != nil {
		stale := *p
		stale.Windows, stale.Suspicion = []WindowView{{Suspect: true, Loss: true}}, true
		m.throttleView.Store(&stale)
	}
	if got := tun.ThrottleView(); len(got.Windows) != 0 || got.Suspicion {
		t.Fatalf("view on TCP %+v", got)
	}
	// Recent keeps the windows the move to TCP cleared, so a poller still reads the one that led to it.
	if got := tun.ThrottleView(); len(got.Recent) == 0 || !got.Recent[0].Suspect {
		t.Fatalf("recent windows on TCP %+v", got.Recent)
	}
	waitFor(t, 30*time.Second, "the TCP better verdict in the view", func() bool {
		got := tun.ThrottleView()
		return got.TCPBetter && !got.Trial
	})
	var none Tunnel
	if got := none.ThrottleView(); len(got.Windows) != 0 || got.Suspicion || got.Trial || got.TCPBetter {
		t.Fatalf("empty tunnel view %+v", got)
	}
}

// TestNetworkSwitchOnSameInterface: another network on the same interface (Hint.Network changes, Name and Index do
// not) keeps the carrier and its socket, but resets the throttle windows, which measured the old network.
func TestNetworkSwitchOnSameInterface(t *testing.T) {
	d := newFailoverDialers(t)
	d.set(CarrierHTTPS3, failoverBehavior{migratable: true})
	m := failoverManager(t, d, throttleHealth())
	runSupervisor(t, m)
	a := netpath.Hint{Available: true, Name: "en0", Index: 4, Type: netpath.InterfaceWiFi, Flags: netpath.FlagIPv4, Network: "a"}
	if !m.networkChanged(a) {
		t.Fatal("NetworkChanged refused a")
	}
	quic := clean(10_000)
	quic.received, quic.missing = 99, 1
	drivePath(t, m, byKind(quic, clean(10_000)))
	waitFor(t, 15*time.Second, "windows on network a", func() bool {
		v := m.throttleView.Load()
		return v != nil && len(v.Windows) >= 2
	})
	carrier, dials := m.current.Load(), d.count(CarrierHTTPS3)
	migrations := len(quicCarriers(d)[len(quicCarriers(d))-1].migrations())
	b := a
	b.Network = "b"
	m.caches.memory.setImpaired(b.Key(), true)
	if !m.networkChanged(b) {
		t.Fatal("NetworkChanged refused b")
	}
	waitFor(t, 5*time.Second, "windows reset on network b", func() bool {
		v := m.throttleView.Load()
		return v != nil && len(v.Windows) < 2
	})
	if m.current.Load() != carrier || d.count(CarrierHTTPS3) != dials ||
		len(quicCarriers(d)[len(quicCarriers(d))-1].migrations()) != migrations {
		t.Fatal("a network switch on the same interface moved the carrier")
	}
	if m.caches.memory.impaired(b.Key()) {
		t.Fatal("the new network kept its impaired mark")
	}
}
