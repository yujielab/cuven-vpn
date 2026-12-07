package wg

import (
	"testing"
	"time"

	"github.com/yujielab/cuven-vpn/core/netpath"
)

// SetCarrierPreference moves a running tunnel from QUIC to the TCP carrier with the old carrier still open after the
// swap (make-before-break), remembers the choice for the network, and the upgrade timer does not move it back.
func TestCarrierPreferenceMakeBeforeBreak(t *testing.T) {
	SetCarrierSwitchMinGap(0)
	t.Cleanup(func() { SetCarrierSwitchMinGap(20 * time.Second) })
	d := newFailoverDialers(t)
	m := failoverManager(t, d, failoverHealth())
	runSupervisor(t, m)
	old := m.current.Load()
	if old == nil || old.conn.kind() != CarrierHTTPS3 {
		t.Fatalf("started on %v", m.carrier())
	}
	if err := m.requestPreference(CarrierKindH2, true, nil); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 3*time.Second, "the switch to TCP", func() bool { return m.carrier() == CarrierTCP })
	select {
	case <-old.conn.done():
		t.Fatal("the old carrier closed before the drain")
	default:
	}
	if c, ok := m.caches.CarrierChoice(netpath.Hint{}.Key()); !ok || c.Kind != CarrierKindH2 {
		t.Fatalf("choice %v %v", c, ok)
	}
	if m.pref.switches.Load() != 1 || m.reconnects.Load() != 0 {
		t.Fatalf("switches %d reconnects %d", m.pref.switches.Load(), m.reconnects.Load())
	}
	time.Sleep(500 * time.Millisecond)
	if m.carrier() != CarrierTCP {
		t.Fatal("the supervisor moved off the preferred carrier")
	}
	if err := m.requestPreference(CarrierKindQUIC, true, nil); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 3*time.Second, "the switch back to QUIC", func() bool { return m.carrier() == CarrierHTTPS3 })
}
