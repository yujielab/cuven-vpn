package mobile

import (
	"testing"
	"time"

	"github.com/yujielab/cuven-vpn/core/startprior"
	"github.com/yujielab/cuven-vpn/core/wg"
)

func TestCarrierPrior(t *testing.T) {
	t.Cleanup(func() { lastHint.Store(nil); pendingPrior.Store(false) })
	cellular := recordHint(true, "pdp_ip0", 9, 2, 0)
	presuming := startprior.State{startprior.ClassCellular: startprior.Counts{}.Observe(startprior.OutcomeTCPBetter).Observe(startprior.OutcomeTCPBetter)}

	// Nothing stored, or garbage: no presumption.
	if CarrierPriorApply("") || CarrierPriorApply("{") || pendingPrior.Load() {
		t.Fatal("presumed without evidence")
	}
	// Evidence for another class does not count.
	recordHint(true, "en0", 4, 1, 0)
	if CarrierPriorApply(presuming.String()) {
		t.Fatal("cellular evidence presumed TCP on Wi-Fi")
	}
	recordHint(true, "pdp_ip0", 9, 2, 0)
	if !CarrierPriorApply(presuming.String()) {
		t.Fatal("no presumption on the cellular class")
	}

	// The next HTTPS/3 start applies it once to its first network.
	e := NewEngine()
	caches := wg.NewSessionCaches()
	e.notePriorStart(true, caches)
	if pendingPrior.Load() || caches.PresumeTCP(cellular.Key(), time.Minute) {
		t.Fatal("the presumption was not consumed by the start")
	}

	// A session with a TCP-better verdict counts as such; the presumption itself never does.
	state := e.CarrierPriorRecord("")
	st, err := startprior.Parse(state)
	if err != nil || st[startprior.ClassCellular].Sessions != 0 {
		t.Fatalf("a short session without an outcome was counted: %s %v", state, err)
	}
	e.prior.at = time.Now().Add(-healthySession)
	st, _ = startprior.Parse(e.CarrierPriorRecord(""))
	if st[startprior.ClassCellular].QUICHealthy != 1 {
		t.Fatalf("a long session without fallback is not healthy QUIC: %+v", st)
	}
	e.final.counters.CarrierFallbacks = 1
	st, _ = startprior.Parse(e.CarrierPriorRecord(presuming.String()))
	if st[startprior.ClassCellular] != presuming[startprior.ClassCellular] {
		t.Fatalf("a session that fell back without a verdict changed the counts: %+v", st)
	}
	// Raw UDP and HY2 sessions say nothing about QUIC.
	if NewEngine().CarrierPriorRecord(presuming.String()) != presuming.String() {
		t.Fatal("an engine without a WireGuard HTTPS/3 session changed the state")
	}
}
