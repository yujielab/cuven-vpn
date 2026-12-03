package mobile

import (
	"testing"
	"time"

	"github.com/yujielab/cuven-vpn/core/startprior"
	"github.com/yujielab/cuven-vpn/core/wg"
)

func TestCarrierPrior(t *testing.T) {
	cost := pathCost.Load()
	t.Cleanup(func() { lastHint.Store(nil); pendingPrior.Store(false); pathCost.Store(cost) })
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

	// A short session without an outcome is not counted; the presumption itself never is.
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
	// A loss suspicion without a verdict counts as one.
	e.final.counters.CarrierFallbacks = 0
	e.final.shadowSuspicions = 1
	if st, _ = startprior.Parse(e.CarrierPriorRecord("")); st[startprior.ClassCellular].Suspect != 1 {
		t.Fatalf("a suspicion was not counted: %+v", st)
	}
	// Verdicts and failures found during the session count, each to its own count; those from before it (the
	// profile's caches outlive an engine) do not.
	tcpCaches := wg.NewSessionCaches()
	for outcome, count := range map[string]func(startprior.Counts) float64{
		"tcpBetter":   func(c startprior.Counts) float64 { return c.TCPBetter },
		"tcpNoBetter": func(c startprior.Counts) float64 { return c.TCPNoBetter },
		"quicFailed":  func(c startprior.Counts) float64 { return c.QUICFailed },
	} {
		fresh := NewEngine()
		fresh.notePriorStart(true, tcpCaches)
		fresh.prior.outcomes = fakeOutcomes{outcome: outcome, at: time.Now()}
		if st, _ = startprior.Parse(fresh.CarrierPriorRecord("")); count(st[startprior.ClassCellular]) != 1 {
			t.Fatalf("%s was not counted: %+v", outcome, st)
		}
		fresh.prior.outcomes = fakeOutcomes{outcome: outcome, at: fresh.prior.at.Add(-time.Second)}
		if st, _ = startprior.Parse(fresh.CarrierPriorRecord("")); count(st[startprior.ClassCellular]) != 0 {
			t.Fatalf("an earlier session's %s was counted: %+v", outcome, st)
		}
	}
	// 优先 TCP and 仅 HTTPS/3 teach nothing.
	for _, preference := range []int64{transportPreferTCP, transportHTTPS3Only} {
		other := NewEngine()
		if err := other.SetTransportPreference(preference); err != nil {
			t.Fatal(err)
		}
		other.notePriorStart(true, tcpCaches)
		other.prior.at = time.Now().Add(-healthySession)
		if other.CarrierPriorRecord(presuming.String()) != presuming.String() {
			t.Fatalf("preference %d changed the state", preference)
		}
	}
	// Raw UDP and HY2 sessions say nothing about QUIC.
	if NewEngine().CarrierPriorRecord(presuming.String()) != presuming.String() {
		t.Fatal("an engine without a WireGuard HTTPS/3 session changed the state")
	}
}

// fakeOutcomes answers NetworkOutcome with outcome for findings after at.
type fakeOutcomes struct {
	outcome string
	at      time.Time
}

func (f fakeOutcomes) NetworkOutcome(_ string, since time.Time) string {
	if f.at.Before(since) {
		return ""
	}
	return f.outcome
}
