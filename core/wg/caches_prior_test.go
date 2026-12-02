package wg

import (
	"testing"
	"time"

	"github.com/yujielab/cuven-vpn/core/netpath"
)

// A start presumption (DESIGN12 U4) is a distinct kind: TCP first on its network only, for at most two minutes,
// once per caches, never a verdict.
func TestStartPresumption(t *testing.T) {
	c := NewSessionCaches()
	if !c.PresumeTCP("a", time.Hour) {
		t.Fatal("the first presumption was refused")
	}
	if c.PresumeTCP("b", time.Minute) {
		t.Fatal("a second presumption was accepted: it is for the first network only")
	}
	m := &c.memory
	if !m.impaired("a") || m.impaired("b") {
		t.Fatal("the presumption marks the wrong networks")
	}
	if until := m.tcpBetterUntil("a"); until.After(time.Now().Add(maxPresumption)) || until.Before(time.Now().Add(maxPresumption-time.Second)) {
		t.Fatalf("held until %v: not capped at two minutes", until)
	}
	if kind, n := m.lastVerdict("a"); kind != verdictNone || n != 0 || m.activeVerdict("a", time.Now()) != verdictNone {
		t.Fatal("a presumption is reported as a verdict")
	}
	if c.NetworkOutcome("a", time.Time{}) != "" {
		t.Fatal("a presumption is an outcome")
	}
	m.presumedUntil = time.Now().Add(-time.Second)
	if m.impaired("a") || m.tcpBetterUntil("a").After(time.Now()) {
		t.Fatal("an expired presumption still holds")
	}
	// Outcomes for the counts.
	before := time.Now()
	m.recordVerdict("b", verdictTCPNoBetter, time.Now(), time.Minute, time.Hour)
	m.setImpaired("c", true)
	if c.NetworkOutcome("b", before) != "tcpNoBetter" || c.NetworkOutcome("c", before) != "quicFailed" || c.NetworkOutcome("d", before) != "" {
		t.Fatal("outcomes")
	}
	// A later session does not count them again.
	later := time.Now().Add(time.Second)
	if c.NetworkOutcome("b", later) != "" || c.NetworkOutcome("c", later) != "" {
		t.Fatal("an earlier session's outcome was reported again")
	}
	if NewSessionCaches().PresumeTCP("a", 0) {
		t.Fatal("a zero presumption was accepted")
	}
}

// In 自动 a presumed network starts on TCP and does not try QUIC again before the presumption ends.
func TestStartPresumptionRace(t *testing.T) {
	health := throttleHealth()
	health.upgradeAfter = 200 * time.Millisecond
	d := newFailoverDialers(t)
	m := failoverManager(t, d, health)
	m.caches.PresumeTCP(netpath.Hint{}.Key(), 1500*time.Millisecond)
	runSupervisor(t, m)
	if m.carrier() != CarrierTCP {
		t.Fatalf("started on %v", m.carrier())
	}
	time.Sleep(700 * time.Millisecond)
	if m.carrier() != CarrierTCP {
		t.Fatal("returned to QUIC during the presumption")
	}
	waitFor(t, 5*time.Second, "the return to QUIC after the presumption", func() bool { return m.carrier() == CarrierHTTPS3 })
}
