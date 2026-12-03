package wg

import (
	"os"
	"testing"
	"time"

	"github.com/yujielab/cuven-vpn/core/pathclass"
)

// shadowWindow is a 10 s window with the given downstream loss in per mille.
func shadowWindow(perMille uint64) (carrierStats, carrierStats) {
	return carrierStats{}, carrierStats{packetsSent: 3000, packetsReceived: 10000, packetsMissing: perMille * 10,
		srtt: 40 * time.Millisecond, minRTT: 40 * time.Millisecond}
}

func TestThrottleShadow(t *testing.T) {
	var sh throttleShadow
	step := func(perMille uint64, rule bool) {
		before, after := shadowWindow(perMille)
		sh.observe(before, after, 10*time.Second, rule)
	}
	// As in production, every A/B begins with the controller dropping its windows (remedy → switchToTCP →
	// resetWindows → forget) before the outcome comes.
	ab := func(tcpBetter bool) {
		sh.forget()
		sh.outcome(tcpBetter, "")
	}
	// A policer whose loss rises from 1.5 % to 3 %: TR1 (1.1 %) suspects from the second window, R1 (2 %) only at
	// the fourth.
	step(15, false)
	step(15, false) // candidate suspicion at window 2
	step(30, false)
	step(30, true) // rule suspicion at window 4
	ab(true)
	got := sh.snapshot()
	if got.Agree != 1 || got.CandidateEarlier != 1 || got.CandidateMissed != 0 || got.CandidateSuspicions != 1 || got.RuleSuspicions != 1 {
		t.Fatalf("after a policer: %+v", got)
	}
	// Both suspect together (heavy loss): neither earlier nor missed.
	step(50, false)
	step(50, true)
	ab(true)
	if got = sh.snapshot(); got.CandidateEarlier != 1 || got.CandidateMissed != 0 || got.Agree != 2 {
		t.Fatalf("a shared suspicion: %+v", got)
	}
	// A new source port between the suspicion and the A/B (a second forget) keeps the episode's marks.
	step(15, false)
	step(15, false)
	step(30, true)
	sh.forget() // the migration
	step(30, false)
	step(30, true)
	ab(true)
	// The episode counts once although the rule suspected on both sides of the migration.
	if got = sh.snapshot(); got.CandidateEarlier != 2 || got.RuleSuspicions != 3 || got.CandidateSuspicions != 2 {
		t.Fatalf("a migration lost the episode: %+v", got)
	}
	// A candidate suspicion that lapses ends its episode: a much later rule suspicion gets no early credit.
	step(15, false)
	step(15, false) // candidate episode
	step(0, false)
	step(0, false)
	step(0, false) // lapsed
	step(30, true)
	ab(true)
	if got = sh.snapshot(); got.CandidateEarlier != 2 || got.CandidateMissed != 1 {
		t.Fatalf("a stale candidate suspicion was credited: %+v", got)
	}
	// A rule suspicion the candidate never shares, TCP not faster.
	step(0, true)
	ab(false)
	if got = sh.snapshot(); got.Differ != 1 || got.RuleSuspicions != 5 || got.CandidateSuspicions != 3 {
		t.Fatalf("after a queue: %+v", got)
	}
}

// Held marks never outlive their episode's network: a lead on network A is not credited to an A/B on network B, even
// when the carrier was replaced (recover) rather than migrated, and B's own episode is counted.
func TestThrottleShadowNetworkChange(t *testing.T) {
	network := "A"
	sh := throttleShadow{network: func() string { return network }}
	step := func(perMille uint64, rule bool) {
		before, after := shadowWindow(perMille)
		sh.observe(before, after, 10*time.Second, rule)
	}
	// Network A: a 1.5 % policer only the candidate sees.
	step(15, false)
	step(15, false)
	step(15, false)
	network = "B"
	sh.forget() // recover installs a new carrier: armWindow forgets, nothing drops
	// Network B: both suspect at the same window, and the A/B finds TCP faster.
	step(50, false)
	step(50, true)
	step(50, true)
	sh.forget() // the A/B starts
	sh.outcome(true, "B")
	if got := sh.snapshot(); got.Agree != 1 || got.CandidateEarlier != 0 || got.CandidateMissed != 0 ||
		got.RuleSuspicions != 1 || got.CandidateSuspicions != 1 {
		t.Fatalf("shadow %+v", got)
	}
	// A migration on one network keeps the lead.
	network = "C"
	step(15, false)
	step(15, false)
	sh.forget()
	step(30, true)
	step(30, true)
	sh.forget()
	sh.outcome(true, "C")
	if got := sh.snapshot(); got.CandidateEarlier != 1 || got.RuleSuspicions != 2 || got.CandidateSuspicions != 2 {
		t.Fatalf("after a migration on C: %+v", got)
	}
	// A candidate-only episode across a migration counts once.
	network = "D"
	step(15, false)
	step(15, false)
	sh.forget()
	step(15, false)
	step(15, false)
	if got := sh.snapshot(); got.CandidateSuspicions != 3 {
		t.Fatalf("a migration counted D's candidate episode twice: %+v", got)
	}
	// D's kept lead is never read by an A/B on another network, which judges by its own episode (none here).
	sh.outcome(true, "E")
	if got := sh.snapshot(); got.CandidateEarlier != 1 || got.CandidateMissed != 1 {
		t.Fatalf("an A/B on E read D's lead: %+v", got)
	}
}

// heldMarks reports whether the shadow keeps an episode for a coming A/B.
func heldMarks(m *carrierManager) bool {
	m.shadow.mu.Lock()
	defer m.shadow.mu.Unlock()
	return m.shadow.heldRule != 0 || m.shadow.heldCandidate != 0
}

// holdMarks gives the shadow a kept candidate lead on the current network.
func holdMarks(m *carrierManager) {
	m.shadow.mu.Lock()
	m.shadow.heldCandidate, m.shadow.heldNet = 2, m.currentHint().Key()
	m.shadow.mu.Unlock()
}

// A move to TCP that starts no A/B (a relapse, a verdict in force) drops the kept episode; a move that failed keeps
// it, with the controller's windows, for the next remedy.
func TestThrottleShadowDropOnTCPWithoutAB(t *testing.T) {
	for _, k := range []remedyKind{remedyRelapseTCP, remedyVerdictTCP} {
		for _, reachable := range []bool{true, false} {
			d := newFailoverDialers(t)
			d.set(CarrierTCP, failoverBehavior{fail: !reachable})
			m := failoverManager(t, d, throttleHealth())
			runSupervisor(t, m)
			var s supervisor
			holdMarks(m)
			m.applyRemedy(t.Context(), &s, m.current.Load(), m.currentHint(), k, time.Now())
			if heldMarks(m) == reachable {
				t.Errorf("remedy %v, TCP reachable %v: kept marks %v", k, reachable, heldMarks(m))
			}
		}
	}
}

// An A/B that ends without an outcome (too few packets, or its TCP carrier replaced) drops the kept episode.
func TestThrottleShadowDropWithoutOutcome(t *testing.T) {
	for _, replaced := range []bool{false, true} {
		d := newFailoverDialers(t)
		m := failoverManager(t, d, throttleHealth())
		runSupervisor(t, m)
		var s supervisor
		tcp := m.switchToTCP(t.Context(), &s, m.currentHint(), remedyTrialTCP)
		if tcp == nil {
			t.Fatal("no TCP carrier")
		}
		holdMarks(m)
		trial := &tcpTrial{carrier: tcp, network: m.currentHint().Key(), base: tcp.conn.stats(), start: time.Now(), baseline: 1}
		if replaced {
			trial.carrier = &activeCarrier{}
		}
		s.throttle.trial = trial
		m.endTrial(t.Context(), &s)
		if heldMarks(m) {
			t.Errorf("replaced %v: an A/B without an outcome kept the episode", replaced)
		}
		if got := m.shadow.snapshot(); got.Agree+got.Differ != 0 {
			t.Errorf("replaced %v: an outcome was recorded: %+v", replaced, got)
		}
	}
}

// The shadow is fed by the controller itself: a throttled path that ends in a TCP better verdict is one agreeing
// A/B and one rule suspicion.
func TestThrottleShadowInTheController(t *testing.T) {
	d := newFailoverDialers(t)
	d.set(CarrierHTTPS3, failoverBehavior{migratable: true})
	m := failoverManager(t, d, throttleHealth())
	runSupervisor(t, m)
	drivePath(t, m, byKind(uploadLoss(10_000), clean(30_000)))
	waitFor(t, 15*time.Second, "a TCP better verdict", func() bool {
		kind, _ := verdictOf(m)
		return kind == verdictTCPBetter
	})
	got := m.shadow.snapshot()
	// 20 % upload loss: TR1 suspects in the same windows as R1, so it neither leads nor misses.
	if got.Agree != 1 || got.Differ != 0 || got.RuleSuspicions < 1 || got.CandidateMissed != 0 {
		t.Fatalf("shadow %+v", got)
	}
}

// A throttle module's classifier becomes the shadow's candidate: inside the loss band beside R1, it suspects windows
// that neither R1 nor TR1 (the candidate without a module) suspects, so only it leads the rule.
func TestThrottleShadowClassifier(t *testing.T) {
	data, err := os.ReadFile("../pathclass/testdata/u3-candidate.cvnn")
	if err != nil {
		t.Fatal(err)
	}
	c, err := pathclass.LoadClassifier(data)
	if err != nil {
		t.Fatal(err)
	}
	// 1.03 % downstream loss at a flat 4.8 Mbit/s: below TR1's 1.1 %, inside the classifier's band.
	band := carrierStats{packetsSent: 3000, packetsReceived: 5000, packetsMissing: 52, bytesReceived: 6_000_000,
		srtt: 40 * time.Millisecond, minRTT: 40 * time.Millisecond}
	if pathclass.TR1.Assess(pathclass.Window{Elapsed: 10 * time.Second, Sent: 3000, Received: 5000, Missing: 52}).Suspect {
		t.Fatal("the band window is suspect to TR1: it cannot tell the candidates apart")
	}
	run := func(m *carrierManager) ThrottleShadow {
		for range 3 {
			m.shadow.observe(carrierStats{}, band, 10*time.Second, false)
		}
		heavy := band
		heavy.packetsMissing = 300
		m.shadow.observe(carrierStats{}, heavy, 10*time.Second, true)
		m.shadow.forget() // the A/B starts
		m.shadow.outcome(true, m.currentHint().Key())
		return m.shadow.snapshot()
	}
	without := failoverManager(t, newFailoverDialers(t), throttleHealth())
	if got := run(without); got.CandidateEarlier != 0 || got.CandidateMissed != 1 {
		t.Fatalf("TR1 as the candidate led the rule: %+v", got)
	}
	p := DefaultThrottleParams()
	p.Classifier = c
	UseThrottle(&p)
	t.Cleanup(func() { UseThrottle(nil) })
	m := failoverManager(t, newFailoverDialers(t), throttleHealth())
	if m.shadow.classifier != c {
		t.Fatal("the module's classifier is not the shadow's candidate")
	}
	if got := run(m); got.CandidateEarlier != 1 {
		t.Fatalf("the classifier did not lead the rule: %+v", got)
	}
}
