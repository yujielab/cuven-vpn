package wg

import (
	"context"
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
		sh.outcome(tcpBetter)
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

// Held marks never outlive their episode: a lead on one network, or in an episode that ended without an A/B, is not
// credited to a later shared suspicion's A/B.
func TestThrottleShadowDropsHeldMarks(t *testing.T) {
	for name, end := range map[string]func(sh *throttleShadow){
		// pathChanged: forget (resetWindows), then drop.
		"network change": func(sh *throttleShadow) { sh.forget(); sh.drop() },
		// A relapse or a verdict in force: switchToTCP forgets, no A/B follows.
		"move to TCP without an A/B": func(sh *throttleShadow) { sh.forget(); sh.drop() },
		// An A/B whose carrier was replaced or that measured too little: forget at its start, no outcome.
		"A/B without an outcome": func(sh *throttleShadow) { sh.forget(); sh.drop() },
	} {
		t.Run(name, func(t *testing.T) {
			var sh throttleShadow
			step := func(perMille uint64, rule bool) {
				before, after := shadowWindow(perMille)
				sh.observe(before, after, 10*time.Second, rule)
			}
			// Network A: a 1.5 % policer only the candidate sees.
			step(15, false)
			step(15, false)
			step(15, false)
			end(&sh)
			// Network B: both suspect at the same window, and the A/B finds TCP faster.
			step(50, false)
			step(50, true)
			step(50, true)
			sh.forget()
			sh.outcome(true)
			if got := sh.snapshot(); got.Agree != 1 || got.CandidateEarlier != 0 || got.CandidateMissed != 0 {
				t.Fatalf("shadow %+v", got)
			}
		})
	}
}

// The controller drops the shadow's held marks where its evidence can no longer meet an A/B of its own.
func TestThrottleShadowDropInTheController(t *testing.T) {
	d := newFailoverDialers(t)
	m := failoverManager(t, d, throttleHealth())
	var s supervisor
	held := func() bool {
		m.shadow.mu.Lock()
		defer m.shadow.mu.Unlock()
		return m.shadow.heldRule != 0 || m.shadow.heldCandidate != 0 || m.shadow.ruleAt != 0 || m.shadow.candidateAt != 0
	}
	hold := func() {
		m.shadow.mu.Lock()
		m.shadow.heldCandidate, m.shadow.candidateAt = 2, 3
		m.shadow.mu.Unlock()
	}
	hold()
	m.pathChanged(&s)
	if held() {
		t.Fatal("a network change kept the episode")
	}
	hold()
	s.throttle.trial = &tcpTrial{}
	m.pathChanged(&s)
	if !held() {
		t.Fatal("a network change during an A/B dropped the episode it measures")
	}
	s.throttle.trial = nil
	m.endTrial(context.Background(), &s)
	if held() {
		t.Fatal("an A/B without an outcome kept the episode")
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
		m.shadow.outcome(true)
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
