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
	if got = sh.snapshot(); got.CandidateEarlier != 2 {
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
	if got = sh.snapshot(); got.Differ != 1 {
		t.Fatalf("after a queue: %+v", got)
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
