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
	// A 1.5 % policer: the candidate (1.1 %) suspects from the second window, the rule only once loss rises.
	step(15, false)
	step(15, false) // candidate suspicion at window 2
	step(30, false)
	step(30, true) // rule suspicion at window 4
	sh.outcome(true)
	got := sh.snapshot()
	if got.Agree != 1 || got.CandidateEarlier != 1 || got.CandidateSuspicions != 1 || got.RuleSuspicions != 1 {
		t.Fatalf("after a policer: %+v", got)
	}
	// A candidate suspicion that lapses ends its episode: a much later rule suspicion gets no early credit.
	step(15, false)
	step(15, false) // candidate episode
	step(0, false)
	step(0, false)
	step(0, false) // lapsed
	step(30, true)
	sh.outcome(true)
	got = sh.snapshot()
	if got.CandidateEarlier != 1 || got.CandidateSuspicions != 2 || got.CandidateMissed != 1 {
		t.Fatalf("a stale candidate suspicion was credited: %+v", got)
	}
	// A rule suspicion the candidate never shares, TCP not faster.
	step(0, true)
	sh.outcome(false)
	if got = sh.snapshot(); got.Differ != 1 || got.RuleSuspicions != 3 {
		t.Fatalf("after a queue: %+v", got)
	}
	// A forget (carrier or network change, remedy) ends the episode.
	step(15, false)
	step(15, false)
	sh.forget()
	step(30, true)
	sh.outcome(true)
	if got = sh.snapshot(); got.CandidateEarlier != 1 || got.CandidateMissed != 2 {
		t.Fatalf("an episode survived a forget: %+v", got)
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
	if got.Agree != 1 || got.Differ != 0 || got.RuleSuspicions < 1 {
		t.Fatalf("shadow %+v", got)
	}
}

// A throttle module's classifier becomes the shadow's candidate: inside the loss band beside R1, it suspects a
// window R1 does not.
func TestThrottleShadowClassifier(t *testing.T) {
	data, err := os.ReadFile("../pathclass/testdata/u3-candidate.cvnn")
	if err != nil {
		t.Fatal(err)
	}
	c, err := pathclass.LoadClassifier(data)
	if err != nil {
		t.Fatal(err)
	}
	p := DefaultThrottleParams()
	p.Classifier = c
	UseThrottle(&p)
	t.Cleanup(func() { UseThrottle(nil) })
	m := failoverManager(t, newFailoverDialers(t), throttleHealth())
	if m.shadow.classifier != c {
		t.Fatal("the module's classifier is not the shadow's candidate")
	}
	// R1-clean windows inside the band with a policer's flat rate: the classifier's suspicion leads the rule's.
	for range 3 {
		before, after := shadowWindow(15)
		after.bytesSent, after.bytesReceived = 1_000_000, 12_000_000
		m.shadow.observe(before, after, 10*time.Second, false)
	}
	m.shadow.observe(carrierStats{}, carrierStats{packetsSent: 3000, packetsReceived: 10000, packetsMissing: 300,
		bytesSent: 1_000_000, bytesReceived: 12_000_000, srtt: 40 * time.Millisecond, minRTT: 40 * time.Millisecond}, 10*time.Second, true)
	m.shadow.outcome(true)
	if got := m.shadow.snapshot(); got.CandidateEarlier != 1 {
		t.Fatalf("shadow %+v", got)
	}
}
