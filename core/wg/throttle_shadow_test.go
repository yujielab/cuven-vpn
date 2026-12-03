package wg

import (
	"os"
	"testing"
	"time"

	"github.com/yujielab/cuven-vpn/core/cuventransport"
	"github.com/yujielab/cuven-vpn/core/netpath"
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
		sh.observe(before, after, 10*time.Second, rule, perMille >= 20)
	}
	// As in production, every A/B begins with the remedy holding the episode, then the controller dropping its windows
	// (switchToTCP → resetWindows → forget) before the outcome comes.
	ab := func(tcpBetter bool) {
		sh.hold()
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
	sh.hold() // the migration
	sh.forget()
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

// Kept marks never outlive their episode: a forget the controller's own remedy did not cause (recover installing a
// carrier) ends the episode without keeping it, so a lead before it is not credited to a later A/B, and the next
// episode is counted.
func TestThrottleShadowForgetWithoutRemedy(t *testing.T) {
	var sh throttleShadow
	step := func(perMille uint64, rule bool) {
		before, after := shadowWindow(perMille)
		sh.observe(before, after, 10*time.Second, rule, perMille >= 20)
	}
	// A 1.5 % policer only the candidate sees, then a carrier the controller did not choose.
	step(15, false)
	step(15, false)
	step(15, false)
	sh.forget()
	// Both suspect at the same window, and the A/B finds TCP faster.
	step(50, false)
	step(50, true)
	step(50, true)
	sh.hold()
	sh.forget()
	sh.outcome(true)
	if got := sh.snapshot(); got.Agree != 1 || got.CandidateEarlier != 0 || got.CandidateMissed != 0 ||
		got.RuleSuspicions != 1 || got.CandidateSuspicions != 1 {
		t.Fatalf("shadow %+v", got)
	}
	// A candidate-only episode a migration kept counts once; a drop (a network change) ends it, and the next one
	// counts.
	step(15, false)
	step(15, false)
	sh.hold()
	sh.forget()
	step(15, false)
	step(15, false)
	if got := sh.snapshot(); got.CandidateSuspicions != 2 {
		t.Fatalf("a migration counted the candidate episode twice: %+v", got)
	}
	sh.drop()
	sh.forget()
	step(15, false)
	step(15, false)
	step(30, true)
	step(30, true)
	if got := sh.snapshot(); got.CandidateSuspicions != 3 || got.RuleSuspicions != 2 {
		t.Fatalf("the episode after a drop was not counted: %+v", got)
	}
}

// The controller keeps the shadow's episode only across its own remedies: a new source port and a TCP A/B hold it, a
// network change and a carrier it did not choose drop it.
func TestThrottleShadowRemediesHold(t *testing.T) {
	d := newFailoverDialers(t)
	d.set(CarrierHTTPS3, failoverBehavior{migratable: true})
	m := failoverManager(t, d, throttleHealth())
	installFirst(t, m)
	open := func() {
		m.shadow.mu.Lock()
		m.shadow.candidateAt, m.shadow.ruleAt = 2, 3
		m.shadow.mu.Unlock()
	}
	var s supervisor
	open()
	m.applyRemedy(t.Context(), &s, m.current.Load(), m.currentHint(), remedySourcePort, time.Now())
	if !heldMarks(m) {
		t.Fatal("a new source port did not keep the episode")
	}
	m.pathChanged(&s)
	if heldMarks(m) {
		t.Fatal("a network change kept the episode")
	}
	open()
	m.shadow.hold()
	quic := newFailoverCarrier(t, CarrierHTTPS3, cuventransport.RelayFeatures{})
	m.install(&activeCarrier{conn: quic, codec: quic.codec}, swapReconnect)
	if heldMarks(m) {
		t.Fatal("a carrier the controller did not choose kept the episode")
	}
	open()
	if m.applyRemedy(t.Context(), &s, m.current.Load(), m.currentHint(), remedyTrialTCP, time.Now()) && !heldMarks(m) {
		t.Fatal("a TCP A/B did not keep the episode")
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
	m.shadow.heldCandidate = 2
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
			installFirst(t, m)
			var s supervisor
			holdMarks(m)
			m.applyRemedy(t.Context(), &s, m.current.Load(), m.currentHint(), k, time.Now())
			if heldMarks(m) == reachable {
				t.Errorf("remedy %v, TCP reachable %v: kept marks %v", k, reachable, heldMarks(m))
			}
		}
	}
}

// An A/B that ends without an outcome (too few packets, or its TCP carrier replaced) drops the kept episode, even when
// TCP stays because QUIC cannot be reached.
func TestThrottleShadowDropWithoutOutcome(t *testing.T) {
	for _, replaced := range []bool{false, true} {
		d := newFailoverDialers(t)
		m := failoverManager(t, d, throttleHealth())
		installFirst(t, m)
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
		// QUIC cannot come back, so TCP stays: no carrier change drops the episode for the shadow.
		d.set(CarrierHTTPS3, failoverBehavior{fail: true})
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
			m.shadow.observe(carrierStats{}, band, 10*time.Second, false, false)
		}
		heavy := band
		heavy.packetsMissing = 300
		m.shadow.observe(carrierStats{}, heavy, 10*time.Second, true, true)
		m.shadow.hold() // the A/B starts
		m.shadow.forget()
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

// Review cases of the kept episode: a per-flow policer that lets one clean window through after a new source port is
// still the same episode; a mark a first remedy lacked is taken at the next; kept marks expire after a long idle.
func TestThrottleShadowKeptEpisode(t *testing.T) {
	t.Run("one clean window is not a lapse", func(t *testing.T) {
		var sh throttleShadow
		step := func(perMille uint64, rule bool) {
			before, after := shadowWindow(perMille)
			sh.observe(before, after, 10*time.Second, rule, perMille >= 20)
		}
		step(15, false)
		step(15, false) // candidate at 2
		step(30, false)
		step(30, true) // rule at 4
		sh.hold()      // a new source port
		sh.forget()
		step(0, false) // the new flow's burst allowance
		step(30, false)
		step(30, true)
		sh.hold() // the TCP A/B
		sh.forget()
		sh.outcome(true)
		if got := sh.snapshot(); got.CandidateEarlier != 1 || got.RuleSuspicions != 1 {
			t.Fatalf("shadow %+v", got)
		}
	})
	t.Run("a mark the first remedy lacked", func(t *testing.T) {
		var sh throttleShadow
		quiet, _ := shadowWindow(0)
		_, clean := shadowWindow(0)
		sh.observe(quiet, clean, 10*time.Second, false, true) // shaped: only the rule finds it suspect
		sh.observe(quiet, clean, 10*time.Second, true, true)  // rule at 2
		sh.hold()
		sh.forget()
		before, heavy := shadowWindow(50)
		sh.observe(before, heavy, 10*time.Second, false, true)
		sh.observe(before, heavy, 10*time.Second, true, true) // candidate at 4, after the rule
		sh.hold()
		sh.forget()
		sh.outcome(true)
		if got := sh.snapshot(); got.CandidateMissed != 0 || got.CandidateEarlier != 0 || got.Agree != 1 {
			t.Fatalf("shadow %+v", got)
		}
	})
	t.Run("kept marks expire", func(t *testing.T) {
		var sh throttleShadow
		step := func(perMille uint64, rule bool) {
			before, after := shadowWindow(perMille)
			sh.observe(before, after, 10*time.Second, rule, perMille >= 20)
		}
		step(15, false)
		step(15, false)
		step(30, true)
		sh.hold()
		sh.forget()
		step(0, false) // then the tunnel idles
		sh.mu.Lock()
		sh.heldAt = sh.heldAt.Add(-heldMax - time.Minute)
		sh.mu.Unlock()
		step(50, false)
		step(50, true)
		sh.hold()
		sh.forget()
		sh.outcome(true)
		if got := sh.snapshot(); got.CandidateEarlier != 0 || got.RuleSuspicions != 2 {
			t.Fatalf("shadow %+v", got)
		}
	})
}

// A second hold keeps the first remedy's rule mark and adds the candidate's, which came later.
func TestThrottleShadowSecondHoldKeepsFirst(t *testing.T) {
	var sh throttleShadow
	quiet, shaped := shadowWindow(0)
	sh.observe(quiet, shaped, 10*time.Second, false, true)
	sh.observe(quiet, shaped, 10*time.Second, true, true) // rule at 2, the candidate never
	sh.hold()                                             // a new source port
	sh.forget()
	before, light := shadowWindow(15)
	sh.observe(before, light, 10*time.Second, false, false)
	sh.observe(before, light, 10*time.Second, false, false) // candidate only, at 4
	sh.hold()                                               // the TCP A/B
	sh.forget()
	sh.outcome(true)
	if got := sh.snapshot(); got.CandidateEarlier != 0 || got.CandidateMissed != 0 || got.Agree != 1 {
		t.Fatalf("shadow %+v", got)
	}
}

// installFirst connects and installs the first carrier without a supervisor: the test drives the controller itself,
// so nothing else installs a carrier or drops the shadow's episode meanwhile.
func installFirst(t *testing.T, m *carrierManager) {
	t.Helper()
	ac, err := m.connectAny(t.Context(), netpath.Hint{}, false)
	if err != nil {
		t.Fatal(err)
	}
	m.install(ac, swapFirst)
}
