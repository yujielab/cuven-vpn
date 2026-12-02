package wg

import (
	"sync"
	"time"

	"github.com/yujielab/cuven-vpn/core/pathclass"
)

// The throttle shadow (DESIGN12 U3(d)): ground truth on the device without telemetry. Every TCP A/B that records a
// verdict is a label. Per tunnel, in memory only, the shadow tallies how the acting rule judged the windows before
// each A/B against the measured outcome (「判别与实测一致 x/y」), and runs a candidate rule beside it that never acts,
// counting how often it saw the suspicion first on a network where TCP then proved faster (「候选模型（未启用）：提前
// 识别 n 次」). Nothing is persisted, sent or logged; the counts end with the tunnel. Display only.

// shadowCandidate is the candidate rule: TR1 as the path lab tuned it on the real-time harness (R1's thresholds with
// the loss threshold at 1.1 % and at least 10 lost packets). It never acts.
var shadowCandidate = pathclass.Rule{SuspectLoss: 0.011, MinPackets: 300, MinLost: 10, ShapedDelay: 100 * time.Millisecond}

// ThrottleShadow is the shadow's tally for one tunnel.
type ThrottleShadow struct {
	// Agree counts A/Bs the rule started that found TCP faster; Differ those that found it not faster.
	Agree, Differ int64
	// CandidateEarlier counts A/Bs that found TCP faster where the candidate's suspicion came at least one window
	// before the rule's; CandidateMissed those where the candidate never suspected.
	CandidateEarlier, CandidateMissed int64
	// CandidateSuspicions counts suspicions the candidate had that the rule did not (no label: no A/B followed).
	CandidateSuspicions int64
}

// throttleShadow is the carrier manager's shadow state.
type throttleShadow struct {
	mu    sync.Mutex
	tally ThrottleShadow
	// rule and candidate are the latest windows' verdicts, newest first, of the rule and the candidate.
	rule, candidate [assessWindows]pathclass.Verdict
	count           int
	// windows counts closed windows; ruleAt and candidateAt are the window at which each first held a suspicion
	// since the last outcome (0: none).
	windows, ruleAt, candidateAt int
}

// observe records one closed QUIC window: the counters at its start and end, its length and the rule's assessment.
func (sh *throttleShadow) observe(before, after carrierStats, elapsed time.Duration, rule assessment) {
	w := pathclass.Window{
		Elapsed: elapsed,
		Sent:    delta(after.packetsSent, before.packetsSent), Lost: delta(after.packetsLost, before.packetsLost),
		Received: delta(after.packetsReceived, before.packetsReceived), Missing: delta(after.packetsMissing, before.packetsMissing),
		SRTT: after.srtt, MinRTT: after.minRTT,
	}
	sh.mu.Lock()
	defer sh.mu.Unlock()
	sh.windows++
	copy(sh.rule[1:], sh.rule[:assessWindows-1])
	copy(sh.candidate[1:], sh.candidate[:assessWindows-1])
	sh.rule[0] = pathclass.Verdict{Suspect: rule.suspect, Loss: rule.loss}
	sh.candidate[0] = shadowCandidate.Assess(w)
	sh.count = min(sh.count+1, assessWindows)
	ruleNow, candidateNow := suspicion(sh.rule[:sh.count]), suspicion(sh.candidate[:sh.count])
	if ruleNow && sh.ruleAt == 0 {
		sh.ruleAt = sh.windows
	}
	if candidateNow && sh.candidateAt == 0 {
		sh.candidateAt = sh.windows
		if !ruleNow {
			sh.tally.CandidateSuspicions++
		}
	}
}

// suspicion is the controller's rule over kept windows: at least suspectWindows suspect.
func suspicion(windows []pathclass.Verdict) bool {
	n := 0
	for _, v := range windows {
		if v.Suspect {
			n++
		}
	}
	return n >= suspectWindows
}

// outcome records the verdict of an A/B the rule started and starts a new episode.
func (sh *throttleShadow) outcome(tcpBetter bool) {
	sh.mu.Lock()
	defer sh.mu.Unlock()
	if tcpBetter {
		sh.tally.Agree++
		switch {
		case sh.candidateAt == 0:
			sh.tally.CandidateMissed++
		case sh.ruleAt == 0 || sh.candidateAt < sh.ruleAt:
			sh.tally.CandidateEarlier++
		}
	} else {
		sh.tally.Differ++
	}
	sh.reset()
}

// reset starts a new episode after an outcome; the tally stays.
func (sh *throttleShadow) reset() {
	sh.count, sh.ruleAt, sh.candidateAt = 0, 0, 0
}

// forget drops the kept windows when the controller does (resetWindows: a carrier change or a remedy); the episode
// goes on, so a suspicion before a new source port still counts for the A/B that follows.
func (sh *throttleShadow) forget() {
	sh.mu.Lock()
	defer sh.mu.Unlock()
	sh.count = 0
}

func (sh *throttleShadow) snapshot() ThrottleShadow {
	sh.mu.Lock()
	defer sh.mu.Unlock()
	return sh.tally
}

// ThrottleShadow returns the tunnel's shadow tally; zeros before any A/B.
func (t *Tunnel) ThrottleShadow() ThrottleShadow {
	if t.mgr == nil {
		return ThrottleShadow{}
	}
	return t.mgr.shadow.snapshot()
}
