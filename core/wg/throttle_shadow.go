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

// heldMax bounds how long kept marks wait for their episode to go on: past it, with no suspect window, a later
// suspicion is a new episode. It covers the controller's dwell between remedies with room to spare.
const heldMax = 5 * time.Minute

// shadowCandidate is the candidate rule: TR1 as the path lab tuned it on the real-time harness. It never acts.
var shadowCandidate = pathclass.TR1

// ThrottleShadow is the shadow's tally for one tunnel.
type ThrottleShadow struct {
	// Agree counts A/Bs the rule started that found TCP faster; Differ those that found it not faster.
	Agree, Differ int64
	// CandidateEarlier counts A/Bs that found TCP faster where, in the same episode, the candidate's suspicion came
	// at least one window before the rule's; CandidateMissed those where the candidate had none in the episode.
	CandidateEarlier, CandidateMissed int64
	// CandidateSuspicions counts episodes in which the candidate suspected before the rule did, or without it; such an
	// episode also counts in RuleSuspicions once the rule follows.
	CandidateSuspicions int64
	// RuleSuspicions counts episodes in which the rule held a suspicion, with or without an A/B after it. An episode
	// kept across a forget counts once.
	RuleSuspicions int64
}

// throttleShadow is the carrier manager's shadow state. An episode runs from the first window in which the rule or
// the candidate holds a suspicion until neither does over at least suspectWindows kept windows (a lapse), or an A/B
// outcome. A forget (any time the controller drops its windows) ends the open episode. Only the controller's own
// remedies keep it: a new source port or a TCP A/B holds its marks (hold) before the forget it causes, so that A/B is
// judged by the episode that led to it. Every other change drops the kept marks (drop): a network change, a carrier
// the controller did not choose, a move to TCP that starts no A/B, an A/B that ends without an outcome. Leads are only
// credited within one episode.
type throttleShadow struct {
	mu    sync.Mutex
	tally ThrottleShadow
	// candidate is the candidate's verdicts of the latest windows, newest first; count are valid. kept are the
	// latest windows, oldest first, for a classifier's sketch.
	candidate [assessWindows]pathclass.Verdict
	count     int
	kept      []pathclass.Window
	// classifier, when set (a throttle module's U3 classifier), is the candidate, guarded by R1 inside the loss
	// band; otherwise the candidate is TR1.
	classifier *pathclass.Classifier
	// windows counts closed windows; ruleAt and candidateAt are the window at which each first held a suspicion in
	// this episode (0: none); counted marks the candidate-only episode as counted.
	windows, ruleAt, candidateAt int
	counted                      bool
	// heldRule and heldCandidate are the marks a remedy kept (hold) across the forget it causes. They are cleared
	// when an episode lapses, at every outcome, by drop, and heldMax after the last suspect window (heldAt).
	heldRule, heldCandidate int
	heldAt                  time.Time
	// clean counts the latest windows in a row that neither the rule nor the candidate found suspect.
	clean int
}

// observe records one closed QUIC window: its counters at start and end, its length, whether the controller's rule
// found this window suspect (ruleWindow), and whether it holds a suspicion after it (ruleNow, over its own kept
// windows, so the shadow never disagrees with the controller).
func (sh *throttleShadow) observe(before, after carrierStats, elapsed time.Duration, ruleNow, ruleWindow bool) {
	w := pathclass.Window{
		Elapsed: elapsed,
		Sent:    delta(after.packetsSent, before.packetsSent), Lost: delta(after.packetsLost, before.packetsLost),
		Received: delta(after.packetsReceived, before.packetsReceived), Missing: delta(after.packetsMissing, before.packetsMissing),
		Bytes: delta(after.bytesSent, before.bytesSent) + delta(after.bytesReceived, before.bytesReceived),
		SRTT:  after.srtt, MinRTT: after.minRTT,
	}
	sh.mu.Lock()
	defer sh.mu.Unlock()
	sh.windows++
	copy(sh.candidate[1:], sh.candidate[:assessWindows-1])
	sh.kept = append(sh.kept, w)
	if len(sh.kept) > assessWindows {
		sh.kept = sh.kept[1:]
	}
	if sh.classifier != nil {
		sh.candidate[0] = pathclass.Guarded{Rule: pathclass.R1, Model: sh.classifier, BandLow: 0.01}.Assess(sh.kept)
	} else {
		sh.candidate[0] = shadowCandidate.Assess(w)
	}
	sh.count = min(sh.count+1, assessWindows)
	candidateNow := suspicion(sh.candidate[:sh.count])
	// Kept marks a long idle stretch separates from this window belong to another episode.
	now := time.Now()
	if !sh.heldAt.IsZero() && now.Sub(sh.heldAt) > heldMax {
		sh.heldRule, sh.heldCandidate, sh.heldAt = 0, 0, time.Time{}
	}
	if ruleWindow || sh.candidate[0].Suspect {
		sh.clean = 0
	} else {
		sh.clean++
	}
	if !ruleNow && !candidateNow {
		// A lapse needs as many clean windows in a row (neither rule nor candidate finds the window suspect) as a
		// suspicion needs suspect ones.
		if sh.clean >= suspectWindows {
			sh.endEpisode()
			sh.heldRule, sh.heldCandidate, sh.heldAt = 0, 0, time.Time{}
		}
		return
	}
	if sh.heldRule != 0 || sh.heldCandidate != 0 {
		sh.heldAt = now
	}
	// An episode a remedy kept was counted before it.
	held := sh.heldRule != 0 || sh.heldCandidate != 0
	if ruleNow && sh.ruleAt == 0 {
		sh.ruleAt = sh.windows
		if sh.heldRule == 0 {
			sh.tally.RuleSuspicions++
		}
	}
	if candidateNow && sh.candidateAt == 0 {
		sh.candidateAt = sh.windows
	}
	if candidateNow && sh.ruleAt == 0 && !sh.counted {
		if !held {
			sh.tally.CandidateSuspicions++
		}
		sh.counted = true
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

// outcome records the verdict of an A/B the rule started and ends the episode.
func (sh *throttleShadow) outcome(tcpBetter bool) {
	sh.mu.Lock()
	defer sh.mu.Unlock()
	// The episode that led to the A/B: the one the remedy kept, else the live one.
	ruleAt, candidateAt := sh.ruleAt, sh.candidateAt
	if sh.heldRule != 0 || sh.heldCandidate != 0 {
		ruleAt, candidateAt = sh.heldRule, sh.heldCandidate
	}
	if tcpBetter {
		sh.tally.Agree++
		switch {
		case candidateAt == 0:
			sh.tally.CandidateMissed++
		case ruleAt == 0 || candidateAt < ruleAt:
			sh.tally.CandidateEarlier++
		}
	} else {
		sh.tally.Differ++
	}
	sh.heldRule, sh.heldCandidate, sh.heldAt = 0, 0, time.Time{}
	sh.endEpisode()
	sh.count, sh.clean = 0, 0
	sh.kept = sh.kept[:0]
}

// endEpisode clears the episode's marks; mu is held.
func (sh *throttleShadow) endEpisode() {
	sh.ruleAt, sh.candidateAt, sh.counted = 0, 0, false
}

// forget drops the kept windows whenever the controller drops its windows: what follows is new evidence, and the
// open episode ends. Marks a remedy kept stay.
func (sh *throttleShadow) forget() {
	sh.mu.Lock()
	defer sh.mu.Unlock()
	sh.count, sh.clean = 0, 0
	sh.kept = sh.kept[:0]
	sh.endEpisode()
}

// hold keeps the open episode's marks for the A/B it may lead to; the controller calls it as it starts a remedy (a
// new source port, a TCP A/B), before the forget that remedy causes. A mark an earlier remedy in the same episode
// kept stays; one it lacked is taken from the live episode.
func (sh *throttleShadow) hold() {
	sh.mu.Lock()
	defer sh.mu.Unlock()
	// Each mark keeps its earliest window: one a first remedy kept, else the live episode's.
	if sh.heldRule == 0 {
		sh.heldRule = sh.ruleAt
	}
	if sh.heldCandidate == 0 {
		sh.heldCandidate = sh.candidateAt
	}
	if sh.heldRule != 0 || sh.heldCandidate != 0 {
		sh.heldAt = time.Now()
	}
}

// drop clears the kept marks: their evidence can no longer meet an A/B of its own (a network change, a carrier the
// controller did not choose, a move to TCP that starts no A/B, an A/B that ends without an outcome).
func (sh *throttleShadow) drop() {
	sh.mu.Lock()
	defer sh.mu.Unlock()
	sh.heldRule, sh.heldCandidate, sh.heldAt = 0, 0, time.Time{}
}

func (sh *throttleShadow) snapshot() ThrottleShadow {
	sh.mu.Lock()
	defer sh.mu.Unlock()
	return sh.tally
}

// ThrottleShadow returns the tunnel's shadow tally; zeros before any window.
func (t *Tunnel) ThrottleShadow() ThrottleShadow {
	if t.mgr == nil {
		return ThrottleShadow{}
	}
	return t.mgr.shadow.snapshot()
}
