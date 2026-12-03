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

// shadowCandidate is the candidate rule: TR1 as the path lab tuned it on the real-time harness. It never acts.
var shadowCandidate = pathclass.TR1

// ThrottleShadow is the shadow's tally for one tunnel.
type ThrottleShadow struct {
	// Agree counts A/Bs the rule started that found TCP faster; Differ those that found it not faster.
	Agree, Differ int64
	// CandidateEarlier counts A/Bs that found TCP faster where, in the same episode, the candidate's suspicion came
	// at least one window before the rule's; CandidateMissed those where the candidate had none in the episode.
	CandidateEarlier, CandidateMissed int64
	// CandidateSuspicions counts episodes in which the candidate suspected and the rule did not (no label).
	CandidateSuspicions int64
	// RuleSuspicions counts episodes in which the rule held a suspicion, with or without an A/B after it. An episode
	// kept across a forget counts once.
	RuleSuspicions int64
}

// throttleShadow is the carrier manager's shadow state. An episode runs from the first window in which the rule or
// the candidate holds a suspicion until neither does over at least suspectWindows kept windows (a lapse), or an A/B
// outcome; a forget (a carrier change, the controller's own remedies, the start of an A/B) keeps its marks aside for
// that outcome. Kept marks belong to the network the episode began on: an A/B on another network never reads them,
// and a later episode on another network replaces them. A move to TCP that starts no A/B and an A/B that ends without
// an outcome drop them (drop). Leads are only credited within one episode.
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
	// network returns the current network's key (netpath.Hint.Key; nil reads as ""). episodeNet is the network the
	// open episode began on, heldNet the one the kept marks began on.
	network             func() string
	episodeNet, heldNet string
	// heldRule and heldCandidate keep an open episode's marks across a forget: every TCP A/B starts with one
	// (remedy, switchToTCP, resetWindows), and a new source port does too, so the episode that led to the A/B is
	// judged by its own marks. They are cleared when an episode lapses, at every outcome and by drop.
	heldRule, heldCandidate int
}

// observe records one closed QUIC window: its counters at start and end, its length, and whether the controller's
// rule holds a suspicion after it (its own kept windows, so the shadow never disagrees with the controller).
func (sh *throttleShadow) observe(before, after carrierStats, elapsed time.Duration, ruleNow bool) {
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
	if !ruleNow && !candidateNow {
		// A lapse needs as many windows as a suspicion does: the first window after a forget cannot hold one.
		if sh.count >= suspectWindows {
			sh.endEpisode()
			sh.heldRule, sh.heldCandidate = 0, 0
		}
		return
	}
	if sh.ruleAt == 0 && sh.candidateAt == 0 {
		sh.episodeNet = sh.currentNetwork()
	}
	// An episode kept across a forget on this network was counted before it.
	held := (sh.heldRule != 0 || sh.heldCandidate != 0) && sh.heldNet == sh.episodeNet
	if ruleNow && sh.ruleAt == 0 {
		sh.ruleAt = sh.windows
		if !held || sh.heldRule == 0 {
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

// outcome records the verdict of an A/B the rule started on network and ends the episode.
func (sh *throttleShadow) outcome(tcpBetter bool, network string) {
	sh.mu.Lock()
	defer sh.mu.Unlock()
	// The episode that led to the A/B: the one a forget kept on this network, else the live one if it began here.
	var ruleAt, candidateAt int
	switch {
	case (sh.heldRule != 0 || sh.heldCandidate != 0) && sh.heldNet == network:
		ruleAt, candidateAt = sh.heldRule, sh.heldCandidate
	case sh.episodeNet == network:
		ruleAt, candidateAt = sh.ruleAt, sh.candidateAt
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
	sh.heldRule, sh.heldCandidate = 0, 0
	sh.endEpisode()
	sh.count = 0
	sh.kept = sh.kept[:0]
}

// endEpisode clears the episode's marks; mu is held.
func (sh *throttleShadow) endEpisode() {
	sh.ruleAt, sh.candidateAt, sh.counted = 0, 0, false
}

// forget drops the kept windows whenever the controller drops its windows (a carrier change, a network change, a
// remedy): what follows is new evidence. An open episode's marks are kept aside (the first forget's), so the A/B the
// episode leads to is judged by them.
func (sh *throttleShadow) forget() {
	sh.mu.Lock()
	defer sh.mu.Unlock()
	sh.count = 0
	sh.kept = sh.kept[:0]
	open := sh.ruleAt != 0 || sh.candidateAt != 0
	empty := sh.heldRule == 0 && sh.heldCandidate == 0
	if open && (empty || sh.heldNet != sh.episodeNet) {
		sh.heldRule, sh.heldCandidate, sh.heldNet = sh.ruleAt, sh.candidateAt, sh.episodeNet
	}
	sh.endEpisode()
}

// currentNetwork returns the current network's key; mu is held.
func (sh *throttleShadow) currentNetwork() string {
	if sh.network == nil {
		return ""
	}
	return sh.network()
}

// drop ends the episode a forget kept: its evidence can no longer meet an A/B of its own (a move to TCP that starts
// no A/B, an A/B that ends without an outcome). The open episode, which began after that forget, stays.
func (sh *throttleShadow) drop() {
	sh.mu.Lock()
	defer sh.mu.Unlock()
	sh.heldRule, sh.heldCandidate, sh.heldNet = 0, 0, ""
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
