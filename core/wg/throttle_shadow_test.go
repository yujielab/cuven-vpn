package wg

import (
	"testing"
	"time"
)

func TestThrottleShadow(t *testing.T) {
	var sh throttleShadow
	// A 1.5 % policer: the candidate (1.1 %) suspects it from the second window, the rule (2 %) only after loss rises.
	window := func(missingPerMille uint64) (carrierStats, carrierStats) {
		after := carrierStats{packetsSent: 3000, packetsReceived: 10000, packetsMissing: missingPerMille * 10, srtt: 40 * time.Millisecond, minRTT: 40 * time.Millisecond}
		return carrierStats{}, after
	}
	h := defaultHealth
	step := func(perMille uint64) {
		before, after := window(perMille)
		sh.observe(before, after, 10*time.Second, h.assess(CarrierHTTPS3, before, after, 10*time.Second))
	}
	step(15)
	step(15) // candidate suspicion at window 2
	step(30)
	step(30) // rule suspicion at window 4
	sh.outcome(true)
	got := sh.snapshot()
	if got.Agree != 1 || got.CandidateEarlier != 1 || got.CandidateSuspicions != 1 {
		t.Fatalf("after a policer: %+v", got)
	}
	// Queueing delay alone: both suspect together, TCP was not faster.
	for range 3 {
		before := carrierStats{}
		after := carrierStats{packetsSent: 3000, packetsReceived: 3000, srtt: 400 * time.Millisecond, minRTT: 40 * time.Millisecond}
		sh.observe(before, after, 10*time.Second, h.assess(CarrierHTTPS3, before, after, 10*time.Second))
	}
	sh.outcome(false)
	got = sh.snapshot()
	if got.Differ != 1 || got.CandidateEarlier != 1 || got.Agree != 1 {
		t.Fatalf("after a queue: %+v", got)
	}
	// An A/B the candidate saw no suspicion before counts as missed.
	sh.forget()
	sh.outcome(true)
	if got := sh.snapshot(); got.CandidateMissed != 1 {
		t.Fatalf("missed: %+v", got)
	}
}
