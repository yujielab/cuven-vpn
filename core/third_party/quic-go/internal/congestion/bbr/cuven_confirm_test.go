package bbr

import (
	"testing"
	"time"
)

// TestMinRTTConfirm (Cuven: patch 36): with SetMinRTTConfirm, an RTT sample within max(1/32 of the minimum, 1 ms) of
// the minimum RTT renews its timestamp and never its value, so the minimum does not expire while such samples keep
// coming; a sample further above renews nothing, and the minimum expires into PROBE_RTT as BBRv1's. Without the
// option every sample above the minimum lets it expire.
func TestMinRTTConfirm(t *testing.T) {
	for _, confirm := range []bool{false, true} {
		b, clock := probeRttSender(t)
		b.SetMinRTTConfirm(confirm)
		expired := false
		for range 30 { // 15 s of samples 2 ms above the 80 ms minimum
			clock.now = clock.now.Add(500 * time.Millisecond)
			if b.maybeUpdateMinRtt(clock.now, 82*time.Millisecond) {
				expired = true
			}
		}
		if expired == confirm {
			t.Fatalf("confirm %v: the minimum RTT expired %v under samples 2 ms above it", confirm, expired)
		}
		if confirm && b.minRtt != 80*time.Millisecond {
			t.Fatalf("a confirming sample changed the minimum RTT to %v", b.minRtt)
		}
	}
	b, clock := probeRttSender(t)
	b.SetMinRTTConfirm(true)
	for range 19 { // 9.5 s of samples 3 ms above: past the 2.5 ms margin
		clock.now = clock.now.Add(500 * time.Millisecond)
		if b.maybeUpdateMinRtt(clock.now, 83*time.Millisecond) {
			t.Fatal("the minimum RTT expired early")
		}
	}
	enterProbeRtt(t, b, clock, 83*time.Millisecond) // and PROBE_RTT follows, at patch 29's window
	// In PROBE_RTT a sample near the new minimum does not move the timestamp PROBE_RTT's end sets.
	stamp := b.minRttTimestamp
	clock.now = clock.now.Add(10 * time.Millisecond)
	b.maybeUpdateMinRtt(clock.now, 83*time.Millisecond+500*time.Microsecond)
	if b.minRttTimestamp != stamp {
		t.Fatal("a sample confirmed the minimum RTT during PROBE_RTT")
	}
	if !runProbeRtt(b, clock, 83*time.Millisecond) {
		t.Fatal("PROBE_RTT did not end")
	}
}

// TestDrainToTargetAndPhase (Cuven: patch 36): SetDrainToTarget holds PROBE_BW's low gain while the bytes in flight
// are above the BDP, and Phase reports the gain.
func TestDrainToTargetAndPhase(t *testing.T) {
	for _, drain := range []bool{false, true} {
		b, clock := probeRttSender(t)
		b.SetDrainToTarget(drain)
		b.cycleCurrentOffset, b.pacingGain, b.lastCycleStart = 1, pacingGain[1], clock.now
		if startup, probeRtt, gain := b.Phase(); startup || probeRtt || gain != 0.75 {
			t.Fatalf("Phase() = %v, %v, %v in PROBE_BW's drain", startup, probeRtt, gain)
		}
		bdp := b.getTargetCongestionWindow(1)
		b.bytesInFlight = 2 * bdp
		clock.now = clock.now.Add(81 * time.Millisecond)
		b.updateGainCyclePhase(clock.now, 2*bdp, false)
		if held := b.pacingGain < 1; held != drain {
			t.Fatalf("drain to target %v: gain %v after a minimum RTT with twice the BDP in flight", drain, b.pacingGain)
		}
		b.bytesInFlight = bdp / 2
		b.updateGainCyclePhase(clock.now, bdp/2, false)
		if b.pacingGain != 1 {
			t.Fatalf("drain to target %v: gain %v with half the BDP in flight, want 1", drain, b.pacingGain)
		}
	}
}
