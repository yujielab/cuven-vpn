package bbr

import (
	"testing"
	"time"

	"github.com/quic-go/quic-go/internal/monotime"
)

type testClock struct{ now monotime.Time }

func (c *testClock) Now() monotime.Time { return c.now }

// probeRttSender is a sender in PROBE_BW at 20 Mbit/s with a minimum RTT of 80 ms, set at start, and PROBE_RTT
// at 0.75 of the BDP (Cuven: patch 23).
func probeRttSender(t *testing.T) (*bbrSender, *testClock) {
	t.Helper()
	clock := &testClock{now: monotime.Now()}
	b := newBbrSender(clock, 1200, 32*1200, 10000*1200, ProfileStandard)
	b.SetProbeRTTGain(0.75)
	b.mode = bbrModeProbeBw
	b.isAtFullBandwidth = true
	b.maxBandwidth.Update(20_000_000*BitsPerSecond, b.roundTripCount)
	b.maybeUpdateMinRtt(clock.now, 80*time.Millisecond)
	return b, clock
}

// enterProbeRtt lets the minimum RTT expire on a sample of rtt and enters PROBE_RTT.
func enterProbeRtt(t *testing.T, b *bbrSender, clock *testClock, rtt time.Duration) {
	t.Helper()
	clock.now = clock.now.Add(minRttExpiry + time.Millisecond)
	expired := b.maybeUpdateMinRtt(clock.now, rtt)
	if !expired {
		t.Fatal("the minimum RTT did not expire")
	}
	b.maybeEnterOrExitProbeRtt(clock.now, false, expired)
	if b.mode != bbrModeProbeRtt {
		t.Fatalf("mode %v after expiry, want PROBE_RTT", b.mode)
	}
}

// runProbeRtt drains to the PROBE_RTT window, then waits out 200 ms and a round, sampling rtt on the way; it returns
// whether PROBE_RTT ended.
func runProbeRtt(b *bbrSender, clock *testClock, rtt time.Duration) bool {
	b.bytesInFlight = b.probeRttCongestionWindow() / 2
	b.maybeEnterOrExitProbeRtt(clock.now, false, false) // schedules the exit
	for range 3 {
		clock.now = clock.now.Add(probeRttTime/2 + time.Millisecond)
		b.maybeUpdateMinRtt(clock.now, rtt)
		b.maybeEnterOrExitProbeRtt(clock.now, true, false)
		if b.mode != bbrModeProbeRtt {
			return true
		}
	}
	return false
}

// TestProbeRTTGentleWindow: a PROBE_RTT whose 0.75-BDP window finds an RTT within 1.125 times the minimum that
// expired ends there, at that window, and renews the minimum RTT.
func TestProbeRTTGentleWindow(t *testing.T) {
	b, clock := probeRttSender(t)
	enterProbeRtt(t, b, clock, 95*time.Millisecond) // the expiring sample carries a little queue
	// The window is 0.75 of the BDP at the minimum that expired (80 ms), not at the queued sample (95 ms).
	bdp := bdpFromRttAndBandwidth(80*time.Millisecond, b.bandwidthEstimate())
	if w := b.GetCongestionWindow(); w < bdp*7/10 || w > bdp*8/10 {
		t.Fatalf("PROBE_RTT window %d, want about 0.75 of the BDP %d at the expired minimum", w, bdp)
	}
	if !runProbeRtt(b, clock, 81*time.Millisecond) {
		t.Fatal("PROBE_RTT did not end after the gentle window found the minimum RTT")
	}
	if b.probeRttFull || b.minRtt != 81*time.Millisecond || b.minRttTimestamp != clock.now {
		t.Fatalf("full %v, minimum RTT %v renewed at %v (now %v)", b.probeRttFull, b.minRtt, b.minRttTimestamp, clock.now)
	}
}

// TestProbeRTTFallsBackToMinimumWindow: when the gentle window does not drain the queue (the RTT stays above 1.125
// times the minimum that expired, as when several flows share a bottleneck), PROBE_RTT continues at the minimum
// window, as BBRv1's, and only then renews the minimum RTT.
func TestProbeRTTFallsBackToMinimumWindow(t *testing.T) {
	b, clock := probeRttSender(t)
	enterProbeRtt(t, b, clock, 160*time.Millisecond)
	if runProbeRtt(b, clock, 150*time.Millisecond) {
		t.Fatal("PROBE_RTT ended although the gentle window found no RTT near the old minimum")
	}
	if !b.probeRttFull || b.GetCongestionWindow() != b.minCongestionWindow {
		t.Fatalf("full %v, window %d, want the minimum window %d", b.probeRttFull, b.GetCongestionWindow(), b.minCongestionWindow)
	}
	if !runProbeRtt(b, clock, 82*time.Millisecond) {
		t.Fatal("PROBE_RTT at the minimum window did not end")
	}
	if b.minRtt != 82*time.Millisecond || b.minRttTimestamp != clock.now {
		t.Fatalf("minimum RTT %v renewed at %v (now %v)", b.minRtt, b.minRttTimestamp, clock.now)
	}
	// The next PROBE_RTT starts gentle again.
	enterProbeRtt(t, b, clock, 90*time.Millisecond)
	if b.probeRttFull || b.GetCongestionWindow() == b.minCongestionWindow {
		t.Fatalf("the next PROBE_RTT starts full (%v) at window %d", b.probeRttFull, b.GetCongestionWindow())
	}
}

// Without a gain, PROBE_RTT is BBRv1's: the minimum window, and it ends after 200 ms and a round whatever it found.
func TestProbeRTTWithoutGain(t *testing.T) {
	b, clock := probeRttSender(t)
	b.SetProbeRTTGain(0)
	enterProbeRtt(t, b, clock, 160*time.Millisecond)
	if b.GetCongestionWindow() != b.minCongestionWindow {
		t.Fatalf("window %d, want the minimum %d", b.GetCongestionWindow(), b.minCongestionWindow)
	}
	if !runProbeRtt(b, clock, 150*time.Millisecond) {
		t.Fatal("BBRv1's PROBE_RTT did not end")
	}
}
