package congestion

import (
	"testing"
	"time"

	"github.com/quic-go/quic-go/internal/protocol"
)

// Cuven: patch 26. One round: send 10 packets, take 8 RTT samples, acknowledge past the round's end.
func hsppRound(h *hystartPP, pn *protocol.PacketNumber, rtt time.Duration) bool {
	for range 10 {
		*pn++
		h.OnPacketSent(*pn)
	}
	for range hsppNRTTSample {
		h.OnRTTSample(rtt, 100)
	}
	return h.OnPacketAcked(*pn + 1)
}

// An RTT step enters CSS (quarter growth); a round whose minimum RTT falls back below the CSS baseline returns to
// slow start (a spurious exit); a rise that lasts hsppCSSRounds rounds ends slow start.
func TestCuvenHyStartPP(t *testing.T) {
	var h hystartPP
	var pn protocol.PacketNumber
	for range 3 {
		if hsppRound(&h, &pn, 80*time.Millisecond) || h.inCSS {
			t.Fatal("left slow start at a steady RTT")
		}
	}
	hsppRound(&h, &pn, 91*time.Millisecond) // +11 ms ≥ 80/8
	if !h.inCSS || h.growth(1200) != 300 {
		t.Fatalf("no CSS after an RTT step: inCSS %v, growth %d", h.inCSS, h.growth(1200))
	}
	hsppRound(&h, &pn, 85*time.Millisecond) // below the baseline of 91: spurious
	if h.inCSS || h.growth(1200) != 1200 {
		t.Fatal("still in CSS after the RTT fell back")
	}
	// A lasting rise: CSS, then slow start ends after hsppCSSRounds rounds.
	var h2 hystartPP
	pn = 0
	for range 3 {
		hsppRound(&h2, &pn, 80*time.Millisecond)
	}
	exited := 0
	for i := 1; i <= hsppCSSRounds+1; i++ {
		if hsppRound(&h2, &pn, 100*time.Millisecond) {
			exited = i
			break
		}
	}
	if exited != hsppCSSRounds { // the round CSS starts in counts as its first
		t.Fatalf("slow start ended after round %d of the rise, want %d", exited, hsppCSSRounds)
	}
	// Below 16 packets no CSS (as hybrid slow start's low window).
	var h3 hystartPP
	pn = 0
	hsppRound(&h3, &pn, 80*time.Millisecond)
	for range hsppNRTTSample {
		h3.OnRTTSample(100*time.Millisecond, 8)
	}
	if h3.inCSS {
		t.Fatal("CSS below the low window")
	}
}
