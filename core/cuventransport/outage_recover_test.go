package cuventransport

import (
	"github.com/quic-go/quic-go"

	"testing"
	"time"
)

// TestSolomonProbeCeilingConfig: -quic-probe-ceiling sets the listener's ceiling (armed per connection); without it the
// listener keeps quic-go's backoff.
func TestSolomonProbeCeilingConfig(t *testing.T) {
	if c := https3QUICConfig(RelayConfig{}, HTTPS3Options{}); c.ProbeCeiling != 0 {
		t.Fatalf("ceiling without the option: %v", c.ProbeCeiling)
	}
	c := https3QUICConfig(RelayConfig{}, HTTPS3Options{ProbeCeiling: 200 * time.Millisecond})
	if c.ProbeCeiling != 200*time.Millisecond || c.ProbeCeilingWindow != solomonProbeWindow || c.ProbeCeilingJitter != 50*time.Millisecond {
		t.Fatalf("ceiling %v window %v", c.ProbeCeiling, c.ProbeCeilingWindow)
	}
	solomonProbeDemand(nil, true, true) // no connection: nothing
}

// TestCoverSilence: cover pauses once the bytes sent since the client was last heard reach half the window, or after
// max(3·SRTT, 500 ms) without a packet, and resumes with the next packet; without the switch it never pauses.
func TestCoverSilence(t *testing.T) {
	var off *coverSilence
	if off.silent(quic.ConnectionStats{}, time.Now()) {
		t.Fatal("silent without the switch")
	}
	c := (&https3Relay{coverPauseSilent: true}).coverSilence()
	now := time.Now()
	st := quic.ConnectionStats{PacketsReceived: 10, BytesSent: 1000, CongestionWindow: 40000, SmoothedRTT: 80 * time.Millisecond}
	if c.silent(st, now) {
		t.Fatal("silent on a new packet")
	}
	st.BytesSent += 19000
	if c.silent(st, now.Add(100*time.Millisecond)) {
		t.Fatal("silent below half the window")
	}
	st.BytesSent += 1000
	if !c.silent(st, now.Add(100*time.Millisecond)) {
		t.Fatal("not silent at half the window")
	}
	st.PacketsReceived++
	if c.silent(st, now.Add(200*time.Millisecond)) {
		t.Fatal("silent after a packet was heard")
	}
	if c.silent(st, now.Add(650*time.Millisecond)) {
		t.Fatal("silent within 500 ms")
	}
	if !c.silent(st, now.Add(750*time.Millisecond)) {
		t.Fatal("not silent after 500 ms without a packet")
	}
}
