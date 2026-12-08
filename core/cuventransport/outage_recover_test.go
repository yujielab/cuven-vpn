package cuventransport

import (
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
	if c.ProbeCeiling != 200*time.Millisecond || c.ProbeCeilingWindow != solomonProbeWindow {
		t.Fatalf("ceiling %v window %v", c.ProbeCeiling, c.ProbeCeilingWindow)
	}
	solomonProbeDemand(nil, true, true) // no connection: nothing
}
