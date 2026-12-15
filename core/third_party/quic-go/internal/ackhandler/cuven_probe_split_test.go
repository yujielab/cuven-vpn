package ackhandler

import (
	"testing"
	"time"
)

// Cuven: patch 46. Split pairs send one probe per PTO at b, 2b, 3b, 5b, 7b, 11b, ... (b the first interval): at
// every moment of an outage at most as many packets as upstream's pairs at b, 3b, 7b, ..., and the k-th packet never
// before upstream's k-th. A ceiling, if set, wins.
func TestProbeSplit(t *testing.T) {
	_, run, _ := probeOutage(t, nil)
	upstream := run(30 * time.Second)
	_, runSplit, _ := probeOutage(t, func(h *sentPacketHandler) { h.SetProbeSplit(true) })
	split := runSplit(30 * time.Second)
	if len(upstream) < 8 || len(split) < 8 {
		t.Fatalf("upstream %v, split %v", upstream, split)
	}
	b := split[0]
	if upstream[0] != b || upstream[1] != b {
		t.Fatalf("upstream does not start with a pair at %v: %v", b, upstream)
	}
	for i, m := range []time.Duration{1, 2, 3, 5, 7, 11, 15, 23} {
		if d := split[i] - m*b; d < -time.Millisecond || d > time.Millisecond {
			t.Fatalf("split packet %d at %v, want %v·%v: %v", i+1, split[i], m, b, split)
		}
	}
	for k := range min(len(split), len(upstream)) {
		if split[k] < upstream[k] {
			t.Fatalf("split packet %d at %v, before upstream's at %v", k+1, split[k], upstream[k])
		}
	}
	for i := 1; i < len(split); i++ {
		if split[i] == split[i-1] {
			t.Fatalf("two split probes at %v", split[i])
		}
	}
}
