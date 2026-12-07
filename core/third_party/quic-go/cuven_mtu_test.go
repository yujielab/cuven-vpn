package quic

import (
	"testing"
	"time"

	"github.com/quic-go/quic-go/internal/ackhandler"
	"github.com/quic-go/quic-go/internal/monotime"
	"github.com/quic-go/quic-go/internal/protocol"
	"github.com/quic-go/quic-go/internal/utils"
)

// Cuven: patch 24. The first two probes go 1 RTT apart, later ones mtuProbeDelay RTTs; a path change restarts the
// fast probes.
func TestCuvenMTUFastFirstProbes(t *testing.T) {
	rtt := utils.NewRTTStats()
	rtt.UpdateRTT(100*time.Millisecond, 0)
	f := newMTUDiscoverer(rtt, 1280, 1452, nil)
	now := monotime.Now()
	f.Start(now)
	for i, wait := range []time.Duration{100 * time.Millisecond, 100 * time.Millisecond, 500 * time.Millisecond} {
		if f.ShouldSendProbe(now.Add(wait - time.Millisecond)) {
			t.Fatalf("probe %d before %v", i, wait)
		}
		now = now.Add(wait)
		if !f.ShouldSendProbe(now) {
			t.Fatalf("no probe %d after %v", i, wait)
		}
		ping, _ := f.GetPing(now)
		ping.Handler.OnAcked(ping.Frame)
	}
	f.Reset(1280, 1452)
	f.Start(now)
	if !f.ShouldSendProbe(now.Add(100 * time.Millisecond)) {
		t.Fatal("no fast probe after a path change")
	}
}

// Cuven: patch 24. Losses that end the search below the maximum do not cap it for good: mtuReprobeAfter after the
// last probe the search goes above the current size again, and an acknowledged probe raises it.
func TestCuvenMTUReprobeAfterLosses(t *testing.T) {
	rtt := utils.NewRTTStats()
	rtt.UpdateRTT(10*time.Millisecond, 0)
	f := newMTUDiscoverer(rtt, 1280, 1452, nil)
	now := monotime.Now()
	f.Start(now)
	probe := func() (ackhandler.Frame, protocol.ByteCount) {
		t.Helper()
		for range 1000 {
			now = now.Add(10 * time.Millisecond)
			if f.ShouldSendProbe(now) {
				return f.GetPing(now)
			}
		}
		t.Fatal("no probe")
		return ackhandler.Frame{}, 0
	}
	for !f.done() { // every probe lost: the search ends just above 1280
		ping, _ := probe()
		ping.Handler.OnLost(ping.Frame)
	}
	if f.max() >= 1452 || f.CurrentSize() != 1280 {
		t.Fatalf("after losses: min %d, max %d", f.CurrentSize(), f.max())
	}
	if f.ShouldSendProbe(now.Add(mtuReprobeAfter - time.Second)) {
		t.Fatal("re-probed early")
	}
	now = now.Add(mtuReprobeAfter)
	if !f.ShouldSendProbe(now) {
		t.Fatal("no probe after mtuReprobeAfter")
	}
	ping, size := f.GetPing(now)
	if size <= 1300 {
		t.Fatalf("re-probe of %d bytes, want above the old ceiling", size)
	}
	ping.Handler.OnAcked(ping.Frame)
	if f.CurrentSize() != size {
		t.Fatalf("size %d after an acknowledged re-probe of %d", f.CurrentSize(), size)
	}
}
