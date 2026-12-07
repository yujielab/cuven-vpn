package wg

import (
	"context"
	"os"
	"testing"
	"time"
)

// R4 probe: a bad cellular link where every carrier dies after `life` while carrying traffic. Does the tunnel
// survive, and how long is it without a carrier? (A regression test: the tunnel must survive with every gap under
// 150 ms; R4 measured 20–40 ms under -race with 4 CPU hogs, and the smallest backoff step is ≥ 187 ms.)
func r4Flaky(t *testing.T, life, total time.Duration) {
	env := newTestEnv(t, true, 0)
	ctx, cancel := context.WithTimeout(t.Context(), total+30*time.Second)
	defer cancel()
	client := failoverOpen(t, ctx, env.cfg)
	assertPacketRoundTrip(t, ctx, client, env.server.tun, "192.0.2.2", "198.51.100.8", 1280)
	start := time.Now()
	var last *activeCarrier
	var since time.Time
	kills := 0
	var gaps []time.Duration
	var gapStart time.Time
	for time.Since(start) < total {
		select {
		case <-client.Done():
			t.Fatalf("life %v: TUNNEL FAILED after %v, %d kills: %v", life, time.Since(start).Round(time.Second), kills, client.failed())
		default:
		}
		cur := client.mgr.current.Load()
		if cur != nil && cur != last {
			if !gapStart.IsZero() {
				gaps = append(gaps, time.Since(gapStart).Round(10*time.Millisecond))
			}
			last, since = cur, time.Now()
		}
		if cur != nil && cur == last && time.Since(since) >= life {
			_ = cur.conn.Close()
			kills++
			gapStart = time.Now()
			since = time.Now().Add(time.Hour)
		}
		_ = client.WritePacket(makeTestPacket("192.0.2.2", "198.51.100.8", 200))
		time.Sleep(5 * time.Millisecond)
	}
	t.Logf("life %v: survived %v, %d kills, reconnects %d, gaps %v", life, total, kills, client.Counters().CarrierReconnects, gaps)
	for _, g := range gaps {
		if g >= 150*time.Millisecond {
			t.Fatalf("life %v: a gap of %v without a carrier", life, g)
		}
	}
}

// TestR4Flaky3s runs in every full test run; R4's four 60 s cells run with CUVEN_R4FLAKY=1.
func TestR4Flaky3s(t *testing.T) {
	if testing.Short() {
		t.Skip("30 s")
	}
	r4Flaky(t, 3*time.Second, 30*time.Second)
}

func r4FlakyFull(t *testing.T, life time.Duration) {
	if os.Getenv("CUVEN_R4FLAKY") == "" {
		t.Skip("set CUVEN_R4FLAKY=1")
	}
	r4Flaky(t, life, 60*time.Second)
}

func TestR4Flaky2s(t *testing.T)  { r4FlakyFull(t, 2*time.Second) }
func TestR4Flaky4s(t *testing.T)  { r4FlakyFull(t, 4*time.Second) }
func TestR4Flaky8s(t *testing.T)  { r4FlakyFull(t, 8*time.Second) }
func TestR4Flaky12s(t *testing.T) { r4FlakyFull(t, 12*time.Second) }
