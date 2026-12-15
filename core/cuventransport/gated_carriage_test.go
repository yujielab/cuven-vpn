package cuventransport

import (
	"bytes"
	"net/http"
	"testing"
	"time"
)

// gatedPath drives a GatedMeter as a sender on a path would: rate bytes per second offered in 1200-byte packets,
// loss of them lost, a window of twice the path's rate per round trip (a BBR sender on a 20 Mbit/s, 80 ms path), for
// d. It returns the meter's answer at the end and how many times it changed.
func gatedPath(g *GatedMeter, now *time.Time, rate int, loss float64, queued int, d time.Duration) (reliable bool, flips int) {
	const pathRate, srtt = 20_000_000 / 8, 80 * time.Millisecond
	var sent, lost uint64
	stats := func() GatedStats {
		return GatedStats{Sent: sent, Lost: lost, Window: uint64(2 * pathRate * srtt.Seconds()), SRTT: srtt, Queued: queued}
	}
	last := g.Reliable(*now, stats)
	var owed, lostOwed float64
	for step := time.Duration(0); step < d; step += 10 * time.Millisecond {
		*now = now.Add(10 * time.Millisecond)
		owed += float64(rate) / 100
		for owed >= 1200 {
			owed -= 1200
			sent++
			if lostOwed += loss; lostOwed >= 1 {
				lostOwed--
				lost++
			}
			g.Note(1200)
		}
		if r := g.Reliable(*now, stats); r != last {
			last = r
			flips++
		}
	}
	return last, flips
}

// TestGatedMeterLossHysteresis: the loss gate turns on above 1 %, off below 0.5 %, and holds between them.
func TestGatedMeterLossHysteresis(t *testing.T) {
	const bulk = 18_000_000 / 8
	now := time.Unix(1, 0)
	g := NewGatedMeter()
	if !g.Reliable(now, func() GatedStats { return GatedStats{} }) {
		t.Fatal("a new gate does not start reliable")
	}
	if r, _ := gatedPath(g, &now, bulk, 0, 0, 5*time.Second); r {
		t.Fatal("bulk on a clean path stayed on the stream")
	}
	if r, _ := gatedPath(g, &now, bulk, 0.008, 0, 5*time.Second); r {
		t.Fatal("0.8 % loss (between the thresholds, from off) turned the gate on")
	}
	if r, _ := gatedPath(g, &now, bulk, 0.03, 0, 5*time.Second); !r {
		t.Fatal("3 % loss did not turn the gate on")
	}
	if r, flips := gatedPath(g, &now, bulk, 0.008, 0, 10*time.Second); !r || flips != 0 {
		t.Fatalf("0.8 %% loss (between the thresholds, from on): reliable %v after %d changes", r, flips)
	}
	if r, _ := gatedPath(g, &now, bulk, 0.002, 0, 5*time.Second); r {
		t.Fatal("0.2 % loss did not turn the gate off")
	}
	// Loss right at a threshold does not flap.
	if _, flips := gatedPath(g, &now, bulk, 0.01, 0, 30*time.Second); flips > 1 {
		t.Fatalf("1 %% loss changed the gate %d times in 30 s", flips)
	}
}

// TestGatedMeterAppLimitedStaysOnDatagrams: at 10 % loss a 2 Mbit/s app-limited flow (a call) leaves the stream
// within about two seconds of the start and stays on datagrams with repair, while bulk on the same path is on the
// stream; when the session turns from one to the other the whole session follows, once.
func TestGatedMeterAppLimitedStaysOnDatagrams(t *testing.T) {
	const call, bulk = 2_000_000 / 8, 18_000_000 / 8
	now := time.Unix(1, 0)
	g := NewGatedMeter()
	if r, flips := gatedPath(g, &now, call, 0.10, 0, 2500*time.Millisecond); r || flips != 1 {
		t.Fatalf("a 2 Mbit/s flow at 10 %% loss: on the stream %v after %d changes, want off after one", r, flips)
	}
	if r, flips := gatedPath(g, &now, call, 0.10, 0, 60*time.Second); r || flips != 0 {
		t.Fatalf("a 2 Mbit/s flow at 10 %% loss for a minute: on the stream %v, %d changes", r, flips)
	}
	if lossy, backlogged := g.State(); !lossy || backlogged {
		t.Fatalf("state lossy %v backlogged %v, want lossy and not backlogged", lossy, backlogged)
	}
	if r, flips := gatedPath(g, &now, bulk, 0.10, 0, 3*time.Second); !r || flips != 1 {
		t.Fatalf("bulk at 10 %% loss: on the stream %v after %d changes, want on after one", r, flips)
	}
	if r, flips := gatedPath(g, &now, bulk, 0.10, 0, 60*time.Second); !r || flips != 0 {
		t.Fatalf("bulk at 10 %% loss for a minute: on the stream %v, %d changes", r, flips)
	}
	// A sender held far under its window's rate but with a standing send queue is backlogged too.
	g = NewGatedMeter()
	if r, _ := gatedPath(g, &now, call, 0.10, gatedBacklogQueue, 5*time.Second); !r {
		t.Fatal("a standing send queue at 10 % loss left the stream")
	}
	// A short pause in a bulk transfer (under a second) does not move the session.
	g = NewGatedMeter()
	gatedPath(g, &now, bulk, 0.10, 0, 5*time.Second)
	if r, flips := gatedPath(g, &now, 0, 0.10, 0, 750*time.Millisecond); !r || flips != 0 {
		t.Fatalf("a 750 ms pause: on the stream %v, %d changes", r, flips)
	}
	var nilGate *GatedMeter
	nilGate.Note(1)
	if nilGate.Reliable(now, nil) {
		t.Fatal("a nil gate is reliable")
	}
}

// TestRelayGrantsGatedCarriage is the grant matrix: rcg keeps fec, dup and spl; a client asking rc and rcg gets rc
// alone (with rc's rule: no fec, spl, dup); a relay that does not offer rcg (one from before it) grants nothing of
// it and leaves the rest as it was; the TCP carrier never gets either.
func TestRelayGrantsGatedCarriage(t *testing.T) {
	key := bytes.Repeat([]byte{7}, KeySize)
	features := func(id byte, bits ...NegBit) string {
		return ClientFeatures{SessionID: [SessionIDSize]byte{id}, CoverLevel: 1, Bits: NegSetOf(bits...)}.Header()
	}
	all := NegSetOf(NegRC, NegRCG, NegFEC, NegSpl, NegDup)
	for _, test := range []struct {
		name           string
		offer          NegSet
		features       string
		wantH3, wantH2 NegSet
	}{
		{"rcg asked", all, features(1, NegRCG, NegFEC, NegSpl, NegDup), NegSetOf(NegRCG, NegFEC, NegSpl, NegDup), NegSetOf(NegDup)},
		{"rc and rcg asked", all, features(2, NegRC, NegRCG, NegFEC, NegSpl, NegDup), NegSetOf(NegRC), NegSetOf(NegDup)},
		{"rc asked", all, features(3, NegRC, NegFEC, NegSpl, NegDup), NegSetOf(NegRC), NegSetOf(NegDup)},
		{"old relay (no rcg offered)", NegSetOf(NegRC, NegFEC, NegSpl, NegDup), features(4, NegRCG, NegFEC, NegSpl, NegDup), NegSetOf(NegFEC, NegSpl, NegDup), NegSetOf(NegDup)},
		{"rcg not asked", all, features(5, NegFEC, NegSpl), NegSetOf(NegFEC, NegSpl), 0},
	} {
		f := tcpStartRelay(t, RelayConfig{Key: key, Negotiation: Negotiation{Offer: test.offer}}, HTTPS3Options{MaxCoverLevel: 2})
		stream := f.dialTCP(t).open(t, key, test.features)
		_, response := tcpConnectUDP(t, newH3Client(t, f.h3().mustDial(t)), key, test.features)
		for carrier, c := range map[string]struct {
			h    http.Header
			want NegSet
		}{"h2": {stream.response.Header, test.wantH2}, "h3": {response.Header, test.wantH3}} {
			if got, want := c.h.Get(RelayXHeader), (RelayExtras{Granted: c.want}).Header(); got != want {
				t.Errorf("%s over %s: Cuven-Relay-X %q, want %q", test.name, carrier, got, want)
			}
		}
	}
}
