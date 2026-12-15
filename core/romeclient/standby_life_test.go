package romeclient

import (
	"context"
	"crypto/tls"
	"io"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"github.com/yujielab/cuven-vpn/core/rome"
	"github.com/yujielab/cuven-vpn/core/rome/exp"
)

// countingCarrier is a carrier that counts packets from the server, as carrier Q does (ACK-only ones included).
type countingCarrier struct {
	*fakeCarrier
	packets atomic.Uint64
}

func (c *countingCarrier) Received() uint64 { return c.packets.Load() }

// lifeRig is a session with one flow on a connection that falls silent, so recover-keep keeps it and attaches a
// standby: the standby's dial is held until the test releases it, and the test decides what the silent
// connection hears meanwhile.
type lifeRig struct {
	s       *Session
	first   *countingCarrier
	second  *fakeCarrier
	ctrl    *fakeStream // the session's stream on first
	flow    *fakeStream // the flow's stream on first
	dialing chan struct{}
	release chan struct{}
}

func newLifeRig(t *testing.T) *lifeRig {
	t.Helper()
	link, _ := testLink(t)
	r := &lifeRig{first: &countingCarrier{fakeCarrier: newFakeCarrier()}, second: newFakeCarrier(),
		dialing: make(chan struct{}), release: make(chan struct{})}
	saved := dialRace
	var dials atomic.Int32
	dialRace = func(ctx context.Context, _ *Config, _ tls.ClientSessionCache, _ *EarlyState) (Carrier, error) {
		if dials.Add(1) == 1 {
			return r.first, nil
		}
		close(r.dialing)
		select {
		case <-r.release:
			return r.second, nil
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	t.Cleanup(func() { dialRace = saved })
	r.s = New(Config{Link: link})
	t.Cleanup(func() { r.s.Close() })
	started := make(chan error, 1)
	go func() { started <- r.s.Start(context.Background()) }()
	r.ctrl = <-r.first.opened
	answer(r.ctrl, http.StatusOK)
	if err := <-started; err != nil {
		t.Fatal(err)
	}
	go func() { _, _ = io.Copy(io.Discard, r.ctrl.upR) }() // the server reads pings and acks, and answers nothing
	waitInstalled(t, r.s)
	conn, err := r.s.OpenTCP(context.Background(), "198.51.100.9:443")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	r.flow = <-r.first.opened
	answer(r.flow, http.StatusOK)
	go func() { _, _ = io.Copy(io.Discard, r.flow.upR) }()
	go func() { _, _ = io.Copy(io.Discard, conn) }() // the device reads the flow
	// The path falls silent: after deadAfter without a capsule the session keeps the connection and dials a standby.
	select {
	case <-r.dialing:
	case <-time.After(deadAfter + 5*time.Second):
		t.Fatal("no standby was dialed for the silent connection")
	}
	return r
}

// onFirst reports whether the session's attachment is still the first connection.
func (r *lifeRig) onFirst() bool {
	r.s.mu.Lock()
	defer r.s.mu.Unlock()
	return r.s.att != nil && r.s.att.c == Carrier(r.first)
}

// standbyRequest reports whether the standby sent its session request within d (and answers it).
func (r *lifeRig) standbyRequest(d time.Duration) bool {
	select {
	case ctrl := <-r.second.opened:
		answer(ctrl, http.StatusOK)
		return true
	case <-time.After(d):
		return false
	}
}

// QUIC packets alone on the silent connection (ACK-only packets: the answer to a probe, or a late acknowledgement)
// do not stand the standby down: it sends its session request and takes the session.
func TestStandbyIgnoresAckOnlyPackets(t *testing.T) {
	r := newLifeRig(t)
	for range 15 {
		r.first.packets.Add(3)
		time.Sleep(standbyTick)
	}
	close(r.release)
	if !r.standbyRequest(5 * time.Second) {
		t.Fatal("packets without a capsule or flow bytes stood the standby down")
	}
	waitFor(t, 5*time.Second, func() bool { return !r.onFirst() })
}

// A PONG on the session's stream is the server answering: the standby stands down before its session request and
// the session stays where it is.
func TestStandbyStandsDownOnPong(t *testing.T) {
	r := newLifeRig(t)
	go func() { _, _ = r.ctrl.downW.Write(rome.AppendPing(nil, rome.CapsulePong, 1, nil)) }()
	time.Sleep(10 * standbyTick)
	close(r.release)
	if r.standbyRequest(700 * time.Millisecond) {
		t.Fatal("the standby sent its session request after the old connection answered with a PONG")
	}
	if !r.onFirst() {
		t.Fatal("the session left the connection that answered")
	}
}

// A flow's bytes reaching the device are not the server answering: they can have arrived before the outage and
// waited in the stream's buffer for a slow reader. The standby does not stand down for them.
func TestStandbyIgnoresBufferedFlowBytes(t *testing.T) {
	r := newLifeRig(t)
	stop := make(chan struct{})
	defer close(stop)
	go func() { // a slow reader draining what the stream held
		for {
			select {
			case <-stop:
				return
			case <-time.After(standbyTick):
				_, _ = r.flow.downW.Write([]byte("bytes from before the outage"))
			}
		}
	}()
	time.Sleep(10 * standbyTick)
	close(r.release)
	if !r.standbyRequest(5 * time.Second) {
		t.Fatal("flow bytes without a capsule stood the standby down")
	}
	waitFor(t, 5*time.Second, func() bool { return !r.onFirst() })
}

// ROME_PINGs are 0.5 to 1.5 s apart, 1 s on average, and the clock that schedules them keeps that average when it
// is polled on a coarse tick.
func TestPingGaps(t *testing.T) {
	var sum time.Duration
	const n = 20000
	lo, hi := time.Hour, time.Duration(0)
	for range n {
		g := pingGap()
		if g < 500*time.Millisecond || g >= 1500*time.Millisecond {
			t.Fatalf("gap %v outside 0.5 to 1.5 s", g)
		}
		sum += g
		lo, hi = min(lo, g), max(hi, g)
	}
	if mean := sum / n; mean < 980*time.Millisecond || mean > 1020*time.Millisecond {
		t.Fatalf("mean gap %v, want 1 s", mean)
	}
	if lo > 520*time.Millisecond || hi < 1480*time.Millisecond {
		t.Fatalf("gaps span %v to %v: not spread over 0.5 to 1.5 s", lo, hi)
	}
	// Polled every 250 ms (supervise's tick) for an hour: the pings' mean gap stays 1 s, and they are not on a
	// fixed beat.
	var p pinger
	now := time.Unix(1000, 0)
	var at []time.Time
	for range 4 * 3600 {
		now = now.Add(tick)
		if p.due(now, now) { // every ping answered
			at = append(at, now)
		}
	}
	mean := at[len(at)-1].Sub(at[0]) / time.Duration(len(at)-1)
	if mean < 950*time.Millisecond || mean > 1050*time.Millisecond {
		t.Fatalf("polled every %v: mean gap %v over %d pings, want 1 s", tick, mean, len(at))
	}
	gaps := map[time.Duration]int{}
	for i := 1; i < len(at); i++ {
		gaps[at[i].Sub(at[i-1])]++
	}
	if len(gaps) < 4 {
		t.Fatalf("polled every %v: only %d different gaps %v: a fixed beat", tick, len(gaps), gaps)
	}
	// After a pause (no flow active) the next ping is a whole gap away, not at once.
	p.due(now, now)
	now = now.Add(time.Minute)
	if p.due(now, now) {
		t.Fatal("a ping at the first tick after a pause")
	}
}

// probe-heard is built in on the client and probe-heard=off turns it off; recover-probe is gone (naming it changes
// nothing: unknown names are ignored).
func TestProbeHeardSwitch(t *testing.T) {
	t.Cleanup(func() { exp.Set("") })
	exp.Set("")
	if !exp.On(expProbeHeard) {
		t.Fatal("probe-heard is not built in")
	}
	exp.Set("probe-heard=off,recover-probe=200")
	if exp.On(expProbeHeard) {
		t.Fatal("probe-heard=off left it on")
	}
}

// With gaps of up to 1.5 s and deadAfter at 3 s, one lost PING or PONG on a slow path must not get the path
// declared dead: an unanswered ping is followed after 0.5 to 1 s. The model: a 600 ms round trip, the 250 ms tick,
// every 5th ping (and, in a second pass, every 4th) lost; the longest stretch without an answer stays under
// deadAfter in every run.
func TestPingLossDoesNotKillASlowPath(t *testing.T) {
	const rtt = 600 * time.Millisecond
	for _, every := range []int{5, 4} {
		worst := time.Duration(0)
		for run := range 300 {
			var p pinger
			now := time.Unix(1000, int64(run)*7919)
			heard := now
			var pongs []time.Time // when the answers to pings in flight arrive
			sent := 0
			for range 4 * 120 { // two minutes
				now = now.Add(tick)
				for len(pongs) > 0 && !pongs[0].After(now) {
					heard, pongs = pongs[0], pongs[1:]
				}
				worst = max(worst, now.Sub(heard))
				if now.Sub(heard) > deadAfter {
					t.Fatalf("every %dth ping lost, run %d: %v without an answer on a path with a %v round trip (deadAfter %v)",
						every, run, now.Sub(heard), rtt, deadAfter)
				}
				if p.due(now, heard) {
					sent++
					if sent%every != 0 {
						pongs = append(pongs, now.Add(rtt))
					}
				}
			}
		}
		t.Logf("every %dth ping lost on a %v round trip: the longest stretch without an answer was %v (deadAfter %v)", every, rtt, worst, deadAfter)
	}
}
