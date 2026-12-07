package wg

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestHealthIntervalJitter(t *testing.T) {
	lowest, highest := defaultHealth.maxInterval, defaultHealth.minInterval
	for range 2000 {
		interval := defaultHealth.interval()
		if interval < 15*time.Second || interval > 35*time.Second {
			t.Fatalf("probe interval %v is outside [15s, 35s]", interval)
		}
		lowest, highest = min(lowest, interval), max(highest, interval)
	}
	// 2000 uniform samples leave less than a 2^-600 chance of missing either end.
	if lowest > 17*time.Second || highest < 33*time.Second {
		t.Fatalf("probe intervals span only [%v, %v]", lowest, highest)
	}
	if fixed := (healthConfig{minInterval: time.Second, maxInterval: time.Second}).interval(); fixed != time.Second {
		t.Fatalf("an empty range returned %v", fixed)
	}
	if defaultHealth.timeout != 8*time.Second || defaultHealth.staleAfter != 200*time.Second ||
		defaultHealth.quicIdle != 30*time.Second || defaultHealth.quicKeepAlive != 10*time.Second ||
		defaultHealth.udpKeepAlive != 10*time.Second || defaultHealth.outage != 20*time.Second ||
		defaultHealth.upgradeAfter != 30*time.Second || defaultHealth.healthyAfter != 5*time.Minute ||
		defaultHealth.throttleWindow != 10*time.Second || defaultHealth.switchDwell != 60*time.Second ||
		defaultHealth.trialWindow != 15*time.Second || defaultHealth.verdictBase != 5*time.Minute ||
		defaultHealth.verdictMax != 2*time.Hour || defaultHealth.suspectLoss != 0.02 ||
		defaultHealth.minPackets != 300 || defaultHealth.shapedDelay != 100*time.Millisecond ||
		defaultHealth.trialGain != 1.5 {
		t.Fatalf("unexpected default health limits %+v", defaultHealth)
	}
}

func TestHandshakeWatch(t *testing.T) {
	const limit = 200 * time.Second
	start := time.Now()
	var watch handshakeWatch
	if !watch.stale(start, time.Hour) {
		t.Fatal("a peer without a handshake is not stale")
	}
	watch.observe(start, 0)
	if !watch.stale(start, time.Hour) {
		t.Fatal("a zero handshake time counted as a handshake")
	}

	// The age at the first observation counts.
	handshake := start.Add(-10 * time.Second).UnixNano()
	watch.observe(start, handshake)
	if watch.stale(start.Add(189*time.Second), limit) {
		t.Fatal("a 199 s old handshake is stale")
	}
	if !watch.stale(start.Add(191*time.Second), limit) {
		t.Fatal("a 201 s old handshake is not stale")
	}

	// The same report later does not refresh the handshake.
	watch.observe(start.Add(150*time.Second), handshake)
	if !watch.stale(start.Add(191*time.Second), limit) {
		t.Fatal("a repeated report refreshed the handshake")
	}

	// A new handshake does.
	watch.observe(start.Add(160*time.Second), start.Add(158*time.Second).UnixNano())
	if watch.stale(start.Add(357*time.Second), limit) || !watch.stale(start.Add(359*time.Second), limit) {
		t.Fatal("a new handshake did not restart the age")
	}

	// A new report that is already old is stale at once.
	watch.observe(start.Add(400*time.Second), start.Add(-time.Hour).UnixNano())
	if !watch.stale(start.Add(400*time.Second), limit) {
		t.Fatal("a handshake reported an hour ago is fresh")
	}

	// A handshake in the future, for example after the wall clock was set
	// back, is measured on the monotonic clock from when it was observed.
	watch.observe(start.Add(500*time.Second), start.Add(time.Hour).UnixNano())
	if watch.stale(start.Add(699*time.Second), limit) || !watch.stale(start.Add(701*time.Second), limit) {
		t.Fatal("a future handshake time was not measured from its observation")
	}
}

// TestHandshakeWatchAfterSleep is the regression test for a handshake that was
// observed before the device slept. The monotonic clock stops during sleep,
// so only the wall clock shows that the server has expired the keys; the
// verdict must not depend on whether a check saw the handshake before sleep.
func TestHandshakeWatchAfterSleep(t *testing.T) {
	const limit = 200 * time.Second
	now := time.Now()
	for _, observedBeforeSleep := range []bool{true, false} {
		reported := now.Add(-300 * time.Second).UnixNano() // 300 s ago by the wall clock.
		var watch handshakeWatch
		if observedBeforeSleep {
			// Observed when it was fresh; only 10 s passed on the
			// monotonic clock because the device slept.
			watch = handshakeWatch{reported: reported, at: now.Add(-10 * time.Second)}
		}
		watch.observe(now, reported)
		if !watch.stale(now, limit) {
			t.Fatalf("observed before sleep %v: handshake 300 s old by the wall clock is fresh", observedBeforeSleep)
		}
	}
	fresh := handshakeWatch{reported: now.Add(-10 * time.Second).UnixNano(), at: now.Add(-10 * time.Second)}
	if fresh.stale(now, limit) {
		t.Fatal("a 10 s old handshake is stale")
	}
}

func TestHandshakeScanner(t *testing.T) {
	const privateKey = "private_key=e84b5a6d2717c1003a13b431570353dbaca9146cf150c5f8575680feba52027a"
	dump := privateKey + "\nlisten_port=51820\n" +
		"public_key=b85996fecc9c7f1fc6d2572a76eda11d59bcd20be8e543b15ce4bd85a8e75a33\n" +
		"preshared_key=188515093e952f5f22e865cef3012e72f8b5f0b598ac0309d5dacce3b70fcf52\n" +
		"protocol_version=1\nendpoint=127.0.0.1:443\n" +
		"last_handshake_time_sec=1764489600\nlast_handshake_time_nsec=123456789\n" +
		"tx_bytes=1\nrx_bytes=2\npersistent_keepalive_interval=25\nallowed_ip=0.0.0.0/0\n"
	want := int64(1764489600)*int64(time.Second) + 123456789
	for split := range len(dump) + 1 {
		var scan handshakeScanner
		for _, part := range []string{dump[:split], dump[split:]} {
			if n, err := scan.Write([]byte(part)); n != len(part) || err != nil {
				t.Fatalf("Write returned %d, %v", n, err)
			}
			held := string(scan.partial[:scan.n])
			if !strings.HasPrefix(handshakePrefix, held) && !strings.HasPrefix(held, handshakePrefix) {
				t.Fatalf("split %d: scanner held %q", split, held)
			}
			for i := scan.n; i < len(scan.partial); i++ {
				if scan.partial[i] != 0 {
					t.Fatalf("split %d: scanner kept stale bytes", split)
				}
			}
		}
		if got := scan.sec*int64(time.Second) + scan.nsec; got != want {
			t.Fatalf("split %d: parsed %d, want %d", split, got, want)
		}
	}

	var scan handshakeScanner
	_, _ = scan.Write([]byte("last_handshake_time_sec=" + strings.Repeat("9", 80) + "\n"))
	if scan.sec != -1 {
		t.Fatalf("an out-of-range handshake time parsed as %d", scan.sec)
	}
	if bytes.Contains(scan.partial[:], []byte("9")) {
		t.Fatal("scanner kept an overlong line")
	}
}

func TestStaleHandshakeClosesTunnel(t *testing.T) {
	env := newTestEnv(t, false, 0)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	health := healthConfig{
		minInterval: 50 * time.Millisecond,
		maxInterval: 100 * time.Millisecond,
		timeout:     2 * time.Second,
		staleAfter:  1500 * time.Millisecond,
	}
	client, err := open(ctx, env.cfg, 1280, health)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	// WireGuard rekeys only after two minutes, so the handshake goes stale
	// while the relay keeps answering probes.
	select {
	case <-client.Done():
		t.Fatalf("tunnel closed before its handshake became stale: %v", client.failed())
	case <-time.After(500 * time.Millisecond):
	}
	assertPacketRoundTrip(t, ctx, client, env.server.tun, "192.0.2.2", "198.51.100.8", 1280)
	select {
	case <-client.Done():
	case <-ctx.Done():
		t.Fatal("tunnel stayed open with a stale WireGuard handshake")
	}
	if err := client.failed(); !errors.Is(err, errStaleHandshake) {
		t.Fatalf("tunnel closed with %v, want a stale handshake", err)
	}
}

func TestHealthyTunnelStaysOpen(t *testing.T) {
	env := newTestEnv(t, true, 0)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	health := defaultHealth
	health.minInterval, health.maxInterval = 20*time.Millisecond, 40*time.Millisecond
	client, err := open(ctx, env.cfg, 1280, health)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	select {
	case <-client.Done():
		t.Fatalf("healthy tunnel closed: %v", client.failed())
	case <-time.After(time.Second):
	}
	assertPacketRoundTrip(t, ctx, client, env.server.tun, "192.0.2.2", "198.51.100.8", 1280)
}

func TestRelayFailureClosesTunnel(t *testing.T) {
	for _, https3 := range []bool{false, true} {
		t.Run(fmt.Sprintf("HTTPS3=%v", https3), func(t *testing.T) {
			env := newTestEnv(t, https3, 0)
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			health := defaultHealth
			health.minInterval, health.maxInterval, health.timeout = 50*time.Millisecond, 100*time.Millisecond, 300*time.Millisecond
			// The carrier manager reconnects for the outage budget first.
			health.outage = time.Second
			client, err := open(ctx, env.cfg, 1280, health)
			if err != nil {
				t.Fatal(err)
			}
			defer client.Close()
			env.stopRelay()
			select {
			case <-client.Done():
			case <-ctx.Done():
				t.Fatal("tunnel stayed open after the relay stopped")
			}
			if https3 {
				// The QUIC connection closes with the relay; reconnecting
				// then fails until the outage budget is spent.
				if err := client.failed(); !errors.Is(err, errRelayClosed) {
					t.Fatalf("tunnel closed with %v, want %v", err, errRelayClosed)
				}
			} else if err := client.failed(); err == nil || !strings.Contains(err.Error(), "Cuven relay probe") {
				t.Fatalf("tunnel closed with %v, want a probe timeout", err)
			}
		})
	}
}

// On the plain UDP carrier an idle tunnel receives nothing the client does
// not ask for: the relay only answers probes and WireGuard answers no
// keepalive. Keep-alive probes make the relay answer at least about every
// udpKeepAlive, as QUIC keep-alives do on HTTPS/3, so the engine's
// IdleSeconds stays well below the 30 s at which the iOS provider reconnects
// on wake. Without them only health probes, 15 to 35 s apart, are answered.
func TestUDPKeepAliveWhileIdle(t *testing.T) {
	// The relay accepts one probe a second, with bursts of four, from a
	// session; an idle tunnel sends one probe per udpKeepAlive.
	const keepAlive = time.Second
	for _, enabled := range []bool{false, true} {
		t.Run(fmt.Sprintf("keepAlive=%v", enabled), func(t *testing.T) {
			t.Parallel()
			env := newTestEnv(t, false, 0)
			ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
			defer cancel()
			health := defaultHealth
			// No health check runs during the test.
			health.minInterval, health.maxInterval = time.Hour, time.Hour
			health.udpKeepAlive = 0
			if enabled {
				health.udpKeepAlive = keepAlive
			}
			client, err := open(ctx, env.cfg, 1280, health)
			if err != nil {
				t.Fatal(err)
			}
			defer client.Close()
			// Let the acknowledgments of the startup probes arrive. Without keep-alive probes, wait until nothing has
			// arrived for 500 ms (bounded): a fixed 200 ms was too short under load, and a late acknowledgment then
			// counted as an envelope the client never asked for. With them, quiet gaps are about keepAlive/2, so the
			// short wait stays (that case asserts a rhythm, which one early acknowledgment does not change).
			if enabled {
				time.Sleep(200 * time.Millisecond)
			} else {
				quiet, last := time.Now(), client.PacketsReceived()
				for deadline := time.Now().Add(5 * time.Second); time.Since(quiet) < 500*time.Millisecond; {
					if time.Now().After(deadline) {
						t.Fatal("the tunnel never went quiet after its startup probes")
					}
					time.Sleep(20 * time.Millisecond)
					if now := client.PacketsReceived(); now != last {
						quiet, last = time.Now(), now
					}
				}
			}

			count, changed := client.PacketsReceived(), time.Now()
			var longest time.Duration
			changes := 0
			for end := time.Now().Add(4 * keepAlive); time.Now().Before(end); {
				time.Sleep(20 * time.Millisecond)
				if now := client.PacketsReceived(); now != count {
					longest = max(longest, time.Since(changed))
					count, changed = now, time.Now()
					changes++
				}
			}
			longest = max(longest, time.Since(changed))
			select {
			case <-client.Done():
				t.Fatalf("idle tunnel closed: %v", client.failed())
			default:
			}
			if !enabled {
				if changes != 0 {
					t.Fatalf("idle tunnel without keep-alive probes received from the relay %d times", changes)
				}
				return
			}
			// A probe goes out between half and all of keepAlive after the
			// last envelope; the bound allows scheduling delays under -race.
			if changes < 3 || longest > 2*keepAlive {
				t.Fatalf("idle tunnel received from the relay %d times, at most %v apart; want an envelope about every %v",
					changes, longest.Round(time.Millisecond), keepAlive)
			}
			t.Logf("idle tunnel received from the relay %d times, at most %v apart", changes, longest.Round(time.Millisecond))
		})
	}
}

func TestCloseIsNotAHealthFailure(t *testing.T) {
	env := newTestEnv(t, false, 0)
	health := defaultHealth
	health.minInterval, health.maxInterval = 10*time.Millisecond, 20*time.Millisecond
	client, err := open(t.Context(), env.cfg, 1280, health)
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(100 * time.Millisecond)
	client.Close()
	<-client.Done()
	time.Sleep(50 * time.Millisecond)
	if err := client.failed(); err != nil {
		t.Fatalf("Close recorded health failure %v", err)
	}
}

// A relay path that dies silently, without a QUIC CONNECTION_CLOSE, as after
// a network change, a crash or a dropped NAT mapping, ends the carrier within
// the QUIC idle timeout rather than at the next health check. The carrier
// manager then reconnects, and when that keeps failing for the outage budget
// ReadPacket, and with it the engine's ReadBatch, fails. While the path
// works, keep-alives hold an idle tunnel open and are counted as packets
// received from the relay.
func TestHTTPS3DeadPathClosesTunnel(t *testing.T) {
	env := newTestEnv(t, true, 0)
	path := startSniffer(t, env.relayAddr)
	cfg := env.cfg
	cfg.Endpoint = path.addr().String()
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	health := defaultHealth
	// No health check runs during the test, so only the carrier can
	// notice the dead path. The relay advertises 60 s, so the client's
	// shorter idle timeout applies to both ends.
	health.minInterval, health.maxInterval = time.Hour, time.Hour
	health.quicIdle, health.quicKeepAlive = time.Second, 200*time.Millisecond
	health.outage = time.Second
	client, err := open(ctx, cfg, 1280, health)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()

	before := client.PacketsReceived()
	select {
	case <-client.Done():
		t.Fatalf("idle tunnel closed although keep-alives were answered: %v", client.failed())
	case <-time.After(3 * health.quicIdle):
	}
	if after := client.PacketsReceived(); after <= before {
		t.Fatalf("no packets counted from the relay while idle (%d, then %d)", before, after)
	}
	assertPacketRoundTrip(t, ctx, client, env.server.tun, "192.0.2.2", "198.51.100.8", 1280)

	read := make(chan error, 1)
	go func() {
		_, err := client.ReadPacket(ctx)
		read <- err
	}()
	path.blackhole.Store(true)
	died := time.Now()
	select {
	case err := <-read:
		elapsed := time.Since(died)
		if err == nil || ctx.Err() != nil {
			t.Fatalf("ReadPacket returned %v", err)
		}
		// The timeout runs from the last packet received, or from the next
		// keep-alive sent after it; the outage budget follows, plus
		// scheduling delays under -race.
		if want := health.quicIdle + health.outage; elapsed > 2*want {
			t.Fatalf("ReadPacket failed %v after the path died, want about %v", elapsed, want)
		}
		t.Logf("ReadPacket failed %v after the path died: %v", elapsed.Round(time.Millisecond), err)
	case <-ctx.Done():
		t.Fatal("ReadPacket stayed blocked after the relay path died")
	}
	if err := client.failed(); !errors.Is(err, errRelayClosed) {
		t.Fatalf("tunnel closed with %v, want %v", err, errRelayClosed)
	}
	if err := client.WritePacket(makeTestPacket("192.0.2.2", "198.51.100.8", 100)); err == nil {
		t.Fatal("WritePacket succeeded on a closed tunnel")
	}
}
