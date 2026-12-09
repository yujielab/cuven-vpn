package wg

import (
	"context"
	"testing"
	"time"
)

// TestPQRotateAlongside: the first rotation leaves alongside the first handshake (no round trip before it); once
// its answer arrives the session re-handshakes on the rotated key and keeps carrying traffic. A second session,
// started while the relay still holds the first session's rotated key, connects without waiting out WireGuard's
// 5 s retry and rotates again.
func TestPQRotateAlongside(t *testing.T) {
	env := startPQEnvWith(t, pqBoth)
	static := env.serverPSK(t)
	cfg := env.cfg
	cfg.Carriers = []Carrier{CarrierHTTPS3}
	cfg.PQRotateAlongside, cfg.PQInCarrierOnly = true, true
	var previous string
	for session := 1; session <= 2; session++ {
		ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
		start := time.Now()
		client := itestOpen(t, ctx, cfg, itestHealth())
		assertPacketRoundTrip(t, ctx, client, env.server.tun, itestClient, itestServer, 1280)
		if took := time.Since(start); took > 3*time.Second {
			t.Fatalf("session %d: first traffic after %v (WireGuard's retry, not the rotation)", session, took)
		}
		for !client.PostQuantumRotated() {
			select {
			case <-ctx.Done():
				t.Fatalf("session %d: the pre-shared key was never rotated", session)
			case <-time.After(20 * time.Millisecond):
			}
		}
		// Traffic after the re-handshake on the rotated key.
		assertPacketRoundTrip(t, ctx, client, env.server.tun, itestClient, itestServer, 1280)
		got := env.serverPSK(t)
		if got == static || got == "" || got == previous {
			t.Fatalf("session %d: the server's key did not change (static %v, repeated %v)", session, got == static,
				got == previous)
		}
		previous = got
		if rotations, _ := env.helper.counts(); rotations != session {
			t.Fatalf("session %d: %d rotations", session, rotations)
		}
		client.Close()
		cancel()
	}
}

// TestPQRotateAlongsideWithoutGrant: a relay that grants no pqr leaves the session on the static key, connected.
func TestPQRotateAlongsideWithoutGrant(t *testing.T) {
	env := startPQEnvWith(t, 0)
	cfg := env.cfg
	cfg.Carriers = []Carrier{CarrierHTTPS3}
	cfg.PQRotateAlongside, cfg.PQInCarrierOnly = true, true
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	client := itestOpen(t, ctx, cfg, itestHealth())
	assertPacketRoundTrip(t, ctx, client, env.server.tun, itestClient, itestServer, 1280)
	if client.PostQuantumRotated() {
		t.Fatal("rotated without the relay's grant")
	}
	if rotations, _ := env.helper.counts(); rotations != 0 {
		t.Fatalf("%d rotations", rotations)
	}
	itestOpenUntilEnd(t, client)
}


// TestPQEarlyIfGranted (高安全's built-in): with the grant the rotation runs before the first handshake, so the
// first handshake already uses the rotated key; without it the session connects on the static key.
func TestPQEarlyIfGranted(t *testing.T) {
	for _, granted := range []bool{true, false} {
		offer := pqBoth
		if !granted {
			offer = 0
		}
		env := startPQEnvWith(t, offer)
		static := env.serverPSK(t)
		cfg := env.cfg
		cfg.Carriers = []Carrier{CarrierHTTPS3}
		cfg.PQEarlyIfGranted, cfg.PQInCarrierOnly = true, true
		ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
		client := itestOpen(t, ctx, cfg, itestHealth())
		assertPacketRoundTrip(t, ctx, client, env.server.tun, itestClient, itestServer, 1280)
		rotated := env.serverPSK(t) != static
		if client.PostQuantumRotated() != granted || rotated != granted {
			t.Fatalf("granted %v: client rotated %v, server key changed %v", granted, client.PostQuantumRotated(), rotated)
		}
		client.Close()
		cancel()
	}
}
