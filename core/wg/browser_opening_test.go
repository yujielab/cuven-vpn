package wg

import (
	"testing"

	"github.com/quic-go/quic-go"
)

// Off (the default) the carrier's QUIC configuration keeps 1200-byte Initials; on, Chromium's 1250.
func TestBrowserOpeningInitialSize(t *testing.T) {
	if browserOpening.Load() {
		t.Fatal("the browser-template opening is on by default")
	}
	c := &quic.Config{InitialPacketSize: quicInitialPacketSize}
	applyBrowserOpening(c)
	if c.InitialPacketSize != quicInitialPacketSize {
		t.Fatalf("off: Initial %d", c.InitialPacketSize)
	}
	SetBrowserOpening(true)
	t.Cleanup(func() { SetBrowserOpening(false) })
	applyBrowserOpening(c)
	if c.InitialPacketSize != chromiumInitialSize {
		t.Fatalf("on: Initial %d, want %d", c.InitialPacketSize, chromiumInitialSize)
	}
}

// With the template on, a tunnel opens and carries traffic as before (the 1250-byte Initials cross loopback).
func TestBrowserOpeningConnects(t *testing.T) {
	SetBrowserOpening(true)
	t.Cleanup(func() { SetBrowserOpening(false) })
	env := newTestEnv(t, true, 0)
	client := failoverOpen(t, t.Context(), env.cfg)
	assertPacketRoundTrip(t, t.Context(), client, env.server.tun, "192.0.2.2", "198.51.100.8", 1280)
}
