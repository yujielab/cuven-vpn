package mobile

import (
	"context"
	"testing"

	"github.com/yujielab/cuven-vpn/core/wg"
)

type sleepyTunnel struct {
	idleTunnel
	slept, woke int
}

func (t *sleepyTunnel) Sleep()     { t.slept++ }
func (t *sleepyTunnel) Wake() bool { t.woke++; return false }

// TestEngineSleepWake: Sleep and Wake reach a running WireGuard tunnel, and report false without one.
func TestEngineSleepWake(t *testing.T) {
	engine := NewEngine()
	if engine.Sleep() || engine.Wake() {
		t.Fatal("Sleep/Wake reported a tunnel before Start")
	}
	tun := &sleepyTunnel{idleTunnel: idleTunnel{wake: make(chan struct{})}}
	hookWireGuard(t, func(context.Context, wg.Config, int) (packetTunnel, error) { return tun, nil })
	if err := engine.StartWireGuard("relay.example:443", "private", "public", "", "relay", 1280,
		false, false, true, "relay.example", "", 0); err != nil {
		t.Fatal(err)
	}
	defer engine.Stop()
	if !engine.Sleep() || !engine.Wake() || tun.slept != 1 || tun.woke != 1 {
		t.Fatalf("slept %d, woke %d", tun.slept, tun.woke)
	}
}
