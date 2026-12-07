package mobile

import (
	"context"
	"testing"

	"github.com/yujielab/cuven-vpn/core/wg"
)

type sleepyTunnel struct {
	idleTunnel
	slept, woke int
	redials     []bool
}

func (t *sleepyTunnel) Sleep() { t.slept++ }
func (t *sleepyTunnel) Wake(redial bool) bool {
	t.woke++
	t.redials = append(t.redials, redial)
	return redial
}

// TestEngineSleepWake: Sleep and Wake reach a running WireGuard tunnel, and report false without one. Wake asks
// for the redial only once SetWakeRedial turned the 唤醒后立即重连 switch on (REL-B: off by default).
func TestEngineSleepWake(t *testing.T) {
	engine := NewEngine()
	if engine.Sleep() || engine.Wake() {
		t.Fatal("Sleep/Wake reported a tunnel before Start")
	}
	tun := &sleepyTunnel{}
	hookWireGuard(t, func(context.Context, wg.Config, int) (packetTunnel, error) { return tun, nil })
	if err := engine.StartWireGuard("relay.example:443", "private", "public", "", "relay", 1280,
		false, false, true, "relay.example", "", 0); err != nil {
		t.Fatal(err)
	}
	defer engine.Stop()
	if !engine.Sleep() || !engine.Wake() || tun.slept != 1 || tun.woke != 1 {
		t.Fatalf("slept %d, woke %d", tun.slept, tun.woke)
	}
	engine.SetWakeRedial(true)
	engine.Sleep()
	engine.Wake()
	engine.SetWakeRedial(false)
	engine.Sleep()
	engine.Wake()
	if len(tun.redials) != 3 || tun.redials[0] || !tun.redials[1] || tun.redials[2] {
		t.Fatalf("redial asked %v, want [false true false]", tun.redials)
	}
	// WakeRedialAsked follows the last Wake's answer (the fake tunnel asks exactly when told to redial).
	engine.SetWakeRedial(true)
	engine.Sleep()
	engine.Wake()
	if !engine.WakeRedialAsked() {
		t.Fatal("WakeRedialAsked false after a Wake that asked")
	}
	engine.SetWakeRedial(false)
	engine.Sleep()
	engine.Wake()
	if engine.WakeRedialAsked() {
		t.Fatal("WakeRedialAsked true after a Wake that did not ask")
	}
}
