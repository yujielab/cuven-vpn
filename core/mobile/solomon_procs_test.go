package mobile

import (
	"context"
	"runtime"
	"testing"

	"github.com/yujielab/cuven-vpn/core/wg"
)

// CUVEN_R18_PROCS: a Solomon backend holds GOMAXPROCS at the value while it runs and the previous value comes back
// at Stop; unset or invalid changes nothing.
func TestSolomonProcsSwitch(t *testing.T) {
	before := runtime.GOMAXPROCS(0)
	restore := solomonProcsEnv
	t.Cleanup(func() { solomonProcsEnv = restore; runtime.GOMAXPROCS(before) })
	want := 3
	if before == 3 {
		want = 2
	}
	hookWireGuard(t, func(context.Context, wg.Config, int) (packetTunnel, error) { return &recordingTunnel{}, nil })
	for _, v := range []string{"", "0", "x"} {
		solomonProcsEnv = func() string { return v }
		engine := NewEngine()
		if err := engine.StartWireGuard("relay.example:443", "private", "public", "", "relay", 1280, false, false,
			true, "relay.example", "", 0); err != nil {
			t.Fatal(err)
		}
		if got := runtime.GOMAXPROCS(0); got != before {
			t.Fatalf("CUVEN_R18_PROCS=%q: GOMAXPROCS %d, want %d", v, got, before)
		}
		engine.Stop()
	}
	solomonProcsEnv = func() string { return string(rune('0' + want)) }
	engine := NewEngine()
	if err := engine.StartWireGuard("relay.example:443", "private", "public", "", "relay", 1280, false, false,
		true, "relay.example", "", 0); err != nil {
		t.Fatal(err)
	}
	if got := runtime.GOMAXPROCS(0); got != want {
		t.Fatalf("CUVEN_R18_PROCS=%d: GOMAXPROCS %d while Solomon runs", want, got)
	}
	engine.Stop()
	if got := runtime.GOMAXPROCS(0); got != before {
		t.Fatalf("after Stop: GOMAXPROCS %d, want %d", got, before)
	}
}
