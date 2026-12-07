package mobile

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/yujielab/cuven-vpn/core/internal/crash"
	"github.com/yujielab/cuven-vpn/core/wg"
)

// A panic in a guarded core goroutine is reported (LastPanic, sanitized) and stops the running engine, which the
// extension sees as a failed readBatch and reconnects from; the process lives on.
func TestPanicStopsEngineAndReports(t *testing.T) {
	stack := &ccTunnel{https3: true, age: time.Minute}
	hookWireGuard(t, func(context.Context, wg.Config, int) (packetTunnel, error) { return stack, nil })
	engine := NewEngine()
	defer engine.Stop()
	if err := engine.StartWireGuard("192.0.2.1:51820", "", "", "", "", 1280, false, false, true, "", "", 0); err != nil {
		t.Fatal(err)
	}
	if engine.IdleSeconds() < 0 {
		t.Fatal("engine not running")
	}
	crash.Go("test.entry", func() { panic("boom at 192.0.2.1:51820") })
	waitUntil(t, func() bool { return engine.IdleSeconds() < 0 })
	got := LastPanic()
	if !strings.HasPrefix(got, "test.entry: boom at <addr>") || strings.Contains(got, "192.0.2.1") ||
		!strings.Contains(got, "TestPanicStopsEngineAndReports") {
		t.Fatalf("report:\n%s", got)
	}
	if _, err := engine.ReadBatch(); err == nil {
		t.Fatal("readBatch succeeded on a stopped engine")
	}
}
