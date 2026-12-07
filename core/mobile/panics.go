package mobile

import (
	"sync"

	"github.com/yujielab/cuven-vpn/core/internal/crash"
)

// A panic in one of the core's own goroutines (wg, mobile: crash.Guard at each entry point) no longer kills the
// network extension, which iOS reports to the app as a disconnect without an error. The handler keeps a short
// sanitized report for 诊断 (LastPanic: entry point, panic value and up to 12 frames; no addresses, argument values
// or paths) and stops every engine that is starting or running, so readBatch fails and the extension reconnects
// with a fresh engine, as after a dropped connection. Panics in goroutines that quic-go, wireguard-go or gVisor start
// still end the process.

var panics struct {
	mu      sync.Mutex
	last    string
	engines map[*Engine]struct{}
}

func init() { crash.SetHandler(onPanic) }

// LastPanic returns the report of the last panic the core recovered in this process ("" when none): one line for
// where and what, then the frames. It holds no addresses or secrets.
func LastPanic() string {
	quiet()
	panics.mu.Lock()
	defer panics.mu.Unlock()
	return panics.last
}

func onPanic(r crash.Report) {
	panics.mu.Lock()
	panics.last = r.String()
	engines := make([]*Engine, 0, len(panics.engines))
	for e := range panics.engines {
		engines = append(engines, e)
	}
	panics.mu.Unlock()
	for _, e := range engines {
		go e.Stop() // not on the panicking goroutine: it may hold locks Stop waits for
	}
}

// trackEngine records e while it starts or runs (startCarrier); untrackEngine on Stop.
func trackEngine(e *Engine) {
	panics.mu.Lock()
	if panics.engines == nil {
		panics.engines = map[*Engine]struct{}{}
	}
	panics.engines[e] = struct{}{}
	panics.mu.Unlock()
}

func untrackEngine(e *Engine) {
	panics.mu.Lock()
	delete(panics.engines, e)
	panics.mu.Unlock()
}
