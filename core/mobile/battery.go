package mobile

import (
	"context"
	"runtime/debug"
	"sync"
	"sync/atomic"
	"time"

	"github.com/yujielab/cuven-vpn/core/internal/crash"
	"github.com/yujielab/cuven-vpn/core/internal/gctune"
)

// Battery and memory of the network extension (DESIGN19 COST-5a, COST-B). Everything here is local: nothing changes
// on the wire, and nothing is stored.
//
//   - 本地空闲休眠 (SetIdleQuiet, on by default): while the WireGuard tunnel counts as idle (asleep, or no inner packet
//     for wg's idle period), the engine's local pollers stop waking the process: the controller watcher (watchCC, a
//     1 s poll on HTTPS/3) waits for the next inner packet. The receive sampler behind IdleSeconds keeps its 5 s
//     (R5: IdleSeconds must stay within an ack interval while idle). Hysteria 2 has no idle state and is unchanged.
//   - GC arm by default (SetGCArm's default, COST-B): an engine start turns the arm on at defaultGCArmPercent unless
//     the app chose otherwise with SetGCArm (0 turns it off), and the engine's Stop ends that default arm. The
//     32 MiB soft memory limit stays the guard.
//   - Memory trim at sleep (SetSleepTrim, on by default): Sleep returns the Go heap's free pages to the system once
//     (debug.FreeOSMemory, one collection), so the extension's footprint is lowest while the phone sleeps.

// defaultGCArmPercent is the GC arm's GOGC when the app has not chosen one (DESIGN19 §2.2: 200–400).
const defaultGCArmPercent = 300

var (
	idleQuiet    atomic.Bool // 本地空闲休眠
	sleepTrim    atomic.Bool // memory trim at Sleep
	gcArmChosen  atomic.Bool // SetGCArm was called: the app's choice wins over the default
	trimInFlight atomic.Bool
)

func init() {
	idleQuiet.Store(true)
	sleepTrim.Store(true)
}

// SetIdleQuiet is the 本地空闲休眠 switch (DESIGN19 COST-5a), on by default: local pollers sleep while the tunnel is
// idle. It applies to the next engine start, and at once to a running session's receive sampler.
func SetIdleQuiet(on bool) {
	quiet()
	idleQuiet.Store(on)
}

// SetSleepTrim is the memory trim at Sleep switch (DESIGN19 COST-B), on by default.
func SetSleepTrim(on bool) {
	quiet()
	sleepTrim.Store(on)
}

// defaultArmHolders counts running engines that hold the default GC arm.
var (
	defaultArmMu      sync.Mutex
	defaultArmHolders int
)

// holdDefaultGCArm turns the GC arm on at the default GOGC at an engine start, unless the app chose one (SetGCArm).
// The caller has set the soft memory limit.
func (e *Engine) holdDefaultGCArm() {
	if gcArmChosen.Load() || !e.gcArmHeld.CompareAndSwap(false, true) {
		return
	}
	defaultArmMu.Lock()
	defer defaultArmMu.Unlock()
	defaultArmHolders++
	if !gcArmChosen.Load() && gctune.Current().Percent == 0 {
		gctune.Start(defaultGCArmPercent)
	}
}

// releaseDefaultGCArm ends the default arm when the last engine holding it stops; an arm the app chose stays.
func (e *Engine) releaseDefaultGCArm() {
	if !e.gcArmHeld.CompareAndSwap(true, false) {
		return
	}
	defaultArmMu.Lock()
	defer defaultArmMu.Unlock()
	defaultArmHolders--
	if defaultArmHolders <= 0 {
		defaultArmHolders = 0
		if !gcArmChosen.Load() && gctune.Current().Percent == defaultGCArmPercent {
			gctune.Stop()
		}
	}
}

// trimAtSleep returns free heap pages to the system off the caller's thread, at most one at a time.
func trimAtSleep() {
	if !sleepTrim.Load() || !trimInFlight.CompareAndSwap(false, true) {
		return
	}
	crash.Go("mobile/battery trimAtSleep", func() {
		defer trimInFlight.Store(false)
		debug.FreeOSMemory()
	})
}

// innerIdler is implemented by *wg.Tunnel (COST-5a).
type innerIdler interface {
	InnerIdle() (idle bool, since time.Time)
}

// tunnelIdle reports whether 本地空闲休眠 is on and the session's tunnel counts as idle.
func (s *session) tunnelIdle() bool {
	if !idleQuiet.Load() {
		return false
	}
	t, ok := s.tunnel.(innerIdler)
	if !ok {
		return false
	}
	idle, _ := t.InnerIdle()
	return idle
}

// waitActive blocks while 本地空闲休眠 is on and the session's tunnel is idle, until an inner packet, Wake, or the
// session's end. It reports false when the session ended.
func (s *session) waitActive() bool {
	if !idleQuiet.Load() {
		return true
	}
	w, ok := s.tunnel.(innerWaiter)
	if !ok {
		return true
	}
	if !s.tunnelIdle() {
		return true
	}
	ctx, cancel := context.WithCancel(s.ctx)
	defer cancel()
	if s.closed != nil {
		done := make(chan struct{})
		defer close(done)
		crash.Go("mobile/battery waitActive", func() {
			select {
			case <-s.closed:
				cancel()
			case <-done:
			}
		})
	}
	w.WaitInner(ctx)
	return ctx.Err() == nil
}
