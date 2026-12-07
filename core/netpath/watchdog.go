package netpath

import (
	"sync"
	"sync/atomic"
	"time"
)

const (
	minStallThreshold = time.Second
	maxStallThreshold = 5 * time.Second
	minWatchdogTick   = 100 * time.Millisecond
)

// Watchdog states. NoteSend's hot path is one atomic load of armedSent.
const (
	watchIdle      int32 = iota // nothing outstanding; no timer
	watchArmed                  // a send is outstanding; no send since the last tick
	watchArmedSent              // a send is outstanding and another followed
	watchPaused                 // no usable path: stalls are suppressed
	watchStopped
)

// Watchdog reports a stall when packets were sent and nothing was received
// from the peer for a threshold derived from the RTT. It runs a timer only
// while a send is outstanding, so an idle connection costs nothing.
type Watchdog struct {
	received func() uint64
	rtt      func() (srtt, rttvar time.Duration)
	onStall  func()

	state atomic.Int32

	mu        sync.Mutex
	timer     *time.Timer
	baseline  uint64    // received() when the oldest outstanding send was noted
	since     time.Time // when the oldest outstanding send was noted
	later     uint64    // received() at the first send after the last tick
	laterAt   time.Time // when that send was noted
	lastStall time.Time
	now       func() time.Time // tests replace it

	// onSuspect (SetSuspect) is told once per silent episode when the silence passes SuspectThreshold, well before
	// a stall: the caller pre-dials a replacement (DESIGN19 REL-2). suspected marks the episode as told.
	onSuspect func()
	suspected bool
	// fastStall lowers the stall floor from 1 s to fastStallFloor (SetFastStall).
	fastStall atomic.Bool
}

const (
	// minSuspectThreshold bounds the suspicion from below: under it, a delayed ACK or a scheduler hiccup.
	minSuspectThreshold = 150 * time.Millisecond
	// fastStallFloor is the stall floor with SetFastStall: the confirming probe guards the verdict.
	fastStallFloor = 500 * time.Millisecond
)

// SetSuspect sets the early-suspicion callback; nil removes it. It must not block. Call it before the first send.
func (w *Watchdog) SetSuspect(onSuspect func()) {
	w.mu.Lock()
	w.onSuspect = onSuspect
	w.mu.Unlock()
}

// SetFastStall lowers the stall threshold's floor from 1 s to 500 ms.
func (w *Watchdog) SetFastStall(on bool) { w.fastStall.Store(on) }

// SuspectThreshold is how long a send may go without any received packet before the path is suspect:
// clamp(max(1.5·SRTT, SRTT+2·RTTVAR+25 ms), 150 ms, Threshold), and 250 ms when the RTT is unknown. With QUIC the
// peer acknowledges within SRTT plus its ACK delay, so this is about 1–1.5 RTT of ACK silence.
func (w *Watchdog) SuspectThreshold() time.Duration {
	srtt, rttvar := w.rtt()
	stall := w.Threshold()
	if srtt <= 0 {
		return min(250*time.Millisecond, stall)
	}
	return min(max(srtt*3/2, srtt+2*rttvar+25*time.Millisecond, minSuspectThreshold), stall)
}

// NewWatchdog returns an idle watchdog. received counts packets from the
// peer and never decreases; rtt returns the smoothed RTT and its variation,
// zero when unknown. onStall must not block.
func NewWatchdog(received func() uint64, rtt func() (srtt, rttvar time.Duration), onStall func()) *Watchdog {
	return &Watchdog{received: received, rtt: rtt, onStall: onStall, now: time.Now}
}

// NoteSend records that a packet was sent. While a send is outstanding and
// another was noted since the last tick, it is one atomic load.
func (w *Watchdog) NoteSend() {
	switch w.state.Load() {
	case watchArmedSent, watchPaused, watchStopped:
		return
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	switch w.state.Load() {
	case watchIdle:
		w.state.Store(watchArmed)
		w.baseline = w.received()
		w.since = w.now()
		w.suspected = false
		w.scheduleLocked()
	case watchArmed:
		// The first send after a tick: remember what had arrived by then,
		// so the tick can tell whether anything arrived after it.
		w.state.Store(watchArmedSent)
		w.later = w.received()
		w.laterAt = w.now()
	}
}

func (w *Watchdog) scheduleLocked() {
	interval := max(w.Threshold()/4, minWatchdogTick)
	if w.onSuspect != nil && !w.suspected {
		if wait := w.SuspectThreshold() - w.now().Sub(w.since); wait < interval {
			interval = max(wait, minWatchdogTick/2)
		}
	}
	if w.timer == nil {
		w.timer = time.AfterFunc(interval, w.tick)
	} else {
		w.timer.Reset(interval)
	}
}

func (w *Watchdog) tick() {
	w.mu.Lock()
	state := w.state.Load()
	if state != watchArmed && state != watchArmedSent {
		w.mu.Unlock()
		return
	}
	now := w.now()
	count := w.received()
	if count != w.baseline {
		if state == watchArmed || count != w.later {
			// Something arrived after every outstanding send.
			w.state.Store(watchIdle)
			w.mu.Unlock()
			return
		}
		// Something arrived after the oldest send but not after the later
		// one, which is outstanding now.
		w.baseline, w.since = w.later, w.laterAt
		w.suspected = false
	}
	w.state.Store(watchArmed)
	if now.Sub(w.since) >= w.Threshold() {
		w.state.Store(watchIdle)
		stall := w.allowStallLocked(now)
		w.mu.Unlock()
		if stall {
			w.onStall()
		}
		return
	}
	var suspect func()
	if w.onSuspect != nil && !w.suspected && now.Sub(w.since) >= w.SuspectThreshold() {
		w.suspected = true
		suspect = w.onSuspect
	}
	w.scheduleLocked()
	w.mu.Unlock()
	if suspect != nil {
		suspect()
	}
}

// allowStallLocked rate-limits stall reports to one per threshold.
func (w *Watchdog) allowStallLocked(now time.Time) bool {
	if !w.lastStall.IsZero() && now.Sub(w.lastStall) < w.Threshold() {
		return false
	}
	w.lastStall = now
	return true
}

// Kick reports a stall now, for example because a write on the active path
// failed. Reports are limited to one per threshold.
func (w *Watchdog) Kick() {
	if state := w.state.Load(); state == watchPaused || state == watchStopped {
		return
	}
	w.mu.Lock()
	stall := w.allowStallLocked(w.now())
	w.mu.Unlock()
	if stall {
		w.onStall()
	}
}

// Threshold is how long a send may go without any received packet:
// clamp(max(4·SRTT, SRTT+4·RTTVAR+25 ms), 1 s, 5 s), and 1 s when the RTT is
// unknown.
func (w *Watchdog) Threshold() time.Duration {
	srtt, rttvar := w.rtt()
	if w.fastStall.Load() {
		return fastStallThreshold(srtt, rttvar)
	}
	return stallThreshold(srtt, rttvar)
}

// fastStallThreshold is stallThreshold with the 500 ms floor (SetFastStall), 1 s while the RTT is unknown.
func fastStallThreshold(srtt, rttvar time.Duration) time.Duration {
	if srtt <= 0 {
		return minStallThreshold
	}
	return min(max(4*srtt, srtt+4*rttvar+25*time.Millisecond, fastStallFloor), maxStallThreshold)
}

func stallThreshold(srtt, rttvar time.Duration) time.Duration {
	if srtt <= 0 {
		return minStallThreshold
	}
	return min(max(4*srtt, srtt+4*rttvar+25*time.Millisecond, minStallThreshold), maxStallThreshold)
}

// Pause suppresses stalls while no usable path exists.
func (w *Watchdog) Pause() {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.state.Load() == watchStopped {
		return
	}
	w.state.Store(watchPaused)
	if w.timer != nil {
		w.timer.Stop()
	}
}

// Resume ends a pause and forgets the outstanding send.
func (w *Watchdog) Resume() {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.state.Load() == watchPaused {
		w.state.Store(watchIdle)
	}
}

// Stop ends the watchdog for good.
func (w *Watchdog) Stop() {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.state.Store(watchStopped)
	if w.timer != nil {
		w.timer.Stop()
	}
}

// pending reports whether a send is outstanding, for tests.
func (w *Watchdog) pending() bool {
	state := w.state.Load()
	return state == watchArmed || state == watchArmedSent
}
