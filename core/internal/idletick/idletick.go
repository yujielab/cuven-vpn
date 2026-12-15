// Package idletick runs a periodic sampler that does not wake an idle process (R21 mobile-10).
//
// The careful-resume samplers read a connection's window every second for the connection's whole life. On an idle
// tunnel that is 3600 timer wake-ups an hour per carrier for samples that are never kept (they only count while the
// connection delivers). Run keeps the period while there is something to sample and stops the timer otherwise.
package idletick

import (
	"sync/atomic"
	"time"
)

// fires counts timer fires of every Run in the process, for tests and for a wake-up read-out.
var fires atomic.Uint64

// Fires returns how many times a Run's timer has fired in this process.
func Fires() uint64 { return fires.Load() }

// Options are Run's two ways of going quiet; both may be set.
type Options struct {
	// Idle and Wait, when both set: before each period Run asks Idle; while it reports true Run holds no timer and
	// blocks in Wait until there is activity again. Wait returns false when done closed.
	Idle func() bool
	Wait func(done <-chan struct{}) bool
	// Backoff, when above the period: each tick whose sample reported no activity (f returned false) doubles the
	// wait up to Backoff; a tick with activity restores the period. For a sampler with no activity signal to
	// block on.
	Backoff time.Duration
	// Fires, when set, also counts this Run's timer fires (a caller's own read-out).
	Fires *atomic.Uint64
}

// Run calls f every period until done closes, going quiet as o says. f reports whether it saw activity (used only
// with Backoff). It returns when done closes.
func Run(done <-chan struct{}, period time.Duration, o Options, f func(now time.Time) bool) {
	wait := period
	timer := time.NewTimer(wait)
	defer timer.Stop()
	for {
		if o.Idle != nil && o.Wait != nil && o.Idle() {
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
			if !o.Wait(done) {
				return
			}
			wait = period
			timer.Reset(wait)
		}
		select {
		case <-done:
			return
		case now := <-timer.C:
			fires.Add(1)
			if o.Fires != nil {
				o.Fires.Add(1)
			}
			active := f(now)
			switch {
			case o.Backoff <= period || active:
				wait = period
			default:
				wait = min(2*wait, o.Backoff)
			}
			timer.Reset(wait)
		}
	}
}
