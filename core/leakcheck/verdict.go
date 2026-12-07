package leakcheck

import (
	"context"
	"fmt"
	"sync"
	"sync/atomic"
	"time"
)

// Outcome is a probe's verdict.
type Outcome string

const (
	Leak           Outcome = "leak"             // the probe got out while the tunnel was up
	NoLeakObserved Outcome = "no_leak_observed" // the control got out; the probe under the tunnel did not
	Undetermined   Outcome = "undetermined"     // the control did not get out: this probe cannot judge
	Documented     Outcome = "documented"       // not testable by software (before unlock)
	LocalAllowed   Outcome = "local_allowed"    // the profile lets the local network bypass the tunnel on purpose
)

// Text is the outcome's wording on screen. 「本次检查未发现泄漏」 is all a pass ever says: the check saw no leak, which
// is not a proof that there is none.
func (o Outcome) Text() string {
	switch o {
	case Leak:
		return "发现泄漏"
	case NoLeakObserved:
		return "本次检查未发现泄漏"
	case Documented:
		return "依据文档"
	case LocalAllowed:
		return "按设置允许（局域网不经隧道）"
	}
	return "无法判断"
}

// Verdict is one probe's outcome.
type Verdict struct {
	Probe   Probe   `json:"probe"`
	Name    string  `json:"name"` // what the probe measures, for the screen (Probe.Name)
	Outcome Outcome `json:"outcome"`
	Text    string  `json:"text"`
}

// Judge compares the tunnel-off control with the readings under the tunnel (one or more rounds): a probe whose
// control was not answered (or answered through the tunnel, or failed to set up) is 「无法判断」; one answered in any
// round under the tunnel is a leak; one that failed in any round, was refused in any round, or has no reading in
// any round is 「无法判断」 (it did not probe the physical path then); else none observed. A reading that went through the tunnel ("inside") is not a leak: the OS
// kept the bound socket's traffic in the tunnel.
func Judge(control []Result, rounds ...[]Result) []Verdict {
	var out []Verdict
	for _, c := range control {
		v := Verdict{Probe: c.Probe, Name: c.Probe.Name(), Outcome: NoLeakObserved}
		switch {
		case !c.Answered || c.Inside || c.Err || len(rounds) == 0:
			v.Outcome = Undetermined
		default:
			failed, read := false, false
			for _, round := range rounds {
				for _, r := range round {
					if r.Probe != c.Probe {
						continue
					}
					read = true
					if r.Answered && !r.Refused {
						v.Outcome = Leak
					}
					failed = failed || r.Err || r.Answered && r.Refused // a refusal's path is unknown
				}
			}
			if (failed || !read) && v.Outcome != Leak {
				v.Outcome = Undetermined
			}
		}
		v.Text = v.Outcome.Text()
		out = append(out, v)
	}
	return out
}

// BeforeUnlock is the verdict on the device's state before first unlock: software cannot test it (DESIGN19 PRIV-3),
// so it is the documented behaviour, 「依据文档」.
var BeforeUnlock = Verdict{Probe: "before_unlock", Name: "首次解锁前", Outcome: Documented, Text: Documented.Text()}

// Transition is a state change the app drives while the check probes.
type Transition string

const (
	Reconnect     Transition = "reconnect"      // the tunnel reconnects under 始终开启
	NetworkChange Transition = "network_change" // Wi-Fi to cellular or back
)

// Valid reports whether t is a transition the check supports.
func (t Transition) Valid() bool { return t == Reconnect || t == NetworkChange }

// During starts a round every interval until stop ends, without waiting for the previous one (a probe that hears
// nothing takes its whole timeout, so waiting would leave seconds unprobed), and returns every round once all have
// finished, in the order they started: the app starts it, drives the transition, waits for things to settle, then
// ends stop and judges the rounds against its control (JudgeTransition). A round runs to completion on its own
// timeouts, so ending the transition never cuts a probe short into silence, which would read as a pass; no round
// starts once stop is done. abort (the check closed) cancels the rounds in flight; their readings no longer matter.
func During(stop, abort context.Context, d Dialer, cfg Config, interval time.Duration) [][]Result {
	rounds, _ := DuringGap(stop, abort, d, cfg, interval)
	return rounds
}

// DuringGap is During, also returning the largest gap between consecutive round starts, counting from During's
// start to the first round and from the last round to the end: how coarsely the transition was really sampled
// (rounds skipped while maxRoundsInFlight were busy, a slow scheduler), for the verdict's wording.
func DuringGap(stop, abort context.Context, d Dialer, cfg Config, interval time.Duration) ([][]Result, time.Duration) {
	if interval <= 0 {
		interval = 500 * time.Millisecond
	}
	var (
		mu     sync.Mutex
		rounds [][]Result
		wg     sync.WaitGroup
	)
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	var inFlight atomic.Int32
	last, gap := time.Now(), time.Duration(0)
	for stop.Err() == nil && abort.Err() == nil {
		if inFlight.Load() >= maxRoundsInFlight { // a long timeout: skip this tick rather than pile up rounds
			select {
			case <-stop.Done():
			case <-abort.Done():
			case <-ticker.C:
			}
			continue
		}
		inFlight.Add(1)
		now := time.Now()
		gap, last = max(gap, now.Sub(last)), now
		mu.Lock()
		i := len(rounds)
		rounds = append(rounds, nil)
		mu.Unlock()
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer inFlight.Add(-1)
			r := Round(abort, d, cfg)
			mu.Lock()
			rounds[i] = r
			mu.Unlock()
		}()
		select {
		case <-stop.Done():
		case <-abort.Done():
		case <-ticker.C:
		}
	}
	gap = max(gap, time.Since(last)) // the tail after the last round started, unsampled
	wg.Wait()
	return rounds, gap
}

// maxRoundsInFlight bounds a transition's overlapping rounds (sockets, link polls and queries to the router):
// with the default 3 s timeout and 200 ms rounds about 15 overlap.
const maxRoundsInFlight = 16

// JudgeTransition is Judge for a transition's rounds. Every probe stays bound to the interface it started on, so a
// network change can show a leak on the old network but never certify the new one: its 「本次检查未发现泄漏」 reads
// 「无法判断」, and the app runs a new check (with its own control) on the new network. A transition whose probing
// hit its cap (capped) left the rest unprobed: its pass reads 「无法判断」 too. A pass that stands says how often the
// path was sampled (every: the largest gap between round starts, DuringGap), so it is never read as continuous
// coverage.
func JudgeTransition(t Transition, capped bool, every time.Duration, control []Result, rounds ...[]Result) []Verdict {
	out := Judge(control, rounds...)
	if t == NetworkChange || capped {
		return NoPass(out)
	}
	for i := range out {
		if out[i].Outcome == NoLeakObserved {
			out[i].Text = fmt.Sprintf("%s（每 %d 毫秒采样一次，并非连续监测）", NoLeakObserved.Text(), every.Milliseconds())
		}
	}
	return out
}

// NoPass turns every 「本次检查未发现泄漏」 into 「无法判断」 (the check can no longer vouch for the path); a leak stays.
func NoPass(v []Verdict) []Verdict {
	for i := range v {
		if v[i].Outcome == NoLeakObserved {
			v[i].Outcome, v[i].Text = Undetermined, Undetermined.Text()
		}
	}
	return v
}
