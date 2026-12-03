package leakcheck

import (
	"context"
	"time"
)

// Outcome is a probe's verdict.
type Outcome string

const (
	Leak           Outcome = "leak"             // the probe got out while the tunnel was up
	NoLeakObserved Outcome = "no_leak_observed" // the control got out; the probe under the tunnel did not
	Undetermined   Outcome = "undetermined"     // the control did not get out: this probe cannot judge
	Documented     Outcome = "documented"       // not testable by software (before unlock)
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
	}
	return "无法判断"
}

// Verdict is one probe's outcome.
type Verdict struct {
	Probe   Probe   `json:"probe"`
	Outcome Outcome `json:"outcome"`
	Text    string  `json:"text"`
}

// Judge compares the tunnel-off control with the readings under the tunnel (one or more rounds): a probe whose
// control was not answered is 「无法判断」; one answered in any round under the tunnel is a leak; else none observed.
// A witness that answered "inside" under the tunnel is not a leak (the request went through the tunnel).
func Judge(control []Result, rounds ...[]Result) []Verdict {
	var out []Verdict
	for _, c := range control {
		v := Verdict{Probe: c.Probe, Outcome: NoLeakObserved}
		switch {
		case !c.Answered:
			v.Outcome = Undetermined
		default:
			for _, round := range rounds {
				for _, r := range round {
					if r.Probe == c.Probe && r.Answered {
						v.Outcome = Leak
					}
				}
			}
			if len(rounds) == 0 {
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
var BeforeUnlock = Verdict{Probe: "before_unlock", Outcome: Documented, Text: Documented.Text()}

// Transition is a state change the app drives while the check probes.
type Transition string

const (
	Reconnect     Transition = "reconnect"      // the tunnel reconnects under 始终开启
	NetworkChange Transition = "network_change" // Wi-Fi to cellular or back
)

// Valid reports whether t is a transition the check supports.
func (t Transition) Valid() bool { return t == Reconnect || t == NetworkChange }

// During probes in rounds every interval until ctx ends, collecting each round: the app starts it, drives the
// transition, waits for things to settle, then cancels ctx and judges the rounds against its control.
func During(ctx context.Context, d Dialer, cfg Config, interval time.Duration) [][]Result {
	if interval <= 0 {
		interval = 500 * time.Millisecond
	}
	var rounds [][]Result
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		rounds = append(rounds, Round(ctx, d, cfg))
		select {
		case <-ctx.Done():
			return rounds
		case <-ticker.C:
		}
	}
}
