package wg

import (
	"slices"
	"testing"
	"time"
)

// TestArbiterPlanIsTodaysOrder enumerates every input and checks the built-in table against the decision order of
// stages 7–11 (carriers_throttle.go before the arbiter): blocked → nothing; relapse → TCP; verdict in force → TCP;
// else a new source port for loss, then the TCP A/B unless TCP was no better.
func TestArbiterPlanIsTodaysOrder(t *testing.T) {
	verdicts := []verdictKind{verdictNone, verdictTCPBetter, verdictTCPNoBetter}
	for bits := range 1 << 6 {
		for _, v := range verdicts {
			in := arbiterInput{blocked: bits&1 != 0, relapse: bits&2 != 0, tcp: bits&4 != 0, lossy: bits&8 != 0,
				mayMigrate: bits&16 != 0, verdict: v}
			var want []remedyKind
			switch {
			case in.blocked:
			case in.relapse && in.tcp:
				want = []remedyKind{remedyRelapseTCP}
			case in.tcp && v == verdictTCPBetter:
				want = []remedyKind{remedyVerdictTCP}
			default:
				if in.lossy && in.mayMigrate {
					want = append(want, remedySourcePort)
				}
				if in.tcp && v != verdictTCPNoBetter {
					want = append(want, remedyTrialTCP)
				}
			}
			if got := builtinRemedyTable.plan(in); !slices.Equal(got, want) {
				t.Fatalf("%+v: plan %v, want %v", in, got, want)
			}
		}
	}
	// A hop comes between the source port and the A/B, for loss only.
	in := arbiterInput{tcp: true, lossy: true, mayMigrate: true, hopPort: true, hopAddress: true}
	if got := builtinRemedyTable.plan(in); !slices.Equal(got, []remedyKind{remedySourcePort, remedyHopPort, remedyHopAddress, remedyTrialTCP}) {
		t.Fatalf("hop plan %v", got)
	}
	in.lossy = false
	if got := builtinRemedyTable.plan(in); !slices.Equal(got, []remedyKind{remedyTrialTCP}) {
		t.Fatalf("RTT-only plan %v", got)
	}
	// A table may reorder or omit remedies.
	table := remedyTable{remedyTrialTCP, remedyHopAddress}
	in.lossy = true
	if got := table.plan(in); !slices.Equal(got, []remedyKind{remedyTrialTCP, remedyHopAddress}) {
		t.Fatalf("reordered plan %v", got)
	}
}

func TestArbiterBudgets(t *testing.T) {
	a := newArbiter()
	t0 := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	// The takeover damper: three new carriers a minute, forced ones counted.
	a.record(t0, remedyReturn, causeForced, "n")
	a.record(t0.Add(time.Second), remedyTrialTCP, causeMeasured, "n")
	if !a.admit(t0.Add(2*time.Second), remedyVerdictTCP, causeMeasured, "n") {
		t.Fatal("third takeover refused")
	}
	a.record(t0.Add(2*time.Second), remedyVerdictTCP, causeMeasured, "n")
	if a.admit(t0.Add(3*time.Second), remedyRotate, causeRotation, "n") {
		t.Fatal("fourth takeover in a minute admitted")
	}
	if !a.admit(t0.Add(3*time.Second), remedySourcePort, causeMeasured, "n") {
		t.Fatal("a migration is not a takeover")
	}
	if !a.admit(t0.Add(3*time.Second), remedyReturn, causeForced, "n") {
		t.Fatal("a forced change was refused")
	}
	if !a.admit(t0.Add(61*time.Second), remedyRotate, causeRotation, "n") {
		t.Fatal("damper does not expire")
	}
	// A hop and a rotation never share a minute.
	b := newArbiter()
	b.record(t0, remedyHopPort, causeMeasured, "n")
	if b.admit(t0.Add(59*time.Second), remedyRotate, causeRotation, "n") || !b.admit(t0.Add(time.Minute), remedyRotate, causeRotation, "n") {
		t.Fatal("rotation within a minute of a hop")
	}
	b.record(t0.Add(time.Minute), remedyRotate, causeRotation, "n")
	if b.admit(t0.Add(90*time.Second), remedyHopPort, causeMeasured, "n") {
		t.Fatal("hop within a minute of a rotation")
	}
	// Models cause at most two changes per network per hour.
	c := newArbiter()
	c.record(t0, remedySourcePort, causeModel, "a")
	c.record(t0.Add(time.Minute), remedyHopAddress, causeModel, "a")
	if c.admit(t0.Add(59*time.Minute), remedySourcePort, causeModel, "a") {
		t.Fatal("third model change in an hour")
	}
	if !c.admit(t0.Add(59*time.Minute), remedySourcePort, causeModel, "b") || !c.admit(t0.Add(59*time.Minute), remedySourcePort, causeMeasured, "a") {
		t.Fatal("model cap leaks to another network or cause")
	}
	if !c.admit(t0.Add(61*time.Minute), remedySourcePort, causeModel, "a") {
		t.Fatal("model cap does not expire")
	}
	// The history is a bounded ring.
	for i := range 3 * arbiterHistory {
		c.record(t0.Add(2*time.Hour+time.Duration(i)*time.Hour), remedySourcePort, causeMeasured, "a")
	}
	if c.next >= arbiterHistory {
		t.Fatal("ring overflow")
	}
}
