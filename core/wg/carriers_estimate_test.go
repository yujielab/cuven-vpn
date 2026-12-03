package wg

import (
	"math/rand/v2"
	"testing"
)

// TestMechanismEmulator is the I8 oracle on an emulator (an emulator figure, not a field one): a network throttles
// by one mechanism (per 5-tuple, per port, per destination address, QUIC only); a remedy cures it when it is that
// mechanism's cure or a dearer one; each outcome is misread with 5 % probability. After three suspicions on the
// network the arbiter's first remedy must be the minimal cure in at least 95 % of 1000 randomized runs, and it comes
// with the suspicion itself: two 10 s windows, well within 60 s.
func TestMechanismEmulator(t *testing.T) {
	const windows, window = 2, 10 // A suspicion needs two suspect windows of 10 s.
	mechs := []mechanism{mechFlow, mechPort, mechAddress, mechQUIC}
	rank := map[remedyKind]int{remedySourcePort: 0, remedyHopPort: 1, remedyHopAddress: 2, remedyTrialTCP: 3}
	correct, runs := 0, 1000
	for run := range runs {
		r := rand.New(rand.NewPCG(uint64(run), 81))
		m := mechs[r.IntN(len(mechs))]
		minimal := ladder[int(m)-1].remedy
		var est mechanismEstimate
		in := arbiterInput{tcp: true, lossy: true, mayMigrate: true, hopPort: true, hopAddress: true}
		var first remedyKind
		for episode := range 4 {
			steps := est.table("net", builtinRemedyTable).plan(in)
			if len(steps) == 0 {
				t.Fatalf("run %d: no remedy planned", run)
			}
			if episode == 3 {
				first = steps[0]
				break
			}
			for _, k := range steps {
				cured := rank[k] >= int(m)-1
				if r.Float64() < 0.05 {
					cured = !cured
				}
				est.observe("net", k, cured)
				if cured {
					break
				}
			}
		}
		if first == minimal {
			correct++
		}
	}
	if 100*correct < 95*runs {
		t.Fatalf("minimal remedy first in %d of %d runs", correct, runs)
	}
	if windows*window > 60 {
		t.Fatal("the first remedy comes after 60 s")
	}
	t.Logf("minimal remedy first in %d of %d runs", correct, runs)
}

func TestMechanismEstimate(t *testing.T) {
	var e mechanismEstimate
	if e.infer("n") != mechUnknown || len(e.table("n", builtinRemedyTable)) != len(builtinRemedyTable) {
		t.Fatal("empty estimate changes the table")
	}
	e.observe("n", remedySourcePort, false)
	e.observe("n", remedyHopPort, true)
	if table := e.table("n", builtinRemedyTable); table[2] != remedySourcePort {
		t.Fatalf("one failure dropped a remedy: %v", table)
	}
	e.observe("n", remedySourcePort, false)
	if e.infer("n") != mechPort || e.infer("n").label() != "按端口限速" {
		t.Fatalf("infer %v", e.infer("n"))
	}
	table := e.table("n", builtinRemedyTable)
	for _, k := range table {
		if k == remedySourcePort {
			t.Fatal("a remedy that did not cure stays first")
		}
	}
	for _, k := range ladder {
		e.observe("all", k.remedy, false)
	}
	if e.infer("all") != mechNone {
		t.Fatal("nothing cured, yet a mechanism")
	}
	for i := range 3 * maxEstimatedNetworks {
		e.observe(string(rune('a'+i)), remedySourcePort, true)
	}
	if len(e.nets) != maxEstimatedNetworks || len(e.order) != maxEstimatedNetworks {
		t.Fatalf("remembers %d networks", len(e.nets))
	}
	for i := range 600 {
		e.observe("x", remedyTrialTCP, i%4 == 0)
	}
	if o := e.nets["x"].outcomes[remedyTrialTCP]; o.tried < 128 || 4*int(o.cured) < int(o.tried)-8 || 4*int(o.cured) > int(o.tried)+8 {
		t.Fatalf("saturation lost the ratio: %+v", o)
	}
}

func TestArbiterJudgesRemedies(t *testing.T) {
	a := newArbiter()
	a.judge(remedySourcePort, "n")
	if a.cure != remedyNone {
		t.Fatal("judging without hopping")
	}
	a.hopping = true
	a.judge(remedySourcePort, "n")
	a.judged(false)
	a.judged(false)
	a.judge(remedyHopPort, "n")
	a.judged(true)
	a.judged(true) // Nothing pending: ignored.
	o := a.estimate.nets["n"].outcomes
	if o[remedySourcePort] != (remedyOutcome{1, 1}) || o[remedyHopPort] != (remedyOutcome{1, 0}) {
		t.Fatalf("outcomes %+v %+v", o[remedySourcePort], o[remedyHopPort])
	}
}
