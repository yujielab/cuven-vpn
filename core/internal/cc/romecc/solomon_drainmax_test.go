package romecc

import (
	"testing"
	"time"

	"github.com/yujielab/cuven-vpn/core/internal/cc/solcc"
)

// solBuiltin is Solomon's built-in carrier setting (wg.SolccBuiltin and the relay's -solomon-cc default;
// TestSolomonCCBuiltinMatchesClient holds the two equal, core/wg's TestSolccBuiltinBoundedDrain this bound).
const solBuiltin = "drain+drainmax=2+confirm+ltmax=40+ltpolice+ltfast"

// TestSolBuiltinBoundedDrain (R20): the built-in setting's bounded drain, against the unbounded drain it replaced.
//   - Alone on a deep buffer with bursty ACKs (the cell where shipped BBRv1 keeps a standing queue) its queue is the
//     unbounded drain's: the bound must not give the queue reduction back.
//   - Beside one CUBIC flow on a 1 BDP buffer it keeps clearly more of the link than the unbounded drain, which
//     yields while the other flow holds a queue it cannot drain.
func TestSolBuiltinBoundedDrain(t *testing.T) {
	longSim(t)
	const dur = 30 * time.Second
	bounded := solRow{"built-in", solWith(solBuiltin, solcc.LossTol)}
	unbounded := solRow{"unbounded", solWith("drain+confirm+ltmax=40+ltpolice+ltfast", solcc.LossTol)}
	shipped := solRow{"shipped", solWith("", solcc.LossTol)}

	alone := simPath{rate: simRate, owd: simOWD, buffer: simRate, ackBurst: 5 * time.Millisecond}
	qb, qu, qs := solCell(bounded, alone, dur, 2).queue, solCell(unbounded, alone, dur, 2).queue, solCell(shipped, alone, dur, 2).queue
	if qb > qu+2 || qb > qs/2 {
		t.Errorf("alone: queue %.1f ms with the bound, %.1f ms unbounded, %.1f ms shipped", qb, qu, qs)
	}

	share := func(r solRow) float64 {
		var sum float64
		const seeds = 2
		for seed := range seeds {
			a, b := &simFlow{name: r.name, ctrl: r.make_()}, &simFlow{name: "cubic", ctrl: newSimCubic()}
			runSim(simPath{rate: simRate, owd: simOWD, buffer: simBDP}, []*simFlow{a, b}, dur, uint64(seed)+5)
			sum += a.goodput(10*time.Second, dur, simRate) / seeds
		}
		return sum
	}
	sb, su := share(bounded), share(unbounded)
	if sb < 0.5 || sb < su+0.15 {
		t.Errorf("beside CUBIC on 1 BDP: %.3f of the link with the bound, %.3f unbounded", sb, su)
	}
	t.Logf("alone queue %.1f / %.1f / %.1f ms (bound, unbounded, shipped); beside CUBIC %.3f / %.3f", qb, qu, qs, sb, su)
}
