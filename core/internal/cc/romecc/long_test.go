package romecc

import (
	"os"
	"testing"
	"time"
)

// longSim skips a long simulation (several to tens of seconds of CPU, eight times that under the race detector)
// under -short, and under -race unless CUVEN_ROMECC_SIM=1: the race detector finds nothing in a single-goroutine
// simulation, and the whole set took 466 s under -race on a 4-core runner. Without -race the set runs in about
// 45 s; CUVEN_ROMECC_SIM=1 runs it in every mode.
func longSim(t *testing.T) {
	t.Helper()
	if os.Getenv("CUVEN_ROMECC_SIM") == "1" {
		return
	}
	if testing.Short() || raceEnabled {
		t.Skip("long simulation: set CUVEN_ROMECC_SIM=1 to run it under -short or -race")
	}
}

// TestSimSmoke is the short run that always goes: 10 simulated seconds of the claims the long simulations hold,
// one seed each.
func TestSimSmoke(t *testing.T) {
	const dur = 10 * time.Second // simCell.early is seconds 2 to 10
	run := func(r simRow, path simPath, ref float64) simCell {
		return simCellOf(r, path, ref, dur, 1)
	}
	lossy := simPath{rate: simRate, owd: simOWD, buffer: simBDP, loss: 0.10}
	proposed := simRow{name: "proposed", sender: LossTol, exp: "cc-rttconfirm,cc-drain,cc-lt-police"}
	if b, l := run(simRow{name: "bbrq", sender: BBRQ}, lossy, simRate), run(proposed, lossy, simRate); b.early > 0.92 || l.early < 0.97 {
		t.Errorf("10 %% loss: bbrq %v, proposed %v: want the loss paid back", b, l)
	}
	if c := run(proposed, simPath{rate: simRate, owd: simOWD, buffer: simBDP}, simRate); c.early < 0.999 {
		t.Errorf("clean: proposed %v", c)
	}
	police := simPath{rate: 6.25e6, owd: simOWD, buffer: 1 << 22, policeRate: 1.25e6, policeBurst: 30000}
	plain, guarded := run(simRow{name: "losstol", sender: LossTol}, police, 1.25e6), run(proposed, police, 1.25e6)
	if guarded.early < 0.98 || guarded.wire > plain.wire-0.05 {
		t.Errorf("policer: proposed %v, losstol %v: want the token rate with less sent in vain", guarded, plain)
	}
}
