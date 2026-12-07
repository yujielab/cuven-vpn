package mobile

import (
	"testing"
	"time"
)

// r17: two of three windows with FEC-measured random loss move 自动 to the loss-tolerant controller; a policer still
// wins; ccRandomLossy -1 turns the rule off.
func TestAutoRandomLossPicksLossTol(t *testing.T) {
	now := time.Unix(1000, 0)
	var a ccAuto
	a.observe("n", ccWindow{FECLoss: 0.03}, now)
	got, _ := a.observe("n", ccWindow{FECLoss: 0.03}, now)
	if got != tunnelCCLossTol {
		t.Fatalf("random loss: %d, want losstol", got)
	}
	if got, _ := a.observe("n", ccWindow{FECLoss: 0.03, Policed: true}, now); got != tunnelCCNewReno {
		t.Fatalf("policed: %d, want NewReno", got)
	}
	saved := ccRandomLossy
	ccRandomLossy = -1
	t.Cleanup(func() { ccRandomLossy = saved })
	var b ccAuto
	b.observe("n", ccWindow{FECLoss: 0.03}, now)
	if got, _ := b.observe("n", ccWindow{FECLoss: 0.03}, now); got == tunnelCCLossTol {
		t.Fatal("rule off: still picked losstol")
	}
}
