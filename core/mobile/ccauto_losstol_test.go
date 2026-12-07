package mobile

import (
	"testing"
	"time"
)

// r17: two of three windows with FEC-measured random loss (short RTT, so not lossy-long) pick the lossy uploader;
// ccFECRandom off leaves them to the lossy-long rule.
func TestAutoFECRandomLossIsLossy(t *testing.T) {
	now := time.Unix(1000, 0)
	saved := ccLossyLong
	if !SetLossyUploader("losstol") {
		t.Fatal("losstol is not registered")
	}
	t.Cleanup(func() { ccLossyLong = saved })
	var a ccAuto
	a.observe("n", ccWindow{FECLoss: 0.03}, now)
	if got, _ := a.observe("n", ccWindow{FECLoss: 0.03}, now); got != ccLossyLong {
		t.Fatalf("random loss: %d, want the lossy uploader %d", got, ccLossyLong)
	}
	ccFECRandom = false
	t.Cleanup(func() { ccFECRandom = true })
	var b ccAuto
	_, c1 := b.observe("n", ccWindow{FECLoss: 0.03}, now)
	if _, c2 := b.observe("n", ccWindow{FECLoss: 0.03}, now); c1 || c2 {
		t.Fatal("switch off: random loss alone changed 自动's choice")
	}
}
