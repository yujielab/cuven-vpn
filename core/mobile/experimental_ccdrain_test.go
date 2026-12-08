package mobile

import (
	"testing"

	"github.com/yujielab/cuven-vpn/core/internal/cc/solcc"
)

// TestExperimentalSetFlipsCCDrain: the 低排队拥塞控制 row sets solcc's drain and confirm for the HTTPS/3 carrier and
// hands them back to the environment when off; it needs that carrier.
func TestExperimentalSetFlipsCCDrain(t *testing.T) {
	t.Setenv("CUVEN_R18_SOLCC", "")
	t.Setenv("CUVEN_R18_BBR_LQ", "")
	reach := experimentsReachExtension
	experimentsReachExtension = true
	t.Cleanup(func() {
		ExperimentalSet("", "", "")
		experimentsReachExtension = reach
		solcc.Set(nil)
	})
	ExperimentalSet(experimentCCDrain, "", "cuven,https3")
	if o := solcc.Current(); !o.Drain || !o.Confirm {
		t.Fatalf("saved 低排队拥塞控制: solcc %+v", o)
	}
	ExperimentalSet("", "", "cuven,https3")
	if o := solcc.Current(); o != (solcc.Options{}) {
		t.Fatalf("off: solcc %+v", o)
	}
	ExperimentalSet(experimentCCDrain, "", "cuven")
	if o := solcc.Current(); o.Drain {
		t.Fatal("on without the HTTPS/3 carrier")
	}
}
