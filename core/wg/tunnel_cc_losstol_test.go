package wg

import (
	"testing"

	"github.com/yujielab/cuven-vpn/core/cuventransport"
)

// r17: losstol (自动's lossy uploader) asks the relay for the same download controller as the BBRv1 pick, so the two
// arms differ only in the upload controller (shield's UDP cells: the bb3 download it used to ask for collapses at 10 %).
func TestLossTolAsksBBRv1Downlink(t *testing.T) {
	if got, want := downlinkCCBits(TunnelCCLossTol), downlinkCCBits(TunnelCCBBR1); got != want ||
		!got.Has(cuventransport.NegBB1) {
		t.Fatalf("losstol asks %v, BBRv1 asks %v", got, want)
	}
}
