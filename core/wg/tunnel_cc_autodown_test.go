package wg

import (
	"testing"

	"github.com/yujielab/cuven-vpn/core/cuventransport"
)

// shield (UDP cells): a carrier connection resolves 自动 before its NEG bits are built; the download asked for must
// still be 自动's download controller (BBRv1), not the upload pick's (BBRv3 asks bb3, which collapses at 10 % loss).
func TestQUICFeaturesAutoDownlinkAfterResolve(t *testing.T) {
	cfg := Config{TunnelCC: TunnelCCAuto, CCChooser: func() TunnelCC { return TunnelCCBBR3 }}
	resolved := resolveTunnelCC(cfg)
	if resolved != TunnelCCBBR3 {
		t.Fatalf("resolved %v, want BBRv3", resolved)
	}
	bits := quicFeatures(cfg, resolved, cuventransport.ClientFeatures{}).Bits
	if !bits.Has(cuventransport.NegBB1) || bits.Has(cuventransport.NegBB3) {
		t.Fatalf("自动 on BBRv3 asked for %v, want bb1 and not bb3", bits)
	}
	cfg.TunnelCC = TunnelCCBBR3 // chosen outright: the download follows the choice
	if bits := quicFeatures(cfg, TunnelCCBBR3, cuventransport.ClientFeatures{}).Bits; !bits.Has(cuventransport.NegBB3) {
		t.Fatalf("BBRv3 asked for %v, want bb3", bits)
	}
}
