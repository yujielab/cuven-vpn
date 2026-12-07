//go:build fieldlab && advlab && tcpterm

package fieldlab

import (
	"net/netip"

	"github.com/yujielab/cuven-vpn/core/cuventransport"
	"github.com/yujielab/cuven-vpn/core/wg"
)

// applyClientTCPTerm asks for TCP-TERM, which only 标准 allows; bbr3 puts
// its upload on BBRv3 (lab; production uploads with BBRv1).
func applyClientTCPTerm(cfg *wg.Config, bbr3 bool) error {
	wg.LabTCPTermUplinkBBR3(bbr3)
	cfg.TCPTermination, cfg.Mode = true, wg.ModeStandard
	return nil
}

// applyRelayTCPTerm offers trm and lets its egress reach the lab's bulk
// server only (the default egress policy denies the host's own addresses).
func applyRelayTCPTerm(cfg *cuventransport.RelayConfig, bulk netip.Prefix) error {
	cfg.Negotiation.Offer = cfg.Negotiation.Offer.With(cuventransport.NegTrm)
	cfg.EgressAllow = []netip.Prefix{bulk}
	return nil
}
