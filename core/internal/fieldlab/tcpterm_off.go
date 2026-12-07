//go:build fieldlab && advlab && !tcpterm

package fieldlab

import (
	"errors"
	"net/netip"

	"github.com/yujielab/cuven-vpn/core/cuventransport"
	"github.com/yujielab/cuven-vpn/core/wg"
)

var errNoTCPTerm = errors.New("fieldlab: this build has no TCP-TERM (build with -tags tcpterm on a tree with NegTrm, " +
	"RelayConfig.EgressAllow and wg.Config.TCPTermination)")

// TCP-TERM (DECISIONS #7) needs hs's client and edge's relay; trees without
// them build without the tcpterm tag, and a trm=1 row then refuses to run.
func applyClientTCPTerm(*wg.Config, bool) error                         { return errNoTCPTerm }
func applyRelayTCPTerm(*cuventransport.RelayConfig, netip.Prefix) error { return errNoTCPTerm }
