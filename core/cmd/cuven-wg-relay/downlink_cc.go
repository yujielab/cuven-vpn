package main

import (
	"errors"
	"fmt"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/congestion"

	"github.com/yujielab/cuven-vpn/core/cuventransport"
	"github.com/yujielab/cuven-vpn/core/internal/cc/bbr3"
)

// errBBR3NotInstallable: BBRv3 has no patch-19 adapter yet (agile's), so a bb3 grant is withdrawn.
var errBBR3NotInstallable = errors.New("BBRv3 cannot be installed yet")

// downlinkSwitch is the relay's cuventransport.DownlinkSwitch (DESIGN17 E4): it installs a granted downlink
// controller on an authorized session's connection through patch 19's Conn.SetCongestionControl, all or nothing
// (CUVEN.md row 19). tcc, 断路器, is NewReno (patch 15's datagram bypass on top is the send side's, agile's); bb3 is
// BBRv3, only where bbr3Allowed holds and an adapter exists. Any error leaves the connection's controller as it was,
// and the relay then withdraws the grant (cuventransport/downlink_cc.go). Which positions are offered at all is
// flags_cc.go's (breakerAvailable, bbr3Available).
func downlinkSwitch(conn *quic.Conn, controller cuventransport.NegBit) error {
	switch controller {
	case cuventransport.NegTCC:
		return conn.SetCongestionControl(congestion.NewReno())
	case cuventransport.NegBB3:
		if !bbr3Allowed(bbr3.GatePassed, bbr3Available) {
			return errBBR3NotInstallable
		}
		return errBBR3NotInstallable // until agile's adapter for congestion.Controller lands
	}
	return fmt.Errorf("no downlink controller for NEG position %d", controller)
}
