package main

import (
	"errors"
	"fmt"
	"os"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/congestion"

	"github.com/yujielab/cuven-vpn/core/cuventransport"
	"github.com/yujielab/cuven-vpn/core/internal/cc/bbr3"
	"github.com/yujielab/cuven-vpn/core/internal/cc/losstol"
	"github.com/yujielab/cuven-vpn/core/internal/cc/police"
)

// errBBR3NotInstallable: BBRv3 is not allowed on this relay (bbr3Allowed), so a bb3 grant is withdrawn.
var errBBR3NotInstallable = errors.New("BBRv3 is not allowed on this relay")

// errBreakerNotInstallable: 断路器 is NewReno plus patch 15's datagram bypass, which the relay does not wire yet
// (the relay-side bypass belongs in cuventransport/https3_relay.go, edge's), so a tcc grant is withdrawn rather than
// served as plain NewReno.
var errBreakerNotInstallable = errors.New("the breaker cannot be installed yet")

// downlinkSwitch is the relay's cuventransport.DownlinkSwitch (DESIGN17 E4): it installs a granted downlink
// controller on an authorized session's connection through patch 19's Conn.SetCongestionControl, all or nothing
// (CUVEN.md row 19). tcc, 断路器, is NewReno with patch 15's datagram bypass, only once breakerAvailable holds (the
// commit that wires the bypass in https3_relay.go flips it); bb3 is BBRv3, only where bbr3Allowed holds and an
// adapter exists. Any error leaves the connection's controller as it was, and the relay then withdraws the grant
// (cuventransport/downlink_cc.go). Which positions are offered at all is flags_cc.go's (breakerAvailable,
// bbr3Available).
func downlinkSwitch(conn *quic.Conn, controller cuventransport.NegBit) error {
	return installDownlink(conn, controller, breakerAvailable, bbr3Allowed(bbr3.Allowed(), bbr3Available))
}

// newDownlinkBBR3 makes a session's BBRv3 (agile's patch-19 adapter); tests replace it.
var newDownlinkBBR3 = cuventransport.ResumedBBR3 // LOSSY-5 careful resume (cuventransport/careful_resume.go)

// installDownlink is downlinkSwitch with its two switches as parameters: breaker (the bypass is wired) and bbr3
// (bbr3Allowed holds).
func installDownlink(conn *quic.Conn, controller cuventransport.NegBit, breaker, bbr3 bool) error {
	switch controller {
	case cuventransport.NegTCC:
		if !breaker {
			return errBreakerNotInstallable
		}
		return conn.SetCongestionControl(police.Wrap(congestion.NewReno()))
	case cuventransport.NegBB1:
		// BBRv1 (the fork's internal/congestion/bbr), as for TCP-TERM sessions: always installable.
		if os.Getenv("CUVEN_R18_DOWN_BBRQ") == "1" { // R18 research prototype (lab only): patch 29's gentle PROBE_RTT
			return conn.SetCongestionControl(congestion.BBRv1BDPProbe())
		}
		if os.Getenv("CUVEN_R18_DOWN_LOSSTOL") == "1" { // R18 research prototype (lab only): losstol for a bb1 grant
			return conn.SetCongestionControl(police.Wrap(losstol.NewQUIC()))
		}
		return conn.SetCongestionControl(congestion.BBRv1())
	case cuventransport.NegBB3:
		if !bbr3 {
			return errBBR3NotInstallable
		}
		return conn.SetCongestionControl(newDownlinkBBR3(conn)) // BBRv3: shield's PolicerModel, not police.Wrap
	}
	return fmt.Errorf("no downlink controller for NEG position %d", controller)
}
