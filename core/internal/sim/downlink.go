//go:build sim

package sim

import (
	"fmt"
	"os"

	"github.com/quic-go/quic-go"

	"github.com/yujielab/cuven-vpn/core/cuventransport"
	"github.com/yujielab/cuven-vpn/core/internal/cc/solcc"
)

// simDownlinkSwitch is cuven-wg-relay's cuventransport.DownlinkSwitch in process (cmd/cuven-wg-relay/downlink_cc.go,
// which only the relay binary's main installs): bb1 is BBRv1 (solcc), bb3 is BBRv3 with careful resume; tcc (断路器)
// is refused, as on a relay without the datagram bypass. Before the sim installed it, every downlink grant was
// withdrawn in process and the relay sent with NewReno whatever the client asked.
func simDownlinkSwitch(conn *quic.Conn, controller cuventransport.NegBit) error {
	switch controller {
	case cuventransport.NegBB1:
		return conn.SetCongestionControl(solcc.BBRv1())
	case cuventransport.NegBB3:
		return conn.SetCongestionControl(cuventransport.ResumedBBR3(conn))
	}
	return fmt.Errorf("sim: no downlink controller for NEG position %d", controller)
}

// installDownlinkSwitch sets simDownlinkSwitch unless a test set its own, and returns the restore.
func installDownlinkSwitch() (restore func()) {
	// SIM_NO_DOWNLINK=1 keeps the old behaviour (every grant withdrawn), for the before/after rows.
	if cuventransport.DownlinkSwitch != nil || os.Getenv("SIM_NO_DOWNLINK") == "1" {
		return func() {}
	}
	cuventransport.DownlinkSwitch = simDownlinkSwitch
	return func() { cuventransport.DownlinkSwitch = nil }
}
