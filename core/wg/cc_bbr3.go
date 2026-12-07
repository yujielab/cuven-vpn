package wg

import (
	"github.com/quic-go/quic-go/congestion"

	"github.com/yujielab/cuven-vpn/core/internal/cc/bbr3"
)

// DESIGN17 E3: agile's in-house BBRv3 is the client's upload controller when the 隧道拥塞控制 picker asks for it
// (实验性), once bbr3.GatePassed: one gate for both directions, as the relay grants bb3 for the download only then.
// Until it passes, 「BBRv3（实验性）」 stays listed and uploads with NewReno, reporting UplinkCCStatus.BBR3Unavailable:
// E6 measured the controller FOCI-unresponsive (see bbr3.GatePassed), which is unfair to the user's other traffic
// and a fingerprint. The E6 lab installs it directly (cc_lab_test.go).
func init() {
	if bbr3.GatePassed {
		newBBR3 = bbr3.NewQUIC
	}
}

// EnableExperimentalBBR3 lets 「BBRv3（实验性）」 upload with BBRv3 before bbr3.GatePassed (bbr3.EnableExperimental):
// the loss-tolerant arm of the lossy-path cells. Carrier connections made afterwards read it; the download needs a
// relay run with -bbr3-experimental, and a relay that withdraws bb3 shows in TunnelCCDownload.
func EnableExperimentalBBR3(on bool) { bbr3.EnableExperimental(on) }

// uplinkBBR3 is the BBRv3 constructor in effect: newBBR3 (the gate, or a test's), else BBRv3 when this process
// enabled it experimentally, else nil.
func uplinkBBR3() func() congestion.Controller {
	if newBBR3 != nil {
		return newBBR3
	}
	if bbr3.Allowed() {
		return bbr3.NewQUIC
	}
	return nil
}

// BBR3Installable reports whether this client can upload with BBRv3 now: the gate passed, or
// EnableExperimentalBBR3. The relay-side check is bbr3.Allowed() (with -bbr3-experimental).
func BBR3Installable() bool { return uplinkBBR3() != nil }
