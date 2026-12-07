package wg

import "github.com/yujielab/cuven-vpn/core/internal/cc/bbr3"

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
