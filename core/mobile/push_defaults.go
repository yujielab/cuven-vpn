package mobile

import "github.com/yujielab/cuven-vpn/core/wg"

// Solomon push (owner, 2026-12-07: change first, measure the finished protocol): the defaults shield expects to win
// on lossy, long and policed paths (DESIGN19 §2.1). Each is one switch here; the final measurement sets them. Only
// 标准 with the HTTPS/3 carrier: 高安全模式 and 智能模式 keep their behaviour (DESIGN19 §2.1 scope question 8).
var (
	// pushLossRepair asks the relay for LOSSY-1 loss repair (NEG fec) on every 标准 HTTPS/3 connection.
	pushLossRepair = true
	// pushFlowDuplication asks for LOSSY-E flow-start duplication (NEG dup) on every 标准 HTTPS/3 connection.
	pushFlowDuplication = true
	// pushAutoCC makes 隧道拥塞控制 default to 自动, whose clean pick becomes BBRv3 (installed before its gate).
	// BBRv3 measured 4.5× working latency under bufferbloat for 1.6–4.4 % goodput (shield, 2026-12-uplink-bbr3)
	// and treats random loss below 2 % as no congestion signal.
	pushAutoCC = true
	// TCP-TERM's default is the 「TCP 加速」 row's DefaultOn (experimental_tcpterm.go), the one default-on mechanism;
	// the user turns it off with "no-tcp-term".
)

func init() {
	if pushAutoCC {
		// The lossy-long pick is decide's switch (bbr1 by default): BBRv3 collapsed at 10 % loss (2.5 against BBRv1's
		// 17.6 Mbit/s, shield's lossy A/B, 80 ms, n=1), so the push no longer overrides it. The clean pick stays
		// BBRv3 for bufferbloat.
		ccCleanV.Store(tunnelCCBBR3)
		wg.EnableExperimentalBBR3(true)
	}
}

// pushLossFeatures returns the push's loss features for a connection: on for 标准 over HTTPS/3 only.
func pushLossFeatures(https3, highSecurity bool) (lossRepair, flowDuplication bool) {
	// Under SetSolomonMode 智能 runs them too: repair and duplicates carry WireGuard ciphertext, so the relay stays
	// blind (solomon_mode.go).
	if !https3 || highSecurity || (!solomonModeSet() && experimentsSmart.Load()) {
		return false, false
	}
	return pushLossRepair, pushFlowDuplication
}

// pushTunnelCC is a new engine's 隧道拥塞控制 mode.
func pushTunnelCC() int64 {
	if pushAutoCC {
		return tunnelCCAuto
	}
	return tunnelCCNewReno
}

// reliableGatedConfig reports whether a start asks the relay for gated reliable carriage (NEG rcg, wg/gated.go):
// 智能 over HTTPS/3 only, and only with the lab's opt-in: it is held, off by default (wg/gated.go says why). 标准 has TCP 加速 and 高安全 asks rc;
// a legacy 智能 start runs as 高安全 and asks neither.
func reliableGatedConfig(https3 bool, mode solomonEffective) bool {
	return https3 && mode.smart && !mode.high && wg.SmartGatedCarriage()
}
