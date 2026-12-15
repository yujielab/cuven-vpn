package wg

import (
	"strconv"
	"time"
)

// LabSwitches reports the process-wide switches the lab harness sets (core/internal/fieldlab/speed, the Solomon
// client role's switch dump): their effective values after mobile.ExperimentalSet and the row's env, so a run
// records what was actually on. Read-only; for the lab and diagnostics.
func LabSwitches() map[string]string {
	return map[string]string{
		"wg.loss-repair":              strconv.FormatBool(lossRepair.Load()),
		"wg.quic-ack-decimation":      strconv.FormatBool(quicAckDecimation.Load()),
		"wg.loss-tolerant-cc":         strconv.FormatBool(lossTolerantCC.Load()),
		"wg.tcp-term-early-window":    strconv.FormatBool(tcpTermEarlyWindow.Load()),
		"wg.speculative-first-flight": strconv.FormatBool(tcpTermSpeculative.Load()),
		"wg.spec-shape":               strconv.FormatBool(specShape.Load()),
		"wg.browser-opening":          strconv.FormatBool(browserOpening.Load()),
		"wg.browser-flight":           strconv.FormatBool(browserFlight.Load()),
		"wg.quic-probe-ceiling":       time.Duration(quicProbeCeiling.Load()).String(),
		"wg.stall-tcp-leg":            strconv.FormatBool(stallTCPLeg.Load()),
		"wg.fast-stall":               strconv.FormatBool(fastStall.Load()),
		"wg.term-watch":               strconv.FormatBool(termWatch.Load()),
		"wg.throttle-arm":             strconv.FormatBool(throttleStreamArm.Load()),
		"wg.throttle-fast":            strconv.FormatBool(throttleFast.Load()),
		"wg.smart-rcg":                strconv.FormatBool(smartRCG.Load()),
	}
}
