//go:build fieldlab && advlab && linux

package speed

import (
	"strings"
	"testing"

	"github.com/yujielab/cuven-vpn/core/mobile"
	"github.com/yujielab/cuven-vpn/core/tunnel"
	"github.com/yujielab/cuven-vpn/core/wg"
)

// The reconnect session's finding (12/9): env switches applied before mobile.ExperimentalSet were reset by it (it
// turns every 实验性功能 it was not given off). In serveSolomon's order (ExperimentalSet, then the env), each switch
// the env names stays on, and the dump reports it effective.
func TestSolomonEnvSwitchesSurviveExperimentalSet(t *testing.T) {
	for k, v := range map[string]string{"CUVEN_LOSSREPAIR": "1", "CUVEN_QUIC_ACKDEC": "1", "CUVEN_TRM_EARLY_WINDOW": "1",
		"CUVEN_SPECULATIVE": "1", "CUVEN_SPECULATIVE_GRANTED": "1", "CUVEN_QUIC_PROBE_CEILING": "200",
		"CUVEN_STALL_TCP_LEG": "1", "CUVEN_FAST_STALL": "1", "CUVEN_TERM_WATCH": "1", "CUVEN_NO_TIMEWAIT": "0"} {
		t.Setenv(k, v)
	}
	t.Cleanup(func() {
		wg.EnableLossRepair(false)
		wg.SetQUICAckDecimation(false)
		wg.SetTCPTermEarlyWindow(false)
		mobile.SetSpeculativeFirstFlight(false)
		mobile.SetRelayGrantedSpeculative(false)
		wg.SetQUICProbeCeiling(0)
		wg.EnableStallTCPLeg(false)
		wg.EnableFastStall(false)
		wg.EnableTermWatch(false)
		wg.LossTolerantCC(true)
		tunnel.SetNoTimeWait(true)
	})
	off := false
	exp := mobile.ExperimentalSet("", "", "")
	applySolomonSwitches(solomonConfig{LossTolerantCC: &off})
	s := currentSolomonSwitches(exp)
	for k, want := range map[string]string{"wg.loss-repair": "true", "wg.quic-ack-decimation": "true",
		"wg.tcp-term-early-window": "true", "wg.speculative-first-flight": "true", "mobile.relay-granted-speculative": "true",
		"wg.quic-probe-ceiling": "200ms", "wg.stall-tcp-leg": "true", "wg.fast-stall": "true", "wg.term-watch": "true",
		"wg.loss-tolerant-cc": "false", "tunnel.no-timewait": "false"} {
		if got := s.Effective[k]; got != want {
			t.Errorf("%s = %q, want %q", k, got, want)
		}
	}
	if s.Env["CUVEN_TERM_WATCH"] != "1" || !strings.Contains(s.line(), "CUVEN_QUIC_PROBE_CEILING=200") || !strings.Contains(s.line(), "solcc=") {
		t.Errorf("dump: %s", s.line())
	}
}
